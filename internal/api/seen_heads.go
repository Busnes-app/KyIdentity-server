package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Seen-heads record routes (docs/SEEN-HEADS.md; kydrive-server vault rollback protection
// design §4.2). Every call carries a KyIdentity access token issued to KyDrive and a
// signature by the calling device's key over the request and that token. Nothing about
// a body (its size included) is logged or audited.
const (
	seenHeadsPath          = "/api/v1/drive/seen-heads"
	seenHeadsDevicePath    = seenHeadsPath + "/device"
	seenHeadsPublisherPath = seenHeadsPath + "/publisher-key"

	seenHeadsRequestPrefix = "kyidentity-seen-heads-request-v1"
	// SeenHeadsRequestLabel is the hybridsig domain of a device's request signature.
	SeenHeadsRequestLabel = "kyidentity/1/seen-heads-request"
	seenHeadsSkew         = 5 * time.Minute
	seenHeadsMaxBody      = store.SeenHeadsMaxSealed + 4096
	// receiptDomain is KyDrive's vault.SignReceipt domain: the seen-heads witness is an
	// unchanged vault-witness with this server's publisher key.
	seenHeadsReceiptDomain = "kydrive-vault-receipt-v1"
)

type seenHeadsHandler struct {
	s         *Server
	publisher *hybridsig.PrivateKey
}

// seenHeadsPublisher derives the receipt key from the server encryption key, as the AD
// entry-signing key is, so every replica signs with the same key and nothing is stored.
func seenHeadsPublisher(encryptionKey []byte) *hybridsig.PrivateKey {
	key, err := hybridsig.FromSeeds(crypto.DeriveKey(encryptionKey, "kyidentity:seen-heads-publisher:mldsa65"),
		crypto.DeriveKey(encryptionKey, "kyidentity:seen-heads-publisher:ed25519"))
	if err != nil {
		panic("fixed-size seen-heads publisher seed derivation failed")
	}
	return key
}

func (s *Server) registerSeenHeads(mux *http.ServeMux) {
	h := &seenHeadsHandler{s: s, publisher: seenHeadsPublisher(s.cfg.EncryptionKey)}
	read := s.middleware.RateLimit("seen_heads_read", 120, 4)
	write := s.middleware.RateLimit("seen_heads_write", 60, 2)
	mux.Handle("GET "+seenHeadsPath, h.cors(read(h.authenticated(h.get))))
	mux.Handle("PUT "+seenHeadsPath, h.cors(write(h.authenticated(h.put))))
	mux.Handle("DELETE "+seenHeadsDevicePath, h.cors(write(h.authenticated(h.unlink))))
	mux.Handle("OPTIONS "+seenHeadsPath, h.cors(http.HandlerFunc(preflightDone)))
	mux.Handle("OPTIONS "+seenHeadsDevicePath, h.cors(http.HandlerFunc(preflightDone)))
	mux.Handle("GET "+seenHeadsPublisherPath, read(http.HandlerFunc(h.publisherKey)))
}

func preflightDone(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

// cors admits the KyDrive web client: only an Origin that is one of the kydrive client's
// registered redirect origins gets the CORS headers. No cookie is read on these routes,
// so credentials are never allowed.
func (h *seenHeadsHandler) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); origin != "" {
			client, err := h.s.store.GetOAuthClientByID("kydrive")
			if err == nil && client != nil && client.Enabled && isRedirectOrigin(*client, strings.ToLower(origin)) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-Match, KyIdentity-Device-Key, KyIdentity-Date, KyIdentity-Nonce, KyIdentity-Signature")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (h *seenHeadsHandler) publisherKey(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"publisher_key": base64.StdEncoding.EncodeToString(h.publisher.Public().Bytes())})
}

func seenHeadsUnauthorized(w http.ResponseWriter) {
	writeAPIError(w, http.StatusUnauthorized, "invalid_token", "A KyIdentity access token and device proof are required.")
}

// seenHeadsOrigin is the issuer's scheme://host[:port], lowercased, default port dropped.
func seenHeadsOrigin(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else if u.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SeenHeadsRequestMessage is what a device signs: the fields below joined by "|", none
// empty or containing "|", CR or LF. ifMatch is "-" when the request has none.
func SeenHeadsRequestMessage(origin, method, requestURI, date, nonce, ifMatch string, body []byte, accessToken string) (string, bool) {
	fields := []string{origin, method, requestURI, date, nonce, ifMatch, hexSHA256(body), hexSHA256([]byte(accessToken))}
	for _, f := range fields {
		if f == "" || strings.ContainsAny(f, "|\r\n") {
			return "", false
		}
	}
	return seenHeadsRequestPrefix + "|" + strings.Join(fields, "|"), true
}

type seenHeadsRequest struct {
	caller store.SeenCaller
	org    *store.OrgStore
	body   []byte
	now    time.Time
}

// singleHeader is the value of a header sent exactly once.
func singleHeader(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	if len(v) != 1 {
		return "", len(v) == 0
	}
	return v[0], true
}

// authenticated checks, in order: the bearer access token's signature and purpose, the
// device's signature over the request and token, the nonce (once, across replicas), then
// the token's account. The store transaction rechecks the session, the issued token and
// app access. Every refusal before the store is the same 401.
func (h *seenHeadsHandler) authenticated(next func(http.ResponseWriter, *http.Request, seenHeadsRequest)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		auth := strings.Fields(r.Header.Get("Authorization"))
		if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") || len(auth[1]) > 16384 {
			seenHeadsUnauthorized(w)
			return
		}
		sub, client, jti, org, valid := h.s.oauthEngine.KeyringAccessToken(auth[1])
		if !valid {
			seenHeadsUnauthorized(w)
			return
		}
		if revoked, err := h.s.store.IsTokenRevoked(jti); err != nil || revoked {
			seenHeadsUnauthorized(w)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, seenHeadsMaxBody))
		if err != nil {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request body is too large.")
			return
		}
		keyText, ok1 := singleHeader(r, "KyIdentity-Device-Key")
		date, ok2 := singleHeader(r, "KyIdentity-Date")
		nonce, ok3 := singleHeader(r, "KyIdentity-Nonce")
		sig, ok4 := singleHeader(r, "KyIdentity-Signature")
		ifMatch, ok5 := singleHeader(r, "If-Match")
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
			seenHeadsUnauthorized(w)
			return
		}
		if ifMatch == "" {
			ifMatch = "-"
		}
		keyRaw, err := base64.StdEncoding.Strict().DecodeString(keyText)
		if err != nil || len(keyRaw) == 0 {
			seenHeadsUnauthorized(w)
			return
		}
		ms, err := strconv.ParseInt(date, 10, 64)
		if err != nil || strconv.FormatInt(ms, 10) != date {
			seenHeadsUnauthorized(w)
			return
		}
		if d := now.Sub(time.UnixMilli(ms)); d > seenHeadsSkew || d < -seenHeadsSkew {
			seenHeadsUnauthorized(w)
			return
		}
		if n, err := base64.RawURLEncoding.Strict().DecodeString(nonce); err != nil || len(n) != 16 {
			seenHeadsUnauthorized(w)
			return
		}
		msg, ok := SeenHeadsRequestMessage(seenHeadsOrigin(h.s.cfg.IssuerURL), r.Method, r.RequestURI, date, nonce, ifMatch, body, auth[1])
		if !ok || !crypto.VerifyDeviceSignature(keyText, SeenHeadsRequestLabel, []byte(msg), sig) {
			seenHeadsUnauthorized(w)
			return
		}
		device := hexSHA256(keyRaw)
		// Held past the whole skew window on both sides, in the table device sign-on uses.
		fresh, err := h.s.store.ConsumeDeviceSignOnJTI("seen-heads:"+device+":"+nonce, now.Add(2*seenHeadsSkew))
		if err != nil {
			log.Printf("seen-heads: nonce check failed: %v", err)
			writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Try again shortly.")
			return
		}
		if !fresh {
			seenHeadsUnauthorized(w)
			return
		}
		user, err := h.s.store.PrincipalByID(sub)
		if err != nil {
			log.Printf("seen-heads: account lookup failed: %v", err)
			writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Try again shortly.")
			return
		}
		if user == nil || (h.s.cfg.Tenancy == "multi" && user.Org().String() != org) {
			writeAPIError(w, http.StatusForbidden, "access_denied", "")
			return
		}
		bucket, burst, refill := "seen_heads_user_write:", 30.0, 2.0
		if r.Method == http.MethodGet {
			bucket, burst, refill = "seen_heads_user_read:", 60, 2
		}
		if !h.s.middleware.allowRateLimit(bucket+user.ID, burst, refill) {
			writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "Try again shortly.")
			return
		}
		next(w, r, seenHeadsRequest{
			caller: store.SeenCaller{UserID: user.ID, Client: client, JTI: jti, Device: device},
			org:    h.s.store.Org(user.Org()), body: body, now: now,
		})
	})
}

// seenHeadsFail maps a store refusal; anything else is logged without request content.
func seenHeadsFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrSeenHeadsDenied):
		writeAPIError(w, http.StatusForbidden, "access_denied", "")
	case errors.Is(err, store.ErrSeenHeadsPrecondition):
		writeAPIError(w, http.StatusPreconditionFailed, "precondition_failed", "The record's head changed. Read it again.")
	case errors.Is(err, store.ErrSeenHeadsGap):
		writeAPIError(w, http.StatusGone, "seen_heads_gap", "These entries were compacted.")
	case errors.Is(err, store.ErrSeenHeadsNoLog):
		writeAPIError(w, http.StatusNotFound, "log_not_found", "")
	case errors.Is(err, store.ErrSeenHeadsFull):
		writeAPIError(w, http.StatusConflict, "seen_heads_full", "The record has reached its limit.")
	case errors.Is(err, store.ErrSeenHeadsInvalid):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
	default:
		log.Printf("seen-heads: store error: %v", err)
		writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Try again shortly.")
	}
}

func seenHeadsIndex(v string) (int64, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n >= 0 && strconv.FormatInt(n, 10) == v
}

func (h *seenHeadsHandler) get(w http.ResponseWriter, r *http.Request, req seenHeadsRequest) {
	q := r.URL.Query()
	logIndex, ok1 := seenHeadsIndex(q.Get("log"))
	after, ok2 := seenHeadsIndex(q.Get("after"))
	if !ok1 || !ok2 || len(q) != 2 || len(q["log"]) != 1 || len(q["after"]) != 1 || len(req.body) != 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	page, err := req.org.SeenHeadsRead(req.caller, logIndex, after, req.now)
	if err != nil {
		seenHeadsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// SeenReceipt is KyDrive's vault.Receipt: the witness verifies it with the publisher key.
type SeenReceipt struct {
	Log       string         `json:"log"`
	Link      store.SeenLink `json:"link"`
	Signature []byte         `json:"signature"`
}

// SeenReceiptMessage is vault.Receipt.message: the JSON of {log, link}.
func SeenReceiptMessage(logID string, link store.SeenLink) []byte {
	data, _ := json.Marshal(struct {
		Log  string         `json:"log"`
		Link store.SeenLink `json:"link"`
	}{logID, link})
	return data
}

func (h *seenHeadsHandler) put(w http.ResponseWriter, r *http.Request, req seenHeadsRequest) {
	ifMatch := r.Header.Get("If-Match")
	if ifMatch == "" {
		writeAPIError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match must name the record's head.")
		return
	}
	var in struct {
		LogIndex *int64          `json:"log_index"`
		Link     *store.SeenLink `json:"link"`
		Sealed   string          `json:"sealed"`
	}
	dec := json.NewDecoder(strings.NewReader(string(req.body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() || in.LogIndex == nil || in.Link == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(in.Sealed)
	if err != nil || len(sealed) == 0 || hexSHA256(sealed) != in.Link.Record {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	head, sig, err := req.org.SeenHeadsAppend(req.caller, ifMatch, *in.LogIndex, *in.Link, in.Sealed, func(logID string, link store.SeenLink) ([]byte, error) {
		return h.publisher.Sign(seenHeadsReceiptDomain, SeenReceiptMessage(logID, link))
	}, req.now)
	if err != nil {
		seenHeadsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt": SeenReceipt{Log: head.Log, Link: *in.Link, Signature: sig},
		"head":    head,
	})
}

func (h *seenHeadsHandler) unlink(w http.ResponseWriter, _ *http.Request, req seenHeadsRequest) {
	if len(req.body) != 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if err := req.org.SeenHeadsUnlink(req.caller, req.now); err != nil {
		seenHeadsFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
