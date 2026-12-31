package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Seen-heads record routes (docs/SEEN-HEADS.md; kydrive-server vault rollback protection
// design §4.2). Every call carries a KyIdentity access token issued to KyDrive and a
// signature by a device key over the request and that token: request integrity and
// replay binding only, since the key is taken on first use. What a token holder may do
// is limited by the record key instead: every write is signed by the account's record key
// (see seenOpMessage). Nothing about a body (its size included) is logged or audited.
const (
	seenHeadsClient        = "kydrive"
	seenHeadsPath          = "/api/v1/drive/seen-heads"
	seenHeadsPinsPath      = seenHeadsPath + "/pins/{device}"
	seenHeadsKeyPath       = seenHeadsPath + "/record-key"
	seenHeadsPublisherPath = seenHeadsPath + "/publisher-key"

	seenHeadsRequestPrefix = "kyidentity-seen-heads-request-v1"
	// SeenHeadsRequestLabel is the hybridsig domain of a device's request signature.
	SeenHeadsRequestLabel = "kyidentity/1/seen-heads-request"
	seenHeadsSkew         = 5 * time.Minute
	// A sealed entry with the record key and its signature (about 7 KiB as text).
	seenHeadsMaxBody = store.SeenHeadsMaxSealed + 16<<10
	// receiptDomain is KyDrive's vault.SignReceipt domain: the seen-heads witness is an
	// unchanged vault-witness with this server's publisher key.
	seenHeadsReceiptDomain = "kydrive-vault-receipt-v1"
	// SeenHeadsOpDomain is the hybridsig domain of a record-key signature.
	SeenHeadsOpDomain = "kydrive-seen-heads-op-v1"
)

type seenHeadsHandler struct {
	s         *Server
	publisher *hybridsig.PrivateKey
	verify    func(raw string) (sub, client, jti, org string, exportOnly, valid bool)
	known     knownTokens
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

// SeenReceiptCheck checks receipts that a server with this encryption key gave.
func SeenReceiptCheck(encryptionKey []byte) store.SeenReceiptCheck {
	key := seenHeadsPublisher(encryptionKey).Public()
	return func(logID string, link store.SeenLink, signature []byte) error {
		return key.Verify(seenHeadsReceiptDomain, SeenReceiptMessage(logID, link), signature)
	}
}

func (s *Server) registerSeenHeads(mux *http.ServeMux) {
	h := &seenHeadsHandler{s: s, publisher: seenHeadsPublisher(s.cfg.EncryptionKey), verify: s.oauthEngine.ReadingAccessToken}
	h.routes(mux)
}

func (h *seenHeadsHandler) routes(mux *http.ServeMux) {
	read := h.rateLimit("seen_heads_read", 120, 4)
	write := h.rateLimit("seen_heads_write", 60, 2)
	handle := func(pattern string, next http.Handler) { mux.Handle(pattern, h.flood(next)) }
	handle("GET "+seenHeadsPath, h.cors(read(h.authenticated(h.get))))
	handle("PUT "+seenHeadsPath, h.cors(write(h.authenticated(h.put))))
	handle("PUT "+seenHeadsPinsPath, h.cors(write(h.authenticated(h.pin))))
	handle("DELETE "+seenHeadsPinsPath, h.cors(write(h.authenticated(h.unlink))))
	handle("POST "+seenHeadsKeyPath, h.cors(write(h.authenticated(h.rotate))))
	for _, p := range []string{seenHeadsPath, seenHeadsPinsPath, seenHeadsKeyPath} {
		handle("OPTIONS "+p, h.cors(http.HandlerFunc(preflightDone)))
	}
	handle("GET "+seenHeadsPublisherPath, read(http.HandlerFunc(h.publisherKey)))
}

// KyDrive's servers send every web user's calls from a few addresses, so such a call counts
// against the person and then against the app; the address has only the flood limit.
//
// What the KyDrive page sends (its web/src/vault/client.ts and seen.ts, and the publish step in
// pkg/vaultclient/vaulttest/device.go, December 2026). A check reads the record once and reports
// a pin; one that appends reads the record again after it:
//
//	a new file (its version, then its place)   5 reads  2 appends + 3 pins = 5 writes
//	a new version, a rename or a move          3 reads  1 append  + 2 pins = 3 writes
//	opening or refreshing a workspace          1 read                1 pin = 1 write
//
// Reads and writes have the same limits, counted apart. A person may add 200 files at once
// (1,000 reads and 1,000 writes) in about two minutes. The app's cap is sized for 5,000 people
// who each add one file and open one workspace a minute, 500 reads and 500 writes a second, and
// half as much again; its burst is all of them opening a workspace at once. It is apart from
// allowApp, so saving files never uses up KyDrive's sign-ins and refreshes. The flood limit is
// the app's reads and writes together and half as much again, so one node can carry everybody.
//
// The app's cap is a guard against a runaway client, not a promise of what the database can do.
// Each replica counts on its own and the database carries the sum: a shared count would make
// every call of every person wait for one row, and allowPerson is already shared.
type seenLimit struct{ burst, refill float64 }

var (
	seenPerson = seenLimit{120, 8}
	seenApp    = seenLimit{5000, 750}
	seenFlood  = seenLimit{15000, 2250}
)

// flood bounds what one address may send at all, in memory only and before any lookup or token
// check, so a flood is refused at next to no cost.
func (h *seenHeadsHandler) flood(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := h.s.middleware
		if !m.allowLocal("seen_heads_flood:"+m.rateLimitIP(r), seenFlood.burst, seenFlood.refill, m.now()) {
			rateLimited(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimit counts a request whose token is validly signed for KyDrive against that token's
// account, and any other request against its address (burst, refill). It runs before the token's
// revocation and the device's signature are checked, so requests that fail either use up only
// the account's own budget. The token authorizes nothing here.
func (h *seenHeadsHandler) rateLimit(bucket string, burst, refill float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := h.s.middleware
			key, limit := m.rateLimitIP(r), seenLimit{burst, refill}
			if raw, ok := seenBearer(r); ok {
				token, valid, checked := h.checkToken(m.rateLimitIP(r), raw)
				if !checked {
					rateLimited(w)
					return
				}
				if valid {
					r = r.WithContext(context.WithValue(r.Context(), seenTokenKey{}, token))
					if token.client == seenHeadsClient {
						key, limit = token.sub, seenPerson
					}
				}
			}
			if !m.allowRateLimit(bucket+":"+key, limit.burst, limit.refill) {
				rateLimited(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// seenToken is what a validly signed access token says; rateLimit leaves it in the request's
// context, so each request's token is checked once.
type seenToken struct {
	raw, sub, client, jti, org string
	exportOnly                 bool
}

type seenTokenKey struct{}

// checkToken verifies a bearer token. An address has a budget of checks that did not end in a
// KyDrive token (authenticateApp's numbers), looked at before the check and spent after a failed
// one, so KyDrive's own calls, export-only ones included, never use it up. While it is spent only tokens that passed here
// before are checked; for any other, checked is false. An expired KyDrive token costs nothing:
// browsers that wake up send those, and they must not hold up the renewed ones.
func (h *seenHeadsHandler) checkToken(address, raw string) (token seenToken, valid, checked bool) {
	m, key, hash := h.s.middleware, "seen_heads_token_fail:"+address, sha256.Sum256([]byte(raw))
	if !h.known.has(hash) && !m.peekLocal(key, appAuthFailBurst, appAuthFailRate) {
		return seenToken{}, false, false
	}
	token.raw = raw
	token.sub, token.client, token.jti, token.org, token.exportOnly, valid = h.verify(raw)
	if valid && token.client == seenHeadsClient {
		h.known.add(hash)
		return token, true, true
	}
	h.known.drop(hash)
	if h.s.oauthEngine.ExpiredAccessTokenClient(raw) != seenHeadsClient {
		m.allowLocal(key, appAuthFailBurst, appAuthFailRate, m.now())
	}
	return token, valid, true
}

// knownTokensMax tokens or more are remembered: half an hour of 5,000 people's
// renewals, twice as long as a token lives.
const knownTokensMax = 10000

// knownTokens holds the hashes of KyDrive tokens that passed the check in this process, at most
// twice knownTokensMax. When recent is full it becomes older and what was older is forgotten; a
// token in use moves back to recent. Being known only admits a token to the check.
type knownTokens struct {
	mu            sync.Mutex
	recent, older map[[sha256.Size]byte]struct{}
}

func (k *knownTokens) has(hash [sha256.Size]byte) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, recent := k.recent[hash]
	_, older := k.older[hash]
	return recent || older
}

func (k *knownTokens) add(hash [sha256.Size]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.recent[hash]; ok {
		return
	}
	if k.recent == nil || len(k.recent) >= knownTokensMax {
		k.recent, k.older = map[[sha256.Size]byte]struct{}{}, k.recent
	}
	k.recent[hash] = struct{}{}
}

func (k *knownTokens) drop(hash [sha256.Size]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.recent, hash)
	delete(k.older, hash)
}

// allowPerson spends from the account's budget, whatever the address, then from the app's.
func (h *seenHeadsHandler) allowPerson(method, userID, client string) bool {
	m := h.s.middleware
	bucket := "write:"
	if method == http.MethodGet {
		bucket = "read:"
	}
	return m.allowRateLimit("seen_heads_user_"+bucket+userID, seenPerson.burst, seenPerson.refill) &&
		m.allowLocal("seen_heads_app_"+bucket+client, seenApp.burst, seenApp.refill, m.now())
}

// seenBearer is the request's bearer token.
func seenBearer(r *http.Request) (string, bool) {
	auth := strings.Fields(r.Header.Get("Authorization"))
	if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") || len(auth[1]) > 16384 {
		return "", false
	}
	return auth[1], true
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
			client, err := h.s.store.GetOAuthClientByID(seenHeadsClient)
			if err == nil && client != nil && client.Enabled && isRedirectOrigin(*client, strings.ToLower(origin)) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE")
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

// seenOpMessage is what the record key signs: SeenHeadsOpDomain, the operation, the
// issuer origin, the account (sub), the record key's generation and the operation's
// fields, joined by "|". An append claiming the cancellation reserve signs its tier
// (evidence or hold) as a fifth field; an ordinary append has four.
//
//	append|origin|sub|generation|log_index|sequence|previous or "-"|record[|reserve]
//	pin|origin|sub|generation|device|counter|log_index|sequence
//	unlink|origin|sub|generation|device|counter
//	rotate|origin|sub|generation|old key fingerprint|new key fingerprint
//	reset|origin|sub|new generation|new key fingerprint
func SeenOpMessage(op, origin, sub string, generation int64, fields ...string) []byte {
	return []byte(strings.Join(append([]string{SeenHeadsOpDomain, op, origin, sub, strconv.FormatInt(generation, 10)}, fields...), "|"))
}

// seenVerifier checks a base64 hybridsig signature by a record key over the operation.
func (h *seenHeadsHandler) seenVerifier(req seenHeadsRequest, sig, op string, fields ...string) store.SeenVerify {
	raw, err := base64.StdEncoding.Strict().DecodeString(sig)
	return func(key []byte, generation int64) bool {
		if err != nil || len(raw) == 0 {
			return false
		}
		pub, perr := hybridsig.ParsePublicKey(key)
		if perr != nil {
			return false
		}
		msg := SeenOpMessage(op, seenHeadsOrigin(h.s.cfg.IssuerURL), req.caller.UserID, generation, fields...)
		return pub.Verify(SeenHeadsOpDomain, msg, raw) == nil
	}
}

// strictJSON decodes one JSON object with no unknown fields.
func strictJSON(body []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

func i64(v int64) string { return strconv.FormatInt(v, 10) }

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
// app access. Every refusal before the store is the same 401, except another app's token
// (403).
func (h *seenHeadsHandler) authenticated(next func(http.ResponseWriter, *http.Request, seenHeadsRequest)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		// rateLimit checked the signature and the purpose. An export-only sign-in only reads.
		t, ok := r.Context().Value(seenTokenKey{}).(seenToken)
		if !ok || t.exportOnly && r.Method != http.MethodGet {
			seenHeadsUnauthorized(w)
			return
		}
		token, sub, client, jti, org := t.raw, t.sub, t.client, t.jti, t.org
		if revoked, err := h.s.store.IsTokenRevoked(jti); err != nil || revoked {
			seenHeadsUnauthorized(w)
			return
		}
		// Another app's token never gets as far as the account's KyDrive budget.
		if client != seenHeadsClient {
			writeAPIError(w, http.StatusForbidden, "access_denied", "")
			return
		}
		// The large body is read here, once the sender is known, and without the request's slot.
		if largeRequest(r) {
			done, working := func() {}, false
			defer func() {
				if working {
					<-h.s.largeWork.active
				}
				done()
			}()
			if !h.s.admission.without(w, r, func() (ok bool) {
				if done, ok = h.s.largeBodies.read(w, r, sub); !ok {
					return false
				}
				if working = h.s.largeWork.acquire(r); !working && r.Context().Err() == nil {
					h.s.largeWork.busy(w)
				}
				return working
			}) {
				return
			}
		}
		body, err := wholeBody(r)
		if err != nil {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request body is too large.")
			return
		}
		if refusedPassword(w, body) {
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
		msg, ok := SeenHeadsRequestMessage(seenHeadsOrigin(h.s.cfg.IssuerURL), r.Method, r.RequestURI, date, nonce, ifMatch, body, token)
		if !ok || !crypto.VerifyDeviceSignature(keyText, SeenHeadsRequestLabel, []byte(msg), sig) {
			seenHeadsUnauthorized(w)
			return
		}
		// Held past the whole skew window on both sides, in the table device sign-on uses.
		fresh, err := h.s.store.ConsumeDeviceSignOnJTI("seen-heads:"+hexSHA256(keyRaw)+":"+nonce, now.Add(2*seenHeadsSkew))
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
		if !h.allowPerson(r.Method, user.ID, client) {
			writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "Try again shortly.")
			return
		}
		next(w, r, seenHeadsRequest{
			caller: store.SeenCaller{UserID: user.ID, Client: client, JTI: jti},
			org:    h.s.store.Org(user.Org()), body: body, now: now,
		})
	})
}

// seenHeadsFail maps a store refusal; anything else is logged without request content.
func seenHeadsFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrSeenHeadsDenied):
		writeAPIError(w, http.StatusForbidden, "access_denied", "")
	case errors.Is(err, store.ErrSeenHeadsKey):
		writeAPIError(w, http.StatusForbidden, "record_key_refused", "The record key did not sign this change.")
	case errors.Is(err, store.ErrSeenHeadsPrecondition):
		writeAPIError(w, http.StatusPreconditionFailed, "precondition_failed", "The record's head changed. Read it again.")
	case errors.Is(err, store.ErrSeenHeadsGap):
		writeAPIError(w, http.StatusGone, "seen_heads_gap", "These entries were compacted.")
	case errors.Is(err, store.ErrSeenHeadsNoLog):
		writeAPIError(w, http.StatusNotFound, "log_not_found", "")
	case errors.Is(err, store.ErrSeenHeadsFull):
		// Every limit here is the account's own; KyDrive reads scope to tell it from the
		// org and instance budgets of the backup-stream design.
		writeJSON(w, http.StatusConflict, map[string]string{"error": "seen_heads_full", "error_description": "The record has reached its limit.", "scope": "account"})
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
	gap, missing := errors.Is(err, store.ErrSeenHeadsGap), errors.Is(err, store.ErrSeenHeadsNoLog)
	if (gap || missing) && page.Head != nil {
		// S1 (backup-stream spec §7.3): the head, the key and the marker as a 200 has them, and
		// no entries, so a device with no pin can tell a reset or discard from a gap.
		status, code, text := http.StatusGone, "seen_heads_gap", "These entries were compacted."
		if missing {
			status, code, text = http.StatusNotFound, "log_not_found", ""
		}
		body := map[string]any{"error": code, "head": page.Head, "record_key": page.RecordKey, "restore": page.Restore}
		if text != "" {
			body["error_description"] = text
		}
		writeJSON(w, status, body)
		return
	}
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
		LogIndex  *int64          `json:"log_index"`
		Link      *store.SeenLink `json:"link"`
		Sealed    string          `json:"sealed"`
		Signature string          `json:"signature"`
		RecordKey string          `json:"record_key"`
		// Reserve claims the cancellation reserve: "evidence" or "hold", signed.
		Reserve store.SeenReserve `json:"reserve"`
	}
	if !strictJSON(req.body, &in) || in.LogIndex == nil || in.Link == nil || !in.Reserve.Valid() {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	var genesis []byte
	if in.RecordKey != "" {
		var err error
		if genesis, err = base64.StdEncoding.Strict().DecodeString(in.RecordKey); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
			return
		}
	}
	previous := in.Link.Previous
	if previous == "" {
		previous = "-"
	}
	fields := []string{i64(*in.LogIndex), i64(in.Link.Sequence), previous, in.Link.Record}
	if in.Reserve != store.SeenReserveNone {
		fields = append(fields, string(in.Reserve))
	}
	verify := h.seenVerifier(req, in.Signature, "append", fields...)
	sealed, err := base64.StdEncoding.Strict().DecodeString(in.Sealed)
	if err != nil || len(sealed) == 0 || hexSHA256(sealed) != in.Link.Record {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	head, sig, err := req.org.SeenHeadsAppend(req.caller, ifMatch, *in.LogIndex, *in.Link, in.Sealed, in.Reserve, genesis, verify, func(logID string, link store.SeenLink) ([]byte, error) {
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

func (h *seenHeadsHandler) pin(w http.ResponseWriter, r *http.Request, req seenHeadsRequest) {
	device := r.PathValue("device")
	var in struct {
		Counter   *int64 `json:"counter"`
		LogIndex  *int64 `json:"log_index"`
		Sequence  *int64 `json:"sequence"`
		Signature string `json:"signature"`
	}
	if !store.SeenDeviceID(device) || !strictJSON(req.body, &in) || in.Counter == nil || in.LogIndex == nil || in.Sequence == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	verify := h.seenVerifier(req, in.Signature, "pin", device, i64(*in.Counter), i64(*in.LogIndex), i64(*in.Sequence))
	if err := req.org.SeenHeadsPin(req.caller, device, *in.Counter, *in.LogIndex, *in.Sequence, verify, req.now); err != nil {
		seenHeadsFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *seenHeadsHandler) unlink(w http.ResponseWriter, r *http.Request, req seenHeadsRequest) {
	device := r.PathValue("device")
	var in struct {
		Counter   *int64 `json:"counter"`
		Signature string `json:"signature"`
	}
	if !store.SeenDeviceID(device) || !strictJSON(req.body, &in) || in.Counter == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	verify := h.seenVerifier(req, in.Signature, "unlink", device, i64(*in.Counter))
	if err := req.org.SeenHeadsUnlink(req.caller, device, *in.Counter, verify, req.now); err != nil {
		seenHeadsFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rotate replaces the pinned record key: the old key and the new one both sign.
func (h *seenHeadsHandler) rotate(w http.ResponseWriter, _ *http.Request, req seenHeadsRequest) {
	var in struct {
		NewKey       string `json:"new_key"`
		Signature    string `json:"signature"`
		NewSignature string `json:"new_signature"`
	}
	if !strictJSON(req.body, &in) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	newKey, err := base64.StdEncoding.Strict().DecodeString(in.NewKey)
	if err != nil || len(newKey) == 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	newFP := hexSHA256(newKey)
	// The old key's fingerprint is the pinned key's; each verifier sees that key.
	oldVerify := func(key []byte, generation int64) bool {
		return h.seenVerifier(req, in.Signature, "rotate", hexSHA256(key), newFP)(key, generation)
	}
	var oldFP string
	captureOld := func(key []byte, generation int64) bool {
		if !oldVerify(key, generation) {
			return false
		}
		oldFP = hexSHA256(key)
		return true
	}
	newVerify := func(key []byte, generation int64) bool {
		return oldFP != "" && h.seenVerifier(req, in.NewSignature, "rotate", oldFP, newFP)(key, generation)
	}
	if err := req.org.SeenHeadsRotate(req.caller, newKey, captureOld, newVerify, req.now); err != nil {
		seenHeadsFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// resetSeenHeadsKey pins the owner's new record key in place of the old one: KyIdentity
// session plus step-up, on this origin, never with a KyDrive token. The body is
// {new_key, signature, keep_key?}; the new key signs "reset" over its own fingerprint at the new
// generation, and keep_key (sent by the /seen-heads-reset page) refuses any key but the pinned
// one. The reset also revokes the account's KyDrive tokens. Audited with opaque IDs.
func (h keyringHandler) resetSeenHeadsKey(w http.ResponseWriter, r *http.Request, a keyringAccount) {
	var in struct {
		NewKey    string `json:"new_key"`
		Signature string `json:"signature"`
		// KeepKey: the reset page's record reset, signed in the owner's KyDrive browser. The
		// store refuses it unless new_key is the key already pinned.
		KeepKey bool `json:"keep_key"`
	}
	// A hybridsig key and signature exceed keyringJSON's 4 KiB: same rules, 16 KiB.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" || !strictJSON(body, &in) {
		keyringInvalid(w)
		return
	}
	newKey, err := base64.StdEncoding.Strict().DecodeString(in.NewKey)
	sig, serr := base64.StdEncoding.Strict().DecodeString(in.Signature)
	if err != nil || serr != nil || len(newKey) == 0 || len(sig) == 0 {
		keyringInvalid(w)
		return
	}
	verify := func(key []byte, generation int64) bool {
		pub, err := hybridsig.ParsePublicKey(key)
		if err != nil {
			return false
		}
		msg := SeenOpMessage("reset", seenHeadsOrigin(h.s.cfg.IssuerURL), a.login.UserID, generation, hexSHA256(key))
		return pub.Verify(SeenHeadsOpDomain, msg, sig) == nil
	}
	// Opaque IDs only: no IP, user agent or username, in the row or the console copy.
	p := h.s.audit.Prepare("keyring.seen_heads_key_reset", a.login.UserID, "", a.login.UserID, "keyring", "", "", "success", nil)
	err = a.org.SeenHeadsResetKey(a.login, a.grant, newKey, in.KeepKey, verify, p.Row)
	switch {
	case errors.Is(err, store.ErrSeenHeadsKey), errors.Is(err, store.ErrSeenHeadsInvalid):
		keyringInvalid(w)
	default:
		keyringWritten(w, p, err)
	}
}
