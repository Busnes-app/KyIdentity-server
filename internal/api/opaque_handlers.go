package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// OPAQUE registration (spec §2.4). The browser registers; the server sees a blinded
// request and stores the resulting record. No route here, or anywhere, takes a password.

// opaqueAuthority is what lets a caller register a credential for an account. Each kind
// names the account at start and spends its proof with the record at finish.
type opaqueAuthority struct {
	// powPurpose is the proof of work register/finish requires ("" for none).
	powPurpose string
	// user is the account the token authorises, or "" for a dead or unknown token.
	user func(ctx context.Context, token string) (string, error)
	// finish spends the token and stores record for user, registered under credential
	// version next, in one transaction, then answers.
	finish func(w http.ResponseWriter, r *http.Request, user, token string, record []byte, next int64, agreed *store.Agreement)
}

type opaqueRegisterRequest struct {
	Authority struct {
		Kind  string `json:"kind"`
		Token string `json:"token"`
	} `json:"authority"`
	Request string `json:"registrationRequest"`
	Record  string `json:"registrationRecord"`
	Context string `json:"registrationContext"`
	// Agreement is what the person agreed to at first setup (setup_agreement.go).
	Agreement *store.Agreement `json:"agreement"`
}

// registrationContext seals the credential version a registration targets, so finish stores
// the record under the identifier start answered for. Each registration uses the next
// version's identifier, an OPRF key no stored record uses: register/start is never an oracle
// for the current password.
func registrationContext(key []byte, userID string, next int64) (string, error) {
	return crypto.Seal(key, "opaque_register", userID, []byte(strconv.FormatInt(next, 10)))
}

func openRegistrationContext(key []byte, userID, sealed string) (int64, bool) {
	raw, err := crypto.Open(key, "opaque_register", userID, sealed)
	if err != nil {
		return 0, false
	}
	next, err := strconv.ParseInt(string(raw), 10, 64)
	return next, err == nil && next > 0
}

// registrationAnswer answers a registration request for userID's next credential version.
func registrationAnswer(op *opaque.Server, st *store.Store, key []byte, userID string, blinded []byte) (map[string]any, error) {
	current, err := st.CredentialVersion(userID)
	if err != nil {
		return nil, err
	}
	resp, err := op.RegistrationResponse(store.OpaqueCredentialID(userID, current+1), blinded)
	if err != nil {
		return nil, err
	}
	ctx, err := registrationContext(key, userID, current+1)
	if err != nil {
		return nil, err
	}
	return map[string]any{"registrationResponse": opaqueB64.EncodeToString(resp), "registrationContext": ctx, "ksf": opaqueKSF()}, nil
}

var opaqueB64 = base64.RawURLEncoding

func (s *Server) opaqueAuthorities(onboardH *OnboardingHandler) map[string]opaqueAuthority {
	link := func(kind, purpose string) opaqueAuthority {
		return opaqueAuthority{powPurpose: purpose,
			user: func(_ context.Context, token string) (string, error) { return s.store.AccountTokenUser(token, kind) },
			finish: func(w http.ResponseWriter, r *http.Request, _, token string, record []byte, next int64, agreed *store.Agreement) {
				onboardH.redeem(w, r, kind, token, record, next, agreed)
			}}
	}
	return map[string]opaqueAuthority{"activation": link("activation", "activate"), "reset": link("reset", "reset"),
		// Guided hosted signup (#363): the browser's onboarding grant sets the holder's first
		// password; the holder stays pending until the remaining setup steps commit.
		"onboarding_grant": {powPurpose: "activate", user: s.store.GuidedGrantUser, finish: s.finishGuidedRegistration},
		// A guided holder's forgotten password (#347): only a reset ticket, from a verified
		// recovery contact or a fresh passkey assertion, sets a new one.
		"recovery_ticket": {powPurpose: "reset", user: s.store.RecoveryTicketUser, finish: s.finishRecoveryReset}}
}

// finishGuidedRegistration stores the holder's record and spends the grant in one
// transaction, then hands the browser the setup credential for the remaining steps.
func (s *Server) finishGuidedRegistration(w http.ResponseWriter, r *http.Request, user, token string, record []byte, next int64, agreed *store.Agreement) {
	setup, err := s.store.RegisterGuidedCredential(r.Context(), user, token, opaque.Version, next, record, agreed)
	if errors.Is(err, store.ErrNotFound) {
		writeInvalidLink(w)
		return
	}
	if errors.Is(err, store.ErrCredentialChanged) {
		writeCredentialChanged(w)
		return
	}
	if errors.Is(err, store.ErrAgreementRequired) {
		writeAgreementRequired(w)
		return
	}
	if err != nil {
		log.Printf("guided register/finish: %v", err)
		stepUpInternalError(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: guidedCookie, Value: setup, Path: "/", MaxAge: int(store.GuidedSessionTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeGroupJSON(w, map[string]any{"success": true})
}

// addOpaqueRegisterRoutes mounts register/start and register/finish. The authority kind is
// read before the proof of work, so each kind keeps the proof its old route required.
func (s *Server) addOpaqueRegisterRoutes(mux *http.ServeMux, preAuth func(http.Handler) http.Handler, authorities map[string]opaqueAuthority) {
	route := func(step string, handle func(opaqueAuthority, opaqueRegisterRequest) http.HandlerFunc) {
		mux.Handle("POST /api/auth/opaque/register/"+step, s.middleware.RateLimit("account_link", 10, 0.2)(preAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			var req opaqueRegisterRequest
			if err == nil {
				dec := json.NewDecoder(bytes.NewReader(body))
				dec.DisallowUnknownFields() // a password field is refused, never read
				err = dec.Decode(&req)
			}
			a, ok := authorities[req.Authority.Kind]
			if err != nil || !ok || req.Authority.Token == "" {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var next http.Handler = handle(a, req)
			if step == "finish" && a.powPurpose != "" {
				next = s.requirePoW(a.powPurpose, "")(next)
			}
			next.ServeHTTP(w, r)
		}))))
	}
	route("start", func(a opaqueAuthority, req opaqueRegisterRequest) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			blinded, err := opaqueB64.DecodeString(req.Request)
			if err != nil || len(blinded) == 0 {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
				return
			}
			user, err := a.user(r.Context(), req.Authority.Token)
			if err != nil {
				log.Printf("opaque register/start: %v", err)
				stepUpInternalError(w)
				return
			}
			if user == "" {
				writeInvalidLink(w)
				return
			}
			answer, err := registrationAnswer(s.opaque, s.store, s.cfg.EncryptionKey, user, blinded)
			if errors.Is(err, opaque.ErrInput) {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
				return
			}
			if err != nil {
				log.Printf("opaque register/start: %v", err)
				stepUpInternalError(w)
				return
			}
			writeGroupJSON(w, answer)
		}
	})
	route("finish", func(a opaqueAuthority, req opaqueRegisterRequest) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			record, err := opaqueB64.DecodeString(req.Record)
			if err != nil || s.opaque.CheckRecord(record) != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
				return
			}
			user, err := a.user(r.Context(), req.Authority.Token)
			if err != nil {
				log.Printf("opaque register/finish: %v", err)
				stepUpInternalError(w)
				return
			}
			if user == "" {
				writeInvalidLink(w)
				return
			}
			next, ok := openRegistrationContext(s.cfg.EncryptionKey, user, req.Context)
			if !ok {
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
				return
			}
			a.finish(w, r, user, req.Authority.Token, record, next, req.Agreement)
		}
	})
}

// opaqueKSF tells the client which key-stretching function to run for this version.
func opaqueKSF() map[string]any {
	return map[string]any{"version": opaque.Version, "algorithm": "argon2id",
		"memoryKiB": opaque.KSF.MemoryKiB, "time": opaque.KSF.Time, "threads": opaque.KSF.Threads}
}

func writeCredentialChanged(w http.ResponseWriter) {
	writeAPIError(w, http.StatusConflict, "credential_changed", "The password changed meanwhile. Start again.")
}

// authorityMoved reports whether the account's role, delegations or account-holder
// standing changed since a sign-in's first step read them (stamp, an AuthorityStamp). A
// handle an older replica made has none and counts as version 0, as a session without a
// recorded version does: accepted until the account's version has moved. Such a sign-in
// starts over: the change ended every sign-in under way, and this one must not carry the
// new rights.
func authorityMoved(stamp string, user *store.User) bool {
	if stamp == "" {
		stamp = store.AuthorityStamp(0)
	}
	return stamp != store.AuthorityStamp(user.AuthorityVersion)
}

// writeSignInAgain answers a sign-in that read the account before a role, delegation or
// holder change (store.ErrSignInAgain): the form shows the message and starts over.
func writeSignInAgain(w http.ResponseWriter) {
	writeAPIError(w, http.StatusConflict, "sign_in_again", "Your account changed while you were signing in. Sign in again.")
}

func writeInvalidLink(w http.ResponseWriter) {
	http.Error(w, `{"error":"invalid_link","error_description":"This link is no longer valid. Ask for a new one."}`, http.StatusBadRequest)
}

// redeem spends an activation or reset link and stores the OPAQUE record. Every failure is
// the same generic answer.
func (h *OnboardingHandler) redeem(w http.ResponseWriter, r *http.Request, kind, token string, record []byte, next int64, agreed *store.Agreement) {
	action := "auth.password_reset"
	if kind == "activation" {
		action = "auth.account_activated"
	}
	pending := h.audit.Prepare(action, "", "", "", "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"kind": kind})
	u, err := h.store.RedeemAccountTokenAgreed(token, kind, opaque.Version, next, record, agreed, pending.Row)
	if errors.Is(err, store.ErrNotFound) {
		h.invalidLink(w, r, action, kind)
		return
	}
	if errors.Is(err, store.ErrCredentialChanged) {
		writeCredentialChanged(w)
		return
	}
	if errors.Is(err, store.ErrAgreementRequired) {
		writeAgreementRequired(w)
		return
	}
	if err != nil {
		log.Printf("redeem %s link: %v", kind, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	pending.Row.ActorID, pending.Row.ActorUsername, pending.Row.TargetID = u.ID, u.Username, u.ID
	pending.Committed()
	writeGroupJSON(w, map[string]any{"success": true, "username": u.Username})
}

// opaqueLoginTTL bounds the gap between login/start and its finish (spec §2.4).
const opaqueLoginTTL = 60 * time.Second

// opaqueProver runs the server half of an OPAQUE sign-in for login and step-up. Its state
// between the two requests is sealed in opaque_logins, single use, so it survives across
// replicas and a replayed KE3 fails.
type opaqueProver struct {
	store *store.Store
	op    *opaque.Server
	key   []byte
	pow   *auth.PoW
}

func (s *Server) prover() *opaqueProver {
	return &opaqueProver{store: s.store, op: s.opaque, key: s.cfg.EncryptionKey, pow: s.pow}
}

func (p *opaqueProver) pressure(account, source string) store.OpaquePressure {
	if p.pow == nil {
		return store.OpaquePressure{}
	}
	hash, domain := p.pow.SprayName(account)
	return store.OpaquePressure{NameHash: hash, Domain: domain, Source: p.pow.AddressPressureKey(source)}
}

func (p *opaqueProver) failed(r *http.Request, l store.OpaqueLogin) {
	if l.Pressure.NameHash == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := p.store.RecordOpaqueFailure(ctx, l.Pressure, time.Now()); err != nil {
		log.Printf("proof of work: recording a failed OPAQUE sign-in: %v", err)
	}
}

// start answers KE1 for user, bound to purpose. A nil user (unknown, refused or locked)
// gets the install's fake record under account's fake identifier, an answer of the same
// shape, and fails at finish exactly as a wrong password does.
func (p *opaqueProver) start(user *store.User, account, purpose string, ke1 []byte, pressure store.OpaquePressure) (handle string, ke2 []byte, err error) {
	var record []byte
	var version int64
	if user != nil {
		if record, version, err = p.store.OpaqueRecord(user.ID); err != nil {
			return "", nil, err
		}
	}
	return p.startWith(user, record, version, account, purpose, ke1, pressure, "")
}

// startWith is start with user's OPAQUE record (store.OpaqueRecord) already read. deferred
// is an audit row (store.EncodeDeferredAudit) the handle sweep records once the handle is
// finished or expired; "" for none.
func (p *opaqueProver) startWith(user *store.User, record []byte, version int64, account, purpose string, ke1 []byte, pressure store.OpaquePressure, deferred string) (handle string, ke2 []byte, err error) {
	credID, userID, credential, authority := p.op.FakeCredentialID(account), "", int64(-1), ""
	if user == nil {
		record = nil
	} else {
		// The rights the account has as this first step reads it: finish refuses a sign-in
		// whose account changed in between (authorityMoved).
		authority = store.AuthorityStamp(user.AuthorityVersion)
		if record != nil {
			credID, userID, credential = store.OpaqueCredentialID(user.ID, version), user.ID, version
		}
	}
	ke2, state, err := p.op.LoginStart(credID, record, ke1)
	if err != nil {
		return "", nil, err
	}
	if handle, err = crypto.GenerateRandomHex(32); err != nil {
		return "", nil, err
	}
	row := crypto.HashSHA256(handle)
	sealed, err := crypto.Seal(p.key, "opaque_login", row, state)
	if err != nil {
		return "", nil, err
	}
	return handle, ke2, p.store.PutOpaqueLogin(row, userID, account, purpose, credential, sealed, time.Now().Add(opaqueLoginTTL), pressure, deferred, authority)
}

// finish checks KE3 for a handle of purpose. It names the account the handle was started for
// (also on a failed proof, for the audit), the name the client gave, and the credential
// version the proof is for: a caller must refuse it once the account's version moved on.
// opaque.ErrAuth covers a wrong password, an unknown account and a used, expired or foreign
// handle alike.
func (p *opaqueProver) finish(rates store.Rates, handle, purpose string, ke3 []byte) (store.OpaqueLogin, error) {
	row := crypto.HashSHA256(handle)
	l, err := p.store.TakeOpaqueLogin(rates, row, purpose, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return l, opaque.ErrAuth
	}
	if err != nil {
		return l, err
	}
	state, err := crypto.Open(p.key, "opaque_login", row, l.SealedState)
	if err != nil {
		return l, err
	}
	if _, err := p.op.LoginFinish(state, ke3); err != nil || l.UserID == "" {
		return l, opaque.ErrAuth
	}
	return l, nil
}

// passwordFields are the request fields a plaintext password used to travel in.
var passwordFields = map[string]bool{"password": true, "currentpassword": true, "newpassword": true}

// refusePasswordFields answers 400 password_not_accepted to any API request whose JSON body
// carries a password field, before any handler can read it (spec §2.4). It leaves two alone: the
// SMTP relay setting, a service credential and not a user's password, and the large requests
// (largeRequest), whose handlers ask refusedPassword once they know the sender.
func refusePasswordFields(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Method == http.MethodGet || !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api/admin/mail" || largeRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		body, err := wholeBody(r)
		if err != nil {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "invalid_request", "")
			return
		}
		if refusedPassword(w, body) {
			return
		}
		r.Body = &bodyInMemory{bytes.NewReader(body), body}
		next.ServeHTTP(w, r)
	})
}

// refusedPassword answers a body that carries a password field, and says whether it did.
func refusedPassword(w http.ResponseWriter, body []byte) bool {
	if !hasPasswordField(body) {
		return false
	}
	writeAPIError(w, http.StatusBadRequest, "password_not_accepted", "KyIdentity never accepts a password. Update the client to use OPAQUE.")
	return true
}

// maxPasswordKey is the longest way to write a password field in JSON, each letter escaped.
const maxPasswordKey = len(`"currentpassword"`) * len(`\u0000`)

// hasPasswordField reports whether a JSON object has a top-level password field, compared
// case-insensitively as struct decoding matches keys. It copies nothing but keys short enough to
// be one, so a large body costs no memory. It does not check the JSON: what this misreads in a
// malformed body no handler decodes either.
func hasPasswordField(body []byte) bool {
	body = bytes.TrimLeft(body, " \t\r\n")
	if !bytes.HasPrefix(body, []byte("{")) {
		return false
	}
	depth, key := 0, true // key: a string here names a field of the outer object
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth == 0 {
				return false // the outer value ends; a decoder reads no further
			}
		case ',':
			key = depth == 1
		case ':':
			key = false
		case '"':
			start := i
			for i++; i < len(body) && body[i] != '"'; i++ {
				if body[i] == '\\' {
					i++
				}
			}
			if key && i < len(body) && isPasswordKey(body[start:i+1]) {
				return true
			}
		}
	}
	return false
}

func isPasswordKey(quoted []byte) bool {
	var k string
	if len(quoted) > maxPasswordKey || json.Unmarshal(quoted, &k) != nil {
		return false
	}
	// EqualFold, as encoding/json matches keys: "paſſword" (long s) still decodes into a
	// password field, so it must be refused too.
	for f := range passwordFields {
		if strings.EqualFold(k, f) {
			return true
		}
	}
	return false
}

// MountOpaqueLogin serves OPAQUE sign-in on mux for a fixture outside this package that
// mounts handlers one by one (internal/sync's native KyNotes test).
func MountOpaqueLogin(mux *http.ServeMux, s *store.Store, encKey []byte, ah *AuthHandler) error {
	op, err := opaque.NewServer(encKey)
	if err != nil {
		return err
	}
	p := &opaqueProver{store: s, op: op, key: encKey}
	mux.HandleFunc("POST /api/auth/opaque/login/start", func(w http.ResponseWriter, r *http.Request) { ah.LoginStart(w, r, p) })
	mux.HandleFunc("POST /api/auth/opaque/login/finish", func(w http.ResponseWriter, r *http.Request) { ah.LoginFinish(w, r, p) })
	return nil
}
