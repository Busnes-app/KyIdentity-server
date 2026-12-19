package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// PoWHeader carries a solved challenge (base64url JSON, auth.PoWSolution) on a protected route.
const PoWHeader = "KyIdentity-PoW"

// powChallenge is GET /api/auth/pow?purpose=P[&account=A]: a fresh challenge sized for this
// client now. Routes that name an account need the same account here. 404 when the check is off.
func (s *Server) powChallenge(w http.ResponseWriter, r *http.Request) {
	if s.pow == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return
	}
	q := r.URL.Query()
	purpose, account := q.Get("purpose"), q.Get("account")
	if !auth.ValidPoWPurpose(purpose) || len(account) > 320 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	c, err := s.pow.Issue(purpose, account, s.middleware.powSource(r, purpose))
	if err != nil { // only the random source can fail here: the purpose is checked above
		log.Print("proof of work: could not issue a challenge: random source failed")
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// requirePoW refuses a request without a fresh solution for purpose before next runs, so
// before any Argon2 hash, link lookup or mail. field names the JSON body field holding the
// account the challenge must be bound to ("" for none). A refused proof is answered 428
// pow_required and counts toward no lockout; next never sees it. Wrap it inside the route's
// rate limits: rate limit, then proof, then the expensive work.
func (s *Server) requirePoW(purpose, field string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if s.pow == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			account := ""
			if field != "" {
				body, err := io.ReadAll(r.Body) // limitRequestBody caps it
				if err != nil {
					writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var ok bool
				if account, ok = accountField(body, field); !ok {
					writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), powAccountKey{}, account))
			}
			addr := s.middleware.powSource(r, purpose)
			err := s.pow.Verify(r.Context(), r.Header.Get(PoWHeader), purpose, account, addr)
			if errors.Is(err, auth.ErrPoWUnavailable) {
				w.Header().Set("Retry-After", "5")
				writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Server is busy. Try again shortly.")
				return
			}
			if err != nil {
				writeAPIError(w, http.StatusPreconditionRequired, "pow_required", "Fetch a new challenge from /api/auth/pow, solve it and send it in the KyIdentity-PoW header.")
				return
			}
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			if rec.status == http.StatusUnauthorized || rec.status == http.StatusBadRequest {
				s.pow.RecordFailure(account, addr)
			}

		})
	}
}

// accountField reads the body's account field in one token-level pass. A repeated account
// key (compared case-insensitively, as struct decoding matches keys) or a value that is not
// a string is refused: map decoding would collapse the repeats and the typed decoder could
// then name a different account than the proof is bound to. Only the first JSON value is
// read, as the handlers' json.Decoder does. A body that is not an object binds no account
// and fails in the handler's decode. The result reaches the handler via powAccount.
func accountField(body []byte, field string) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", true
	}
	account, seen := "", false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", false
		}
		if k, _ := key.(string); !strings.EqualFold(k, field) {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return "", false
			}
			continue
		}
		v, err := dec.Token()
		s, isString := v.(string)
		if err != nil || !isString || seen {
			return "", false
		}
		account, seen = s, true
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return "", false
	}
	return account, true
}

type powAccountKey struct{}

// powAccount is the account requirePoW bound the proof to, so a handler acts on exactly
// that string; decoded (the handler's own read) applies only when the check is off.
func powAccount(r *http.Request, decoded string) string {
	if a, ok := r.Context().Value(powAccountKey{}).(string); ok {
		return a
	}
	return decoded
}

// statusRecorder remembers the status a handler answered with.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// powSource masks office address pressure for sign-in only, not account or spray pressure.
func (m *MiddlewareManager) powSource(r *http.Request, purpose string) string {
	if purpose == "login" {
		if _, _, office := m.officeIP(r); office {
			return ""
		}
	}
	return m.rateLimitIP(r)
}

// sweepPoW drops expired spent salts and old pressure rows, and decays local meters.
func (s *Server) sweepPoW() {
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.store.SweepOpaqueFailures(ctx, now.Add(-auth.LoginPressureWindow)); err != nil {
		log.Printf("proof of work: sweeping OPAQUE failure history: %v", err)
	}
	if s.pow == nil {
		return
	}
	s.pow.Sweep()
	if err := s.store.SweepPoW(now); err != nil {
		log.Printf("proof of work: sweeping spent challenges: %v", err)
	}
	if err := s.store.SweepLoginSpray(now.Add(-auth.SprayWindow)); err != nil {
		log.Printf("proof of work: sweeping the spray signal: %v", err)
	}
}

// refreshSpray settles abandoned handles within a maintenance tick and snapshots the same
// failures on every replica. It runs even with PoW off to retire sealed login state.
// sweepLag is how long ago refreshSpray last left no expired sign-in handle behind. A refused
// start's audit row is written within opaqueLoginTTL plus this; healthy, it stays under the
// 5 s pass interval (kyidentity_login_audit_sweep_lag_seconds).
func (s *Server) sweepLag(now time.Time) time.Duration {
	return max(0, now.Sub(time.Unix(0, s.sweptAt.Load())))
}

func (s *Server) refreshSpray(now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	before, sprayBefore := now.Add(-auth.LoginPressureWindow), now.Add(-auth.SprayWindow)
	recorded, done, err := s.store.SweepOpaqueLogins(ctx, now, before)
	s.audit.Committed(recorded...) // refused sign-in starts' rows (LoginStart), batches that committed
	if done {
		s.sweptAt.Store(now.UnixNano())
	}
	if err != nil {
		log.Printf("proof of work: sweeping OPAQUE login states (sign-in audit rows %s behind): %v", s.sweepLag(now).Round(time.Second), err)
		return
	}
	if !done {
		log.Printf("proof of work: sweeping OPAQUE login states: backlog left for the next pass (sign-in audit rows %s behind)", s.sweepLag(now).Round(time.Second))
	}
	if s.pow == nil {
		return
	}
	accounts, addresses := map[string]float64{}, map[string]float64{}
	names, domains := map[string]bool{}, map[string]int{}
	// recent counts each name's failures in the lockout window, from any address. Address
	// lockouts count per replica (#477: each replica hashes addresses under its own key),
	// so this is the fleet-wide bound per name: MaxFailedLogins of them put that name's
	// puzzle at the ceiling. Friction, never a lock; the shared hard bound is store's `*`
	// count. Keyed on the name hash, so unknown names reach it too.
	recent, lockoutFrom := map[string]int{}, now.Add(-store.LockoutDuration)
	const maxPressureRows = 100_000
	overflow, err := s.store.ReadLoginPressure(ctx, before, sprayBefore, maxPressureRows, func(p store.OpaquePressure, at time.Time, legacy bool) {
		if !legacy {
			weight := auth.FailureWeight(now.Sub(at))
			accounts[p.NameHash] += weight
			if at.After(lockoutFrom) {
				recent[p.NameHash]++
			}
			if p.Source != "" {
				addresses[p.Source] += weight
			}
		}
		if at.After(sprayBefore) && !names[p.NameHash] {
			names[p.NameHash] = true
			if p.Domain != "" {
				domains[p.Domain]++
			}
		}
	})
	if err != nil {
		log.Printf("proof of work: reading the shared sign-in failure signal: %v", err)
		return
	}
	for name, n := range recent {
		if n >= store.MaxFailedLogins {
			accounts[name] = max(accounts[name], auth.AccountAttackScore)
		}
	}
	minDomain := s.pow.SprayDomainMin()
	for domain, n := range domains {
		if n < minDomain {
			delete(domains, domain)
		}
	}
	s.pow.UpdateLoginPressure(accounts, addresses, overflow)
	s.pow.UpdateSpray(len(names), domains)
}
