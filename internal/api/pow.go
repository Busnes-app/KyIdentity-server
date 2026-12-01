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
	c, err := s.pow.Issue(purpose, account, s.middleware.rateLimitIP(r))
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
			addr := s.middleware.rateLimitIP(r)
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
			// Every refused sign-in name counts, known or not (they answer alike), so the
			// spray signal and its per-domain pressure cannot tell them apart either.
			if purpose == "login" && rec.status == http.StatusUnauthorized && account != "" {
				hash, domain := s.pow.SprayName(account)
				if err := s.store.RecordLoginSpray(hash, domain, time.Now(), sprayRowLimit); err != nil {
					log.Printf("proof of work: recording a failed sign-in for the spray signal: %v", err)
				}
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

// sweepPoW drops expired spent salts and spray rows (one replica's delete serves all) and
// decayed meters.
func (s *Server) sweepPoW() {
	if s.pow == nil {
		return
	}
	s.pow.Sweep()
	if err := s.store.SweepPoW(time.Now()); err != nil {
		log.Printf("proof of work: sweeping spent challenges: %v", err)
	}
	if err := s.store.SweepLoginSpray(time.Now().Add(-auth.SprayWindow)); err != nil {
		log.Printf("proof of work: sweeping the spray signal: %v", err)
	}
}

// sprayRowLimit bounds the spray table: far past any threshold, small enough to count often.
const sprayRowLimit = 100_000

// refreshSpray reads the shared spray counts into this replica's proof-of-work pricing.
// On a store error the state is left as it was.
func (s *Server) refreshSpray(now time.Time) {
	if s.pow == nil {
		return
	}
	names, domains, err := s.store.LoginSprayCounts(now.Add(-auth.SprayWindow), s.pow.SprayDomainMin())
	if err != nil {
		log.Printf("proof of work: reading the spray signal: %v", err)
		return
	}
	s.pow.UpdateSpray(names, domains)
}
