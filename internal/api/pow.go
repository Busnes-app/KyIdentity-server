package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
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
				var fields map[string]json.RawMessage
				if json.Unmarshal(body, &fields) == nil {
					_ = json.Unmarshal(fields[field], &account)
				}
			}
			err := s.pow.Verify(r.Context(), r.Header.Get(PoWHeader), purpose, account)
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
				s.pow.RecordFailure(account, s.middleware.rateLimitIP(r))
			}
		})
	}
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

// sweepPoW drops expired spent salts (one replica's delete serves all) and decayed meters.
func (s *Server) sweepPoW() {
	if s.pow == nil {
		return
	}
	s.pow.Sweep()
	if err := s.store.SweepPoW(time.Now()); err != nil {
		log.Printf("proof of work: sweeping spent challenges: %v", err)
	}
}
