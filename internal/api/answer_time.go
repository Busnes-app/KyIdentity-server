package api

import (
	"context"
	"net/http"
	"time"
)

// minimumAnswerTime is how long every answer takes at least on a route that takes a name
// (evenAnswer). The same work for every name keeps the answers alike; this covers what small
// differences are left, in every ordinary case. docs/agents/security-invariants.md says how it
// was chosen.
const minimumAnswerTime = 250 * time.Millisecond

// answerMinimum is what NewServer gives a server. The package's tests have none, but for their own.
var answerMinimum = minimumAnswerTime

type answerClockKey struct{}

// answerClock is when a route that takes a name began its work; zero on every other route.
type answerClock struct{ start time.Time }

// evenAnswer marks a route that takes a name: its answer waits in holdAnswers. The clock starts
// here, after refusePasswordFields has read the whole body, so a client that sends it slowly
// doesn't use the time up. Wrap the handler itself, inside rate limits and proof of work: what
// they refuse is answered at once.
func evenAnswer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if clock, _ := r.Context().Value(answerClockKey{}).(*answerClock); clock != nil {
			clock.start = time.Now()
		}
		next.ServeHTTP(w, r)
	})
}

// holdAnswers keeps the answer of a route marked by evenAnswer back until s.answerMinimum has
// passed, or the client has gone. It belongs outside admission and inside withDeadline, which
// sends nothing before it returns. The wait itself holds nothing: the handler has returned, and an
// answer costs its buffer and a timer. Work the handler started with goDB keeps its place until
// it is done, with or without the wait. The deadline starts before the body is read, so a body
// sent for nearly all of it ends in the deadline's 503, for every name alike, and not in a full
// minimum.
func (s *Server) holdAnswers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clock := &answerClock{}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), answerClockKey{}, clock)))
		if clock.start.IsZero() {
			return
		}
		left := s.answerMinimum - time.Since(clock.start)
		s.answers.Add(1)
		if left < 0 {
			s.lateAnswers.Add(1)
		}
		timer := time.NewTimer(left)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
		}
	})
}
