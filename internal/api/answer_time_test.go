package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
)

// answerTime sends one POST and says how long the answer took, body included.
func answerTime(t *testing.T, srv *Server, ip, path string, body io.Reader) (*httptest.ResponseRecorder, time.Duration) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, body)
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "test-csrf"})
	req.Header.Set("X-CSRF-Token", "test-csrf")
	w := httptest.NewRecorder()
	start := time.Now()
	srv.httpServer.Handler.ServeHTTP(w, req)
	return w, time.Since(start)
}

// Every route that takes a name answers after the minimum at the earliest, a refusal too. A new
// route that takes one belongs here and into evenAnswer.
func TestAnswersToANameTakeAtLeastTheMinimum(t *testing.T) {
	t.Parallel()
	if minimumAnswerTime != 250*time.Millisecond {
		t.Errorf("the minimum is %s; docs/agents/security-invariants.md says what it was measured against", minimumAnswerTime)
	}
	ps, _ := newGuidedSuite(t)
	ps.srv.answerMinimum = 200 * time.Millisecond
	name := `{"username":"nobody","identifier":"nobody","email":"nobody@home.test","address":"nobody@home.test","kind":"email","contact":"a@elsewhere.test","code":"123456"}`
	for path, even := range map[string]bool{
		"/api/auth/opaque/login/start":          true,
		"/api/auth/opaque/login/finish":         true,
		"/api/auth/opaque/legacy/finish":        true,
		"/api/auth/activation/resend":           true,
		"/api/auth/termination/request":         true,
		"/api/auth/password/forgot":             true,
		"/api/auth/recovery/start":              true,
		"/api/auth/recovery/redeem":             true,
		"/api/auth/recovery/passkey/begin":      true,
		"/api/auth/recovery/passkey/finish":     true,
		"/api/auth/hosted-passkey/login/begin":  true,
		"/api/auth/hosted-passkey/login/finish": true,
		"/api/auth/mfa/totp/verify":             false,
		"/api/auth/hosted-passkey/enroll/begin": false,
	} {
		w, took := answerTime(t, ps.srv, "198.51.100.7", path, strings.NewReader(name))
		if w.Code == http.StatusTooManyRequests || w.Code >= 500 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if even && took < ps.srv.answerMinimum {
			t.Errorf("%s answered %d after %s, before the minimum", path, w.Code, took)
		}
		// The others take a few milliseconds; only a slow machine makes this one long.
		if !even && took >= ps.srv.answerMinimum {
			if _, again := answerTime(t, ps.srv, "198.51.100.8", path, strings.NewReader(name)); again >= ps.srv.answerMinimum {
				t.Errorf("%s takes no name and waited %s, then %s", path, took, again)
			}
		}
	}
}

// The minimum counts from the whole request: a body that is sent slowly doesn't use it up.
func TestASlowBodyDoesNotUseUpTheMinimum(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	srv.answerMinimum = 200 * time.Millisecond
	const pause = 300 * time.Millisecond
	body, send := io.Pipe()
	go func() {
		_, _ = io.WriteString(send, `{"identifier":"nob`)
		time.Sleep(pause)
		_, _ = io.WriteString(send, `ody"}`)
		_ = send.Close()
	}()
	if w, took := answerTime(t, srv, "198.51.100.9", "/api/auth/password/forgot", body); w.Code != http.StatusOK || took < pause+srv.answerMinimum {
		t.Errorf("%d after %s, want at least %s", w.Code, took, pause+srv.answerMinimum)
	}
}

// A waiting answer has given its place and its locks back, and ends when the client goes away.
func TestAWaitingAnswerHoldsNothing(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServerWith(t, func(c *config.Config) { c.MaxInflightRequests = 1 })
	defer cleanup()
	srv.answerMinimum = time.Hour
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	answered := make(chan struct{})
	srv.onboarding.mailSource = func() (*mail.Settings, error) { close(answered); return nil, nil }
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/auth/password/forgot", strings.NewReader(`{"identifier":"`+u.Username+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: "test-csrf"})
		req.Header.Set("X-CSRF-Token", "test-csrf")
		srv.httpServer.Handler.ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-answered: // the handler has given its answer
	case <-time.After(20 * time.Second):
		t.Fatal("the request never got through")
	}
	for deadline := time.Now().Add(20 * time.Second); ; {
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
		if w.Code == http.StatusUnauthorized {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the only place is still taken: %d %s", w.Code, w.Body)
		}
	}
	newUser(t, db, "user") // a write gets through as well
	select {
	case <-done:
		t.Fatal("the answer didn't wait")
	default:
	}
	leave()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting for a client that is gone")
	}

	// withDeadline answers for itself once the client is gone; the wait behind it ends too.
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
		srv.holdAnswers(evenAnswer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))).ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-waited:
	case <-time.After(20 * time.Second):
		t.Fatal("the wait goes on without its client")
	}
}

// The metrics count the answers of these routes and those that took longer than the minimum.
func TestLateAnswersAreCounted(t *testing.T) {
	t.Parallel()
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	count := func(want string) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/metrics", nil)
		srv.DBMetrics().ServeHTTP(w, req)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("metrics lack %q: %d\n%s", want, w.Code, w.Body)
		}
	}
	forgot := func(ip string) {
		t.Helper()
		if w, _ := answerTime(t, srv, ip, "/api/auth/password/forgot", strings.NewReader(`{"identifier":"nobody"}`)); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	srv.answerMinimum = time.Nanosecond
	forgot("198.51.100.10")
	count("kyidentity_name_answers_total 1\nkyidentity_name_answers_late_total 1\n")
	srv.answerMinimum = 2 * time.Second
	forgot("198.51.100.11")
	count("kyidentity_name_answers_total 2\nkyidentity_name_answers_late_total 1\n")
}
