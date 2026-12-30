package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
)

// silentRelay is a mail relay that takes a connection and never says a word. dialed waits for
// the next connection; hangUp ends them all.
func silentRelay(t *testing.T) (settings *mail.Settings, dialed func(what string), hangUp func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.Conn, 64)
	var mu sync.Mutex
	var open []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open = append(open, c)
			mu.Unlock()
			conns <- c
		}
	}()
	hangUp = func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	}
	t.Cleanup(hangUp)
	return &mail.Settings{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, From: "id@example.test", Security: "starttls"},
		func(what string) {
			t.Helper()
			select {
			case <-conns:
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: nothing was sent", what)
			}
		}, hangUp
}

// wantSignIn wants the start of somebody else's sign-in served.
func wantSignIn(t *testing.T, srv *Server, during string) {
	t.Helper()
	if w := anonPostFrom(t, srv, "203.0.113.200", "/api/auth/opaque/login/start", map[string]string{
		"username": "somebody-else", "ke1": opaqueB64.EncodeToString(testKE1(t)),
	}); w.Code != http.StatusOK {
		t.Errorf("a sign-in while %s hangs: %d %s", during, w.Code, w.Body)
	}
}

func testKE1(t *testing.T) (ke1 []byte) {
	t.Helper()
	_, _ = testOpaque.Login([]byte("a phrase"), func(m []byte) ([]byte, error) { ke1 = m; return nil, errStopExchange })
	return ke1
}

// Mail that hangs keeps no database place: with a single one, other people still sign in while
// the mail of every route that sends after its answer hangs.
func TestHangingMailKeepsNoDatabasePlace(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t, func(c *config.Config) {
		c.MaxInflightRequests = 1
		c.TerminationGrantsEnabled = true
	})
	ps.noMail = false
	const holder, waiting, ended = "holder-out@example.test", "waiting-out@example.test", "ended-out@example.test"
	org := ps.create("out", holder)["id"].(string)
	ps.holderToken(org, ps.activate(holder))
	ps.create("out2", waiting) // never activated
	suspended := ps.create("out3", ended)["id"].(string)
	if code, _, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+suspended+"/suspend", "s", `{"reason":"payment","revision":2}`); code != http.StatusOK {
		t.Fatalf("suspend: %d %s", code, raw)
	}
	b := startGuided(t, ps, "outbox")

	settings, dialed, hangUp := silentRelay(t)
	ps.srv.onboarding.mailSource = func() (*mail.Settings, error) { return settings, nil }
	ps.srv.recoveryMail = func() (func(to, subject, body string) error, error) { return settings.For(mail.Recovery), nil }
	for i, tc := range []struct {
		path string
		body map[string]string
	}{
		{"/api/auth/password/forgot", map[string]string{"identifier": holder}},
		{"/api/auth/activation/resend", map[string]string{"email": waiting}},
		{terminationRequestPath, map[string]string{"email": ended}},
		{"/api/auth/recovery/start", map[string]string{"address": holder, "kind": "email", "contact": holder}},
	} {
		if w := anonPostFrom(t, ps.srv, "203.0.113."+strconv.Itoa(i+1), tc.path, tc.body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
		dialed(tc.path)
		wantSignIn(t, ps.srv, tc.path)
	}
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "first@outside.example.org"})
	dialed("recovery/start of the setup")
	wantSignIn(t, ps.srv, "recovery/start of the setup")

	// Stopping waits for all of it, and a failed send is written down.
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if ps.srv.WaitResets(over) {
		t.Error("stopping did not wait for the mail")
	}
	hangUp()
	if !ps.srv.WaitResets(t.Context()) {
		t.Error("stopping still waits after the mail")
	}
	for _, action := range []string{"auth.password_reset_delivery", "account.activation_delivery", "account.termination_grant_delivery"} {
		if n := count(t, ps, `SELECT COUNT(*) FROM audit_events WHERE action=? AND outcome='failure'`, action); n != 1 {
			t.Errorf("%d rows of %s for one failed send", n, action)
		}
	}
}

// The same for the code and the notice of the upgrade of an old password.
func TestHangingUpgradeMailKeepsNoDatabasePlace(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t, func(c *config.Config) { c.MaxInflightRequests = 1 })
	defer cleanup()
	verifyEmail(t, f.srv, f.user)
	openLegacyWindow(t, f.srv)
	codes, release := make(chan string, 8), make(chan struct{})
	f.srv.legacy.mailer = func() (func(to, subject, body string) error, error) {
		return func(_, _, body string) error {
			codes <- regexp.MustCompile(`\b\d{8}\b`).FindString(body)
			<-release
			return nil
		}, nil
	}
	defer f.srv.onboarding.background.Wait()
	defer close(release)
	next := func(what string) string {
		t.Helper()
		select {
		case code := <-codes:
			return code
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: nothing was sent", what)
			return ""
		}
	}
	upgrade, w := codeStep(t, f.srv, "198.51.100.1", f.user.Username, f.pass)
	if upgrade == "" {
		t.Fatalf("no code step: %d %s", w.Code, w.Body)
	}
	code := next("the code")
	wantSignIn(t, f.srv, "the code")
	if w := anonPostFrom(t, f.srv, "198.51.100.1", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code}); w.Code != http.StatusOK {
		t.Fatalf("the code: %d %s", w.Code, w.Body)
	}
	next("the notice")
	wantSignIn(t, f.srv, "the notice")
}

// With a full outbox the answers are the same and nothing is issued: the links sent before stay
// valid. With room again the next request works.
func TestAFullOutboxChangesNothing(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const holder, waiting = "holder-full@example.test", "waiting-full@example.test"
	ps.holderToken(ps.create("full", holder)["id"].(string), ps.activate(holder))
	ps.create("full2", waiting) // never activated
	link := ps.activationLink(waiting)
	settings, dialed, _ := silentRelay(t)
	ps.srv.onboarding.mailSource = func() (*mail.Settings, error) { return settings, nil }
	total := ps.srv.onboarding.outbox.total
	for range outboxTotal {
		total <- struct{}{}
	}
	tokens := func() int { return count(t, ps, `SELECT COUNT(*) FROM account_tokens`) }
	before := tokens()
	for i, tc := range []struct{ path, field, known string }{
		{"/api/auth/password/forgot", "identifier", holder},
		{"/api/auth/activation/resend", "email", waiting},
	} {
		known := anonPostFrom(t, ps.srv, "203.0.113."+strconv.Itoa(i+1), tc.path, map[string]string{tc.field: tc.known})
		nobody := anonPostFrom(t, ps.srv, "203.0.113."+strconv.Itoa(i+1), tc.path, map[string]string{tc.field: "nobody@example.test"})
		if known.Code != http.StatusOK || known.Code != nobody.Code || known.Body.String() != nobody.Body.String() {
			t.Errorf("%s: %d %s, for nobody %d %s", tc.path, known.Code, known.Body, nobody.Code, nobody.Body)
		}
	}
	ps.srv.onboarding.background.Wait()
	if n := tokens(); n != before {
		t.Errorf("%d links, %d before", n, before)
	}
	if rr := redeemLink(t, ps.srv, "activation", link, "correct-horse-battery"); rr.Code != http.StatusOK {
		t.Errorf("the link sent before: %d %s", rr.Code, rr.Body)
	}
	<-total
	anonPostFrom(t, ps.srv, "203.0.113.9", "/api/auth/password/forgot", map[string]string{"identifier": holder})
	dialed("with room again")
}

func TestOutboxBoundsAndPlaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var background sync.WaitGroup
		o := newOutbox(&background)
		a := newDBAdmission(1)
		release := make(chan struct{})
		var prepared, sending, sent, done atomic.Int32
		ask := func(prepare func() *outgoing) {
			w := httptest.NewRecorder()
			a.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				o.goSend(r.Context(), prepare)
				w.WriteHeader(http.StatusAccepted)
			})).ServeHTTP(w, httptest.NewRequest("POST", "/work", nil))
			if w.Code != http.StatusAccepted {
				t.Fatalf("answered %d", w.Code)
			}
			synctest.Wait()
		}
		message := func() *outgoing {
			prepared.Add(1)
			if len(a.active) != 1 {
				t.Error("prepared without a database place")
			}
			return &outgoing{
				send: func() error { sending.Add(1); <-release; sent.Add(1); return errors.New("refused") },
				done: func(err error) {
					if len(a.active) != 1 {
						t.Error("the outcome was written without a database place")
					}
					if err == nil {
						t.Error("the outcome was lost")
					}
					done.Add(1)
				},
			}
		}
		for range outboxTotal {
			ask(message)
		}
		if n := sending.Load(); n != outboxSending || len(a.active) != 0 {
			t.Fatalf("%d sends at once, want %d; %d places taken, want 0", n, outboxSending, len(a.active))
		}
		ask(message)
		if prepared.Load() != outboxTotal || sending.Load() != outboxSending {
			t.Fatalf("one message too many: %d prepared, %d sends at once", prepared.Load(), sending.Load())
		}
		// The place is taken again for the outcome, so it waits while somebody else has it.
		a.active <- struct{}{}
		close(release)
		synctest.Wait()
		if sent.Load() != outboxTotal || done.Load() != 0 {
			t.Fatalf("%d sent, %d outcomes written while the place was taken", sent.Load(), done.Load())
		}
		waited := make(chan struct{})
		go func() { background.Wait(); close(waited) }()
		synctest.Wait()
		select {
		case <-waited:
			t.Fatal("stopping did not wait for the outcomes")
		default:
		}
		<-a.active
		<-waited
		ask(func() *outgoing { return nil }) // nothing to send leaves nothing behind
		if done.Load() != outboxTotal || len(a.active) != 0 || len(o.total) != 0 || len(o.sending) != 0 {
			t.Fatalf("%d outcomes; left over: %d places, %d messages, %d sends", done.Load(), len(a.active), len(o.total), len(o.sending))
		}
	})
}
