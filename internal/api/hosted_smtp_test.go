package api

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// mainWay is the deployment's own SMTP server as the main way for system mail.
type mainWay struct {
	t      *testing.T
	mu     sync.Mutex
	answer func(verb, to string) string // "" is the usual answer, "drop" closes the connection
	mails  []string
	tries  []string // the recipient of each message the server was asked to take
	conns  int
}

// newMainWay starts it and returns what makes a server use it.
func newMainWay(t *testing.T) (*mainWay, func(*config.Config)) {
	t.Helper()
	w := &mainWay{t: t}
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(cert.Close)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go w.serve(c)
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	hostedSMTPRoots = pool
	t.Cleanup(func() { hostedSMTPRoots = nil })
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	dkim, _ := json.Marshal(map[string]string{"domain": "example.test", "selector": "ky1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return w, func(c *config.Config) {
		c.HostedSMTP = fmt.Sprintf(`{"host":%q,"port":%s,"security":"tls","username":"relay","password":"relay-pass","from":"Krotri <no-reply@example.test>"}`, host, port)
		c.HostedDKIM = string(dkim)
	}
}

func (w *mainWay) say(answer func(verb, to string) string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answer = answer
}

// away makes every connection fail.
func (w *mainWay) away() { w.say(func(string, string) string { return "drop" }) }

func (w *mainWay) serve(c net.Conn) {
	defer c.Close()
	r, to := bufio.NewReader(c), ""
	reply := func(verb, usual string) bool {
		w.mu.Lock()
		answer := w.answer
		w.mu.Unlock()
		if answer != nil {
			if a := answer(verb, to); a != "" {
				usual = a
			}
		}
		if usual == "drop" {
			return false
		}
		fmt.Fprint(c, usual+"\r\n")
		return true
	}
	w.mu.Lock()
	w.conns++
	w.mu.Unlock()
	if !reply("CONNECT", "220 fake") {
		return
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.Fields(line + " -")[0])
		usual := map[string]string{"EHLO": "250-fake\r\n250 AUTH PLAIN", "AUTH": "235 ok", "DATA": "354 go"}[verb]
		if usual == "" {
			usual = "250 ok"
		}
		if verb == "RCPT" {
			to = strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			w.mu.Lock()
			w.tries = append(w.tries, to)
			w.mu.Unlock()
		}
		if !reply(verb, usual) {
			return
		}
		if verb != "DATA" {
			continue
		}
		var b strings.Builder
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if l == ".\r\n" {
				break
			}
			b.WriteString(l)
		}
		head, body, _ := strings.Cut(b.String(), "\r\n\r\n")
		plain, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		w.mu.Lock()
		answer := w.answer
		w.mu.Unlock()
		if answer == nil || answer("TEXT", to) == "" {
			w.mu.Lock()
			w.mails = append(w.mails, to+"\n"+head+"\r\n\r\n"+string(plain))
			w.mu.Unlock()
		}
		if !reply("TEXT", "250 queued") {
			return
		}
	}
}

// got returns what the server took and the recipients it was asked for since the last call.
func (w *mainWay) got() (mails, tries []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	mails, tries = w.mails, w.tries
	w.mails, w.tries = nil, nil
	return mails, tries
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited in vain: %s", what)
		}
	}
}

// codeMail asks for a sign-up code to an address and waits until the first attempt is over.
func codeMail(t *testing.T, ps *platformSuite, name string) *guidedBrowser {
	t.Helper()
	b := startGuided(t, ps, name)
	b.must("recovery/start", map[string]string{"kind": "email", "contact": name + "@elsewhere.test"})
	waitFor(t, "the first attempt with "+name, func() bool {
		return count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE attempts=0 OR (attempted AND next_at>unixepoch() AND EXISTS(SELECT 1 FROM recovery_sends r WHERE r.id=recovery_outbox.id AND r.outcome='uncertain'))`) == 0
	})
	return b
}

func signupPage(t *testing.T, b *guidedBrowser) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/onboarding/recovery/mail", nil)
	r.AddCookie(&http.Cookie{Name: guidedCookie, Value: b.setup})
	rec := httptest.NewRecorder()
	b.ps.srv.httpServer.Handler.ServeHTTP(rec, r)
	var out struct{ Result string }
	if json.Unmarshal(rec.Body.Bytes(), &out) != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return out.Result
}

// One message the server refuses, or has no room for, holds up none of the others; a server that is
// away or closing ends the pass at once.
func TestHostedSMTPRefusedMessageDoesNotBlockTheQueue(t *testing.T) {
	w, use := newMainWay(t)
	ps, _ := newGuidedSuite(t, use)
	w.away()
	names := []string{"first", "second", "third"}
	pages := map[string]*guidedBrowser{}
	for _, name := range names {
		pages[name] = codeMail(t, ps, name)
		if got := signupPage(t, pages[name]); got != store.MailWaiting {
			t.Fatalf("%s while the server is away: %q", name, got)
		}
	}
	if mails, _ := w.got(); len(mails) != 0 {
		t.Fatalf("sent %q", mails)
	}
	db := rawDB(t, ps)
	pass := func() {
		t.Helper()
		for i, name := range names { // due in this order
			if _, err := db.Exec(`UPDATE recovery_outbox SET next_at=? WHERE user_id=(SELECT id FROM users WHERE email=?)`, i+1, pages[name].address); err != nil {
				t.Fatal(err)
			}
		}
		ps.srv.deliverRecovery(t.Context())
	}
	to := func(name string) string { return name + "@elsewhere.test" }

	w.mu.Lock()
	w.conns = 0
	w.mu.Unlock()
	pass()
	w.mu.Lock()
	conns := w.conns
	w.mu.Unlock()
	if conns != 1 {
		t.Fatalf("%d connections in a pass while the server is away, want 1", conns)
	}
	w.say(func(verb, _ string) string {
		if verb == "RCPT" {
			return "421 closing"
		}
		return ""
	})
	pass()
	if _, tries := w.got(); !slices.Equal(tries, []string{to("first")}) {
		t.Fatalf("a closing server was asked for %q", tries)
	}

	// Its hourly limit, then for good.
	w.say(func(verb, rcpt string) string {
		if verb == "RCPT" && rcpt == to("first") {
			return "452 later"
		}
		if verb == "TEXT" && rcpt == to("second") {
			return "554 no"
		}
		return ""
	})
	pass()
	mails, tries := w.got()
	if !slices.Equal(tries, []string{to("first"), to("second"), to("third")}) || len(mails) != 1 || !strings.HasPrefix(mails[0], to("third")) {
		t.Fatalf("asked for %q, sent %d", tries, len(mails))
	}
	for name, want := range map[string]string{"first": store.MailWaiting, "second": store.MailUndelivered, "third": ""} {
		if got := signupPage(t, pages[name]); got != want {
			t.Errorf("the page of %s says %q, want %q", name, got, want)
		}
	}
	w.say(nil)
	pass()
	mails, tries = w.got()
	if !slices.Equal(tries, []string{to("first")}) || len(mails) != 1 {
		t.Fatalf("the next pass asked for %q", tries)
	}
	// The accepted attempt replaces the outcome of the ones before it.
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_sends WHERE outcome='accepted'`); n != 2 || signupPage(t, pages["first"]) != "" {
		t.Fatalf("%d messages count as accepted, want 2; the page says %q", n, signupPage(t, pages["first"]))
	}
	code := regexp.MustCompile(`code is (\d{6})`).FindStringSubmatch(mails[0])
	if code == nil || !regexp.MustCompile(`(?m)^Message-ID: <c-[0-9A-Za-z-]{1,64}@example\.test>`).MatchString(mails[0]) {
		t.Fatalf("no code or Message-ID in %s", mails[0])
	}
	pages["first"].must("recovery/verify", map[string]string{"code": code[1]})
}

// A server that refuses this deployment by policy says nothing about the message: whether it does so
// at the recipient or at the text, the message waits, staff can see that, and it goes out once the
// server takes mail again, unless its code expired. Any other refusal ends it.
func TestHostedSMTPRefusedByPolicyWaits(t *testing.T) {
	const closed = "554 5.7.1 not available"
	at := func(verb, answer string) func(string, string) string {
		return func(v, _ string) string {
			if v == verb {
				return answer
			}
			return ""
		}
	}
	for _, verb := range []string{"RCPT", "TEXT"} {
		t.Run(verb, func(t *testing.T) {
			w, use := newMainWay(t)
			ps, _ := newGuidedSuite(t, use)
			db := rawDB(t, ps)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			pass := func() (mails, tries []string) {
				t.Helper()
				exec(`UPDATE recovery_outbox SET next_at=0`)
				ps.srv.deliverRecovery(t.Context())
				return w.got()
			}
			w.say(at(verb, closed))
			kept, expired := codeMail(t, ps, "kept"), codeMail(t, ps, "expired")
			w.got()
			if mails, tries := pass(); len(mails) != 0 || len(tries) != 2 {
				t.Fatalf("closed: sent %d, asked for %q", len(mails), tries)
			}
			for _, b := range []*guidedBrowser{kept, expired} {
				if got := signupPage(t, b); got != store.MailWaiting {
					t.Errorf("page %q, want %q", got, store.MailWaiting)
				}
			}
			exec(`UPDATE recovery_outbox SET queued_at=queued_at-600`)
			if oldest, err := ps.db.OldestWaitingMail(time.Now()); err != nil || time.Since(oldest) < 10*time.Minute || time.Since(oldest) > 12*time.Minute {
				t.Errorf("the oldest waits since %v, %v", oldest, err)
			}
			exec(`UPDATE recovery_outbox SET expires_at=unixepoch()-1 WHERE user_id=(SELECT id FROM users WHERE email=?)`, expired.address)
			w.say(nil)
			mails, tries := pass()
			if len(mails) != 1 || !slices.Equal(tries, []string{"kept@elsewhere.test"}) {
				t.Fatalf("open again: sent %d, asked for %q", len(mails), tries)
			}
			kept.must("recovery/verify", map[string]string{"code": regexp.MustCompile(`code is (\d{6})`).FindStringSubmatch(mails[0])[1]})

			w.say(at(verb, "550 5.1.1 no"))
			ended := codeMail(t, ps, "ended")
			w.got()
			w.say(nil)
			if mails, tries := pass(); len(mails)+len(tries) != 0 {
				t.Errorf("a message refused for good: sent %d, asked for %q", len(mails), tries)
			}
			if got := signupPage(t, ended); got != store.MailUndelivered {
				t.Errorf("page %q, want %q", got, store.MailUndelivered)
			}
		})
	}
}

// The same for a queue that sends its own notices.
func TestHostedSMTPNoticeRefusedByPolicyWaits(t *testing.T) {
	w, use := newMainWay(t)
	srv, db, _, _, _, cleanup := setupTestServerWith(t, use)
	defer cleanup()
	u, now := newUser(t, db, "user"), time.Now().UTC()
	if err := db.HoldNotice(u.ID, "subject", "body", now); err != nil {
		t.Fatal(err)
	}
	pass := func(at time.Time) []string {
		t.Helper()
		settings, err := srv.mailSource()
		if err != nil || settings == nil {
			t.Fatalf("settings: %v %v", settings, err)
		}
		var from store.NoticeSource
		if err := db.DeliverHeldNotices(t.Context(), at, func(to, subject, body string) error {
			return settings.Once(from).Send(mail.Notice, to, subject, body)
		}, func(n store.NoticeSource) { from = n }); err != nil {
			t.Fatal(err)
		}
		mails, _ := w.got()
		return mails
	}
	for i, verb := range []string{"RCPT", "TEXT"} {
		w.say(func(v, _ string) string {
			if v == verb {
				return "554 5.7.1 not available"
			}
			return ""
		})
		if mails := pass(now.Add(time.Duration(i) * time.Hour)); len(mails) != 0 {
			t.Fatalf("sent %d by a closed server", len(mails))
		}
		if oldest, err := db.OldestWaitingMail(now); err != nil || oldest.IsZero() {
			t.Errorf("after a refusal at %s nothing waits: %v", verb, err)
		}
	}
	w.say(nil)
	if mails := pass(now.Add(2 * time.Hour)); len(mails) != 1 {
		t.Fatalf("sent %d, want 1", len(mails))
	}
	if oldest, err := db.OldestWaitingMail(now); err != nil || !oldest.IsZero() {
		t.Errorf("still waiting since %v, %v", oldest, err)
	}
}

// A connection that breaks after the text may have delivered it: it is not sent again, and the page
// says that nobody can tell.
func TestHostedSMTPUnknownIsNotSentAgain(t *testing.T) {
	w, use := newMainWay(t)
	ps, _ := newGuidedSuite(t, use)
	var dropped atomic.Bool
	w.say(func(verb, _ string) string {
		if verb == "TEXT" {
			dropped.Store(true)
			return "drop"
		}
		return ""
	})
	b := startGuided(t, ps, "unknown")
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "unknown@elsewhere.test"})
	waitFor(t, "a broken attempt", dropped.Load)
	w.say(nil)
	db := rawDB(t, ps)
	for range 3 {
		time.Sleep(50 * time.Millisecond)
		if _, err := db.Exec(`UPDATE recovery_outbox SET next_at=0`); err != nil {
			t.Fatal(err)
		}
		ps.srv.deliverRecovery(t.Context())
	}
	if mails, tries := w.got(); len(mails) != 0 || len(tries) != 1 {
		t.Fatalf("%d sent, asked for %q", len(mails), tries)
	}
	if got := signupPage(t, b); got != store.MailUnknown {
		t.Fatalf("page %q", got)
	}
}

// An administrator's link while the server is away: it is kept, the answer says so, and only the
// newest one goes out.
func TestHostedSMTPAdminLinkWaits(t *testing.T) {
	w, use := newMainWay(t)
	srv, db, _, _, _, cleanup := setupTestServerWith(t, use)
	defer cleanup()
	admin := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	u := newUser(t, db, "user")
	path := "/api/admin/users/" + u.ID + "/reset-link"
	send := func() (out struct {
		Delivery string
		Queued   bool
		Link     string
	}) {
		t.Helper()
		rec := adminRequest(t, srv, "POST", path, admin, `{"send":true}`)
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	w.away()
	for range 2 {
		if out := send(); !out.Queued || out.Delivery != "email" || out.Link != "" {
			t.Fatalf("while the server is away: %+v", out)
		}
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	pass := func() {
		t.Helper()
		if _, err := raw.Exec(`UPDATE recovery_outbox SET next_at=0`); err != nil {
			t.Fatal(err)
		}
		srv.deliverRecovery(t.Context())
	}
	w.say(nil)
	pass()
	pass()
	mails, _ := w.got()
	if len(mails) != 1 {
		t.Fatalf("%d mails, want only the newest link", len(mails))
	}
	link := regexp.MustCompile(`/reset\S*token=(\w+)`).FindStringSubmatch(mails[0])
	if link == nil {
		t.Fatalf("no link in %s", mails[0])
	}
	if rec := redeemLink(t, srv, "reset", link[1], "correct-horse-battery"); rec.Code != http.StatusOK {
		t.Fatalf("the link that waited: %d %s", rec.Code, rec.Body)
	}
	if out := send(); out.Queued {
		t.Fatal("a mail that was taken is called queued")
	}
	// One the server never takes is an error, and nothing waits.
	w.say(func(verb, _ string) string {
		if verb == "RCPT" {
			return "550 no"
		}
		return ""
	})
	covRefused(t, adminRequest(t, srv, "POST", path, admin, `{"send":true}`), http.StatusBadGateway, "mail_failed")
	var left int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM recovery_outbox`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d left, %v", left, err)
	}
}

// Forgotten passwords: with the server away or slow, an account that exists and one that doesn't
// get the same answer, as fast; the link waits and goes out once.
func TestHostedSMTPForgottenPasswordTellsNothing(t *testing.T) {
	w, use := newMainWay(t)
	srv, db, _, _, _, cleanup := setupTestServerWith(t, use)
	defer cleanup()
	w.say(func(verb, _ string) string {
		if verb == "CONNECT" {
			time.Sleep(1500 * time.Millisecond)
		}
		return "drop"
	})
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	for _, form := range []struct {
		path   string
		body   func(name string) map[string]string
		exists string
	}{
		{"/api/auth/password/forgot", func(n string) map[string]string { return map[string]string{"identifier": n} }, u.Username},
		{"/api/auth/recovery/start", func(n string) map[string]string {
			return map[string]string{"address": n, "kind": "email", "contact": n}
		}, u.Email},
	} {
		var answers []string
		for i, name := range []string{form.exists, "nobody@example.test"} {
			start := time.Now()
			rec := anonPostFrom(t, srv, fmt.Sprintf("198.51.100.%d", i+1), form.path, form.body(name))
			if took := time.Since(start); took > time.Second {
				t.Errorf("%s waited %v for the mail server", form.path, took)
			}
			headers := rec.Header().Clone()
			for _, own := range []string{"Set-Cookie", "Date", "X-Request-Id"} {
				headers.Del(own)
			}
			answers = append(answers, fmt.Sprint(rec.Code, rec.Body, headers))
		}
		if answers[0] != answers[1] {
			t.Errorf("%s: %s\nbut without an account %s", form.path, answers[0], answers[1])
		}
	}
	srv.onboarding.background.Wait()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	w.say(nil)
	for range 2 {
		if _, err := raw.Exec(`UPDATE recovery_outbox SET next_at=0`); err != nil {
			t.Fatal(err)
		}
		srv.deliverRecovery(t.Context())
	}
	if mails, _ := w.got(); len(mails) != 1 || !strings.HasPrefix(mails[0], u.Email) || !strings.Contains(mails[0], "token=") {
		t.Fatalf("%d mails, want the one link", len(mails))
	}
	if !auditContains(t, db, "not_sent_yet_") {
		t.Error("the audit log doesn't say that the link waited")
	}
}

// The notice of a reset password is kept for a day, as every notice is through this server; with
// Twilio Email it stays at a week.
func TestHostedSMTPResetNoticeWaitsADay(t *testing.T) {
	_, use := newMainWay(t)
	for name, c := range map[string]struct {
		opts []func(*config.Config)
		want time.Duration
	}{"smtp": {[]func(*config.Config){use}, 24 * time.Hour}, "other": {nil, 7 * 24 * time.Hour}} {
		ps, _ := newGuidedSuite(t, c.opts...)
		sealed, err := crypto.Seal(ps.srv.cfg.EncryptionKey, "recovery_contact", "id", []byte("verified@elsewhere.test"))
		if err != nil {
			t.Fatal(err)
		}
		messages, err := ps.srv.recoveryResetNotices([]store.RecoveryContact{{ID: "id", Kind: "email", Sealed: sealed}})
		if err != nil || len(messages) != 1 {
			t.Fatalf("%s: %+v %v", name, messages, err)
		}
		if left := time.Until(messages[0].Expires); left > c.want || left < c.want-time.Minute {
			t.Errorf("%s: kept for %v, want %v", name, left, c.want)
		}
	}
}

// A notice that waits for the server never reaches an address its account gave up meanwhile.
func TestHostedSMTPNoticeEndsWithTheAddress(t *testing.T) {
	w, use := newMainWay(t)
	srv, db, _, _, _, cleanup := setupTestServerWith(t, use)
	defer cleanup()
	send := func(u *store.User) {
		t.Helper()
		settings, err := srv.mailSource()
		if err != nil || settings == nil {
			t.Fatalf("settings: %v %v", settings, err)
		}
		if err := settings.To(u.ID).Send(mail.Notice, u.Email, "subject", "body"); !errors.Is(err, mail.ErrQueued) {
			t.Fatalf("server away: %v", err)
		}
	}
	raw := rawWriter(t, srv)
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	moved, unsettled, stays := newUser(t, db, "user"), newUser(t, db, "user"), newUser(t, db, "user")
	w.away()
	for _, u := range []*store.User{moved, unsettled, stays} {
		send(u)
	}
	w.got()
	exec(`UPDATE users SET email='elsewhere@example.test' WHERE id=?`, moved.ID)
	exec(`UPDATE users SET email_unsettled=TRUE WHERE id=?`, unsettled.ID)
	w.say(nil)
	exec(`UPDATE recovery_outbox SET next_at=0`)
	srv.deliverRecovery(t.Context())
	if mails, tries := w.got(); len(mails) != 1 || !slices.Equal(tries, []string{stays.Email}) {
		t.Fatalf("asked for %q, sent %d", tries, len(mails))
	}
	var left int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM recovery_outbox`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d notices left, %v", left, err)
	}
}

// A notice of a queue with its own rows goes out once, also if the result of the first attempt was
// never recorded there, as after a crash; one that wasn't sent goes out later under the same ID.
func TestHostedSMTPNoticeGoesOutOnce(t *testing.T) {
	w, use := newMainWay(t)
	srv, db, _, _, _, cleanup := setupTestServerWith(t, use)
	defer cleanup()
	u := newUser(t, db, "user")
	send := func(id string) error {
		t.Helper()
		settings, err := srv.mailSource()
		if err != nil || settings == nil {
			t.Fatalf("settings: %v %v", settings, err)
		}
		return settings.Once(store.NoticeSource{User: u.ID, ID: id}).Send(mail.Alert, u.Email, "subject", "body")
	}
	w.say(func(verb, _ string) string {
		if verb == "TEXT" {
			return "drop"
		}
		return ""
	})
	if err := send("alert:1"); !errors.Is(err, store.ErrMailUnknown) {
		t.Fatalf("connection broke in the text: %v", err)
	}
	w.say(nil)
	if err := send("alert:1"); !errors.Is(err, store.ErrMailUnknown) {
		t.Fatalf("second attempt: %v", err)
	}
	if mails, tries := w.got(); len(mails) != 0 || len(tries) != 1 {
		t.Fatalf("sent again: %q", tries)
	}
	w.away()
	if err := send("alert:2"); !errors.Is(err, store.ErrMailLater) {
		t.Fatalf("server away: %v", err)
	}
	w.say(nil)
	for i, want := range []error{nil, store.ErrMailUnknown} {
		if err := send("alert:2"); !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if mails, _ := w.got(); len(mails) != 1 {
		t.Fatalf("%d mails, want 1", len(mails))
	}
}

// Without Twilio Email there are no results, so their metrics are absent; the route, the counters
// and the oldest waiting message are there instead.
func TestHostedSMTPMetrics(t *testing.T) {
	metrics := func(srv *Server) string {
		rec := httptest.NewRecorder()
		srv.DBMetrics().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9091/metrics", nil))
		return rec.Body.String()
	}
	results := []string{"kyidentity_mail_results", "kyidentity_mail_result_checks_failing", "kyidentity_mail_second_tries"}
	own := []string{"kyidentity_mail_handovers", "kyidentity_mail_oldest_waiting_seconds"}

	w, use := newMainWay(t)
	ps, _ := newGuidedSuite(t, use)
	if ps.srv.email != nil || ps.srv.mailChecks != nil || ps.srv.second != nil {
		t.Fatal("Twilio Email is still in use")
	}
	text := metrics(ps.srv)
	for _, name := range results {
		if strings.Contains(text, name) {
			t.Errorf("%s without Twilio Email", name)
		}
	}
	for _, line := range []string{`kyidentity_mail_route{route="smtp"} 1`, `kyidentity_mail_route{route="twilio_email"} 0`, "kyidentity_mail_oldest_waiting_seconds 0"} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("no %s", line)
		}
	}
	w.away()
	codeMail(t, ps, "metrics")
	if _, err := rawDB(t, ps).Exec(`UPDATE recovery_outbox SET queued_at=queued_at-300`); err != nil {
		t.Fatal(err)
	}
	text = metrics(ps.srv)
	if m := regexp.MustCompile(`kyidentity_mail_oldest_waiting_seconds 3\d\d\n`); !m.MatchString(text) {
		t.Error("the oldest waiting message is not 300 seconds old")
	}
	if m := regexp.MustCompile(`kyidentity_mail_handovers\{kind="signup_code",result="not_sent"\} [1-9]`); !m.MatchString(text) {
		t.Error("the failed attempt is not counted")
	}
	if strings.Contains(text, "elsewhere") {
		t.Error("an address in the metrics")
	}

	twilio, _ := newGuidedSuite(t)
	newSecondWay(t, twilio.srv)
	text = metrics(twilio.srv)
	for _, name := range results {
		if !strings.Contains(text, name) {
			t.Errorf("no %s with Twilio Email", name)
		}
	}
	for _, name := range own {
		if strings.Contains(text, name) {
			t.Errorf("%s with Twilio Email", name)
		}
	}
	if !strings.Contains(text, `kyidentity_mail_route{route="twilio_email"} 1`) {
		t.Error("the route isn't Twilio Email")
	}
}
