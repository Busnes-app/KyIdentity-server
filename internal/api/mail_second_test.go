package api

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// secondWay is a server whose Twilio takes every mail and later says what the test tells it to,
// with an SMTP server for the second try.
type secondWay struct {
	t     *testing.T
	srv   *Server
	count func(query string, args ...any) int
	exec  func(query string, args ...any)
	stats atomic.Value // what Twilio says of every operation
	down  atomic.Bool  // the SMTP server has reached its hourly limit
	mails chan string
}

func newSecondWay(t *testing.T, srv *Server) *secondWay {
	t.Helper()
	w := &secondWay{t: t, srv: srv, mails: make(chan string, 20)}
	db, err := store.OpenRawForTest(srv.cfg.DBPath + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w.exec = func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	w.count = func(query string, args ...any) (n int) {
		t.Helper()
		if err := db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	w.stats.Store("")
	email := fakeTwilio(t, func(rw http.ResponseWriter, operation string) {
		fmt.Fprintf(rw, `{"id":%q,"status":"COMPLETED","stats":{"total":1,"recipients":0,"sent":1%s}}`, operation, w.stats.Load())
	})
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
			go w.smtp(c)
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	dkim, _ := json.Marshal(map[string]string{"domain": "example.test", "selector": "ky1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	if err := email.SetFallback(fmt.Sprintf(`{"host":%q,"port":%s,"security":"tls","username":"relay","password":"relay-pass","from":"Krotri <no-reply@example.test>"}`, host, port), string(dkim), pool); err != nil {
		t.Fatal(err)
	}
	key := srv.cfg.EncryptionKey
	srv.email, srv.second = email, email.Second(key)
	srv.mailChecks = &mailChecks{store: srv.store, email: email, second: srv.second, now: time.Now}
	srv.mailSource = mail.RuntimeSource(srv.store, key, true, "", email)
	srv.onboarding.mailSource = srv.mailSource
	return w
}

func (w *secondWay) smtp(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	fmt.Fprint(c, "220 fake\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch verb := strings.ToUpper(strings.Fields(line + " -")[0]); {
		case verb == "EHLO":
			fmt.Fprint(c, "250-fake\r\n250 AUTH PLAIN\r\n")
		case verb == "AUTH":
			fmt.Fprint(c, "235 ok\r\n")
		case verb == "RCPT" && w.down.Load():
			fmt.Fprint(c, "452 too many messages this hour\r\n")
		case verb == "DATA":
			fmt.Fprint(c, "354 go\r\n")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			head, body, _ := strings.Cut(b.String(), "\r\n\r\n")
			plain, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
			w.mails <- head + "\r\n\r\n" + string(plain)
			fmt.Fprint(c, "250 queued\r\n")
		default:
			fmt.Fprint(c, "250 ok\r\n")
		}
	}
}

// taken waits until Twilio took a mail of that kind and its message is kept.
func (w *secondWay) taken(kind mail.Kind) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); w.count(`SELECT COUNT(*) FROM mail_second_tries WHERE kind=? AND state='' AND sealed<>''`, string(kind)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatalf("no %s is kept", kind)
		}
		w.srv.deliverRecovery(w.t.Context())
	}
}

// check looks everything up now, with stats as Twilio's answer, and returns what went out over SMTP.
func (w *secondWay) check(stats string) []string {
	w.t.Helper()
	w.stats.Store(stats)
	w.exec(`UPDATE mail_results SET next_check=0`)
	w.srv.mailChecks.pass(w.t.Context())
	var got []string
	for {
		select {
		case m := <-w.mails:
			got = append(got, m)
		default:
			return got
		}
	}
}

const refusedStats = `,"undelivered":1,"delivered":0,"failed":0`

// The code from the sign-up page: the same one comes a second time, only after a definite refusal
// and only once, and the page says so.
func TestSignupCodeIsSentAgain(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	var logged bytes.Buffer
	before := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(before)
	w := newSecondWay(t, ps.srv)
	page := func(b *guidedBrowser) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/onboarding/recovery/mail", nil)
		r.AddCookie(&http.Cookie{Name: guidedCookie, Value: b.setup})
		rec := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(rec, r)
		var out struct{ Result string }
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out.Result
	}
	b := startGuided(t, ps, "second")
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "ada@elsewhere.test"})
	w.taken(mail.SignupCode)
	if n := w.count(`SELECT COUNT(*) FROM mail_second_tries WHERE sealed LIKE '%elsewhere%' OR proof LIKE '%elsewhere%'`); n != 0 {
		t.Fatal("the address is readable in the table")
	}
	if got := w.check(""); len(got) != 0 || page(b) != "" {
		t.Fatalf("COMPLETED without a result: sent %q, page %q", got, page(b))
	}
	got := w.check(refusedStats)
	if len(got) != 1 || !strings.Contains(got[0], "To: <ada@elsewhere.test>") && !strings.Contains(got[0], "To: ada@elsewhere.test") {
		t.Fatalf("sent %q", got)
	}
	if page(b) != store.MailSentAgain {
		t.Fatalf("page %q", page(b))
	}
	if got := w.check(refusedStats); len(got) != 0 {
		t.Fatalf("sent a third time: %q", got)
	}
	_, body, _ := strings.Cut(got[0], "\r\n\r\n")
	code := regexp.MustCompile(`code is (\d{6})`).FindStringSubmatch(body)
	if code == nil {
		t.Fatalf("no code in %q", body)
	}
	b.must("recovery/verify", map[string]string{"code": code[1]})

	// Where the second way fails too, the page says that the address takes no mail.
	w.down.Store(true)
	f := startGuided(t, ps, "both")
	f.must("recovery/start", map[string]string{"kind": "email", "contact": "bob@elsewhere.test"})
	w.taken(mail.SignupCode)
	if got := w.check(refusedStats); len(got) != 0 || page(f) != store.MailUndelivered {
		t.Fatalf("sent %q, page %q", got, page(f))
	}
	w.down.Store(false)
	if got := w.check(refusedStats); len(got) != 0 {
		t.Fatalf("a failed second try was repeated: %q", got)
	}
	metrics := resultMetrics(ps.srv.mailChecks)
	for _, want := range []string{`{kind="signup_code",result="sent"} 1`, `{kind="signup_code",result="failed"} 1`, `{kind="invitation",result="skipped"} 0`} {
		if !strings.Contains(metrics, "kyidentity_mail_second_tries"+want+"\n") {
			t.Errorf("no %s in\n%s", want, metrics)
		}
	}
	for name, text := range map[string]string{"log": logged.String(), "metrics": metrics} {
		for _, secret := range []string{"elsewhere.test", code[1], "relay-pass"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s is in the %s:\n%s", secret, name, text)
			}
		}
	}
}

// Every other mail with a code or link is kept under the hash its row holds: it goes out again while
// it works, and a used one is not sent.
func TestEveryCodeAndLinkIsSentAgain(t *testing.T) {
	ps := newPlatformSuiteWithMail(t, "", func(c *config.Config) { c.TerminationGrantsEnabled = true })
	const holder, waiting, own = "holder-again@example.test", "waiting-again@example.test", "own@elsewhere.test"
	org := ps.create("again", holder)["id"].(string)
	user := ps.activate(holder)
	w := newSecondWay(t, ps.srv)
	ps.h = newPlatformAPI(ps.srv).routes()
	w.exec(`INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) VALUES(?,?,'email','own','s',?,1)`, org, user.ID, ps.srv.recoveryDigest("email", own))

	send := func(kind mail.Kind, to string, trigger func()) string {
		t.Helper()
		trigger()
		ps.srv.onboarding.background.Wait()
		w.taken(kind)
		got := w.check(refusedStats)
		if len(got) != 1 || !strings.Contains(got[0], to) {
			t.Fatalf("%s: sent %q", kind, got)
		}
		return got[0]
	}
	post := func(path string, body map[string]string) func() {
		return func() {
			t.Helper()
			if rec := anonPostFrom(t, ps.srv, "192.0.2.9", path, body); rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
			}
		}
	}
	send(mail.Invitation, waiting, func() { ps.create("waiting", waiting) })
	link := regexp.MustCompile(`/activate\?token=(\w+)`).FindStringSubmatch(send(mail.Invitation, waiting, post("/api/auth/activation/resend", map[string]string{"email": waiting})))
	if link == nil {
		t.Fatal("no link in the second try")
	}
	if rec := redeemLink(t, ps.srv, "activation", link[1], "correct-horse-battery"); rec.Code != http.StatusOK {
		t.Fatalf("the link of the second try: %d %s", rec.Code, rec.Body)
	}
	send(mail.PasswordReset, holder, post("/api/auth/recovery/start", map[string]string{"address": holder, "kind": "email", "contact": holder}))
	// A completed holder with a separate contact gets the recovery link instead.
	w.exec(`UPDATE users SET hosted_guided=TRUE WHERE id=?`, user.ID)
	w.exec(`UPDATE orgs SET onboarding_completed_at=1,onboarding_deadline=2 WHERE id=?`, org)
	send(mail.Recovery, own, post("/api/auth/recovery/start", map[string]string{"address": holder, "kind": "email", "contact": own}))

	if code, _, body := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+org+"/suspend", "s", `{"reason":"payment","revision":2}`); code != http.StatusOK {
		t.Fatalf("suspend: %d %s", code, body)
	}
	ask := post(terminationRequestPath, map[string]string{"email": holder})
	send(mail.DeletionCode, holder, ask)
	// A code that a newer one replaced is not worth sending, and its text goes with the next check.
	ask()
	ps.srv.onboarding.background.Wait()
	w.taken(mail.DeletionCode)
	w.exec(`UPDATE termination_grants SET consumed=TRUE`)
	if got := w.check(""); len(got) != 0 || w.count(`SELECT COUNT(*) FROM mail_second_tries WHERE sealed<>'' OR proof<>''`) != 0 {
		t.Fatalf("a used code: sent %q or still kept", got)
	}
	if got := w.check(refusedStats); len(got) != 0 {
		t.Fatalf("a used code was sent: %q", got)
	}
}

// The self-hosted and staff paths: a forgotten password and a link an administrator sends.
func TestOnboardingLinksAreSentAgain(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	verifyEmail(t, srv, u)
	w := newSecondWay(t, srv)
	if rec := anonPost(t, srv, "/api/auth/password/forgot", map[string]string{"identifier": u.Username}); rec.Code != http.StatusOK {
		t.Fatalf("forgot: %d %s", rec.Code, rec.Body)
	}
	srv.onboarding.background.Wait()
	w.taken(mail.PasswordReset)
	got := w.check(refusedStats)
	if len(got) != 1 {
		t.Fatalf("sent %q", got)
	}
	link := regexp.MustCompile(`/reset\S*token=(\w+)`).FindStringSubmatch(got[0])
	if link == nil {
		t.Fatalf("no link in %q", got[0])
	}
}
