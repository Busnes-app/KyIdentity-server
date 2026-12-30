package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// fakeTwilio answers as Twilio Email does. get answers a read of one operation.
func fakeTwilio(t *testing.T, get func(w http.ResponseWriter, operation string)) *mail.TwilioEmail {
	t.Helper()
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n++
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"operationId":%q}`, operationNumber(n))
			return
		}
		get(w, strings.TrimPrefix(r.URL.Path, "/v1/Emails/Operations/"))
	}))
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	email, err := mail.NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", twilioFake{target})
	if err != nil {
		t.Fatal(err)
	}
	return email
}

func operationNumber(n int) string { return fmt.Sprintf("comms_operation_%026d", n) }

func resultMetrics(c *mailChecks) string {
	var b bytes.Buffer
	c.writeMetrics(&b)
	return b.String()
}

func TestMailChecks(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	db := rawDB(t, ps)
	answers := map[string]string{}
	status, retryAfter, reads := http.StatusOK, "", 0
	email := fakeTwilio(t, func(w http.ResponseWriter, operation string) {
		reads++
		if status != http.StatusOK {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(status)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"status":"COMPLETED","stats":{"total":1,"recipients":0,"sent":1%s}}`, operation, answers[operation])
	})
	now := time.Now()
	newChecks := func() *mailChecks {
		return &mailChecks{store: ps.srv.store, email: email, now: func() time.Time { return now }}
	}
	c := newChecks()
	add := func(n int, age int) string {
		op := operationNumber(n)
		if err := ps.srv.store.RecordMailResult("recovery", op, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE mail_results SET sent_at=unixepoch()-?, next_check=0 WHERE operation_id=?`, age, op); err != nil {
			t.Fatal(err)
		}
		return op
	}
	due := func() {
		if _, err := db.Exec(`UPDATE mail_results SET next_check=0`); err != nil {
			t.Fatal(err)
		}
	}
	result := func(op string) (r string) {
		if err := db.QueryRow(`SELECT result FROM mail_results WHERE operation_id=?`, op).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	arrived, refused, late, never := add(1, 30), add(2, 30), add(3, 30), add(4, 86399-3600)
	answers[arrived], answers[refused] = `,"delivered":1`, `,"undelivered":1,"delivered":0,"failed":0`
	c.pass(t.Context())
	if reads != 4 || result(arrived) != "delivered" || result(refused) != "undelivered" || result(late) != "" || result(never) != "" {
		t.Fatalf("%d reads: %q %q %q %q", reads, result(arrived), result(refused), result(late), result(never))
	}
	// The next one is asked by a server that knows nothing of the first pass.
	answers[late] = `,"delivered":1`
	due()
	c = newChecks()
	c.pass(t.Context())
	if reads != 6 || result(late) != "delivered" || result(never) != "" {
		t.Fatalf("%d reads, late %q never %q", reads, result(late), result(never))
	}
	if _, err := db.Exec(`UPDATE mail_results SET sent_at=sent_at-3602, next_check=0 WHERE operation_id=?`, never); err != nil {
		t.Fatal(err)
	}
	c.pass(t.Context())
	if result(never) != store.MailUnknown {
		t.Fatalf("without an answer for 24 hours: %q", result(never))
	}

	// An operation Twilio doesn't know is no failure of the reads.
	gone, other := add(5, 30), add(8, 30)
	status, reads = http.StatusNotFound, 0
	c.pass(t.Context())
	now = now.Add(mailCheckSilence)
	if reads != 2 || result(gone) != "" || c.failing() {
		t.Fatalf("unknown operation: %d reads, %q failing %v", reads, result(gone), c.failing())
	}
	if _, err := ps.srv.store.FinishMailResult(other, store.MailUnknown, false); err != nil {
		t.Fatal(err)
	}

	// Told to wait: no reads before that, nothing is given up, and no failure is reported yet.
	if _, err := db.Exec(`UPDATE mail_results SET sent_at=unixepoch()-86400*2, next_check=0 WHERE operation_id=?`, gone); err != nil {
		t.Fatal(err)
	}
	status, retryAfter, reads = http.StatusTooManyRequests, "120", 0
	c.pass(t.Context())
	due()
	c.pass(t.Context())
	if reads != 1 || result(gone) != "" || c.failing() {
		t.Fatalf("429: %d reads, %q, failing %v", reads, result(gone), c.failing())
	}
	// Nor does any other server ask, or this one after a restart; a message sent since waits too.
	add(9, 30)
	newChecks().pass(t.Context())
	if reads != 1 {
		t.Fatalf("%d reads: another server did not wait", reads)
	}
	if _, err := ps.srv.store.FinishMailResult(operationNumber(9), store.MailUnknown, false); err != nil {
		t.Fatal(err)
	}
	waited := func() {
		t.Helper()
		var left int
		if err := db.QueryRow(`SELECT MAX(wait_until)-unixepoch() FROM mail_results`).Scan(&left); err != nil || left < 100 || left > 300 {
			t.Fatalf("the wait ends in %d s (%v)", left, err)
		}
		if _, err := db.Exec(`UPDATE mail_results SET wait_until=unixepoch()-1 WHERE wait_until IS NOT NULL`); err != nil {
			t.Fatal(err)
		}
	}
	waited()
	now = now.Add(121 * time.Second)
	retryAfter = "" // then the default
	c.pass(t.Context())
	if reads != 2 {
		t.Fatalf("%d reads after the wait", reads)
	}
	due()
	newChecks().pass(t.Context())
	if reads != 2 {
		t.Fatalf("%d reads: another server did not keep the default wait", reads)
	}
	waited()

	// No answer: one read per pass, and failing only after 15 minutes.
	c, status, reads = newChecks(), http.StatusBadGateway, 0
	add(6, 30)
	add(7, 30)
	due()
	c.pass(t.Context())
	if reads != 1 || c.failing() {
		t.Fatalf("502: %d reads, failing %v", reads, c.failing())
	}
	now = now.Add(15 * time.Minute)
	if !c.failing() || !strings.Contains(resultMetrics(c), "kyidentity_mail_result_checks_failing 1\n") {
		t.Fatal("15 minutes without an answer are not reported")
	}
	due()
	status = http.StatusOK
	c.pass(t.Context())
	if c.failing() {
		t.Fatal("still failing after an answer")
	}

	// A refused read is reported at once, and tried again only after a pause.
	for _, status = range []int{http.StatusUnauthorized, http.StatusForbidden} {
		c, reads = newChecks(), 0
		due()
		c.pass(t.Context())
		due()
		c.pass(t.Context())
		if reads != 1 || !c.failing() {
			t.Fatalf("%d: %d reads, failing %v", status, reads, c.failing())
		}
	}
	now = now.Add(mailCheckPause)
	due()
	status = http.StatusOK
	c.pass(t.Context())
	if c.failing() || !strings.Contains(resultMetrics(c), "kyidentity_mail_result_checks_failing 0\n") {
		t.Fatal("still failing once the key may read")
	}
}

// From the code's mail to the page: recorded under its kind, looked up, shown to the holder alone,
// and nowhere with the address.
func TestSignupPageHearsThatTheCodeWasRefused(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	var logged bytes.Buffer
	before := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(before)
	email := fakeTwilio(t, func(w http.ResponseWriter, operation string) {
		fmt.Fprintf(w, `{"id":%q,"status":"COMPLETED","stats":{"total":1,"recipients":0,"sent":1,"undelivered":1}}`, operation)
	})
	ps.srv.email = email
	ps.srv.mailChecks = &mailChecks{store: ps.srv.store, email: email, now: time.Now}
	b := startGuided(t, ps, "results")
	ask := func(cookie string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "/api/onboarding/recovery/mail", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: guidedCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		ps.srv.httpServer.Handler.ServeHTTP(w, r)
		if len(w.Result().Cookies()) != 0 {
			t.Error("the answer set a cookie")
		}
		var out struct{ Result string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Result
	}
	b.must("recovery/start", map[string]string{"kind": "email", "contact": "ada@elsewhere.test"})
	db := rawDB(t, ps)
	for end := time.Now().Add(20 * time.Second); count(t, ps, `SELECT COUNT(*) FROM mail_results WHERE kind='signup_code'`) != 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the code's mail was not recorded")
		}
		ps.srv.deliverRecovery(t.Context())
	}
	if code, result := ask(b.setup); code != http.StatusOK || result != "" {
		t.Fatalf("before the check: %d %q", code, result)
	}
	if _, err := db.Exec(`UPDATE mail_results SET next_check=0`); err != nil {
		t.Fatal(err)
	}
	ps.srv.mailChecks.pass(t.Context())
	if code, result := ask(b.setup); code != http.StatusOK || result != "undelivered" {
		t.Fatalf("after the check: %d %q", code, result)
	}
	for _, cookie := range []string{"", strings.Repeat("0", 64)} {
		if code, result := ask(cookie); code != http.StatusUnauthorized || result != "" {
			t.Fatalf("without the setup: %d %q", code, result)
		}
	}
	// The setup goes on with the same cookie.
	if w := b.status(); w.Code != http.StatusOK {
		t.Fatalf("status: %d", w.Code)
	}
	metrics := resultMetrics(ps.srv.mailChecks)
	for _, want := range []string{
		`kyidentity_mail_results{kind="signup_code",result="undelivered"} 1`, `kyidentity_mail_results{kind="alert",result="pending"} 0`,
		`kyidentity_mail_results_within{kind="signup_code",result="undelivered",seconds="60"} 1`,
	} {
		if !strings.Contains(metrics, want+"\n") {
			t.Errorf("no %s in\n%s", want, metrics)
		}
	}
	for name, text := range map[string]string{"log": logged.String(), "metrics": metrics} {
		if strings.Contains(text, "elsewhere.test") {
			t.Errorf("the address is in the %s:\n%s", name, text)
		}
	}
	if strings.Contains(metrics, "comms_operation_") {
		t.Error("an operation ID is in the metrics")
	}
}
