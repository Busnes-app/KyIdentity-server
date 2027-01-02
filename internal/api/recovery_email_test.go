package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
)

// twilioFake points the pinned comms.twilio.com host at an httptest server.
type twilioFake struct{ target *url.URL }

func (f twilioFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "comms.twilio.com" {
		return nil, fmt.Errorf("unexpected host %s", r.URL.Host)
	}
	u := *r.URL
	u.Scheme, u.Host = f.target.Scheme, f.target.Host
	c := r.Clone(r.Context())
	c.URL = &u
	return http.DefaultTransport.RoundTrip(c)
}

const emailOperationForTest = "comms_operation_0aaaaaaaaaaaaaaaaaaaaaaaaa"

// With Twilio Email, a recovery email is fenced before its one POST: an uncertain answer is
// never posted again, a refusal is requeued, and an accepted one keeps its operation ID.
func TestRecoveryEmailTwilioFencedOnce(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	user := startGuided(t, ps, "fenced").holder().ID
	rawDB(t, ps).Exec(`DELETE FROM recovery_outbox`)
	var status atomic.Int32
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.WriteHeader(int(status.Load()))
		fmt.Fprintf(w, `{"operationId":%q}`, emailOperationForTest)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	email, err := mail.NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", twilioFake{target})
	if err != nil {
		t.Fatal(err)
	}
	ps.srv.email = email
	ps.srv.recoveryMail = func() (func(string, string, string) error, error) {
		t.Error("SMTP used while Twilio Email is configured")
		return nil, nil
	}
	queue := func() string {
		m, err := ps.srv.recoveryMessage(mail.Notice, "email", "one@elsewhere.test", "subject", "body", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		db := rawDB(t, ps)
		if _, err := db.Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,?,?,?,?,?,?,?)`,
			m.ID, m.Channel, user, m.Dest, false, m.Sealed, m.Expires.Unix(), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at) VALUES(?,?,?,?,?,?,?,?)`, m.ID, "email", user, m.Dest, "test", "", false, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		return m.ID
	}
	// deliver runs a pass after every lease has lapsed, as a later pass or replica would.
	deliver := func() {
		rawDB(t, ps).Exec(`UPDATE recovery_outbox SET next_at=0`)
		ps.srv.deliverRecovery(t.Context())
	}
	state := func(id string) (queued, attempted int, outcome, op string) {
		db := rawDB(t, ps)
		db.QueryRow(`SELECT COUNT(*),COALESCE(MAX(CASE WHEN attempted THEN 1 ELSE 0 END),0) FROM recovery_outbox WHERE id=?`, id).Scan(&queued, &attempted)
		db.QueryRow(`SELECT outcome,provider_sid FROM recovery_sends WHERE id=?`, id).Scan(&outcome, &op)
		return
	}

	status.Store(http.StatusInternalServerError)
	held := queue()
	deliver()
	deliver()
	if n := posts.Load(); n != 1 {
		t.Fatalf("an uncertain email was posted %d times", n)
	}
	if q, a, outcome, _ := state(held); q != 1 || a != 1 || outcome != "uncertain" {
		t.Fatalf("uncertain email: queued %d attempted %d outcome %q, want it held", q, a, outcome)
	}

	status.Store(http.StatusBadRequest)
	refused := queue()
	deliver()
	if q, a, outcome, _ := state(refused); q != 1 || a != 0 || outcome != "refused" {
		t.Fatalf("refused email: queued %d attempted %d outcome %q, want it requeued", q, a, outcome)
	}

	status.Store(http.StatusAccepted)
	deliver()
	if q, _, outcome, op := state(refused); q != 0 || outcome != "accepted" || op != emailOperationForTest {
		t.Fatalf("accepted email: queued %d outcome %q operation %q", q, outcome, op)
	}
	if n := posts.Load(); n != 3 {
		t.Fatalf("posts = %d, want 3 (held, refused, accepted)", n)
	}
}
