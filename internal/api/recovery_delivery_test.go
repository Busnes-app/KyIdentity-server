package api

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
)

// Delivery leases one message just before it sends it: a batch-wide lease could lapse
// during slow sends and let another replica send the rest again.
func TestRecoveryDeliveryLeasesOneMessageAtATime(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	user := startGuided(t, ps, "leased").holder().ID
	for _, to := range []string{"one@elsewhere.test", "two@elsewhere.test"} {
		m, err := ps.srv.recoveryMessage(mail.Notice, "email", to, "subject", "body", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB(t, ps).Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,?,?,?,?,?,?,?)`,
			m.ID, m.Channel, user, m.Dest, false, m.Sealed, m.Expires.Unix(), time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
	}
	sent := 0
	ps.srv.recoveryMail = func() (func(to, subject, body string) error, error) {
		return func(to, subject, body string) error {
			if n := count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE next_at>?`, time.Now().Unix()); n != 1 {
				t.Errorf("%d messages leased while one is being sent", n)
			}
			sent++
			return nil
		}, nil
	}
	ps.srv.deliverRecovery(t.Context())
	if sent != 2 || count(t, ps, `SELECT COUNT(*) FROM recovery_outbox`) != 0 {
		t.Fatalf("sent %d, queue left %d", sent, count(t, ps, `SELECT COUNT(*) FROM recovery_outbox`))
	}
}

func TestRecoverySMSDoesNotWaitForMail(t *testing.T) {
	t.Parallel()
	ps, sink := newGuidedSuite(t)
	user := startGuided(t, ps, "channels").holder().ID
	for _, channel := range []string{"email", "sms"} {
		to := "one@elsewhere.test"
		if channel == "sms" {
			to = "+12125550123"
		}
		m, err := ps.srv.recoveryMessage(mail.Notice, channel, to, "subject", "body", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		nextAt := 0
		if channel == "email" {
			nextAt = -1
		}
		if _, err := rawDB(t, ps).Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,?,?,?,?,?,?,?)`,
			m.ID, channel, user, m.Dest, false, m.Sealed, m.Expires.Unix(), nextAt); err != nil {
			t.Fatal(err)
		}
	}
	mailStarted, releaseMail, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ps.srv.recoveryMail = func() (func(string, string, string) error, error) {
		return func(string, string, string) error { close(mailStarted); <-releaseMail; return nil }, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() { ps.srv.deliverRecovery(ctx); close(done) }()
	defer func() { cancel(); close(releaseMail); <-done }()
	select {
	case <-mailStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("mail delivery did not start")
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(10 * time.Second)
	for len(sink.Messages("+12125550123")) == 0 {
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("SMS waited behind the blocked mail sender")
		}
	}
}
