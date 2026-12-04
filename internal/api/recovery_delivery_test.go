package api

import (
	"testing"
	"time"
)

// Delivery leases one message just before it sends it: a batch-wide lease could lapse
// during slow sends and let another replica send the rest again.
func TestRecoveryDeliveryLeasesOneMessageAtATime(t *testing.T) {
	ps, _ := newGuidedSuite(t)
	user := startGuided(t, ps, "leased").holder().ID
	for _, to := range []string{"one@elsewhere.test", "two@elsewhere.test"} {
		m, err := ps.srv.recoveryMessage("email", to, "subject", "body", time.Now().Add(time.Hour))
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
