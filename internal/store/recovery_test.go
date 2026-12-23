package store

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestRecoverySendBudgets checks the owner's SMS caps (#347 decision 4): one a minute and
// three a day per number, three a day per account, ten a day per source IP and IPv6 /64,
// and the configured number a UTC day overall.
func TestRecoverySendBudgets(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	send := func(m RecoverySend) error {
		t.Helper()
		if m.Channel == "" {
			m.Channel = "sms"
		}
		return s.recoveryWrite(func(tx *sql.Tx, _ time.Time) error { return s.reserveRecoverySendTx(tx, at, m) })
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrRecoveryBudget) {
			t.Fatalf("%s: %v, want the budget refusal", name, err)
		}
	}
	ok := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	number := RecoverySend{User: "u1", Dest: "n1", Source: "s1"}
	ok("first", send(number))
	refused("same number within a minute", send(number))
	for i := range 2 {
		at = at.Add(2 * time.Minute)
		ok(fmt.Sprint("number send ", i+2), send(RecoverySend{User: fmt.Sprint("other", i), Dest: "n1", Source: fmt.Sprint("src", i)}))
	}
	at = at.Add(2 * time.Minute)
	refused("fourth to one number in a day", send(RecoverySend{User: "u9", Dest: "n1", Source: "s9"}))
	ok("first for account", send(RecoverySend{User: "acct", Dest: "a1", Source: "s2"}))
	ok("second for account", send(RecoverySend{User: "acct", Dest: "a2", Source: "s3"}))
	ok("third for account", send(RecoverySend{User: "acct", Dest: "a3", Source: "s4"}))
	refused("fourth for one account", send(RecoverySend{User: "acct", Dest: "a4", Source: "s5"}))
	for i := range 10 {
		ok("source", send(RecoverySend{User: fmt.Sprint("src-user", i), Dest: fmt.Sprint("src-dest", i), Source: "busy"}))
	}
	refused("eleventh from one source", send(RecoverySend{User: "x", Dest: "x", Source: "busy"}))
	for i := range 10 {
		ok("prefix", send(RecoverySend{User: fmt.Sprint("p-user", i), Dest: fmt.Sprint("p-dest", i), Source: fmt.Sprint("2001:db8::", i), Prefix: "2001:db8::/64"}))
	}
	refused("eleventh from one /64", send(RecoverySend{User: "y", Dest: "y", Source: "2001:db8::ff", Prefix: "2001:db8::/64"}))
	// Email has its own global bound: SMS sends do not spend it.
	ok("email", send(RecoverySend{Channel: "email", User: "e", Dest: "e", Source: "e"}))

	// The UTC day so far holds 26 SMS rows; fill to one below the default of 500.
	if _, err := s.db.Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at)
 SELECT 'fill-'||n, 'sms', 'fill-'||n, 'fill-'||n, 'fill-'||n, '', FALSE, ? FROM (SELECT 1 AS n`+fillRows(472)+`) f`, at.Unix()); err != nil {
		t.Fatal(err)
	}
	ok("500th message", send(RecoverySend{User: "last", Dest: "last", Source: "last"}))
	late := RecoverySend{User: "late", Dest: "late", Source: "late"}
	refused("501st message", send(late))
	refused("501st message, a notice", send(RecoverySend{User: "n", Dest: "n", Notice: true}))
	s.SetRecoveryTextLimit(501)
	ok("501st of 501", send(late))
	refused("502nd of 501", send(RecoverySend{User: "later", Dest: "later", Source: "later"}))
	s.SetRecoveryTextLimit(1)
	refused("a lowered limit", send(RecoverySend{User: "later", Dest: "later", Source: "later"}))
	ok("email beside a spent text limit", send(RecoverySend{Channel: "email", User: "later", Dest: "later", Source: "later"}))
	at = at.Add(24 * time.Hour)
	ok("next UTC day", send(RecoverySend{User: "late", Dest: "late", Source: "late"}))
}

func TestPostgresRecoveryDeliverySkipsGlobalLock(t *testing.T) {
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	m := RecoveryMessage{ID: "queued", Channel: "email", User: u.ID, Dest: "d", Sealed: "s", Expires: time.Now().Add(time.Hour)}
	if err := s.inTx(func(tx *sql.Tx) error { return queueRecoveryMessageTx(tx, time.Now(), m) }); err != nil {
		t.Fatal(err)
	}
	before := lockAttempts()
	msgs, err := s.DueRecoveryMessages("email", 1)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("claim: %v, %v", msgs, err)
	}
	if err := s.RecoveryMessageSent(m.ID); err != nil {
		t.Fatal(err)
	}
	if n := lockAttempts()["global"] - before["global"]; n != 0 {
		t.Fatalf("delivery took %d global writer locks", n)
	}
	before = lockAttempts()
	if _, err := s.DueRecoveryMessages("email", 1); err != nil {
		t.Fatal(err)
	}
	for scope, n := range lockAttempts() {
		if n != before[scope] {
			t.Fatalf("idle delivery took a %s writer lock", scope)
		}
	}
	before = lockAttempts()
	if err := s.ReserveRecoveryNotice(RecoveryMessage{ID: "notice", Channel: "sms", User: u.ID, Dest: "d", Notice: true}); err != nil {
		t.Fatal(err)
	}
	if lockAttempts()["global"] == before["global"] {
		t.Fatal("send budget lost its global writer lock")
	}
}

func TestRecoveryClaimsAcrossReplicas(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	for i := range 20 {
		m := RecoveryMessage{ID: fmt.Sprint(i), Channel: "email", User: u.ID, Dest: "d", Sealed: "s", Expires: time.Now().Add(time.Hour)}
		if err := s.inTx(func(tx *sql.Tx) error { return queueRecoveryMessageTx(tx, time.Now(), m) }); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for _, msgs := range race(replicasOf(t, s, 3), 10, func(_ int, h *Store) []RecoveryMessage {
		msgs, err := h.DueRecoveryMessages("email", 1)
		if err != nil {
			t.Error(err)
		}
		return msgs
	}) {
		for _, m := range msgs {
			if seen[m.ID] {
				t.Fatalf("message %s claimed twice", m.ID)
			}
			seen[m.ID] = true
		}
	}
	if len(seen) != 20 {
		t.Fatalf("claimed %d of 20 messages", len(seen))
	}
}

func fillRows(n int) string {
	out := ""
	for i := 2; i <= n+1; i++ {
		out += fmt.Sprintf(" UNION ALL SELECT %d", i)
	}
	return out
}

// A notice the sender failed to deliver is retried on its first reservation: an outage
// must not spend the daily SMS budget again on every pass.
func TestRecoveryNoticeRetryKeepsItsReservation(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	m := RecoveryMessage{ID: "notice-1", Channel: "sms", User: "u1", Dest: "n1", Notice: true}
	for range 3 {
		if err := s.ReserveRecoveryNotice(m); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM recovery_sends WHERE notice`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("three passes over one notice reserved %d sends: %v", n, err)
	}
}

// A password change or revoked access ends the user's reset proofs and drops their unsent
// code and link messages; queued notices still go out.
func TestEndingRecoveryDropsUnsentMessages(t *testing.T) {
	for name, end := range map[string]func(*sql.Tx, *User) error{
		"password change": func(tx *sql.Tx, u *User) error {
			var next int64
			if err := tx.QueryRow(`SELECT credential_version+1 FROM users WHERE org_id=? AND id=?`, DefaultOrgID, u.ID).Scan(&next); err != nil {
				return err
			}
			return putOpaqueRecordTx(tx, DefaultOrgID, u.ID, 1, next, []byte("record"), time.Now().UTC())
		},
		"revoked access": func(tx *sql.Tx, u *User) error {
			return revokeUserAccessTx(tx, u.ID, logoutAdminRevoke, time.Now().UTC())
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			u := createTestUser(t, s)
			soon := time.Now().Add(time.Hour).Unix()
			mustExec(t, s, `INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,proof,expires_at,created_at) VALUES('p1',?,?,'reset','email','proof',?,0)`, DefaultOrgID, u.ID, soon)
			for _, m := range []struct {
				id     string
				notice bool
			}{{"code", false}, {"notice", true}} {
				mustExec(t, s, `INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES(?,'email',?,'d',?,'s',?,0)`, m.id, u.ID, m.notice, soon)
			}
			if err := s.inTx(func(tx *sql.Tx) error { return end(tx, u) }); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM recovery_proofs WHERE user_id=?`, u.ID); n != 0 {
				t.Errorf("%d proofs survived", n)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM recovery_outbox WHERE id='code'`); n != 0 {
				t.Error("the unsent code message survived")
			}
			if n := count(t, s, `SELECT COUNT(*) FROM recovery_outbox WHERE id='notice'`); n != 1 {
				t.Error("the queued notice was dropped")
			}
		})
	}
}
