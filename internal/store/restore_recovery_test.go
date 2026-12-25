package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// guidedHolder is an organisation whose account holder finished guided onboarding: the one
// kind of account that can recover its own sign-in.
func guidedHolder(t *testing.T, s *Store, now time.Time) *PlatformOrg {
	t.Helper()
	platformTestTokenRow(t, s)
	if _, _, err := s.SetSuiteEmailDomains([]string{"restore.test"}, &AuditEvent{Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	org, err := lifecycle(s, "create", func(tx *sql.Tx, at time.Time) (*PlatformOrg, error) {
		_, o, err := s.Platform().CreateGuidedOrg(tx, at, testCaller, NewGuidedOrg{
			NewOrg: NewOrg{
				Name: "Restored", HomeRegion: "us-east-2", Plan: "personal", MaxSeats: 1, StorageBytes: 10 << 30,
				HolderEmail: "holder@restore.test", HolderName: "Holder", HolderMailboxAddress: "holder@restore.test",
				BillingRef: "restored", Revision: 1,
			}, OnboardingGrantHash: crypto.HashSHA256(strings.Repeat("a", 64)), OnboardingDeadline: now.Add(20 * time.Minute).Unix(),
		}, "guided")
		return o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	user := org.AccountHolderUserID
	// Complete onboarding as testGuidedCompletion does.
	var setup string
	if err := s.UserWrite(user, func(tx *sql.Tx) (err error) {
		setup, err = s.CompleteGuidedCredential(context.Background(), tx, user, crypto.HashSHA256(strings.Repeat("a", 64)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE users SET guided_recovery_verified_at=? WHERE id=?`, now.Unix(), user)
	mustExec(t, s, `INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES('factor',?,'credential','key',0,'factor',?,?)`, user, now, now)
	mustExec(t, s, `UPDATE users SET guided_factor_id='factor',guided_factor_bit=4 WHERE id=?`, user)
	mustExec(t, s, `INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'v')`, org.ID, user)
	mustExec(t, s, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'device','device',?,?,'')`, org.ID, user, strings.Repeat("a", 80), strings.Repeat("a", 64))
	mustExec(t, s, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'recovery','recovery',?,'','')`, org.ID, user, strings.Repeat("b", 80))
	if err := s.inTx(func(tx *sql.Tx) error {
		done, err := tryCompleteGuidedTx(tx, now, org.ID, user, crypto.HashSHA256(setup))
		if err == nil && !done {
			t.Fatal("fixture: onboarding did not complete")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return org
}

// A restore clears recovery state: a reset ticket and a queued recovery message from
// the capsule are gone, and the ticket stays refused once the held org resumes.
func TestRestoreClearsRecoveryState(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	now := rowTime()
	org := guidedHolder(t, s, now)
	user := org.AccountHolderUserID
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}

	raw := strings.Repeat("b", 64)
	if err := s.IssuePasskeyTicket(user, RecoveryProof{ID: "ticket-1", Proof: crypto.HashSHA256(raw), Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.recoveryWrite(func(tx *sql.Tx, at time.Time) error {
		return queueRecoveryMessageTx(tx, at, RecoveryMessage{ID: "msg-1", Channel: "email", User: user, Dest: "d", Sealed: "s", Expires: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	ticketUser := func() string {
		t.Helper()
		got, err := s.RecoveryTicketUser(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if ticketUser() != user {
		t.Fatal("fixture: the ticket is not live before the restore")
	}

	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"recovery_proofs", "recovery_outbox"} {
		if n := countRows(t, s, `SELECT COUNT(*) FROM `+table); n != 0 {
			t.Errorf("%s survived the restore with %d row(s)", table, n)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND status='suspended'`, org.ID); n != 1 {
		t.Fatal("the restore did not hold the org")
	}
	mustExec(t, s, `UPDATE orgs SET status='active',status_reason='',restore_hold='' WHERE id=?`, org.ID)
	if got := ticketUser(); got != "" {
		t.Fatalf("a ticket issued before the restore is live for %q after the org resumed", got)
	}
	if _, err := s.RedeemRecoveryTicket(raw, 1, 1, []byte("record"), nil, func([]RecoveryContact) ([]RecoveryMessage, error) { return nil, nil }, nil); err == nil {
		t.Fatal("a ticket issued before the restore was redeemed")
	}
}
