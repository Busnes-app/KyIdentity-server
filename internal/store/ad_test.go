package store

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/adpass"
	"github.com/google/uuid"
)

// adStoreFixture is a directory connector with an agent key, its app, and one assigned user.
func adStoreFixture(t *testing.T, s *Store, id string) (*adpass.PrivateKey, string) {
	t.Helper()
	k, err := adpass.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ps := &PairedSystem{ID: id, Name: id, SystemType: "active_directory", CallbackURL: "ldaps://dc.example.test", HMACSecretEncrypted: "sealed", Status: "active"}
	pub := adpass.EncodePublicKey(k.PublicKey())
	if err := s.CreateADSystem(ps, &ADConnector{BindDN: "CN=b", BaseDN: "OU=K,DC=example,DC=test", CAPEM: "pem", AgentPublicKey: pub, AgentKeyMAC: testKeys.KeyMAC(id, pub), PasswordTTLMinutes: 1440}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE system_id=?`, id).Scan(&app); err != nil {
		t.Fatal(err)
	}
	return k, app
}

var testKeys = NewADKeys(make([]byte, 32))

func queueAudits(t *testing.T, s *Store, action string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM audit_events WHERE action=?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func queuedAudit(systemID string, seq int64, superseded bool) *AuditEvent {
	return &AuditEvent{ID: uuid.NewString(), Action: "directory.password_queued", Outcome: "success", TargetType: "user"}
}

func TestDirectoryPasswordQueueSealsForManagedUsersOnly(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	k, app := adStoreFixture(t, s, "ad-1")
	managed, outsider := createTestUser(t, s), createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", managed.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := s.QueueDirectoryPassword(testKeys, outsider.ID, outsider.PasswordHash, []byte("Outsider-pass-1"), queuedAudit); err != nil || n != 0 {
		t.Fatal("queued for a user the connector does not hold", n, err)
	}
	if n, err := s.QueueDirectoryPassword(testKeys, managed.ID, "not-the-current-hash", []byte("Stale-pass-1"), queuedAudit); err != nil || n != 0 {
		t.Fatal("queued a password that is no longer current", n, err)
	}
	if n, err := s.QueueDirectoryPassword(testKeys, managed.ID, managed.PasswordHash, []byte("First-pass-1"), queuedAudit); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	firstEntries, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if n, err := s.QueueDirectoryPassword(testKeys, managed.ID, managed.PasswordHash, []byte("Second-pass-2"), queuedAudit); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	entries, err := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err != nil || len(entries) != 1 || entries[0].UserID != managed.ID {
		t.Fatal("a newer password did not supersede the older one", entries, err)
	}
	if entries[0].Seq <= firstEntries[0].Seq {
		t.Fatal("sequence did not advance", firstEntries[0].Seq, entries[0].Seq)
	}
	plain, err := adpass.Open(k, "ad-1", managed.ID, entries[0].Seq, entries[0].Ciphertext)
	if err != nil || string(plain) != "Second-pass-2" {
		t.Fatal("agent cannot open the newest entry", err)
	}
	if queueAudits(t, s, "directory.password_queued") != 2 {
		t.Fatal("each queued password is audited")
	}
	// The superseded ciphertext is gone: finishing it is refused.
	if err := s.FinishADPassword("ad-1", managed.ID, firstEntries[0].Seq, "applied", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal("an acknowledgement for a superseded entry was accepted", err)
	}
	st, _ := s.ADPasswordStatuses("ad-1")
	if len(st) != 1 || st[0].State != "pending" {
		t.Fatalf("status %+v", st)
	}
	if err := s.FinishADPassword("ad-1", managed.ID, entries[0].Seq, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(left) != 0 {
		t.Fatal("acknowledged entry still served")
	}
	var ct string
	if err := s.db.QueryRow(`SELECT ciphertext FROM ad_passwords WHERE system_id='ad-1' AND user_id=?`, managed.ID).Scan(&ct); err != nil || ct != "" {
		t.Fatal("acknowledged ciphertext kept", err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "current" || queueAudits(t, s, "directory.password_delivered") != 1 {
		t.Fatalf("status after delivery %+v", st)
	}
	if err := s.FinishADPassword("ad-1", managed.ID, entries[0].Seq, "applied", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal("an entry was finished twice", err)
	}
	// A password set since the last delivery shows the directory copy as stale.
	if _, err := s.db.Exec(`UPDATE users SET password_hash='changed-without-queue' WHERE id=?`, managed.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "stale" {
		t.Fatalf("status after an unqueued change %+v", st)
	}
}

func TestDirectoryPasswordQueueExpiresAndRejects(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "missing" {
		t.Fatalf("a user with no delivered password: %+v", st)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Expiring-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ExpireADPasswords(time.Now()); err != nil || n != 0 {
		t.Fatal("a fresh entry expired", n, err)
	}
	if n, err := s.ExpireADPasswords(time.Now().Add(24*time.Hour + time.Minute)); err != nil || n != 1 {
		t.Fatal("entry outlived its lifetime", n, err)
	}
	if left, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(left) != 0 || queueAudits(t, s, "directory.password_expired") != 1 {
		t.Fatal("expired entry still served or not audited")
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "missing" {
		t.Fatalf("status after expiry %+v", st)
	}

	// An admin-lowered lifetime applies to the next entry.
	c, _ := s.ADConnector("ad-1")
	c.PasswordTTLMinutes = 10
	c.AgentKeyMAC = testKeys.KeyMAC("ad-1", c.AgentPublicKey)
	if err := s.ConfigureADSystem("ad-1", "ldaps://dc.example.test", "", c, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Short-lived-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.ExpireADPasswords(time.Now().Add(11 * time.Minute)); n != 1 {
		t.Fatal("lowered lifetime not applied")
	}

	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Too-simple"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "rejected", "made up"); err == nil {
		t.Fatal("unknown reason accepted")
	}
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "retry", "user_not_found"); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(left) != 1 {
		t.Fatal("a retry dropped the entry")
	}
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "rejected", "password_policy"); err != nil {
		t.Fatal(err)
	}
	st, _ := s.ADPasswordStatuses("ad-1")
	if st[0].State != "rejected" || st[0].LastError != "password_policy" || queueAudits(t, s, "directory.password_rejected") != 1 {
		t.Fatalf("rejection not visible %+v", st)
	}
}

func TestDirectoryAgentTokensAndKeysAreScopedToOneConnector(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app1 := adStoreFixture(t, s, "ad-1")
	_, _ = adStoreFixture(t, s, "ad-2")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app1, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetADAgentToken("ad-1", "kyad_one", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetADAgentToken("ad-2", "kyad_two", nil); err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]string{"kyad_one": "ad-1", "kyad_two": "ad-2"} {
		if got, err := s.ADSystemForAgentToken(token); err != nil || got != want {
			t.Fatal(token, got, err)
		}
	}
	for _, bad := range []string{"", "kyad_three", HashAgentToken("kyad_one")} {
		if _, err := s.ADSystemForAgentToken(bad); !errors.Is(err, ErrNotFound) {
			t.Fatalf("token %q accepted: %v", bad, err)
		}
	}
	var stored string
	if err := s.db.QueryRow(`SELECT agent_token_hash FROM ad_connectors WHERE system_id='ad-1'`).Scan(&stored); err != nil || stored == "kyad_one" {
		t.Fatal("agent token stored in the clear")
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Scoped-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.PendingADPasswords("ad-2", time.Now(), 10); len(e) != 0 {
		t.Fatal("another connector's queue holds the entry")
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-2", u.ID, e[0].Seq, "applied", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal("another connector acknowledged the entry", err)
	}
	// Replacing the token ends the old one; a new agent key drops undeliverable ciphertext.
	if err := s.SetADAgentToken("ad-1", "kyad_new", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ADSystemForAgentToken("kyad_one"); !errors.Is(err, ErrNotFound) {
		t.Fatal("replaced token still works")
	}
	k2, _ := adpass.GenerateKey()
	c, _ := s.ADConnector("ad-1")
	c.AgentPublicKey = adpass.EncodePublicKey(k2.PublicKey())
	c.AgentKeyMAC = testKeys.KeyMAC("ad-1", c.AgentPublicKey)
	if err := s.ConfigureADSystem("ad-1", "ldaps://dc.example.test", "", c, nil); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(e) != 0 {
		t.Fatal("ciphertext for the old key kept")
	}
	// A disabled connector's token stops working.
	if _, err := s.db.Exec(`UPDATE paired_systems SET status='disabled' WHERE id='ad-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ADSystemForAgentToken("kyad_new"); !errors.Is(err, ErrNotFound) {
		t.Fatal("disabled connector's token accepted")
	}
}

func TestDirectoryPasswordQueueRefusesATamperedAgentKeyAndSignsEntries(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Signed-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	pub, _ := adpass.ParseSigningKey(testKeys.SigningPublicKey())
	if len(e) != 1 || !adpass.VerifyEntry(pub, "ad-1", u.ID, e[0].Seq, e[0].ExpiresAt, e[0].Ciphertext, e[0].Signature) {
		t.Fatal("entry not signed by the server key", e)
	}
	// A database writer swaps in their own key: nothing is sealed to it.
	attacker, _ := adpass.GenerateKey()
	if _, err := s.db.Exec(`UPDATE ad_connectors SET agent_public_key=? WHERE system_id='ad-1'`, adpass.EncodePublicKey(attacker.PublicKey())); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Signed-pass-2"), queuedAudit); !errors.Is(err, ErrAgentKeyTampered) {
		t.Fatal("sealed to a tampered key:", err)
	}
	after, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if len(after) != 1 || after[0].Seq != e[0].Seq || after[0].Ciphertext != e[0].Ciphertext {
		t.Fatal("a tampered key changed the queue")
	}
	// Another deployment's keys produce a MAC this one refuses.
	if _, err := s.QueueDirectoryPassword(NewADKeys([]byte("another-deployment-key-0123456789")), u.ID, u.PasswordHash, []byte("x"), queuedAudit); !errors.Is(err, ErrAgentKeyTampered) {
		t.Fatal("another key accepted:", err)
	}
}

func TestDirectoryPasswordQueueReportsReadErrors(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	if _, err := s.db.Exec(`ALTER TABLE users RENAME COLUMN password_hash TO password_hash_gone`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Unread-pass-1"), queuedAudit); err == nil || n != 0 {
		t.Fatal("a failed read of the current hash was reported as nothing to queue", n, err)
	}
}

func TestDirectoryPasswordRetriesDoNotBlockTheQueue(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	var users []*User
	for i := 0; i < 3; i++ {
		u := createTestUser(t, s)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Queued-pass-1"), queuedAudit); err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	page, err := s.PendingADPasswords("ad-1", time.Now(), 2)
	if err != nil || len(page) != 2 {
		t.Fatal(page, err)
	}
	for _, e := range page {
		if err := s.FinishADPassword("ad-1", e.UserID, e.Seq, "retry", "user_not_found"); err != nil {
			t.Fatal(err)
		}
	}
	next, err := s.PendingADPasswords("ad-1", time.Now(), 2)
	if err != nil || len(next) != 2 || next[0].UserID != users[2].ID {
		t.Fatal("retried entries kept the untried one off the page", next, err)
	}
}

func TestDirectoryPasswordStatusShowsTheLock(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET password_change_required=TRUE WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Random-lock-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); len(st) != 1 || st[0].State != "locked" {
		t.Fatalf("a delivered lock for a temporary password reads as %+v", st)
	}
	if _, err := s.db.Exec(`UPDATE users SET password_change_required=FALSE WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "current" {
		t.Fatalf("status %+v", st)
	}
}

func TestDirectoryPasswordsAfterARestore(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Capsule-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	var outbox int
	if err := s.db.QueryRow(`SELECT count(*) FROM account_sync_events WHERE status IN ('pending','failed')`).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	report, err := s.ApplyRestoredState(time.Now().UTC(), nil)
	if err != nil || report.ADEntriesDiscarded != 1 || report.QueuedDeliveries != outbox {
		t.Fatalf("restore report %+v, %v: directory passwords are counted on their own", report, err)
	}
	var ct string
	if err := s.db.QueryRow(`SELECT ciphertext FROM ad_passwords WHERE user_id=?`, u.ID).Scan(&ct); err != nil || ct != "" {
		t.Fatal("a capsule's sealed password survived the restore", err)
	}
	if st, _ := s.ADPasswordStatuses("ad-1"); st[0].State != "missing" || st[0].LastError != "restored" {
		t.Fatalf("status %+v", st)
	}
	// A password changed after the restore waits for the operator to lift the hold.
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("After-restore-2"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if e, err := s.PendingADPasswords("ad-1", time.Now(), 10); err != nil || len(e) != 0 {
		t.Fatal("the agent was given work while the connector is held", e, err)
	}
	if _, err := s.db.Exec(`UPDATE paired_systems SET provisioning_hold=FALSE WHERE id='ad-1'`); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(e) != 1 {
		t.Fatal("released connector got no work", e)
	}
}

func TestDirectoryPasswordTamperedConnectorSkipsOnlyItself(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, good := adStoreFixture(t, s, "ad-1")
	_, bad := adStoreFixture(t, s, "ad-2")
	u := createTestUser(t, s)
	for _, app := range []string{good, bad} {
		if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	attacker, _ := adpass.GenerateKey()
	if _, err := s.db.Exec(`UPDATE ad_connectors SET agent_public_key=? WHERE system_id='ad-2'`, adpass.EncodePublicKey(attacker.PublicKey())); err != nil {
		t.Fatal(err)
	}
	n, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Healthy-pass-1"), queuedAudit)
	if n != 1 || !errors.Is(err, ErrAgentKeyTampered) {
		t.Fatal("want one queued and the tampered connector reported", n, err)
	}
	if e, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(e) != 1 {
		t.Fatal("a tampered connector kept the healthy one from getting the password", e)
	}
	if e, _ := s.PendingADPasswords("ad-2", time.Now(), 10); len(e) != 0 {
		t.Fatal("sealed to a tampered key", e)
	}
	if queueAudits(t, s, "directory.password_queued") != 1 {
		t.Fatal("the healthy connector's entry is audited")
	}
}

func TestDirectoryPasswordReachesADisabledAccount(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("First-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if behind, err := s.ADPasswordBehind("ad-1", u.ID); err != nil || behind {
		t.Fatal("an applied password reads as behind", behind, err)
	}
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(x *User) (bool, error) { x.Status = "disabled"; return true, nil }); err != nil {
		t.Fatal(err)
	}
	var active bool
	if err := s.db.QueryRow(`SELECT active FROM sync_resource_state WHERE system_id='ad-1' AND resource_id=?`, u.ID).Scan(&active); err != nil || active {
		t.Fatal("the disabled user is still active for the connector", active, err)
	}
	// An administrator resets the disabled user's password.
	if _, err := s.db.Exec(`UPDATE users SET password_hash='reset-hash' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := s.QueueDirectoryPassword(testKeys, u.ID, "reset-hash", []byte("Reset-pass-2"), queuedAudit); err != nil || n != 1 {
		t.Fatal("a reset while disabled never reaches the directory", n, err)
	}
	if behind, _ := s.ADPasswordBehind("ad-1", u.ID); !behind {
		t.Fatal("the directory's old password is not reported as behind")
	}
	// An enable waiting on it is re-pended the moment the agent applies it.
	if _, err := s.db.Exec(`INSERT INTO account_sync_events(org_id, id,user_id,system_id,event_type,payload_json,status,revision,last_error,next_attempt_at) VALUES('00000000-0000-0000-0000-000000000001', 'ev-enable',?,'ad-1','user.updated','{}','pending',1,?,?)`,
		u.ID, ADEnableWaitsForPassword, time.Now().Add(time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}
	e, _ = s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if behind, _ := s.ADPasswordBehind("ad-1", u.ID); behind {
		t.Fatal("still behind after the agent applied the reset")
	}
	var next sql.NullTime
	if err := s.db.QueryRow(`SELECT next_attempt_at FROM account_sync_events WHERE id='ev-enable'`).Scan(&next); err != nil || next.Valid {
		t.Fatal("the waiting enable was not re-pended", next, err)
	}
}

// A connector the user has lost access to never sees their passwords again: it gets a lock.
// A disabled user who is still assigned keeps getting the real one.
func TestDirectoryPasswordsFollowCurrentAccess(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	k, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	open := func() string {
		t.Helper()
		var seq int64
		var ct string
		if err := s.db.QueryRow(`SELECT seq,ciphertext FROM ad_passwords WHERE system_id='ad-1' AND user_id=?`, u.ID).Scan(&seq, &ct); err != nil {
			t.Fatal(err)
		}
		plain, err := adpass.Open(k, "ad-1", u.ID, seq, ct)
		if err != nil {
			t.Fatal(err)
		}
		return string(plain)
	}
	setHash := func(h string) {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, h, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	// Queued while assigned, then access is removed before the agent fetches it: not served.
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Assigned-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(e) != 0 {
		t.Fatal("a password queued before access was removed is still served", e)
	}
	// Changed after access was removed: the former connector gets a lock it can serve.
	setHash("after-unassign")
	if n, err := s.QueueDirectoryPassword(testKeys, u.ID, "after-unassign", []byte("Unassigned-pass-2"), queuedAudit); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := open(); got == "Unassigned-pass-2" || !strings.HasSuffix(got, "a1!") {
		t.Fatal("a former connector can read the new password")
	}
	if e, _ := s.PendingADPasswords("ad-1", time.Now(), 10); len(e) != 1 {
		t.Fatal("the lock is not served", e)
	}
	if behind, _ := s.ADPasswordBehind("ad-1", u.ID); !behind {
		t.Fatal("a lock counts as the user's current password")
	}
	// Assigned again but disabled: a reset is the real password.
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(x *User) (bool, error) { x.Status = "disabled"; return true, nil }); err != nil {
		t.Fatal(err)
	}
	setHash("while-disabled")
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, "while-disabled", []byte("Disabled-pass-3"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if open() != "Disabled-pass-3" {
		t.Fatal("a disabled but assigned user's reset was not queued as their password")
	}
}

// A first write the agent applied but whose acknowledgement was lost may be in the directory,
// so a later reset must be acknowledged before the account is enabled.
func TestDirectoryPasswordUnacknowledgedWriteIsBehind(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-1")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("First-pass-1"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET password_hash='reset-hash' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueDirectoryPassword(testKeys, u.ID, "reset-hash", []byte("Reset-pass-2"), queuedAudit); err != nil {
		t.Fatal(err)
	}
	if behind, _ := s.ADPasswordBehind("ad-1", u.ID); !behind {
		t.Fatal("an unacknowledged first write let the account be enabled")
	}
	e, _ := s.PendingADPasswords("ad-1", time.Now(), 10)
	if err := s.FinishADPassword("ad-1", u.ID, e[0].Seq, "applied", ""); err != nil {
		t.Fatal(err)
	}
	if behind, _ := s.ADPasswordBehind("ad-1", u.ID); behind {
		t.Fatal("still behind after the reset was acknowledged")
	}
}

func TestDirectoryPasswordQueueRekeysLegacyToHybrid(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_, app := adStoreFixture(t, s, "ad-upgrade")
	user := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", user.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	legacy, err := adpass.ParsePrivateKey("x25519-private:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, _ := adpass.GenerateKey()
	c, _ := s.ADConnector("ad-upgrade")
	var legacySeq int64
	for _, key := range []*adpass.PrivateKey{legacy, hybrid} {
		c.AgentPublicKey = adpass.EncodePublicKey(key.PublicKey())
		c.AgentKeyMAC = testKeys.KeyMAC(c.SystemID, c.AgentPublicKey)
		if err := s.ConfigureADSystem(c.SystemID, "ldaps://dc.example.test", "", c, nil); err != nil {
			t.Fatal(err)
		}
		if entries, _ := s.PendingADPasswords(c.SystemID, time.Now(), 10); len(entries) != 0 {
			t.Fatal("re-key kept old ciphertext")
		}
		pin := testKeys.SigningPublicKeyForAgent(c.AgentPublicKey)
		again := NewADKeys(make([]byte, 32)).SigningPublicKeyForAgent(c.AgentPublicKey)
		if pin != again {
			t.Fatal("signing pin changed after restart")
		}
		if n, err := s.QueueDirectoryPassword(testKeys, user.ID, user.PasswordHash, []byte("Upgrade-Pass-1"), nil); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		entries, err := s.PendingADPasswords(c.SystemID, time.Now(), 10)
		if err != nil || len(entries) != 1 {
			t.Fatal(entries, err)
		}
		e := entries[0]
		pub, err := adpass.ParseSigningKey(pin)
		if err != nil || !adpass.VerifyEntry(pub, c.SystemID, user.ID, e.Seq, e.ExpiresAt, e.Ciphertext, e.Signature) {
			t.Fatal("wrong signer after re-key", err)
		}
		plain, err := adpass.Open(key, c.SystemID, user.ID, e.Seq, e.Ciphertext)
		if err != nil || string(plain) != "Upgrade-Pass-1" {
			t.Fatal("wrong encryption suite", err)
		}
		if key == legacy {
			legacySeq = e.Seq
		} else if e.Seq <= legacySeq {
			t.Fatal("re-key reset sequence")
		}
	}
}
