package store

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Concurrency proofs: several Store handles on one database stand in for replicas, and
// many goroutines per handle hit one guarded operation at the same instant. Every test
// here runs on SQLite and, with KYIDENTITY_TEST_DATABASE_URL set, on Postgres.

const proofHandles, proofPerHandle = 4, 4

// replicasOf returns s and n-1 more handles on the database s was opened on.
func replicasOf(t *testing.T, s *Store, n int) []*Store {
	t.Helper()
	out := []*Store{s}
	for len(out) < n {
		r, err := NewTest(s.path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		out = append(out, r)
	}
	return out
}

// race runs fn perHandle times on every handle, all released at once, and returns
// fn's results in order.
func race[T any](stores []*Store, perHandle int, fn func(i int, s *Store) T) []T {
	out := make([]T, len(stores)*perHandle)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out[i] = fn(i, stores[i%len(stores)])
		}()
	}
	close(start)
	wg.Wait()
	return out
}

type once struct {
	ok  bool
	err error
}

// exactlyOne fails unless one attempt succeeded and none errored.
func exactlyOne(t *testing.T, what string, results []once) {
	t.Helper()
	won := 0
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("%s attempt %d: %v", what, i, r.err)
		}
		if r.ok {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%s succeeded %d times across %d concurrent attempts, want exactly 1", what, won, len(results))
	}
}

// claimAll drains claim from every handle at once and fails if any row is claimed twice.
// On a slow machine a writer can wait for the lock past its 5 s limit, on SQLite also because
// the lock goes round in no order; a claim refused that way took nothing, and the next goes on.
func claimAll(t *testing.T, stores []*Store, claim func(s *Store) ([]string, error)) map[string]int {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	errs := race(stores, proofPerHandle, func(_ int, s *Store) error {
		for empty := 0; empty < 3; {
			ids, err := onceUnlocked(func() ([]string, error) { return claim(s) })
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				empty++
				continue
			}
			mu.Lock()
			for _, id := range ids {
				seen[id]++
				if seen[id] > 1 {
					mu.Unlock()
					return fmt.Errorf("row %s was claimed twice", id)
				}
			}
			mu.Unlock()
		}
		return nil
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("row %s was claimed %d times", id, n)
		}
	}
	return seen
}

func TestProofSyncEventsAreClaimedOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, system := range []string{"alpha", "beta"} {
		app := provisioningFixture(t, s, system)
		for range 12 {
			if err := s.DefaultOrg().SetAppAssignment(app, "users", createTestUser(t, s).ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	pending := count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE status='pending'`)
	seen := claimAll(t, replicasOf(t, s, proofHandles), func(s *Store) ([]string, error) {
		events, err := s.ClaimDueSyncEvents(5, time.Minute)
		ids := make([]string, len(events))
		for i, ev := range events {
			ids[i] = ev.ID
		}
		return ids, err
	})
	if pending < 24 || len(seen) != pending {
		t.Fatalf("%d of %d pending events claimed", len(seen), pending)
	}
}

func TestProofReconcileJobsAreClaimedOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for i := range 10 {
		system := fmt.Sprintf("target-%d", i)
		provisioningFixture(t, s, system)
		if _, err := s.CreateReconcileJob(system, "repair", "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	seen := claimAll(t, replicasOf(t, s, proofHandles), func(s *Store) ([]string, error) {
		job, err := s.ClaimReconcileJob(time.Minute)
		if job == nil || err != nil {
			return nil, err
		}
		return []string{job.ID}, nil
	})
	if len(seen) != 10 {
		t.Fatalf("%d of 10 jobs claimed", len(seen))
	}
}

// One delivery in flight per client, and no delivery twice.
func TestProofLogoutDeliveriesAreClaimedOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	now := time.Now().UTC()
	for c := range 6 {
		client := fmt.Sprintf("client-%d", c)
		if err := s.CreateOAuthClient(&OAuthClient{ID: client, ClientName: client, ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true, BackchannelLogoutURI: "https://example.com/bc"}, nil); err != nil {
			t.Fatal(err)
		}
		for d := range 3 {
			if _, err := s.db.Exec(`INSERT INTO logout_deliveries(org_id, id,client_id,user_id,sid,status,attempts,next_attempt_at,created_at,updated_at) VALUES('00000000-0000-0000-0000-000000000001', ?,?,?,?,'queued',0,?,?,?)`,
				fmt.Sprintf("%s-%d", client, d), client, u.ID, uuid.NewString(), now, now, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	var mu sync.Mutex
	perClient := map[string]int{}
	seen := claimAll(t, replicasOf(t, s, proofHandles), func(s *Store) ([]string, error) {
		d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
		if d == nil || err != nil {
			return nil, err
		}
		mu.Lock()
		perClient[d.ClientID]++
		mu.Unlock()
		return []string{d.ID}, nil
	})
	if len(seen) != 6 {
		t.Fatalf("%d deliveries claimed, want one per client (6)", len(seen))
	}
	for client, n := range perClient {
		if n != 1 {
			t.Fatalf("client %s has %d deliveries in flight", client, n)
		}
	}
}

func TestProofAuthorizationCodeIsSpentOnce(t *testing.T) {
	t.Parallel()
	s, u, a := appAccessFixture(t)
	if err := s.DefaultOrg().SetAppAssignment(a.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	accessCode(t, s, u, "code")
	exactlyOne(t, "authorization code", race(replicasOf(t, s, proofHandles), proofPerHandle, func(_ int, s *Store) once {
		ok, err := s.ConsumeAuthorizationCode("code")
		return once{ok, err}
	}))
}

func TestProofMFATokenIsSpentOnce(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if err := s.CreateMFAToken(&MFAToken{ID: "tok", UserID: u.ID, TokenHash: "h", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	exactlyOne(t, "MFA token", race(replicasOf(t, s, proofHandles), proofPerHandle, func(_ int, s *Store) once {
		ok, err := s.ConsumeMFAToken("tok")
		return once{ok, err}
	}))
}

func TestProofRecoveryCodeIsSpentOnce(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if err := s.ReplaceRecoveryCodes(u.ID, []RecoveryCode{{ID: "rc", UserID: u.ID, CodeHash: "hmac:code"}}, nil); err != nil {
		t.Fatal(err)
	}
	exactlyOne(t, "recovery code", race(replicasOf(t, s, proofHandles), proofPerHandle, func(_ int, s *Store) once {
		ok, err := s.ConsumeRecoveryCode(u.ID, "hmac:code", "legacy", &AuditEvent{ID: uuid.NewString(), Action: "auth.mfa_recovery_consumed", Outcome: "success", CreatedAt: time.Now().UTC()})
		return once{ok, err}
	}))
}

func TestProofTOTPStepIsAcceptedOnce(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if err := s.SetMFAMethod(&MFAMethod{ID: "totp", UserID: u.ID, MethodType: "totp", EncryptedSecret: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	exactlyOne(t, "TOTP step", race(replicasOf(t, s, proofHandles), proofPerHandle, func(_ int, s *Store) once {
		ok, err := s.ConsumeTOTPCounter(u.ID, 59000000)
		return once{ok, err}
	}))
}

func TestProofPairingTokenEnrolsOneDevice(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	livePairingTokens(t, s, u.ID, "pin")
	exactlyOne(t, "pairing token", race(replicasOf(t, s, proofHandles), proofPerHandle, func(i int, s *Store) once {
		dev, m := pairingDevice(u.ID, fmt.Sprintf("key-%d", i))
		dev.DeviceIdentifier = fmt.Sprintf("phone-%d", i)
		ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+"pin", dev, m, nil)
		return once{ok, err}
	}))
	if n := count(t, s, `SELECT COUNT(*) FROM native_devices WHERE user_id=?`, u.ID); n != 1 {
		t.Fatalf("%d devices enrolled from one token", n)
	}
}

// Whichever of two registrations of one phone commits first, the later code's key stays.
func TestProofLaterPairingCodeWins(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	handles := replicasOf(t, s, proofHandles)
	for round := range 8 {
		codes := []string{fmt.Sprintf("earlier-%d", round), fmt.Sprintf("later-%d", round)}
		livePairingTokens(t, s, u.ID, codes...)
		got := race(handles, proofPerHandle, func(i int, s *Store) once {
			dev, m := pairingDevice(u.ID, codes[i%2])
			dev.ID = fmt.Sprintf("dev-%d-%d", round, i)
			ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+codes[i%2], dev, m, nil)
			return once{ok, err}
		})
		var later []once
		for i, r := range got {
			if r.err != nil {
				t.Fatal(r.err)
			}
			if i%2 == 1 {
				later = append(later, r)
			}
		}
		exactlyOne(t, "later code", later)
		if n := count(t, s, `SELECT COUNT(*) FROM native_devices WHERE user_id=? AND public_key=?`, u.ID, codes[1]); n != 1 {
			t.Fatalf("round %d: the phone does not have the later code's key", round)
		}
	}
}

// The order of a person's codes does not depend on the clock of the server that issued them.
func TestPairingCodesKeepTheirOrderAcrossClocks(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	livePairingTokens(t, s, u.ID, "earlier")
	if _, err := s.db.Exec(`UPDATE device_pairing_tokens SET created_at=? WHERE user_id=?`, time.Now().UTC().Add(30*time.Second), u.ID); err != nil {
		t.Fatal(err)
	}
	livePairingTokens(t, s, u.ID, "later", "last")
	for _, tc := range []struct {
		code string
		want bool
	}{{"later", true}, {"earlier", false}, {"last", true}} {
		dev, m := pairingDevice(u.ID, tc.code)
		if ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+tc.code, dev, m, nil); err != nil || ok != tc.want {
			t.Fatalf("%s code = %v, %v; want %v", tc.code, ok, err, tc.want)
		}
	}
}

// With clocks apart a later code can expire first. Sweeping it must not let the earlier one in.
func TestSweptPairingCodeStillRefusesAnEarlierOne(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	other := createTestUser(t, s)
	livePairingTokens(t, s, u.ID, "earlier", "later")
	livePairingTokens(t, s, other.ID, "first", "spent")
	for _, c := range []struct{ user, code string }{{u.ID, "later"}, {other.ID, "first"}, {other.ID, "spent"}} {
		dev, m := pairingDevice(c.user, c.code)
		if ok, err := s.RegisterNativeDeviceWithPairingToken(c.user+c.code, dev, m, nil); err != nil || !ok {
			t.Fatalf("%s code = %v, %v", c.code, ok, err)
		}
	}
	sweep := func(expire string, left int) {
		t.Helper()
		mustExec(t, s, `UPDATE device_pairing_tokens SET expires_at=? WHERE pin_hash=?`, time.Now().UTC().Add(-time.Minute), expire)
		if err := s.DeleteExpiredDevicePairingTokens(); err != nil {
			t.Fatal(err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM device_pairing_tokens`); n != left {
			t.Fatalf("%d codes left after %s expired, want %d", n, expire, left)
		}
	}
	sweep("spent", 3) // the one before it is spent too: nothing to refuse
	sweep("first", 2)
	sweep("later", 2)
	dev, m := pairingDevice(u.ID, "earlier")
	if ok, err := s.RegisterNativeDeviceWithPairingToken(u.ID+"earlier", dev, m, nil); err != nil || ok {
		t.Fatalf("earlier code = %v, %v; want refused", ok, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM native_devices WHERE user_id=? AND public_key='later'`, u.ID); n != 1 {
		t.Fatal("the earlier code replaced the phone's key")
	}
	mustExec(t, s, `UPDATE device_pairing_tokens SET expires_at=? WHERE pin_hash='earlier'`, time.Now().UTC().Add(-time.Minute))
	for range 2 { // the earlier code goes first, then the spent one
		if err := s.DeleteExpiredDevicePairingTokens(); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM device_pairing_tokens`); n != 0 {
		t.Fatalf("%d codes never swept", n)
	}
}

func TestProofAccountTokenIsRedeemedOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := &User{ID: uuid.NewString(), Username: "invited", DisplayName: "invited", Email: "invited@example.test", Role: "user", Status: "disabled", Pending: true}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	link, err := s.DefaultOrg().IssueAccountToken(u.ID, "activation", "manual", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	exactlyOne(t, "account token", race(replicasOf(t, s, proofHandles), proofPerHandle, func(i int, s *Store) once {
		_, err := s.RedeemAccountToken(link, "activation", 1, 0, []byte(fmt.Sprintf("record-%d", i)), nil)
		if errors.Is(err, ErrNotFound) {
			return once{}
		}
		return once{err == nil, err}
	}))
}

func TestProofRefreshTokenRotatesOnce(t *testing.T) {
	t.Parallel()
	s, _, _ := refreshFixture(t, time.Hour, 24*time.Hour)
	exactlyOne(t, "refresh rotation", race(replicasOf(t, s, proofHandles), proofPerHandle, func(i int, s *Store) once {
		_, err := s.RotateRefreshToken("rt1", "client", fmt.Sprintf("rt2-%d", i), refreshAccess(fmt.Sprintf("at-%d", i)))
		if errors.Is(err, ErrRefreshReuse) || errors.Is(err, ErrNotFound) {
			return once{}
		}
		return once{err == nil, err}
	}))
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE family_jti='fam' AND token_hash<>'rt1'`); n > 1 {
		t.Fatalf("one spent token minted %d successors", n)
	}
}

func TestProofDeviceSignOnJTIIsAcceptedOnce(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	exactlyOne(t, "device sign-on jti", race(replicasOf(t, s, proofHandles), proofPerHandle, func(_ int, s *Store) once {
		ok, err := s.ConsumeDeviceSignOnJTI("jti-1", time.Now().UTC().Add(time.Minute))
		return once{ok, err}
	}))
}

func TestProofOneLiveLoginPushPerUser(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	exactlyOne(t, "login push", race(replicasOf(t, s, proofHandles), proofPerHandle, func(i int, s *Store) once {
		ok, err := s.CreateLoginPushChallenge(&MFAChallenge{ID: fmt.Sprintf("push-%d", i), UserID: u.ID, MethodType: "push", MatchDigits: "42", DecoyDigitsJSON: "[]", Status: "pending", Purpose: "login", ExpiresAt: time.Now().UTC().Add(time.Minute), CreatedAt: time.Now().UTC()})
		return once{ok, err}
	}))
}

// Names differing only in ASCII case collide; names differing only in non-ASCII case are
// different names, on both backends (SQLite NOCASE folds ASCII letters only).
func TestProofNamesCollideOnASCIICaseOnly(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	stores := replicasOf(t, s, proofHandles)
	user := func(name, email string) func(int, *Store) once {
		return func(_ int, s *Store) once {
			err := s.DefaultOrg().CreateUser(&User{ID: uuid.NewString(), Username: name, DisplayName: name, Email: email, PasswordHash: "x", Role: "user", Status: "active"})
			return once{ok: err == nil}
		}
	}
	variants := []string{"Casey", "CASEY", "casey", "cAsEy"}
	exactlyOne(t, "usernames differing in ASCII case", race(stores, 2, func(i int, s *Store) once {
		return user(variants[i%len(variants)], fmt.Sprintf("casey%d@example.test", i))(i, s)
	}))
	mails := []string{"Robin@Example.Test", "robin@example.test", "ROBIN@EXAMPLE.TEST"}
	exactlyOne(t, "emails differing in ASCII case", race(stores, 2, func(i int, s *Store) once {
		return user(fmt.Sprintf("robin%d", i), mails[i%len(mails)])(i, s)
	}))
	for _, pair := range [][2]string{{"émile", "Émile"}, {"øyvind", "Øyvind"}} {
		results := race(stores[:2], 1, func(i int, s *Store) once {
			return user(pair[i], fmt.Sprintf("%s-%d@example.test", uuid.NewString()[:8], i))(i, s)
		})
		if !results[0].ok || !results[1].ok {
			t.Fatalf("%q and %q differ outside ASCII and must both be accepted: %+v", pair[0], pair[1], results)
		}
	}
	group := func(s *Store, name string) once {
		err := s.DefaultOrg().CreateGroup(&Group{ID: uuid.NewString(), Name: name}, nil)
		return once{ok: err == nil}
	}
	groups := []string{"Staff", "STAFF", "staff"}
	exactlyOne(t, "group names differing in ASCII case", race(stores, 2, func(i int, s *Store) once { return group(s, groups[i%len(groups)]) }))
	if !group(stores[0], "Équipe").ok || !group(stores[1], "équipe").ok {
		t.Fatal("group names differing outside ASCII must both be accepted")
	}
}

// Concurrent demotions and deletions never leave zero administrators.
func TestProofLastAdministratorSurvivesConcurrentRemovals(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	stores := replicasOf(t, s, proofHandles)
	for round := range 5 {
		var admins []*User
		for i := range 4 {
			u := createTestUserNamed(t, s, fmt.Sprintf("admin-%d-%d", round, i))
			if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(u *User) (bool, error) { u.Role = "admin"; return false, nil }); err != nil {
				t.Fatal(err)
			}
			admins = append(admins, u)
		}
		// Demote or delete every administrator of earlier rounds first, so these four are all there are.
		for _, row := range rows(t, s, `SELECT id FROM users WHERE role='admin' AND username NOT LIKE ?`, fmt.Sprintf("admin-%d-%%", round)) {
			if err := s.DefaultOrg().DeleteUserWithSyncEvents(row, nil); err != nil {
				t.Fatal(err)
			}
		}
		var refused atomic.Int32
		race(stores, 1, func(i int, s *Store) error {
			var err error
			if i%2 == 0 {
				err = s.DefaultOrg().DeleteUserWithSyncEvents(admins[i].ID, nil)
			} else {
				_, err = s.DefaultOrg().EditUser(admins[i].ID, nil, func(u *User) (bool, error) { u.Role = "user"; return false, nil })
			}
			if errors.Is(err, ErrLastActiveAdmin) {
				refused.Add(1)
			} else if err != nil {
				t.Errorf("removal %d: %v", i, err)
			}
			return nil
		})
		if n := count(t, s, `SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'`); n != 1 || refused.Load() != 1 {
			t.Fatalf("round %d: %d administrators left, %d removals refused; want 1 and 1", round, n, refused.Load())
		}
	}
}

func rows(t *testing.T, s *Store, q string, args ...any) []string {
	t.Helper()
	r, err := s.db.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []string
	for r.Next() {
		var v string
		if err := r.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// noErrors fails on any error a concurrent worker pass returned.
func noErrors(t *testing.T, what string, errs []error) {
	t.Helper()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("%s pass %d: %v", what, i, err)
		}
	}
}

func TestProofConcurrentWorkerPassesDoNotDuplicate(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	stores := replicasOf(t, s, proofHandles)
	now := time.Now().UTC()

	t.Run("EvaluateAlerts", func(t *testing.T) {
		var ids []string
		for i := range 3 {
			ids = append(ids, alertAdmin(t, s, fmt.Sprintf("root%d", i)).ID)
		}
		if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 3, LoginFailureWindowSeconds: 600, Recipients: ids}, nil); err != nil {
			t.Fatal(err)
		}
		for i := range 6 {
			audited(t, s, "admin.scim_token_issued", "root0", fmt.Sprintf("connector-%d", i), "scim_connector", "success", "")
			audited(t, s, "auth.login", "", ids[0], "user", "failure", "")
		}
		noErrors(t, "EvaluateAlerts", race(stores, 2, func(_ int, s *Store) error { return s.EvaluateAlerts(now) }))
		if n := count(t, s, `SELECT COUNT(*) FROM (SELECT rule, key FROM alerts WHERE status<>'resolved' GROUP BY rule, key HAVING COUNT(*)>1) d`); n != 0 {
			t.Fatalf("%d alerts raised twice", n)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM (SELECT alert_id, user_id, kind FROM alert_deliveries GROUP BY alert_id, user_id, kind HAVING COUNT(*)>1) d`); n != 0 {
			t.Fatalf("%d alert mails queued twice", n)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM alert_queue`); n != 0 {
			t.Fatalf("%d audit rows left in the alert queue", n)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM alerts WHERE rule='connector_credentials'`); n == 0 {
			t.Fatal("no alert raised: the fixture tests nothing")
		}
	})

	t.Run("RunDueExpiries", func(t *testing.T) {
		app := provisioningFixture(t, s, "expiring")
		past := now.Add(-time.Minute)
		for range 8 {
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`UPDATE app_user_assignments SET expires_at=? WHERE app_id=? AND user_id=?`, past.Unix(), app, u.ID); err != nil {
				t.Fatal(err)
			}
		}
		// Accounts past their end date, and memberships past their instant.
		if err := s.DefaultOrg().CreateGroup(&Group{ID: "expiring-group", Name: "Expiring group"}, nil); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			u := createTestUser(t, s)
			if _, err := s.db.Exec(`UPDATE users SET ends_at=? WHERE id=?`, past.Unix(), u.ID); err != nil {
				t.Fatal(err)
			}
			m := createTestUser(t, s)
			if err := s.DefaultOrg().SetGroupMembership("expiring-group", m.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`UPDATE group_memberships SET expires_at=? WHERE group_id='expiring-group' AND user_id=?`, past.Unix(), m.ID); err != nil {
				t.Fatal(err)
			}
		}
		var expired, ended, left atomic.Int32
		noErrors(t, "RunDueExpiries", race(stores, 2, func(_ int, s *Store) error {
			run, err := s.Platform().RunDueExpiries(time.Now().UTC())
			expired.Add(int32(run.Assignments))
			ended.Add(int32(run.Accounts))
			left.Add(int32(run.Memberships))
			return err
		}))
		if expired.Load() != 8 || count(t, s, `SELECT COUNT(*) FROM app_user_assignments WHERE app_id=?`, app) != 0 {
			t.Fatalf("%d assignment expiries reported for 8 due", expired.Load())
		}
		if ended.Load() != 4 || left.Load() != 4 {
			t.Fatalf("%d accounts ended and %d memberships expired, want 4 each", ended.Load(), left.Load())
		}
		for action, want := range map[string]int{"account.ended": 4, "group.membership_expired": 4, "app.assignment_expired": 8} {
			if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action=?`, action); n != want {
				t.Fatalf("%d %s audit rows, want %d", n, action, want)
			}
		}
		if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE actor_username='expiry' AND outcome<>'success'`); n != 0 {
			t.Fatalf("%d expiry failures audited", n)
		}
	})

	t.Run("ReconcileProvisioning", func(t *testing.T) {
		app := provisioningFixture(t, s, "reconciled")
		for range 8 {
			if err := s.DefaultOrg().SetAppAssignment(app, "users", createTestUser(t, s).ID, true, nil); err != nil {
				t.Fatal(err)
			}
		}
		noErrors(t, "ReconcileProvisioning", race(stores, 2, func(_ int, s *Store) error { return s.ReconcileProvisioning() }))
		if n := count(t, s, `SELECT COUNT(*) FROM (SELECT user_id FROM account_sync_events WHERE system_id='reconciled' AND status='pending' GROUP BY user_id HAVING COUNT(*)>1) d`); n != 0 {
			t.Fatalf("%d accounts queued twice", n)
		}
	})

	t.Run("ExpireADPasswords", func(t *testing.T) {
		_, app := adStoreFixture(t, s, "ad-race")
		for range 4 {
			u := createTestUser(t, s)
			if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.QueueDirectoryPassword(testKeys, u.ID, u.PasswordHash, []byte("Expiring-pass-1"), queuedAudit); err != nil {
				t.Fatal(err)
			}
		}
		var cleared atomic.Int32
		noErrors(t, "ExpireADPasswords", race(stores, 2, func(_ int, s *Store) error {
			n, err := s.ExpireADPasswords(now.Add(25 * time.Hour))
			cleared.Add(int32(n))
			return err
		}))
		if cleared.Load() != 4 || count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='directory.password_expired'`) != 4 {
			t.Fatalf("%d directory passwords expired for 4 due", cleared.Load())
		}
	})

	t.Run("FinishDueErasures", func(t *testing.T) {
		erasureGrace = -time.Minute
		defer func() { erasureGrace = 7 * 24 * time.Hour }()
		erasureOrg(t, s, "racing", map[string]string{"kid": "active"})
		if _, err := erase(t, s, "racing", "racing-holder", "push"); err != nil {
			t.Fatal(err)
		}
		var done atomic.Int32
		noErrors(t, "FinishDueErasures", race(stores, 2, func(_ int, s *Store) error {
			n, err := s.Platform().FinishDueErasures()
			done.Add(int32(n))
			return err
		}))
		if done.Load() != 1 || count(t, s, `SELECT COUNT(*) FROM audit_events WHERE action='org.erased' AND target_id='racing'`) != 1 {
			t.Fatalf("org erased %d times, want 1", done.Load())
		}
	})

	t.Run("ScheduleReconcileJobs", func(t *testing.T) {
		for i := range 5 {
			provisioningFixture(t, s, fmt.Sprintf("scheduled-%d", i))
		}
		if _, err := s.db.Exec(`UPDATE paired_systems SET reconcile_hours=1 WHERE id LIKE 'scheduled-%'`); err != nil {
			t.Fatal(err)
		}
		noErrors(t, "ScheduleReconcileJobs", race(stores, 2, func(_ int, s *Store) error { return s.ScheduleReconcileJobs(now) }))
		for i := range 5 {
			if n := count(t, s, `SELECT COUNT(*) FROM sync_reconcile_jobs WHERE system_id=?`, fmt.Sprintf("scheduled-%d", i)); n != 1 {
				t.Fatalf("scheduled-%d has %d jobs, want 1", i, n)
			}
		}
	})
}
