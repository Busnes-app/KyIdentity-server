package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestKeyringNoticesFollowTheWrapper(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	o, p := s.DefaultOrg(), keyringTestSession(t, s, u.ID)
	grant := func() KeyringGrant { return keyringTestGrant(t, s, p, "op") }
	want := func(step string, n int) {
		t.Helper()
		if got := countRows(t, s, `SELECT count(*) FROM keyring_notices`); got != n {
			t.Fatalf("%s: %d notices, want %d", step, got, n)
		}
	}
	mustExec(t, s, noticeContact, DefaultOrgID, u.ID)
	version, recovery := uuid.NewString(), keyringTestWrapper("recovery")
	if err := o.InitializeKeyring(p, version, keyringTestWrapper("device"), recovery, grant(), nil); err != nil {
		t.Fatal(err)
	}
	want("first set-up", 0)
	if err := o.RotateKeyringRecovery(p, version, recovery.ID, keyringTestWrapper("recovery"), grant(), nil); err != nil {
		t.Fatal(err)
	}
	want("new kit", 0)

	device, passkey := keyringTestWrapper("device"), keyringTestWrapper("prf")
	passkey.CredentialID = "credential"
	if err := o.AddKeyringWrapper(p, version, device, grant(), poisonedAudit(t, s, "keyring.wrapper_added", u.ID)); err == nil {
		t.Fatal("wrapper added without its audit row")
	}
	want("rolled back", 0)
	if err := o.AddKeyringWrapper(p, version, device, KeyringGrant{}, nil); !errors.Is(err, ErrKeyringStepUp) {
		t.Fatal(err)
	}
	want("refused", 0)
	if err := o.AddKeyringWrapper(p, version, device, grant(), nil); err != nil {
		t.Fatal(err)
	}
	want("browser", 2)
	if err := o.AddKeyringWrapper(p, version, device, grant(), nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatal(err)
	}
	want("same browser again", 2)
	if err := o.AddKeyringWrapper(p, version, passkey, grant(), nil); err != nil {
		t.Fatal(err)
	}
	want("passkey", 4)
	for _, w := range []KeyringWrapper{device, passkey} {
		if n := countRows(t, s, `SELECT count(DISTINCT to_recovery) FROM keyring_notices WHERE kind='`+w.Kind+`' AND wrapper='`+w.ID[:8]+`'`); n != 2 {
			t.Fatalf("%s: %d addresses, want 2", w.Kind, n)
		}
	}

	// An ID that starts like another entry's would make the mail name both.
	for _, w := range []KeyringWrapper{device, passkey} {
		for _, kind := range []string{"device", "prf"} {
			alike := keyringTestWrapper(kind)
			alike.ID = w.ID[:KeyringNoticeIDLength] + alike.ID[KeyringNoticeIDLength:]
			if err := o.AddKeyringWrapper(p, version, alike, grant(), nil); !errors.Is(err, ErrKeyringConflict) {
				t.Fatalf("%s that looks like a %s: %v", kind, w.Kind, err)
			}
		}
	}
	want("lookalikes", 4)

	// The wrapper can't be there without its notice.
	mustExec(t, s, `DROP TABLE keyring_notices`)
	if err := o.AddKeyringWrapper(p, version, keyringTestWrapper("device"), grant(), nil); err == nil {
		t.Fatal("wrapper added without its notice")
	}
	if n := countRows(t, s, `SELECT count(*) FROM keyring_wrappers WHERE kind='device'`); n != 2 {
		t.Fatalf("%d browsers, want 2", n)
	}
}

func TestKeyringNoticeAddresses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		email     string
		contact   bool
		unsettled bool
		want      []string
		left      int
	}{
		"outside address":                {"ada@example.test", false, false, []string{"ada@example.test"}, 0},
		"outside address, recovery":      {"ada@example.test", true, false, []string{"ada@example.test"}, 0},
		"mailbox here":                   {"ada@krotri.app", false, false, []string{"ada@krotri.app"}, 0},
		"mailbox here, recovery":         {"ada@krotri.app", true, false, []string{"ada@krotri.app", "sealed"}, 0},
		"unsettled mailbox, recovery":    {"ada@krotri.app", true, true, []string{"sealed"}, 1},
		"unsettled outside, no recovery": {"ada@example.test", false, true, nil, 1},
		"unsettled outside, recovery":    {"ada@example.test", true, true, []string{"sealed"}, 1},
		"no sign-in email, recovery":     {"", true, false, []string{"sealed"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, u := newStoreWithUser(t, "user")
			mustExec(t, s, `UPDATE users SET email=?, email_unsettled=? WHERE id=?`, tc.email, tc.unsettled, u.ID)
			if tc.contact {
				mustExec(t, s, noticeContact, DefaultOrgID, u.ID)
			}
			now := queueKeyringNotice(t, s, u.ID)
			var got []string
			if err := s.DeliverKeyringNotices(t.Context(), now, func(n KeyringNotice) error {
				if n.Kind != "device" || n.WrapperStart != "1a2b3c4d" || !n.AddedAt.Equal(now.Truncate(time.Second)) || (n.Email == "") == (n.RecoveryID == "") {
					t.Errorf("%+v", n)
				}
				got = append(got, n.Email+n.RecoverySealed)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("sent to %q, want %q", got, tc.want)
			}
			if n := countRows(t, s, `SELECT count(*) FROM keyring_notices`); n != tc.left {
				t.Errorf("%d left, want %d", n, tc.left)
			}
		})
	}
}

// Each address is tried on its own, less and less often, until the notice is too old.
func TestKeyringNoticeRetries(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	mustExec(t, s, `UPDATE users SET email='ada@krotri.app'`)
	mustExec(t, s, noticeContact, DefaultOrgID, u.ID)
	start := queueKeyringNotice(t, s, u.ID)
	pass := func(at time.Time) (sent []string) {
		t.Helper()
		if err := s.DeliverKeyringNotices(t.Context(), at, func(n KeyringNotice) error {
			sent = append(sent, n.Email+n.RecoverySealed)
			if n.RecoveryID != "" {
				return errors.New("refused")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(sent)
		return sent
	}
	if got := pass(start); !slices.Equal(got, []string{"ada@krotri.app", "sealed"}) {
		t.Fatalf("first pass: %q", got)
	}
	at, tries, longest := start, 1, time.Duration(0)
	for next := at.Add(time.Minute); next.Before(start.Add(KeyringNoticeLife)); tries++ {
		if got := pass(next.Add(-time.Second)); len(got) != 0 {
			t.Fatalf("try %d came early: %q", tries, got)
		}
		if got := pass(next); !slices.Equal(got, []string{"sealed"}) {
			t.Fatalf("try %d: %q", tries, got)
		}
		longest = max(longest, next.Sub(at))
		at = next
		var due int64
		if err := s.db.QueryRow(`SELECT next_attempt_at FROM keyring_notices`).Scan(&due); err != nil {
			t.Fatal(err)
		}
		next = time.Unix(due, 0).UTC()
	}
	if tries < 20 || tries > 60 || longest != keyringNoticeRetryMax {
		t.Fatalf("%d tries, longest wait %v", tries, longest)
	}
	if got := pass(start.Add(KeyringNoticeLife)); len(got) != 0 {
		t.Fatalf("sent after its life: %q", got)
	}
	if err := s.DeleteKeyringNoticesOlderThan(start.Add(-time.Second)); err != nil || countRows(t, s, `SELECT count(*) FROM keyring_notices`) != 1 {
		t.Fatalf("dropped early: %v", err)
	}
	if err := s.DeleteKeyringNoticesOlderThan(start); err != nil || countRows(t, s, `SELECT count(*) FROM keyring_notices`) != 0 {
		t.Fatalf("kept after its life: %v", err)
	}
}

func TestKeyringNoticeClaimedOnceAndGoneWithTheAccount(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	mustExec(t, s, `UPDATE users SET email='ada@example.test'`)
	now := queueKeyringNotice(t, s, u.ID)
	sent := 0
	if err := s.DeliverKeyringNotices(t.Context(), now, func(KeyringNotice) error {
		sent++
		// Another replica's pass while this mail is on its way.
		return s.DeliverKeyringNotices(t.Context(), now, func(KeyringNotice) error { sent++; return nil })
	}); err != nil || sent != 1 {
		t.Fatalf("sent %d times: %v", sent, err)
	}
	now = queueKeyringNotice(t, s, u.ID)
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if err := s.DeliverKeyringNotices(stopped, now, func(KeyringNotice) error { t.Error("sent after the stop"); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM keyring_notices`); n != 0 {
		t.Fatalf("%d notices outlived the account", n)
	}
}

const noticeContact = `INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) VALUES(?,?,'email','contact','sealed','d',1)`

// queueKeyringNotice adds a browser to a keyring the way a server without the notices does, and
// answers a time right after it.
func queueKeyringNotice(t *testing.T, s *Store, user string) time.Time {
	t.Helper()
	const wrapper = `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,?,?,?,?,'')`
	mustExec(t, s, `INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'v') ON CONFLICT DO NOTHING`, DefaultOrgID, user)
	mustExec(t, s, wrapper+` ON CONFLICT DO NOTHING`, DefaultOrgID, user, "kit", "recovery", strings.Repeat("X", 80), "")
	mustExec(t, s, wrapper, DefaultOrgID, user, "1a2b3c4d-"+uuid.NewString(), "device", strings.Repeat("X", 80), strings.Repeat("a", 64))
	var at int64
	if err := s.db.QueryRow(`SELECT MAX(added_at) FROM keyring_notices WHERE user_id=?`, user).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if age := time.Since(time.Unix(at, 0)); age < -time.Minute || age > time.Minute {
		t.Fatalf("queued %v ago", age)
	}
	return time.Unix(at, 0).UTC()
}

// What the account's owner or somebody else changes after the adding doesn't move the mails.
func TestKeyringNoticeKeepsItsAddresses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		email   string
		changes []string
		want    []string
	}{
		"mailbox to outside": {"ada@krotri.app", []string{`UPDATE users SET email='eve@example.test'`}, []string{"ada@krotri.app", "sealed"}},
		"outside to mailbox": {"ada@example.test", []string{`UPDATE users SET email='eve@krotri.app'`}, []string{"ada@example.test"}},
		"now unsettled":      {"ada@krotri.app", []string{`UPDATE users SET email_unsettled=TRUE`}, []string{"ada@krotri.app", "sealed"}},
		"recovery email replaced": {"ada@krotri.app", []string{`DELETE FROM recovery_contacts`,
			`INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) SELECT org_id,id,'email','other','other','e',2 FROM users`}, []string{"ada@krotri.app", "sealed"}},
		"recovery email removed": {"ada@krotri.app", []string{`DELETE FROM recovery_contacts`}, []string{"ada@krotri.app", "sealed"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, u := newStoreWithUser(t, "user")
			mustExec(t, s, `UPDATE users SET email=? WHERE id=?`, tc.email, u.ID)
			mustExec(t, s, noticeContact, DefaultOrgID, u.ID)
			now := queueKeyringNotice(t, s, u.ID)
			for _, q := range tc.changes {
				mustExec(t, s, q)
			}
			var got []string
			if err := s.DeliverKeyringNotices(t.Context(), now, func(n KeyringNotice) error {
				got = append(got, n.Email+n.RecoverySealed)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("sent to %q, want %q", got, tc.want)
			}
		})
	}
}

// An account with an unsettled email waits for the settled one.
func TestKeyringNoticeWaitsForASettledEmail(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	mustExec(t, s, `UPDATE users SET email='old@example.test', email_unsettled=TRUE`)
	now := queueKeyringNotice(t, s, u.ID)
	for _, want := range []string{"", "new@example.test"} {
		got := ""
		if err := s.DeliverKeyringNotices(t.Context(), now, func(n KeyringNotice) error { got += n.Email; return nil }); err != nil || got != want {
			t.Fatalf("sent to %q, want %q: %v", got, want, err)
		}
		mustExec(t, s, `UPDATE users SET email='new@example.test', email_unsettled=FALSE`)
	}
}

// One account's long queue and a mail server that takes a whole pass for each mail: everybody else
// still gets theirs soon, and the long queue is sent in full, oldest first.
func TestKeyringNoticesTakeTurns(t *testing.T) {
	t.Parallel()
	s, busy := newStoreWithUser(t, "user")
	mustExec(t, s, `UPDATE users SET email='busy@example.test' WHERE id=?`, busy.ID)
	const churn = 20
	for range churn {
		queueKeyringNotice(t, s, busy.ID)
		mustExec(t, s, `DELETE FROM keyring_wrappers WHERE user_id=? AND kind='device'`, busy.ID)
	}
	want := map[string]int{"busy@example.test": churn}
	var now time.Time
	for i := range 3 {
		u, email := createTestUserNamed(t, s, fmt.Sprintf("person%d", i)), fmt.Sprintf("p%d@example.test", i)
		mustExec(t, s, `UPDATE users SET email=? WHERE id=?`, email, u.ID)
		now = queueKeyringNotice(t, s, u.ID)
		want[email] = 1
	}
	// Their times differ, so that the order shows.
	mustExec(t, s, `UPDATE keyring_notices SET added_at=?, next_attempt_at=? WHERE user_id<>?`, now.Unix(), now.Unix(), busy.ID)
	mustExec(t, s, `UPDATE keyring_notices SET added_at=?-(SELECT count(*) FROM keyring_notices o WHERE o.user_id=keyring_notices.user_id AND o.id<=keyring_notices.id) WHERE user_id=?`, now.Unix(), busy.ID)
	mustExec(t, s, `UPDATE keyring_notices SET next_attempt_at=added_at WHERE user_id=?`, busy.ID)

	got, last := map[string]int{}, time.Time{}
	pass := func(n int, slow bool) {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		inPass := map[string]int{}
		if err := s.DeliverKeyringNotices(ctx, now.Add(time.Duration(n)*time.Minute), func(k KeyringNotice) error {
			got[k.Email]++
			if inPass[k.Email]++; inPass[k.Email] > 1 {
				t.Errorf("pass %d: %s was mailed again", n, k.Email)
			}
			if k.Email == "busy@example.test" {
				if !k.AddedAt.After(last) {
					t.Errorf("pass %d: %v after %v", n, k.AddedAt, last)
				}
				last = k.AddedAt
			}
			if slow {
				stop()
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for n := range 4 {
		pass(n, true)
	}
	if len(got) != 4 {
		t.Fatalf("after 4 slow passes: %v", got)
	}
	for n := 4; n < 4+churn; n++ {
		pass(n, false)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}

func TestKeyringNoticeKnowsAPassword(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change string
		want   bool
	}{
		"older hash": {`UPDATE users SET password_hash='x'`, true},
		"record":     {`INSERT INTO opaque_records(org_id,user_id,version,credential_version,record,created_at) SELECT org_id,id,1,1,'r',1 FROM users`, true},
		"none":       {`UPDATE users SET password_hash=''`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, u := newStoreWithUser(t, "user")
			mustExec(t, s, `UPDATE users SET email='ada@example.test', password_hash=''`)
			mustExec(t, s, tc.change)
			sent := 0
			if err := s.DeliverKeyringNotices(t.Context(), queueKeyringNotice(t, s, u.ID), func(n KeyringNotice) error {
				if sent++; n.HasPassword != tc.want {
					t.Errorf("password: %v, want %v", n.HasPassword, tc.want)
				}
				return nil
			}); err != nil || sent != 1 {
				t.Fatalf("%d sent: %v", sent, err)
			}
		})
	}
}

func TestKeyringNoticesAreClaimedOnce(t *testing.T) {
	stores := replicas(t, 4)
	keyringNoticesClaimedOnce(t, stores)
}

func TestKeyringNoticesAreClaimedOncePostgres(t *testing.T) {
	t.Parallel()
	_, create := carryDatabases(t)
	_, dbURL := create("template0")
	stores := make([]*Store, 4)
	for i := range stores {
		s, err := NewPostgres(dbURL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		stores[i] = s
	}
	keyringNoticesClaimedOnce(t, stores)
}

func keyringNoticesClaimedOnce(t *testing.T, stores []*Store) {
	t.Helper()
	var now time.Time
	const people = 12
	for i := range people {
		u := createTestUserNamed(t, stores[0], fmt.Sprintf("person%d", i))
		mustExec(t, stores[0], `UPDATE users SET email=? WHERE id=?`, fmt.Sprintf("p%d@example.test", i), u.ID)
		now = queueKeyringNotice(t, stores[0], u.ID)
	}
	var mu sync.Mutex
	sent := map[string]int{}
	for range 3 {
		together(t, stores, func(_ int, s *Store) error {
			return s.DeliverKeyringNotices(t.Context(), now, func(n KeyringNotice) error {
				mu.Lock()
				sent[n.Email]++
				mu.Unlock()
				time.Sleep(5 * time.Millisecond) // long enough for every replica to be mid-pass
				return nil
			})
		})
	}
	if len(sent) != people {
		t.Fatalf("%d people mailed, want %d", len(sent), people)
	}
	for to, n := range sent {
		if n != 1 {
			t.Fatalf("%s was mailed %d times", to, n)
		}
	}
}
