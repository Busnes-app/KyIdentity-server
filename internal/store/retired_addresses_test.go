package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// retiredFixture: a customer org "home" with a holder and an active and a pending member,
// each with a mailbox address, and another org "away" whose member asks for them.
func retiredFixture(t *testing.T) *Store {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	if _, _, err := s.SetSuiteEmailDomains([]string{"example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	erasureOrg(t, s, "home", map[string]string{"kid": "active", "new": "pending"})
	erasureOrg(t, s, "away", map[string]string{"kid": "active"})
	for _, id := range []string{"holder", "kid", "new"} {
		setMailbox(t, s, "home", "home-"+id, id+"@example.com")
	}
	return s
}

func setMailbox(t *testing.T, s *Store, org, user, address string) {
	t.Helper()
	if _, _, err := s.Org(OrgID{org}).SetMailboxAddress(user, address, true, nil); err != nil {
		t.Fatalf("%s: %v", address, err)
	}
}

// wantAddress checks every place a new customer or member could ask for address.
func wantAddress(t *testing.T, s *Store, address string, free bool) {
	t.Helper()
	for _, a := range []string{address, " " + strings.ToUpper(address), strings.Replace(address, "@", "+tag@", 1)} {
		if got, err := s.Platform().EmailAvailable(a); err != nil || got != free {
			t.Errorf("%q available = %v (%v), want %v", a, got, err, free)
		}
	}
	undo := errors.New("undo")
	try := func(name string, want error, fn func(tx *sql.Tx) error) {
		t.Helper()
		err := s.inTx(func(tx *sql.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			return undo
		})
		if free {
			want = undo
		}
		if !errors.Is(err, want) {
			t.Errorf("%s of %s: %v, want %v", name, address, err, want)
		}
	}
	now := time.Now().UTC()
	try("mailbox change", ErrMailboxAddressTaken, func(tx *sql.Tx) error {
		_, _, err := s.setMailboxAddressTx(tx, "away", "away-kid", address, true, nil, nameAdmission{target: "away-kid"})
		return err
	})
	try("member with this mailbox", ErrEmailInUse, func(tx *sql.Tx) error {
		_, err := s.addPendingMemberTx(tx, "away", "someone@test.invalid", "S", address, now)
		return err
	})
	try("member signing in with it", ErrEmailInUse, func(tx *sql.Tx) error {
		_, err := s.addPendingMemberTx(tx, "away", address, "S", "", now)
		return err
	})
	try("sign-in email change", ErrEmailInUse, func(tx *sql.Tx) error {
		_, err := s.updateUserTx(tx, "away", "away-kid", nil, func(_ *sql.Tx, u *User) (bool, error) { u.Email = address; return false, nil })
		return err
	})
}

// Every way an account leaves a mailbox address keeps it unavailable, and the database
// holds no trace of the address or its owner.
func TestLeftMailboxAddressStaysUnavailable(t *testing.T) {
	t.Parallel()
	inTx := func(fn func(s *Store, tx *sql.Tx) error) func(*testing.T, *Store) {
		return func(t *testing.T, s *Store) {
			t.Helper()
			if err := s.inTx(func(tx *sql.Tx) error { return fn(s, tx) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		leave func(*testing.T, *Store)
		left  []string // of holder, kid, new
	}{
		"administrator deletes": {func(t *testing.T, s *Store) {
			if err := s.Org(OrgID{"home"}).DeleteUserAtOnceForTest("home-kid", nil); err != nil {
				t.Fatal(err)
			}
		}, []string{"kid"}},
		"billing removes, and the wait ends": {func(t *testing.T, s *Store) {
			inTx(func(s *Store, tx *sql.Tx) error {
				_, _, err := s.Platform().RemoveMember(tx, rowTime(), testCaller, "home", "home-kid")
				return err
			})(t, s)
			wantAddress(t, s, "kid@example.com", false) // taken while the account can come back
			endErasureWait(t, s)
		}, []string{"kid"}},
		"member erases": {func(t *testing.T, s *Store) {
			if out, err := erase(t, s, "home", "home-kid", "totp"); err != nil || !out.Deleted {
				t.Fatalf("%+v %v", out, err)
			}
		}, []string{"kid"}},
		"holder alone erases": {func(t *testing.T, s *Store) {
			tenancyExec(t, s, `DELETE FROM users WHERE id IN ('home-kid','home-new')`)
			if out, err := erase(t, s, "home", "home-holder", "totp"); err != nil || !out.Deleted {
				t.Fatalf("%+v %v", out, err)
			}
		}, []string{"holder"}},
		"billing deletes the organisation": {func(t *testing.T, s *Store) {
			tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled',delete_after=1 WHERE id='home'`)
			inTx(func(s *Store, tx *sql.Tx) error {
				_, err := s.Platform().DeleteOrg(tx, rowTime(), testCaller, "home")
				return err
			})(t, s)
		}, []string{"holder", "kid"}},
		"holder terminates": {func(t *testing.T, s *Store) {
			tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='home'`)
			grant := requestTestTerminationGrant(t, s, "home-holder@test.invalid")
			inTx(func(s *Store, tx *sql.Tx) error {
				_, err := s.Platform().TerminateOrg(tx, rowTime(), PlatformCaller{}, "home", grant.Raw, nil)
				return err
			})(t, s)
		}, []string{"holder", "kid"}},
		"never activated": {func(t *testing.T, s *Store) {
			if err := s.Org(OrgID{"home"}).DeleteUserAtOnceForTest("home-new", nil); err != nil {
				t.Fatal(err)
			}
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := retiredFixture(t)
			c.leave(t, s)
			for _, who := range []string{"holder", "kid", "new"} {
				if rowCount(t, s, `SELECT COUNT(*) FROM users WHERE id=?`, "home-"+who) == 0 {
					wantAddress(t, s, who+"@example.com", !slices.Contains(c.left, who))
				}
			}
			if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != len(c.left) {
				t.Errorf("%d entries, want %d", n, len(c.left))
			}
			if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses WHERE user_id IS NOT NULL OR length(hash)<>64 OR retired_at<=0`); n != 0 {
				t.Errorf("%d entries name an account or are malformed", n)
			}
			wantAddress(t, s, "never-used@example.com", true)
		})
	}
}

// The holder's request with members left, carried out by the sweep once it falls due.
// Not parallel: erasureGrace is the package's.
func TestDueErasureKeepsAddressesUnavailable(t *testing.T) {
	erasureGrace = -time.Minute
	defer func() { erasureGrace = 7 * 24 * time.Hour }()
	s := retiredFixture(t)
	if out, err := erase(t, s, "home", "home-holder", "totp"); err != nil || out.Deleted {
		t.Fatalf("%+v %v", out, err)
	}
	if n, err := s.Platform().FinishDueErasures(); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	wantAddress(t, s, "holder@example.com", false)
	wantAddress(t, s, "kid@example.com", false)
	wantAddress(t, s, "new@example.com", true)
}

// Only the account that left an address may take it back, and only while it exists.
func TestChangedMailboxAddressIsKeptForItsAccount(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	setMailbox(t, s, "home", "home-kid", "second@example.com")
	wantAddress(t, s, "kid@example.com", false)
	setMailbox(t, s, "home", "home-kid", "kid@example.com")
	wantAddress(t, s, "second@example.com", false)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != 1 {
		t.Fatalf("%d entries after taking the address back, want the other one", n)
	}
	// An account that was never activated leaves nothing behind.
	setMailbox(t, s, "home", "home-new", "other@example.com")
	wantAddress(t, s, "new@example.com", true)
	if _, err := erase(t, s, "home", "home-kid", "totp"); err != nil {
		t.Fatal(err)
	}
	wantAddress(t, s, "kid@example.com", false)
	wantAddress(t, s, "second@example.com", false)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses WHERE user_id IS NOT NULL`); n != 0 {
		t.Errorf("%d entries still name the erased account", n)
	}
}

// Without the key the entries were recorded under, nothing is freed and nothing is given out.
func TestRetiredAddressesNeedTheirKey(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	key := s.sealKey
	home := s.Org(OrgID{"home"})
	s.sealKey = nil
	if err := home.DeleteUserAtOnceForTest("home-kid", nil); !errors.Is(err, errRetiredAddressKey) {
		t.Fatalf("deletion without a key: %v", err)
	}
	s.sealKey = key
	if err := home.DeleteUserAtOnceForTest("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string][]byte{"no key": nil, "another key": bytes.Repeat([]byte{8}, 32)} {
		s.sealKey = other
		if ok, err := s.Platform().EmailAvailable("kid@example.com"); ok || !errors.Is(err, errRetiredAddressKey) {
			t.Errorf("%s: available %v %v", name, ok, err)
		}
		if _, _, err := s.Org(OrgID{"away"}).SetMailboxAddress("away-kid", "kid@example.com", true, nil); !errors.Is(err, errRetiredAddressKey) {
			t.Errorf("%s: claim: %v", name, err)
		}
		if err := home.DeleteUserAtOnceForTest("home-holder", nil); err == nil {
			t.Errorf("%s: deleted an account without recording its address", name)
		}
	}
	// Entries whose proof is lost are refused as well, never read under a guess.
	s.sealKey = key
	tenancyExec(t, s, `DELETE FROM system_settings WHERE key='`+retiredAddressKeySetting+`'`)
	if ok, err := s.Platform().EmailAvailable("kid@example.com"); ok || !errors.Is(err, errRetiredAddressKey) {
		t.Errorf("without the proof: available %v %v", ok, err)
	}
}

// Two servers with different keys both record their first address: the first one's key
// stands, and the other records nothing.
func TestFirstRetirementsUnderTwoKeys(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	setMailbox(t, s, "away", "away-kid", "away@example.com")
	other := replicasOf(t, s, 2)[1]
	other.sealKey = bytes.Repeat([]byte{8}, 32)
	tx, err := s.Org(OrgID{"home"}).beginCustomerWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := s.retireAddressTx(tx, "kid@example.com", "", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	second := make(chan error, 1)
	go func() { second <- other.Org(OrgID{"away"}).DeleteUserAtOnceForTest("away-kid", nil) }()
	select {
	case err := <-second:
		t.Fatalf("the second did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, errRetiredAddressKey) {
		t.Fatalf("under another key: %v", err)
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != 1 {
		t.Errorf("%d entries, want the first one's", n)
	}
	if ok, err := s.Platform().EmailAvailable("kid@example.com"); ok || err != nil {
		t.Errorf("the first one's address: available %v %v", ok, err)
	}
}

// An address whose mail reaches somebody's mailbox is in use, tag or not. Its own account
// may use it, and outside the suite domains every address stands for itself.
func TestTaggedAddressIsInUseWithItsMailbox(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	signIn := func(id, email string) error {
		org, _, _ := strings.Cut(id, "-")
		return s.inTx(func(tx *sql.Tx) error {
			_, err := s.updateUserTx(tx, org, id, nil, func(_ *sql.Tx, u *User) (bool, error) { u.Email = email; return false, nil })
			return err
		})
	}
	wantAddress(t, s, "kid@example.com", false) // an activated account's mailbox
	wantAddress(t, s, "new@example.com", false) // a pending one's
	wantAddress(t, s, "kidd@example.com", true)
	if err := signIn("home-kid", "kid+me@example.com"); err != nil {
		t.Errorf("the mailbox's own account: %v", err)
	}
	// The other way round: a tagged sign-in email holds the mailbox it is delivered to.
	if err := signIn("away-kid", "solo_x+tag@example.com"); err != nil {
		t.Fatal(err)
	}
	for address, free := range map[string]bool{"solo_x@example.com": false, "solo_x+other@example.com": false, "solo-x@example.com": true} {
		if got, err := s.Platform().EmailAvailable(address); err != nil || got != free {
			t.Errorf("%s available = %v (%v), want %v", address, got, err, free)
		}
	}
	if _, _, err := s.Org(OrgID{"home"}).SetMailboxAddress("home-new", "solo_x@example.com", true, nil); !errors.Is(err, ErrMailboxAddressTaken) {
		t.Errorf("mailbox under another account's sign-in email: %v", err)
	}
	setMailbox(t, s, "away", "away-kid", "solo_x@example.com")
	// Outside, name@ and name+tag@ are two people's.
	if err := signIn("away-kid", "name@gmail.com"); err != nil {
		t.Fatal(err)
	}
	if err := signIn("home-holder", "a-b@example.com"); err != nil {
		t.Fatal(err)
	}
	// Nor does another domain or a similar name count.
	for _, address := range []string{"name+tag@gmail.com", "name@example.com", "a_b@example.com"} {
		if ok, err := s.Platform().EmailAvailable(address); !ok || err != nil {
			t.Errorf("%s: available %v %v", address, ok, err)
		}
	}
	if err := s.inTx(func(tx *sql.Tx) error {
		_, err := s.addPendingMemberTx(tx, "home", "name+tag@gmail.com", "N", "", time.Now().UTC())
		if err != nil {
			return err
		}
		_, err = s.addPendingMemberTx(tx, "home", "own+tag@example.com", "O", "own@example.com", time.Now().UTC())
		return err
	}); err != nil {
		t.Errorf("new members: %v", err)
	}
}

// Every claim asks this under a lock, so it must read a few index entries, not the table.
func TestMailboxInUseReadsItsIndexes(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	if _, _, err := s.SetSuiteEmailDomains([]string{"example.com", "bücher.example", "übung.example"}, nil); err != nil {
		t.Fatal(err)
	}
	people := 2_000   // SQLite picks its indexes whatever the size; PostgreSQL weighs the cost
	if s.Postgres() { // the seat limit counts the org's accounts again for every row
		people = 100_000
		tenancyExec(t, s, `ALTER TABLE users DISABLE TRIGGER USER`)
	}
	if _, err := s.db.Exec(`INSERT INTO users(id,username,display_name,email,password_hash,role,status,org_id)
 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<` + fmt.Sprint(people) + `)
 SELECT 'many-'||i,'many'||i||'@example.com','Many','many'||i||'@example.com','','user','active','` + DefaultOrgID + `' FROM n`); err != nil {
		t.Fatal(err)
	}
	for id, email := range map[string]string{"many-70": "Some.One+Tag@EXAMPLE.com", "many-71": "post@BÜCHER.example", "many-72": "info@übung.example"} {
		tenancyExec(t, s, `UPDATE users SET username='`+id+`',email='`+email+`' WHERE id='`+id+`'`)
	}
	if s.Postgres() {
		tenancyExec(t, s, `ALTER TABLE users ENABLE TRIGGER USER`)
	}
	tenancyExec(t, s, `ANALYZE users`)
	inUse := func(address, userID string) (used bool) {
		t.Helper()
		if err := s.inTx(func(tx *sql.Tx) (err error) { used, err = mailboxInUseTx(tx, address, userID); return err }); err != nil {
			t.Fatal(err)
		}
		return used
	}
	for address, want := range map[string]bool{
		"some.one@example.com": true, "SOME.ONE+x@example.com": true, "post@xn--bcher-kva.example": true, "info@xn--bung-zra.example": true, "many1999+a@example.com": true,
		"some.on@example.com": false, "some.one1@example.com": false, "post@example.com": false, "many@example.com": false,
	} {
		if got := inUse(address, ""); got != want {
			t.Errorf("%s in use = %v, want %v", address, got, want)
		}
	}
	if inUse("many5@example.com", "many-5") {
		t.Error("an account's own address is in use by another")
	}
	args := []any{"many5@example.com", ""}
	for range 2 {
		args = append(args, "many5@", "many5@"+maxRune, "many5+", "many5+"+maxRune, "")
	}
	noScan := func(plan, scan string) {
		t.Helper()
		t.Log(plan)
		if plan == "" || strings.Contains(plan, scan) {
			t.Errorf("reads the whole table:\n%s", plan)
		}
	}
	if err := s.inTx(func(tx *sql.Tx) error {
		if !s.Postgres() {
			noScan(planOf(t, tx, `EXPLAIN QUERY PLAN `+mailboxUsersSQL, args...), "SCAN users")
			return nil
		}
		noScan(planOf(t, tx, `EXPLAIN (ANALYZE, BUFFERS) `+mailboxUsersSQL, args...), "Seq Scan")
		// The plan a prepared statement gets once PostgreSQL stops looking at the values.
		for _, q := range []string{`SET LOCAL plan_cache_mode=force_generic_plan`, `PREPARE mailbox_users AS ` + mailboxUsersSQL} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		noScan(planOf(t, tx, `EXPLAIN EXECUTE mailbox_users('`+strings.Trim(strings.Repeat("x','", len(args)), ",'")+`')`), "Seq Scan")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// planOf returns the last column of every row of an EXPLAIN.
func planOf(t *testing.T, tx *sql.Tx, query string, args ...any) string {
	t.Helper()
	rows, err := tx.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		var line string
		row := make([]any, len(columns))
		for i := range row {
			row[i] = new(any)
		}
		row[len(row)-1] = &line
		if err := rows.Scan(row...); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// A tagged sign-in email waits for an uncommitted claim of its mailbox and is refused.
func TestTaggedClaimWaitsForItsMailbox(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	tx, err := s.Org(OrgID{"away"}).beginCustomerWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, _, err := s.setMailboxAddressTx(tx, "away", "away-kid", "both@example.com", true, nil, nameAdmission{target: "away-kid"}); err != nil {
		t.Fatal(err)
	}
	claimed := make(chan error, 1)
	go func() {
		claimed <- s.Org(OrgID{"home"}).CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: "claimer", DisplayName: "C", Email: "both+t@example.com", Role: "user", Status: "active"}, nil)
	}()
	select {
	case err := <-claimed:
		t.Fatalf("the claim did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-claimed; !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("claim after the mailbox was given out: %v", err)
	}
}

// A self-hosted install assigns no mailbox addresses, so nothing changes there, key or not.
func TestSelfHostedInstallRetiresNoAddress(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	s.sealKey = nil
	o := s.DefaultOrg()
	for range 2 {
		u := &User{ID: uuid.NewString(), Username: "ann", DisplayName: "Ann", Email: "ann@example.com", Role: "user", Status: "active"}
		if err := o.CreateUserWithSyncEvents(u, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.DeleteUserAtOnceForTest(u.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := rowCount(t, s, `SELECT COUNT(*) FROM retired_mailbox_addresses`); n != 0 {
		t.Errorf("%d entries", n)
	}
}

// A claim that meets an uncommitted deletion waits for it and is refused. The two orgs'
// writers run side by side on Postgres.
func TestClaimWaitsForALeavingAddress(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	tx, err := s.Org(OrgID{"home"}).beginCustomerWrite()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	u, err := scanUser(tx.QueryRow(`SELECT ` + userColumns + ` FROM users WHERE id='home-kid'`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.deleteUserAtOnceTx(tx, "home", u, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	claimed := make(chan error, 1)
	go func() {
		claimed <- s.Org(OrgID{"away"}).CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: "claimer", DisplayName: "C", Email: "kid@example.com", Role: "user", Status: "active"}, nil)
	}()
	select {
	case err := <-claimed:
		t.Fatalf("the claim did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-claimed; !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("claim after the deletion: %v", err)
	}
}

// Whichever comes first, a deletion and claims of its address never leave it with a new account.
func TestLeavingAndClaimingRace(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	const rounds = 12
	for i := range rounds {
		id, address := fmt.Sprintf("home-r%d", i), fmt.Sprintf("race%d@example.com", i)
		newOrgUser(t, s, id, "home", "active", false)
		setMailbox(t, s, "home", id, address)
		var wg sync.WaitGroup
		var gone, mail, login error
		wg.Go(func() { gone = s.Org(OrgID{"home"}).DeleteUserAtOnceForTest(id, nil) })
		wg.Go(func() { _, _, mail = s.Org(OrgID{"away"}).SetMailboxAddress("away-kid", address, true, nil) })
		wg.Go(func() {
			login = s.Org(OrgID{"away"}).CreateUserWithSyncEvents(&User{ID: uuid.NewString(), Username: fmt.Sprint("racer", i), DisplayName: "R", Email: address, Role: "user", Status: "active"}, nil)
		})
		wg.Wait()
		if gone != nil || !errors.Is(mail, ErrMailboxAddressTaken) || !(errors.Is(login, ErrEmailInUse) || errors.Is(login, ErrUserConflict)) {
			t.Fatalf("round %d: delete %v, mailbox claim %v, sign-in claim %v", i, gone, mail, login)
		}
	}
}

// No app hears of a mailbox address before its account is activated, so leaving such an
// address out is safe.
func TestPendingAccountsMailboxAddressReachesNoApp(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	if err := s.CreatePairedSystem(&PairedSystem{ID: "post", Name: "Post", SystemType: "kypost", CallbackURL: "https://post.example/api/sync/events", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE system_id='post'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	if err := EnableOrgAppForTest(s, OrgID{"home"}, app, "{}"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"home-kid", "home-new"} {
		if err := s.Org(OrgID{"home"}).SetAppAssignment(app, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	told := func(address string) int {
		return rowCount(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE payload_json LIKE ?`, "%"+address+"%")
	}
	setMailbox(t, s, "home", "home-new", "changed@example.com")
	if err := s.inTx(func(tx *sql.Tx) error {
		_, err := s.addPendingMemberTx(tx, "home", "later@test.invalid", "L", "later@example.com", time.Now().UTC())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.inTx(func(tx *sql.Tx) error { return reconcileProvisioningTx(tx, time.Now().UTC()) }); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"new@example.com", "changed@example.com", "later@example.com"} {
		if n := told(a); n != 0 {
			t.Errorf("%d events carry the pending address %s", n, a)
		}
	}
	// The check sees an activated account's.
	if told("kid@example.com") == 0 {
		t.Error("no event carries an activated account's address")
	}
}

// A restore keeps the entries: they only ever refuse.
func TestRestoreKeepsRetiredAddresses(t *testing.T) {
	t.Parallel()
	s := retiredFixture(t)
	if err := s.Org(OrgID{"home"}).DeleteUserAtOnceForTest("home-kid", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Platform().EmailAvailable("kid@example.com"); ok || err != nil {
		t.Fatalf("available after a restore: %v %v", ok, err)
	}
}

// A migration that merges after a higher number still runs, and an older binary refuses
// the database instead of missing it.
func TestLowerNumberedMigrationRunsLater(t *testing.T) {
	first := nextVersion()
	withTestMigration(t, migration{version: first + 1, name: "test_high", up: func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE test_high (n INTEGER)`)
		return err
	}})
	path := filepath.Join(t.TempDir(), "order.db")
	openAndClose(t, path)
	high := migrations[len(migrations)-1]
	migrations = append(slices.Clone(migrations[:len(migrations)-1]), migration{version: first, name: "test_low", up: func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE test_low (n INTEGER)`)
		return err
	}}, high)
	openAndClose(t, path)
	if got, want := schemaVersions(t, path), v1+fmt.Sprintf(",%d:test_low,%d:test_high", first, first+1); got != want {
		t.Fatalf("schema_migrations = %q, want %q", got, want)
	}
	migrations = migrations[:len(migrations)-1]
	if s, err := New(path); err == nil {
		s.Close()
		t.Fatal("a binary without the higher migration started")
	}
}

// Every statement that deletes accounts or changes a mailbox address is known here, and
// each of them records the address it leaves. A new one fails until it does too.
func TestEveryPathThatLeavesAnAddressIsKnown(t *testing.T) {
	t.Parallel()
	// The call that records the address, or why none is needed.
	known := map[string]string{
		"deleteUserAtOnceTx":  "retireAccountAddressesTx",
		"eraseUsersTx":        "retireAccountAddressesTx",
		"deleteOrgTx":         "retireAccountAddressesTx", // orgRowTables names users
		"setMailboxAddressTx": "moveAddressTx",
		"TerminateOrg":        "deleteOrgTx",
	}
	// Statements that take the table's name from a variable.
	noAccounts := map[string]string{
		"applyRestoredStateTx": "restoredCleared never names users, below",
		"applyAppAssignmentTx": "the app assignment tables",
		"SetAppRoleAssignment": "the role assignment tables",
		"exportToSQLite":       "empties a new file before the copy",
		"importTx":             "empties a new schema before the copy",
		"replace":              "the tables of the seen-heads record",
		"addPerson":            "the account is new, so it leaves no address behind",
	}
	leaves := regexp.MustCompile(`(?is)(DELETE\s+FROM|TRUNCATE(\s+TABLE)?)\s+users\b|\bUPDATE\s+users\s+SET\b.*\bmailbox_address\s*=`)
	dynamic := regexp.MustCompile(`(?i)(DELETE\s+FROM|TRUNCATE)\s+$`)
	found := map[string]bool{}
	files, err := filepath.Glob("../../*/*/*.go")
	if err != nil || len(files) < 100 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			owner := filepath.Base(name) // a package-level statement
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			calls, leaving := map[string]bool{}, false
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
						calls[sel.Sel.Name] = true
					}
				case *ast.BasicLit:
					text := strings.Trim(n.Value, "`\"")
					leaving = leaving || n.Kind == token.STRING && (leaves.MatchString(text) || dynamic.MatchString(text))
				}
				return true
			})
			if !leaving {
				continue
			}
			found[owner] = true
			if noAccounts[owner] == "" && !calls[known[owner]] {
				t.Errorf("%s (%s) deletes accounts or changes a mailbox address without recording the one left behind", owner, name)
			}
		}
	}
	for owner := range maps.Keys(known) {
		if !found[owner] {
			t.Errorf("%s no longer leaves an address: remove it from the list", owner)
		}
	}
	for owner := range noAccounts {
		if !found[owner] {
			t.Errorf("%s no longer deletes by table name: remove it from the list", owner)
		}
	}
	if slices.Contains(restoredCleared, "users") || slices.Contains(restoredCleared, "retired_mailbox_addresses") {
		t.Error("a restore clears accounts or the entries")
	}
}
