package store

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

type seenFixture struct {
	s    *Store
	user *User
	org  *OrgStore
	jti  string
}

// newSeenFixture is an ordinary user with a session and a KyDrive access token that both
// outlive the clock the tests move (200 days).
func newSeenFixture(t *testing.T) seenFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	return seenAccount(t, s)
}

func seenAccount(t *testing.T, s *Store) seenFixture {
	t.Helper()
	u := createTestUser(t, s)
	if c, _ := s.GetOAuthClientByID(seenHeadsClient); c == nil {
		if err := s.CreateOAuthClient(&OAuthClient{ID: seenHeadsClient, ClientName: "KyDrive", ClientType: "public",
			RedirectURIsJSON: `["https://drive.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
		apps, _, err := s.ListAppRecords(seenHeadsClient, 25, 0)
		if err != nil || len(apps) != 1 {
			t.Fatal(err)
		}
		if err := s.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
			t.Fatal(err)
		}
	}
	far := time.Now().UTC().Add(200 * 24 * time.Hour)
	session := uuid.NewString()
	if err := s.CreateSession(&Session{ID: session, UserID: u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: far}); err != nil {
		t.Fatal(err)
	}
	jti := uuid.NewString()
	if err := s.RecordIssuedToken(&IssuedToken{JTI: jti, UserID: u.ID, ClientID: seenHeadsClient, SessionID: session, ExpiresAt: far}); err != nil {
		t.Fatal(err)
	}
	return seenFixture{s: s, user: u, org: s.DefaultOrg(), jti: jti}
}

func (f seenFixture) caller(device string) SeenCaller {
	return SeenCaller{UserID: f.user.ID, Client: seenHeadsClient, JTI: f.jti, Device: device}
}

func noSign(string, SeenLink) ([]byte, error) { return []byte("sig"), nil }

// appendN appends n entries to log, starting a new log when it is past the head's.
func (f seenFixture) appendN(t *testing.T, logIndex int64, n int, now time.Time) {
	t.Helper()
	for range n {
		head, err := f.org.SeenHeadsRead(f.caller("writer"), 0, 0, now)
		ifMatch, link := SeenHeadsZero, SeenLink{Sequence: 1}
		if err == nil || errors.Is(err, ErrSeenHeadsGap) {
			if h := head.Head; h != nil {
				ifMatch = h.Hash
				if h.LogIndex == logIndex {
					link = SeenLink{Sequence: h.Sequence + 1, Previous: h.Hash}
				}
			}
		} else if !errors.Is(err, ErrSeenHeadsNoLog) {
			t.Fatal(err)
		}
		link.Record = digestHex([]byte(uuid.NewString()))
		if _, _, err := f.org.SeenHeadsAppend(f.caller("writer"), ifMatch, logIndex, link, "c2VhbGVk", noSign, now); err != nil {
			t.Fatalf("append to log %d: %v", logIndex, err)
		}
	}
	// The writer only writes in these tests; forget its read position.
	if err := f.org.SeenHeadsUnlink(f.caller("writer"), now); err != nil {
		t.Fatal(err)
	}
}

func (f seenFixture) entries(t *testing.T, logIndex int64) int {
	t.Helper()
	var n int
	if err := f.s.db.QueryRow(`SELECT count(*) FROM seen_head_entries WHERE user_id=? AND log_index=?`, f.user.ID, logIndex).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSeenHeadsCompactionWaitsForPins(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	t0 := time.Now().UTC()
	at := func(h time.Duration) time.Time { return t0.Add(h) }
	read := func(device string, logIndex, after int64, now time.Time) error {
		_, err := f.org.SeenHeadsRead(f.caller(device), logIndex, after, now)
		return err
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f.appendN(t, 0, 3, t0)
	must(read("a", 0, 1, t0)) // A's pin is in log 0
	must(read("b", 0, 3, t0))
	f.appendN(t, 1, 2, t0)
	must(read("b", 1, 0, t0))
	if f.entries(t, 0) != 3 {
		t.Fatal("log 0 compacted while device A's needed position is in it")
	}
	// A pages into log 1 and crashes before saving its pin: log 0 stays for its retry.
	must(read("a", 1, 0, at(time.Hour)))
	must(read("a", 1, 2, at(25*time.Hour)))
	if f.entries(t, 0) != 3 {
		t.Fatal("log 0 compacted within A's previous read window")
	}
	must(read("a", 0, 1, at(26*time.Hour))) // the crashed retry still finds it
	// A has moved on: two windows of reads from log 1 release log 0.
	for _, h := range []time.Duration{50, 75} {
		must(read("a", 1, 2, at(h*time.Hour)))
		must(read("b", 1, 0, at(h*time.Hour)))
	}
	if f.entries(t, 0) != 0 || f.entries(t, 1) != 2 {
		t.Fatalf("log 0 not compacted after every device moved on: %d, %d", f.entries(t, 0), f.entries(t, 1))
	}
	if err := read("a", 0, 1, at(76*time.Hour)); !errors.Is(err, ErrSeenHeadsGap) {
		t.Fatalf("GET into a compacted log = %v, want a gap", err)
	}

	// Unlinking releases a log the device still needed.
	f.appendN(t, 2, 1, at(76*time.Hour))
	must(read("a", 2, 0, at(76*time.Hour)))
	must(read("a", 2, 1, at(101*time.Hour)))
	must(read("a", 2, 1, at(126*time.Hour)))
	if f.entries(t, 1) != 2 {
		t.Fatal("log 1 compacted while device B's needed position is in it")
	}
	must(f.org.SeenHeadsUnlink(f.caller("b"), at(126*time.Hour)))
	if f.entries(t, 1) != 0 {
		t.Fatal("log 1 not compacted after device B unlinked")
	}

	// The 90-day idle unlink releases one too.
	must(read("c", 2, 0, at(127*time.Hour)))
	f.appendN(t, 3, 1, at(127*time.Hour))
	must(read("a", 3, 0, at(128*time.Hour)))
	must(read("a", 3, 1, at(153*time.Hour)))
	must(read("a", 3, 1, at(178*time.Hour)))
	if f.entries(t, 2) != 1 {
		t.Fatal("log 2 compacted while idle-but-linked device C needs it")
	}
	must(read("a", 3, 1, at(127*time.Hour+SeenHeadsIdleUnlink+time.Hour)))
	if f.entries(t, 2) != 0 {
		t.Fatal("log 2 not compacted after device C's 90-day idle unlink")
	}
	// The newest log is never compacted, even with no linked device.
	must(f.org.SeenHeadsUnlink(f.caller("a"), at(127*time.Hour+SeenHeadsIdleUnlink+time.Hour)))
	if f.entries(t, 3) != 1 {
		t.Fatal("newest log compacted")
	}
}

func TestSeenHeadsAppendIsExact(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	c := f.caller("d")
	rec := func(s string) string { return digestHex([]byte(s)) }
	first := SeenLink{Sequence: 1, Record: rec("1")}
	if _, _, err := f.org.SeenHeadsAppend(c, SeenHeadsZero, 1, first, "eA==", noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("first log must be 0: %v", err)
	}
	head, _, err := f.org.SeenHeadsAppend(c, SeenHeadsZero, 0, first, "eA==", noSign, now)
	if err != nil || head.Log != first.Hash() || head.Hash != first.Hash() || head.Sequence != 1 {
		t.Fatalf("first append: %+v, %v", head, err)
	}
	second := SeenLink{Sequence: 2, Previous: first.Hash(), Record: rec("2")}
	for name, tc := range map[string]struct {
		ifMatch string
		log     int64
		link    SeenLink
	}{
		"stale If-Match":   {SeenHeadsZero, 0, second},
		"skipped sequence": {first.Hash(), 0, SeenLink{Sequence: 3, Previous: first.Hash(), Record: rec("2")}},
		"wrong previous":   {first.Hash(), 0, SeenLink{Sequence: 2, Previous: rec("x"), Record: rec("2")}},
		"skipped log":      {first.Hash(), 2, SeenLink{Sequence: 1, Record: rec("2")}},
		"new log not at 1": {first.Hash(), 1, second},
	} {
		if _, _, err := f.org.SeenHeadsAppend(c, tc.ifMatch, tc.log, tc.link, "eA==", noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
			t.Errorf("%s: %v, want a precondition failure", name, err)
		}
	}
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, SeenLink{Sequence: 2, Record: rec("2")}, "eA==", noSign, now); !errors.Is(err, ErrSeenHeadsInvalid) {
		t.Fatalf("link without previous: %v", err)
	}
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, second, "eA==", noSign, now); err != nil {
		t.Fatal(err)
	}
	// Repeating the append (a lost response) is refused; the record already holds it.
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, second, "eA==", noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("replayed append: %v", err)
	}
	newLog := SeenLink{Sequence: 1, Record: rec("3")}
	if _, _, err := f.org.SeenHeadsAppend(c, second.Hash(), 1, newLog, "eA==", noSign, now); err != nil {
		t.Fatal(err)
	}
	// Only the newest log takes appends.
	if _, _, err := f.org.SeenHeadsAppend(c, newLog.Hash(), 0, SeenLink{Sequence: 3, Previous: second.Hash(), Record: rec("4")}, "eA==", noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("append to an older log: %v", err)
	}
	// A failed signer commits nothing.
	failing := func(string, SeenLink) ([]byte, error) { return nil, errors.New("no key") }
	if _, _, err := f.org.SeenHeadsAppend(c, newLog.Hash(), 1, SeenLink{Sequence: 2, Previous: newLog.Hash(), Record: rec("5")}, "eA==", failing, now); err == nil {
		t.Fatal("append committed without a receipt")
	}
	page, err := f.org.SeenHeadsRead(c, 1, 0, now)
	if err != nil || len(page.Entries) != 1 || page.Head.Hash != newLog.Hash() || page.Entries[0].Receipt != "c2ln" {
		t.Fatalf("after failed signer: %+v, %v", page, err)
	}
}

func TestSeenHeadsPagingAndIsolation(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	other := seenAccount(t, f.s)
	now := time.Now().UTC()
	f.appendN(t, 0, 130, now)
	var got []int64
	after := int64(0)
	for {
		page, err := f.org.SeenHeadsRead(f.caller("d"), 0, after, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Entries) > SeenHeadsPageEntries {
			t.Fatalf("page of %d entries", len(page.Entries))
		}
		for _, e := range page.Entries {
			got = append(got, e.Link.Sequence)
			after = e.Link.Sequence
		}
		if !page.More {
			break
		}
	}
	if len(got) != 130 || got[0] != 1 || got[129] != 130 {
		t.Fatalf("paged %d entries", len(got))
	}
	// Another account sees nothing of this one, and its token does not open it.
	page, err := other.org.SeenHeadsRead(other.caller("d"), 0, 0, now)
	if err != nil || page.Head != nil || len(page.Entries) != 0 {
		t.Fatalf("other account read: %+v, %v", page, err)
	}
	stolen := other.caller("d")
	stolen.UserID = f.user.ID
	if _, err := f.org.SeenHeadsRead(stolen, 0, 0, now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("another account's token: %v", err)
	}
	wrongApp := f.caller("d")
	wrongApp.Client = "kypost"
	if _, err := f.org.SeenHeadsRead(wrongApp, 0, 0, now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("another app's token: %v", err)
	}
}

func TestSeenHeadsDeviceCap(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(t, 0, 1, now)
	for i := range SeenHeadsMaxDevices {
		if _, err := f.org.SeenHeadsRead(f.caller(fmt.Sprint(i)), 0, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.org.SeenHeadsRead(f.caller("one more"), 0, 0, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("device past the cap: %v", err)
	}
	if err := f.org.SeenHeadsUnlink(f.caller("0"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.org.SeenHeadsRead(f.caller("one more"), 0, 0, now); err != nil {
		t.Fatalf("device after an unlink: %v", err)
	}
}

func TestSeenHeadsAccountDeletionRemovesLogs(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(t, 0, 2, now)
	f.appendN(t, 1, 1, now)
	if _, err := f.org.SeenHeadsRead(f.caller("d"), 1, 0, now); err != nil {
		t.Fatal(err)
	}
	if err := f.org.DeleteUserWithSyncEvents(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"seen_head_logs", "seen_head_entries", "seen_head_devices"} {
		var n int
		if err := f.s.db.QueryRow(`SELECT count(*) FROM `+table+` WHERE user_id=?`, f.user.ID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s kept %d rows after account deletion (%v)", table, n, err)
		}
	}
}

// The link hash is KyDrive's vault.Link.Hash: vector from kydrive-server internal/vault.
func TestSeenLinkMatchesKyDriveVector(t *testing.T) {
	t.Parallel()
	l1 := SeenLink{Sequence: 1, Record: digestHex([]byte("first"))}
	l2 := SeenLink{Sequence: 2, Previous: l1.Hash(), Record: digestHex([]byte("second"))}
	if l1.Hash() != "dc734d22f92cdefa8e7cbd1d2429b6e7583b9b03db2a46ba7e93db902c1b94a1" ||
		l2.Hash() != "1ffd57b96a74448a8ba202d8cb758ef4417db0b52b8f4b0d19cafe13a9d19e21" {
		t.Fatalf("link hashes %s %s", l1.Hash(), l2.Hash())
	}
}
