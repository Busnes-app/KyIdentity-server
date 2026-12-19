package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type seenFixture struct {
	s    *Store
	user *User
	org  *OrgStore
	jti  string
	t    *testing.T
}

// newSeenFixture is an ordinary user with a session and a KyDrive access token that both
// outlive the clock the tests move (200 days).
func newSeenFixture(t *testing.T) seenFixture {
	t.Helper()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	return seenTestAccount(t, s)
}

func seenTestAccount(t *testing.T, s *Store) seenFixture {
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
	far := time.Now().UTC().Add(400 * 24 * time.Hour)
	session := uuid.NewString()
	if err := s.CreateSession(&Session{ID: session, UserID: u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: far}); err != nil {
		t.Fatal(err)
	}
	jti := uuid.NewString()
	if err := s.RecordIssuedToken(&IssuedToken{JTI: jti, UserID: u.ID, ClientID: seenHeadsClient, SessionID: session, ExpiresAt: far}); err != nil {
		t.Fatal(err)
	}
	return seenFixture{s: s, user: u, org: s.DefaultOrg(), jti: jti, t: t}
}

// withNewToken is the account signing in to KyDrive again: a new session and token.
func (f seenFixture) withNewToken() seenFixture {
	f.t.Helper()
	far := time.Now().UTC().Add(400 * 24 * time.Hour)
	session := uuid.NewString()
	if err := f.s.CreateSession(&Session{ID: session, UserID: f.user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: far}); err != nil {
		f.t.Fatal(err)
	}
	f.jti = uuid.NewString()
	if err := f.s.RecordIssuedToken(&IssuedToken{JTI: f.jti, UserID: f.user.ID, ClientID: seenHeadsClient, SessionID: session, ExpiresAt: far}); err != nil {
		f.t.Fatal(err)
	}
	return f
}

func (f seenFixture) caller() SeenCaller {
	return SeenCaller{UserID: f.user.ID, Client: seenHeadsClient, JTI: f.jti}
}

// Record keys in these tests are opaque byte strings; a "signature" is valid when it was
// made with the key the verifier is handed (the API tests use real hybridsig keys).
var (
	accountKey = []byte("account-record-key")
	thiefKey   = []byte("thief-record-key")
)

func signedBy(signer []byte) SeenVerify {
	return func(key []byte, _ int64) bool { return bytes.Equal(key, signer) }
}

func noSign(string, SeenLink) ([]byte, error) { return []byte("sig"), nil }

func dev(n int) string { return fmt.Sprintf("%032x", n) }

// appendN appends n entries signed by the account key to logIndex (starting it when it
// is past the head's log); the first append of an empty record pins the key.
func (f seenFixture) appendN(logIndex int64, n int, now time.Time) {
	f.t.Helper()
	for range n {
		if _, _, err := f.appendOne(logIndex, accountKey, accountKey, now); err != nil {
			f.t.Fatalf("append to log %d: %v", logIndex, err)
		}
	}
}

func (f seenFixture) appendOne(logIndex int64, signer, genesis []byte, now time.Time) (SeenHead, []byte, error) {
	f.t.Helper()
	return f.appendClaim(logIndex, SeenReserveNone, signer, genesis, now)
}

// appendClaim is appendOne claiming the reserve tier; each entry stores 8 sealed bytes.
func (f seenFixture) appendClaim(logIndex int64, reserve SeenReserve, signer, genesis []byte, now time.Time) (SeenHead, []byte, error) {
	f.t.Helper()
	return f.appendSealed(logIndex, reserve, "c2VhbGVk", signer, genesis, now)
}

// appendSealed is appendClaim storing the given sealed text.
func (f seenFixture) appendSealed(logIndex int64, reserve SeenReserve, sealed string, signer, genesis []byte, now time.Time) (SeenHead, []byte, error) {
	f.t.Helper()
	var head *SeenHead
	if err := f.s.inTx(func(tx *sql.Tx) error {
		var err error
		head, err = seenHeadTx(tx, f.user.ID)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	ifMatch, link := SeenHeadsZero, SeenLink{Sequence: 1}
	if head != nil {
		ifMatch = head.Hash
		if head.LogIndex == logIndex {
			link = SeenLink{Sequence: head.Sequence + 1, Previous: head.Hash}
		}
	}
	link.Record = digestHex([]byte(uuid.NewString()))
	return f.org.SeenHeadsAppend(f.caller(), ifMatch, logIndex, link, sealed, reserve, genesis, signedBy(signer), noSign, now)
}

func (f seenFixture) pin(device string, counter, logIndex, seq int64, now time.Time) error {
	return f.org.SeenHeadsPin(f.caller(), device, counter, logIndex, seq, signedBy(accountKey), now)
}

func (f seenFixture) entries(logIndex int64) int {
	f.t.Helper()
	var n int
	if err := f.s.db.QueryRow(`SELECT count(*) FROM seen_head_entries WHERE user_id=? AND log_index=?`, f.user.ID, logIndex).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestSeenHeadsCompactionWaitsForPins(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	t0 := time.Now().UTC()
	at := func(h time.Duration) time.Time { return t0.Add(h * time.Hour) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(logIndex, after int64, now time.Time) error {
		_, err := f.org.SeenHeadsRead(f.caller(), logIndex, after, now)
		return err
	}
	f.appendN(0, 3, t0)
	must(f.pin(dev(1), 1, 0, 1, t0)) // A's durable pin is in log 0
	must(f.pin(dev(2), 1, 0, 3, t0))
	f.appendN(1, 2, t0)
	must(f.pin(dev(2), 2, 1, 2, t0))

	// Council round 1, finding 2: A keeps reading later pages over many days without
	// advancing its durable pin (a crash or a failed local save). Reads move nothing, so
	// log 0 stays however many read windows pass.
	for h := time.Duration(1); h <= 200; h += 25 {
		must(read(1, 0, at(h)))
		must(read(1, 2, at(h)))
	}
	f.appendN(2, 1, at(200))
	if f.entries(0) != 3 {
		t.Fatal("log 0 compacted while device A's durable pin is in it")
	}
	must(read(0, 1, at(201))) // A's retry from its saved pin still finds every entry
	// A saves its new pin locally, then reports it: log 0 goes, log 1 stays for B.
	must(f.pin(dev(1), 2, 2, 1, at(202)))
	if f.entries(0) != 0 || f.entries(1) != 2 {
		t.Fatalf("after A moved on: log 0 has %d, log 1 has %d", f.entries(0), f.entries(1))
	}
	if err := read(0, 1, at(202)); !errors.Is(err, ErrSeenHeadsGap) {
		t.Fatalf("GET into a compacted log = %v, want a gap", err)
	}
	// A pin into a compacted log is refused; so is a replayed (non-rising) counter.
	if err := f.pin(dev(3), 1, 0, 1, at(202)); !errors.Is(err, ErrSeenHeadsGap) {
		t.Fatalf("pin into a compacted log: %v", err)
	}
	if err := f.pin(dev(2), 2, 1, 1, at(202)); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("replayed pin counter: %v", err)
	}

	// Unlinking releases a log the device still pinned, and its old pin cannot be replayed.
	must(f.org.SeenHeadsUnlink(f.caller(), dev(2), 3, signedBy(accountKey), at(203)))
	if f.entries(1) != 0 {
		t.Fatal("log 1 not compacted after device B unlinked")
	}
	if err := f.pin(dev(2), 2, 2, 1, at(203)); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("replayed pin after unlink: %v", err)
	}

	// The 90-day idle unlink releases one too; renewing a pin keeps it.
	must(f.pin(dev(4), 1, 2, 1, at(204)))
	f.appendN(3, 1, at(204))
	must(f.pin(dev(1), 3, 3, 1, at(205)))
	must(f.pin(dev(4), 2, 2, 1, at(204).Add(SeenHeadsIdleUnlink-time.Hour))) // renewed
	must(read(3, 0, at(204).Add(SeenHeadsIdleUnlink+time.Hour)))
	must(f.pin(dev(1), 4, 3, 1, at(204).Add(SeenHeadsIdleUnlink+time.Hour)))
	if f.entries(2) != 1 {
		t.Fatal("log 2 compacted while device D renewed its pin")
	}
	must(f.pin(dev(1), 5, 3, 1, at(204).Add(2*SeenHeadsIdleUnlink)))
	if f.entries(2) != 0 {
		t.Fatal("log 2 not compacted after device D's 90-day idle unlink")
	}
	// The newest log is never compacted, even with no live pin.
	must(f.org.SeenHeadsUnlink(f.caller(), dev(1), 6, signedBy(accountKey), at(204).Add(2*SeenHeadsIdleUnlink)))
	if f.entries(3) != 1 {
		t.Fatal("newest log compacted")
	}
}

// Council round 1, finding 1: a KyDrive token without the record key can neither write
// the record nor reserve a device position.
func TestSeenHeadsStolenTokenCannotWrite(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 2, now)
	if _, _, err := f.appendOne(0, thiefKey, thiefKey, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief append with its own key: %v", err)
	}
	if _, _, err := f.appendOne(0, thiefKey, nil, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief append: %v", err)
	}
	if err := f.org.SeenHeadsPin(f.caller(), dev(9), 1, 0, 1, signedBy(thiefKey), now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief pin: %v", err)
	}
	if err := f.org.SeenHeadsUnlink(f.caller(), dev(9), 1, signedBy(thiefKey), now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief unlink: %v", err)
	}
	if err := f.org.SeenHeadsRotate(f.caller(), thiefKey, signedBy(thiefKey), signedBy(thiefKey), now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief rotation: %v", err)
	}
	var devices int
	if err := f.s.db.QueryRow(`SELECT count(*) FROM seen_head_devices WHERE user_id=?`, f.user.ID).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("thief reserved %d device rows (%v)", devices, err)
	}
	// The account key still appends.
	f.appendN(0, 1, now)
}

// A key pinned by someone else (a thief racing an empty record) or a lost key is reset by
// the account owner with a session and step-up; the next append pins the new key and
// starts a new log.
func TestSeenHeadsResetAndRotate(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	if _, _, err := f.appendOne(0, thiefKey, thiefKey, now); err != nil {
		t.Fatal(err) // the empty-record race: the thief's key is pinned
	}
	if _, _, err := f.appendOne(0, accountKey, accountKey, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("owner append under the thief's key: %v", err)
	}
	// Council round 2, finding 1: while its key is pinned the thief fills every device slot.
	for i := range SeenHeadsMaxDevices {
		if err := f.org.SeenHeadsPin(f.caller(), dev(i), 1, 0, 1, signedBy(thiefKey), now); err != nil {
			t.Fatal(err)
		}
	}
	session := uuid.NewString()
	if err := f.s.CreateSession(&Session{ID: session, UserID: f.user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p := KeyringSession{UserID: f.user.ID, SessionID: session}
	if err := f.org.SeenHeadsResetKey(p, KeyringGrant{Hash: "none", Operation: "reset"}, accountKey, false, signedBy(accountKey), nil); !errors.Is(err, ErrKeyringStepUp) {
		t.Fatalf("reset without step-up: %v", err)
	}
	// The new key must sign its own reset (proof the owner holds it); a failed proof
	// changes nothing and leaves the grant unspent.
	grant := keyringTestGrant(t, f.s, p, "reset")
	if err := f.org.SeenHeadsResetKey(p, grant, accountKey, false, signedBy(thiefKey), nil); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("reset without the new key's proof: %v", err)
	}
	if err := f.org.SeenHeadsResetKey(p, grant, accountKey, false, signedBy(accountKey), nil); err != nil {
		t.Fatal(err)
	}
	// Council round 3: the record is never unpinned, and the thief's token died with the
	// reset. Racing straight after it, the thief can neither append a new log nor pin.
	if _, _, err := f.appendOne(1, thiefKey, thiefKey, now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("thief append right after reset: %v", err)
	}
	if err := f.org.SeenHeadsPin(f.caller(), dev(99), 1, 0, 1, signedBy(thiefKey), now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("thief pin right after reset: %v", err)
	}
	// Even a thief holding a fresh token cannot sign under the owner's pinned key.
	thiefNew := f.withNewToken()
	if _, _, err := thiefNew.appendOne(1, thiefKey, thiefKey, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("thief append with a fresh token after reset: %v", err)
	}
	var devices int
	if err := f.s.db.QueryRow(`SELECT count(*) FROM seen_head_devices WHERE user_id=?`, f.user.ID).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("reset kept %d device rows (%v)", devices, err)
	}
	// The owner signs in to KyDrive again; its devices work with the new key. The next
	// append must start a new log.
	f = f.withNewToken()
	if _, _, err := f.appendOne(0, accountKey, nil, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("append into the old log after a reset: %v", err)
	}
	if _, _, err := f.appendOne(1, accountKey, nil, now); err != nil {
		t.Fatal(err)
	}
	if f.entries(0) != 0 {
		t.Fatal("the thief's log survived the reset and the owner's first append")
	}
	for i := range SeenHeadsMaxDevices {
		if err := f.pin(dev(i), 1, 1, 1, now); err != nil {
			t.Fatalf("owner pin %d after reset: %v", i, err)
		}
	}
	page, err := f.org.SeenHeadsRead(f.caller(), 1, 0, now)
	if err != nil || page.RecordKey.Fingerprint != digestHex(accountKey) || page.RecordKey.Generation != 1 || page.RecordKey.NewLogRequired {
		t.Fatalf("after reset: %+v, %v", page.RecordKey, err)
	}
	// Rotation needs both keys' signatures, and moves the generation on.
	next := []byte("next-record-key")
	if err := f.org.SeenHeadsRotate(f.caller(), next, signedBy(accountKey), signedBy(thiefKey), now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("rotation without the new key's signature: %v", err)
	}
	if err := f.org.SeenHeadsRotate(f.caller(), next, signedBy(accountKey), signedBy(next), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.appendOne(1, accountKey, nil, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("old key after rotation: %v", err)
	}
	if _, _, err := f.appendOne(1, next, nil, now); err != nil {
		t.Fatal(err)
	}
}

func TestSeenHeadsAppendIsExact(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	c := f.caller()
	ok := signedBy(accountKey)
	rec := func(s string) string { return digestHex([]byte(s)) }
	first := SeenLink{Sequence: 1, Record: rec("1")}
	if _, _, err := f.org.SeenHeadsAppend(c, SeenHeadsZero, 0, first, "eA==", SeenReserveNone, nil, ok, noSign, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("first append without a record key: %v", err)
	}
	if _, _, err := f.org.SeenHeadsAppend(c, SeenHeadsZero, 1, first, "eA==", SeenReserveNone, accountKey, ok, noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("first log must be 0: %v", err)
	}
	head, _, err := f.org.SeenHeadsAppend(c, SeenHeadsZero, 0, first, "eA==", SeenReserveNone, accountKey, ok, noSign, now)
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
		if _, _, err := f.org.SeenHeadsAppend(c, tc.ifMatch, tc.log, tc.link, "eA==", SeenReserveNone, nil, ok, noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
			t.Errorf("%s: %v, want a precondition failure", name, err)
		}
	}
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, SeenLink{Sequence: 2, Record: rec("2")}, "eA==", SeenReserveNone, nil, ok, noSign, now); !errors.Is(err, ErrSeenHeadsInvalid) {
		t.Fatalf("link without previous: %v", err)
	}
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, second, "eA==", SeenReserveNone, nil, ok, noSign, now); err != nil {
		t.Fatal(err)
	}
	// Repeating the append (a lost response) is refused; the record already holds it.
	if _, _, err := f.org.SeenHeadsAppend(c, first.Hash(), 0, second, "eA==", SeenReserveNone, nil, ok, noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("replayed append: %v", err)
	}
	newLog := SeenLink{Sequence: 1, Record: rec("3")}
	if _, _, err := f.org.SeenHeadsAppend(c, second.Hash(), 1, newLog, "eA==", SeenReserveNone, nil, ok, noSign, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.org.SeenHeadsAppend(c, newLog.Hash(), 0, SeenLink{Sequence: 3, Previous: second.Hash(), Record: rec("4")}, "eA==", SeenReserveNone, nil, ok, noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("append to an older log: %v", err)
	}
	failing := func(string, SeenLink) ([]byte, error) { return nil, errors.New("no key") }
	if _, _, err := f.org.SeenHeadsAppend(c, newLog.Hash(), 1, SeenLink{Sequence: 2, Previous: newLog.Hash(), Record: rec("5")}, "eA==", SeenReserveNone, nil, ok, failing, now); err == nil {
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
	other := seenTestAccount(t, f.s)
	now := time.Now().UTC()
	f.appendN(0, 130, now)
	var got []int64
	after := int64(0)
	for {
		page, err := f.org.SeenHeadsRead(f.caller(), 0, after, now)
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
	page, err := other.org.SeenHeadsRead(other.caller(), 0, 0, now)
	if err != nil || page.Head != nil || len(page.Entries) != 0 {
		t.Fatalf("other account read: %+v, %v", page, err)
	}
	stolen := other.caller()
	stolen.UserID = f.user.ID
	if _, err := f.org.SeenHeadsRead(stolen, 0, 0, now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("another account's token: %v", err)
	}
	wrongApp := f.caller()
	wrongApp.Client = "kypost"
	if _, err := f.org.SeenHeadsRead(wrongApp, 0, 0, now); !errors.Is(err, ErrSeenHeadsDenied) {
		t.Fatalf("another app's token: %v", err)
	}
}

func TestSeenHeadsDeviceCap(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 1, now)
	for i := range SeenHeadsMaxDevices {
		if err := f.pin(dev(i), 1, 0, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.pin(dev(SeenHeadsMaxDevices), 1, 0, 1, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("device past the cap: %v", err)
	}
	if err := f.org.SeenHeadsUnlink(f.caller(), dev(0), 2, signedBy(accountKey), now); err != nil {
		t.Fatal(err)
	}
	if err := f.pin(dev(SeenHeadsMaxDevices), 1, 0, 1, now); err != nil {
		t.Fatalf("device after an unlink: %v", err)
	}
}

func TestSeenHeadsAccountDeletionRemovesLogs(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 2, now)
	f.appendN(1, 1, now)
	if err := f.pin(dev(1), 1, 1, 1, now); err != nil {
		t.Fatal(err)
	}
	if err := f.org.DeleteUserWithSyncEvents(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"seen_head_accounts", "seen_head_logs", "seen_head_entries", "seen_head_devices"} {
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

// Council round 2, finding 2: in a hosted org the reset spends only a fresh grant that
// proved a real second factor; a password-only, recovery-code or stale grant is refused
// and left unspent.
func TestSeenHeadsHostedResetNeedsARealFactor(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	tenant, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	o := s.Org(tenant)
	u := &User{ID: uuid.NewString(), Username: "hosted-reset", Email: "hosted-reset@example.test", Role: "user", Status: "active", PasswordHash: "hash"}
	if err := o.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	p := keyringTestSession(t, s, u.ID)
	const op = "DELETE /api/user/keyring/seen-heads/record-key"
	grant := func(factor string, age time.Duration) KeyringGrant {
		t.Helper()
		g := keyringTestGrant(t, s, p, op)
		if _, err := s.db.Exec(`UPDATE step_up_tokens SET factor_method=?,created_at=? WHERE token_hash=?`, factor, time.Now().UTC().Add(-age), g.Hash); err != nil {
			t.Fatal(err)
		}
		return g
	}
	unspent := func(g KeyringGrant) bool {
		var used bool
		if err := s.db.QueryRow(`SELECT used_at IS NOT NULL FROM step_up_tokens WHERE token_hash=?`, g.Hash).Scan(&used); err != nil {
			t.Fatal(err)
		}
		return !used
	}
	for _, factor := range []string{"", "password", "recovery"} {
		g := grant(factor, 0)
		if err := o.SeenHeadsResetKey(p, g, accountKey, false, signedBy(accountKey), nil); !errors.Is(err, ErrKeyringStepUp) || !unspent(g) {
			t.Fatalf("hosted reset with a %q grant: %v", factor, err)
		}
	}
	stale := grant("totp", 6*time.Minute)
	if err := o.SeenHeadsResetKey(p, stale, accountKey, false, signedBy(accountKey), nil); !errors.Is(err, ErrKeyringStepUp) {
		t.Fatalf("hosted reset with a stale grant: %v", err)
	}
	for _, factor := range []string{"totp", "push", "webauthn"} {
		if err := o.SeenHeadsResetKey(p, grant(factor, 0), accountKey, false, signedBy(accountKey), nil); err != nil {
			t.Fatalf("hosted reset with a %s grant: %v", factor, err)
		}
	}
}

// Security P2 at 3a3d3339: a record whose newest log fills the quota is recoverable. A
// reset, then the owner's first append in the new log, compacts the full log in the same
// transaction, and the quota counts what remains.
func TestSeenHeadsResetRecoversAFullRecord(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 2, now)
	if _, err := f.s.db.Exec(`UPDATE seen_head_logs SET stored_bytes=? WHERE user_id=? AND log_index=0`, SeenHeadsMaxStoredBytes, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.appendOne(0, accountKey, nil, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("append past the quota: %v", err)
	}
	p := keyringTestSession(t, f.s, f.user.ID)
	if err := f.org.SeenHeadsResetKey(p, keyringTestGrant(t, f.s, p, "reset"), accountKey, false, signedBy(accountKey), nil); err != nil {
		t.Fatal(err)
	}
	f = f.withNewToken()
	if _, _, err := f.appendOne(1, accountKey, nil, now); err != nil {
		t.Fatalf("first append after the reset: %v", err)
	}
	if f.entries(0) != 0 || f.entries(1) != 1 {
		t.Fatalf("after recovery: log 0 has %d, log 1 has %d", f.entries(0), f.entries(1))
	}
}

// The cancellation reserve: past the stored-bytes limit, an append claiming the evidence
// tier may use SeenHeadsCancelReserve and one claiming the hold tier SeenHeadsHoldReserve
// on top, and no more. A refused append commits nothing, and a claim still obeys If-Match.
func TestSeenHeadsCancellationReserve(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 1, now)
	const entry = int64(len("c2VhbGVk"))
	// retain sets the account's retained bytes before the next append.
	retain := func(n int64) {
		t.Helper()
		if _, err := f.s.db.Exec(`UPDATE seen_head_logs SET stored_bytes=? WHERE user_id=? AND log_index=0`, n, f.user.ID); err != nil {
			t.Fatal(err)
		}
	}
	type state struct {
		head    SeenHead
		entries int
		stored  int64
	}
	snapshot := func() state {
		t.Helper()
		var st state
		if err := f.s.inTx(func(tx *sql.Tx) error {
			h, err := seenHeadTx(tx, f.user.ID)
			if err != nil {
				return err
			}
			st.head = *h
			return tx.QueryRow(`SELECT COALESCE(SUM(stored_bytes),0) FROM seen_head_logs WHERE user_id=?`, f.user.ID).Scan(&st.stored)
		}); err != nil {
			t.Fatal(err)
		}
		st.entries = f.entries(0)
		return st
	}
	refused := func(reserve SeenReserve, want error) {
		t.Helper()
		before := snapshot()
		if _, _, err := f.appendClaim(0, reserve, accountKey, nil, now); !errors.Is(err, want) {
			t.Fatalf("append claiming %q: %v, want %v", reserve, err, want)
		}
		if after := snapshot(); after != before {
			t.Fatalf("a refused append claiming %q committed: %+v, was %+v", reserve, after, before)
		}
	}
	accepted := func(reserve SeenReserve) {
		t.Helper()
		if _, _, err := f.appendClaim(0, reserve, accountKey, nil, now); err != nil {
			t.Fatalf("append claiming %q: %v", reserve, err)
		}
	}

	// At the limit, an ordinary append is full and the evidence tier takes it.
	retain(SeenHeadsMaxStoredBytes)
	refused(SeenReserveNone, ErrSeenHeadsFull)
	accepted(SeenReserveEvidence)
	// The evidence tier is accepted up to the limit plus 4 MiB exactly, and refused past it.
	retain(SeenHeadsMaxStoredBytes + SeenHeadsCancelReserve - entry)
	accepted(SeenReserveEvidence)
	if got := snapshot().stored; got != SeenHeadsMaxStoredBytes+SeenHeadsCancelReserve {
		t.Fatalf("retained %d after the last evidence append", got)
	}
	refused(SeenReserveEvidence, ErrSeenHeadsFull)
	refused(SeenReserveNone, ErrSeenHeadsFull)
	// The hold tier takes what the evidence tier refuses, up to the top of its own tier.
	accepted(SeenReserveHold)
	retain(SeenHeadsMaxStoredBytes + SeenHeadsCancelReserve + SeenHeadsHoldReserve - entry)
	accepted(SeenReserveHold)
	refused(SeenReserveHold, ErrSeenHeadsFull)
	refused(SeenReserveEvidence, ErrSeenHeadsFull)
	// The hold tier fits two entries of the largest sealed size.
	if SeenHeadsHoldReserve < 2*SeenHeadsMaxSealed {
		t.Fatalf("hold reserve %d does not fit two %d-byte entries", SeenHeadsHoldReserve, SeenHeadsMaxSealed)
	}

	// An unknown tier is invalid; a claim still needs the record key and an exact If-Match.
	retain(SeenHeadsMaxStoredBytes)
	refused("everything", ErrSeenHeadsInvalid)
	before := snapshot()
	if _, _, err := f.appendClaim(0, SeenReserveHold, thiefKey, nil, now); !errors.Is(err, ErrSeenHeadsKey) {
		t.Fatalf("hold claim signed by another key: %v", err)
	}
	stale := SeenLink{Sequence: before.head.Sequence + 1, Previous: before.head.Hash, Record: digestHex([]byte("stale"))}
	if _, _, err := f.org.SeenHeadsAppend(f.caller(), SeenHeadsZero, 0, stale, "c2VhbGVk", SeenReserveHold, nil, signedBy(accountKey), noSign, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("hold claim with a stale If-Match: %v", err)
	}
	big := strings.Repeat("A", SeenHeadsMaxSealed+4)
	if _, _, err := f.org.SeenHeadsAppend(f.caller(), before.head.Hash, 0, stale, big, SeenReserveHold, nil, signedBy(accountKey), noSign, now); !errors.Is(err, ErrSeenHeadsInvalid) {
		t.Fatalf("hold claim past the entry size: %v", err)
	}
	long := SeenLink{Sequence: SeenHeadsMaxLogEntries + 1, Previous: before.head.Hash, Record: digestHex([]byte("long"))}
	if _, _, err := f.org.SeenHeadsAppend(f.caller(), before.head.Hash, 0, long, "c2VhbGVk", SeenReserveHold, nil, signedBy(accountKey), noSign, now); !errors.Is(err, ErrSeenHeadsInvalid) {
		t.Fatalf("hold claim past the log length: %v", err)
	}
	if after := snapshot(); after != before {
		t.Fatalf("a refused claim committed: %+v, was %+v", after, before)
	}
}

// Council at 855e80bf: the tier ceilings bound the peak retained bytes. Repeated claims,
// across log rollovers and the compaction that a moved pin or an unlink releases, never
// leave more than a tier's ceiling retained at any point, and freed space never raises a
// ceiling: claims fill back up to the same fixed number. Total bytes claimed over time
// are not bounded, and the test shows it.
func TestSeenHeadsReserveCeilingHoldsAcrossCompaction(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	evidenceCeiling := SeenReserveEvidence.limit()
	holdCeiling := SeenReserveHold.limit()
	if evidenceCeiling != SeenHeadsMaxStoredBytes+SeenHeadsCancelReserve ||
		holdCeiling != evidenceCeiling+SeenHeadsHoldReserve {
		t.Fatalf("ceilings %d and %d", evidenceCeiling, holdCeiling)
	}
	stored := func() int64 {
		t.Helper()
		var n int64
		if err := f.s.db.QueryRow(`SELECT COALESCE(SUM(stored_bytes),0) FROM seen_head_logs WHERE user_id=?`, f.user.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	logs := func() int {
		t.Helper()
		var n int
		if err := f.s.db.QueryRow(`SELECT count(*) FROM seen_head_logs WHERE user_id=?`, f.user.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// retain sets one log's retained bytes, as if it held that much.
	retain := func(logIndex, n int64) {
		t.Helper()
		if _, err := f.s.db.Exec(`UPDATE seen_head_logs SET stored_bytes=? WHERE user_id=? AND log_index=?`, n, f.user.ID, logIndex); err != nil {
			t.Fatal(err)
		}
	}
	ceiling := map[SeenReserve]int64{SeenReserveNone: SeenHeadsMaxStoredBytes, SeenReserveEvidence: evidenceCeiling, SeenReserveHold: holdCeiling}
	var claimed int64 // bytes accepted under a tier, over the whole test
	// claim appends one entry of size bytes and checks the retained bytes after it: an
	// accepted append leaves at most its tier's ceiling, and a refused one changes nothing.
	claim := func(logIndex int64, reserve SeenReserve, size int) bool {
		t.Helper()
		before, beforeLogs := stored(), logs()
		_, _, err := f.appendSealed(logIndex, reserve, strings.Repeat("A", size), accountKey, nil, now)
		after := stored()
		switch {
		case err == nil:
			if after > ceiling[reserve] {
				t.Fatalf("claim %q retained %d, past its ceiling %d", reserve, after, ceiling[reserve])
			}
			if reserve != SeenReserveNone {
				claimed += int64(size)
			}
			return true
		case errors.Is(err, ErrSeenHeadsFull):
			if after != before || logs() != beforeLogs {
				t.Fatalf("refused claim %q changed retained bytes %d -> %d, logs %d -> %d", reserve, before, after, beforeLogs, logs())
			}
			return false
		default:
			t.Fatalf("claim %q into log %d: %v", reserve, logIndex, err)
			return false
		}
	}
	// fill claims size-byte entries into logIndex until refused, then expects the
	// retained bytes to be exactly want and the accepted count n.
	fill := func(logIndex int64, reserve SeenReserve, size, n int, want int64) {
		t.Helper()
		got := 0
		for claim(logIndex, reserve, size) {
			got++
			if got > n {
				t.Fatalf("claim %q accepted more than %d entries of %d bytes", reserve, n, size)
			}
		}
		if got != n || stored() != want {
			t.Fatalf("claim %q accepted %d entries of %d bytes (want %d), retained %d (want %d)", reserve, got, size, n, stored(), want)
		}
	}
	const chunk = 512 << 10
	evidenceChunks := int(SeenHeadsCancelReserve / chunk)

	// Log 0 is at the limit and pinned by device 1, so later logs cannot release it.
	f.appendN(0, 1, now)
	if err := f.pin(dev(1), 1, 0, 1, now); err != nil {
		t.Fatal(err)
	}
	retain(0, SeenHeadsMaxStoredBytes)
	if claim(0, SeenReserveNone, 8) {
		t.Fatal("an ordinary append at the limit was accepted")
	}
	// Repeated evidence claims fill the evidence tier exactly, then are refused.
	fill(0, SeenReserveEvidence, chunk, evidenceChunks, evidenceCeiling)
	// A rollover is still an append: an evidence claim starting log 1 is refused and
	// leaves no log behind; hold claims take log 1 up to the hold ceiling.
	if claim(1, SeenReserveEvidence, chunk) {
		t.Fatal("an evidence claim past its ceiling was accepted by rolling over")
	}
	if !claim(1, SeenReserveHold, SeenHeadsMaxSealed) {
		t.Fatal("hold claim starting log 1 refused")
	}
	fill(1, SeenReserveHold, SeenHeadsMaxSealed, 1, evidenceCeiling+2*SeenHeadsMaxSealed)
	// The hold tier's 8 KiB margins take the last two small claims, up to the ceiling.
	fill(1, SeenReserveHold, 8<<10, 2, holdCeiling)

	// Device 1 moves its pin to log 1: log 0 is compacted and its bytes are freed.
	if err := f.pin(dev(1), 2, 1, 1, now); err != nil {
		t.Fatal(err)
	}
	if f.entries(0) != 0 {
		t.Fatal("log 0 kept after the pin moved on")
	}
	freed := stored()
	if freed >= SeenHeadsMaxStoredBytes {
		t.Fatalf("retained %d after compaction", freed)
	}
	// Freed space admits ordinary appends again, but no tier's ceiling has moved: from
	// the limit, evidence claims fill exactly the same 4 MiB, not 4 MiB plus what was freed.
	if !claim(1, SeenReserveNone, 8) {
		t.Fatal("ordinary append refused after compaction freed space")
	}
	retain(1, SeenHeadsMaxStoredBytes)
	if claim(1, SeenReserveNone, 8) {
		t.Fatal("an ordinary append at the limit was accepted after compaction")
	}
	fill(1, SeenReserveEvidence, chunk, evidenceChunks, evidenceCeiling)

	// Rollover into log 2 while device 1 still pins log 1, then the hold tier again.
	fill(2, SeenReserveHold, SeenHeadsMaxSealed, 2, evidenceCeiling+2*SeenHeadsMaxSealed)
	if logs() != 3 {
		t.Fatalf("%d logs, want 3", logs())
	}
	// Unlinking device 1 releases log 1; the hold ceiling, too, stays where it was.
	if err := f.org.SeenHeadsUnlink(f.caller(), dev(1), 3, signedBy(accountKey), now); err != nil {
		t.Fatal(err)
	}
	if f.entries(1) != 0 {
		t.Fatal("log 1 kept after the unlink")
	}
	retain(2, evidenceCeiling)
	fill(2, SeenReserveHold, SeenHeadsMaxSealed, 2, evidenceCeiling+2*SeenHeadsMaxSealed)
	retain(2, holdCeiling-8)
	fill(2, SeenReserveHold, 8, 1, holdCeiling)
	if claim(2, SeenReserveEvidence, 8) || claim(2, SeenReserveNone, 8) {
		t.Fatal("a lower tier was accepted at the hold ceiling")
	}

	// The peak never passed a ceiling, yet far more than the reserve was claimed in total:
	// the ceilings bound retained bytes, not spending over time.
	if claimed <= SeenHeadsCancelReserve+SeenHeadsHoldReserve {
		t.Fatalf("claimed %d in total, want more than the reserve", claimed)
	}
}

// Guide at 3a3d3339: re-pinning an unlinked device needs a live slot, as a new one does.
func TestSeenHeadsRepinAfterUnlinkKeepsTheCap(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 1, now)
	for i := range SeenHeadsMaxDevices {
		if err := f.pin(dev(i), 1, 0, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.org.SeenHeadsUnlink(f.caller(), dev(0), 2, signedBy(accountKey), now); err != nil {
		t.Fatal(err)
	}
	if err := f.pin(dev(SeenHeadsMaxDevices), 1, 0, 1, now); err != nil {
		t.Fatal(err)
	}
	if err := f.pin(dev(0), 3, 0, 1, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("re-pin of an unlinked device past the cap: %v", err)
	}
	if err := f.pin(dev(1), 2, 0, 1, now); err != nil {
		t.Fatalf("re-pin of a live device at the cap: %v", err)
	}
	var live int
	if err := f.s.db.QueryRow(`SELECT count(pin_log) FROM seen_head_devices WHERE user_id=?`, f.user.ID).Scan(&live); err != nil || live != SeenHeadsMaxDevices {
		t.Fatalf("%d live pins (%v)", live, err)
	}
}

// Backup-stream spec §7.3 and §7.5: a reset compacts every log and keeps its row, so no log
// index is reused, every log answers ErrSeenHeadsGap, and the read still carries the head and
// the key (S1). Same-key resets work too: the record reset for KyDrive's evidence cap.
func TestSeenHeadsResetCompactsEveryLog(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 3, now)
	f.appendN(1, 2, now)
	if err := f.pin(dev(1), 1, 1, 1, now); err != nil {
		t.Fatal(err)
	}
	p := keyringTestSession(t, f.s, f.user.ID)
	if err := f.org.SeenHeadsResetKey(p, keyringTestGrant(t, f.s, p, "reset"), accountKey, false, signedBy(accountKey), nil); err != nil {
		t.Fatal(err)
	}
	f = f.withNewToken()
	var rows, compacted int
	var stored int64
	if err := f.s.db.QueryRow(`SELECT count(*), COALESCE(SUM(CASE WHEN compacted THEN 1 ELSE 0 END),0), COALESCE(SUM(stored_bytes),0) FROM seen_head_logs WHERE user_id=?`, f.user.ID).
		Scan(&rows, &compacted, &stored); err != nil || rows != 2 || compacted != 2 || stored != 0 || f.entries(0)+f.entries(1) != 0 {
		t.Fatalf("after the reset: %d rows, %d compacted, %d bytes, %d entries (%v)", rows, compacted, stored, f.entries(0)+f.entries(1), err)
	}
	for _, log := range []int64{0, 1} {
		page, err := f.org.SeenHeadsRead(f.caller(), log, 1, now)
		if !errors.Is(err, ErrSeenHeadsGap) || page.Head == nil || page.Head.LogIndex != 1 || page.Head.Sequence != 2 || len(page.Entries) != 0 ||
			page.RecordKey != (SeenKey{Fingerprint: digestHex(accountKey), Generation: 1, NewLogRequired: true}) {
			t.Fatalf("log %d after the reset: %+v, %v", log, page, err)
		}
	}
	if _, err := f.org.SeenHeadsRead(f.caller(), 2, 1, now); !errors.Is(err, ErrSeenHeadsNoLog) {
		t.Fatalf("log 2: %v", err)
	}
	if _, _, err := f.appendOne(1, accountKey, nil, now); !errors.Is(err, ErrSeenHeadsPrecondition) {
		t.Fatalf("append into a compacted log: %v", err)
	}
	f.appendN(2, 2, now)
	if page, err := f.org.SeenHeadsRead(f.caller(), 2, 0, now); err != nil || len(page.Entries) != 2 || page.RecordKey.NewLogRequired {
		t.Fatalf("the new log: %+v, %v", page, err)
	}
}

// Council at db5ea7f1: the reserve covers the live-pin and device-row limits as well as the
// bytes. An append, claim or not, adds no pin or device row and is not counted against them,
// so with both counts and the bytes full an ordinary append is refused (bytes) while each
// tier is accepted, and the counts are unchanged.
func TestSeenHeadsReserveCoversTheCountLimits(t *testing.T) {
	t.Parallel()
	f := newSeenFixture(t)
	now := time.Now().UTC()
	f.appendN(0, 1, now)
	// 256 device rows, the last 64 of them live pins.
	for i := range seenHeadsMaxDeviceRows {
		if err := f.pin(dev(i), 1, 0, 1, now); err != nil {
			t.Fatalf("pin %d: %v", i, err)
		}
		if i < seenHeadsMaxDeviceRows-SeenHeadsMaxDevices {
			if err := f.org.SeenHeadsUnlink(f.caller(), dev(i), 2, signedBy(accountKey), now); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts := func() (live, rows int) {
		t.Helper()
		if err := f.s.db.QueryRow(`SELECT count(pin_log),count(*) FROM seen_head_devices WHERE user_id=?`, f.user.ID).Scan(&live, &rows); err != nil {
			t.Fatal(err)
		}
		return live, rows
	}
	if live, rows := counts(); live != SeenHeadsMaxDevices || rows != seenHeadsMaxDeviceRows {
		t.Fatalf("%d live pins, %d rows", live, rows)
	}
	// Both count limits are reached: a new device and an unlinked one are refused.
	if err := f.pin(dev(seenHeadsMaxDeviceRows), 1, 0, 1, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("new device past the row limit: %v", err)
	}
	if err := f.pin(dev(0), 3, 0, 1, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("unlinked device past the live-pin limit: %v", err)
	}
	// The counts alone never refuse an append.
	if _, _, err := f.appendOne(0, accountKey, nil, now); err != nil {
		t.Fatalf("ordinary append with the counts full: %v", err)
	}
	// With the bytes full too, the ordinary append is refused and each tier is accepted.
	if _, err := f.s.db.Exec(`UPDATE seen_head_logs SET stored_bytes=? WHERE user_id=? AND log_index=0`, SeenHeadsMaxStoredBytes, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.appendOne(0, accountKey, nil, now); !errors.Is(err, ErrSeenHeadsFull) {
		t.Fatalf("ordinary append with everything full: %v", err)
	}
	for _, tier := range SeenReserveTiers {
		if _, _, err := f.appendClaim(0, tier, accountKey, nil, now); err != nil {
			t.Fatalf("claim %q with the counts full: %v", tier, err)
		}
	}
	if live, rows := counts(); live != SeenHeadsMaxDevices || rows != seenHeadsMaxDeviceRows {
		t.Fatalf("claims changed the counts: %d live pins, %d rows", live, rows)
	}
}
