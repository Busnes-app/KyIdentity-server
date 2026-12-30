package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every state in two organisations: an account goes by its key row, also while its deletion
// waits, and one without a key row is left out. A tombstone comes before a deletion.
func TestListAppKeysStates(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, id := range []string{"vault", "notes"} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: id, ClientName: id, ClientType: "public", RedirectURIsJSON: `["https://x.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	sealed := strings.Repeat("s", 80)
	key := func(org, user, client string, version int, sealed string) {
		t.Helper()
		exec(`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'v') ON CONFLICT DO NOTHING`, org, user)
		exec(`INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES(?,?,?,?,?)`, org, user, client, version, sealed)
	}
	var want []AppKeyEntry
	for i := range 2 {
		id, err := CreateOrgForTest(s, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		org, p := id.String(), string(rune('a'+i))+"-"
		for _, name := range []string{"live", "revoked", "waiting", "no-key", "other-app", "waiting-no-key", "back", "back-no-key", "gone", "gone-now", "gone-erased"} {
			u := &User{ID: p + name, Username: p + name, DisplayName: name, Email: p + name + "@example.test", PasswordHash: "x", Role: "user", Status: "active"}
			if err := s.Org(id).CreateUser(u); err != nil {
				t.Fatal(err)
			}
		}
		key(org, p+"live", "vault", 3+i, sealed)
		key(org, p+"live", "notes", 9, sealed)
		key(org, p+"revoked", "vault", 2, "")
		key(org, p+"waiting", "vault", 1, sealed)
		key(org, p+"other-app", "notes", 1, sealed)
		for _, name := range []string{"waiting", "waiting-no-key"} {
			if _, err := s.Org(id).DeleteUser(p+name, nil); err != nil {
				t.Fatal(err)
			}
		}
		// The rows go with the accounts.
		for _, name := range []string{"gone", "gone-now", "gone-erased"} {
			key(org, p+name, "vault", 1, sealed)
			if err := s.Org(id).DeleteUserAtOnceForTest(p+name, nil); err != nil {
				t.Fatal(err)
			}
		}
		// An account goes by its key row, whatever an older record says of the same ID.
		key(org, p+"back", "vault", 4, sealed)
		exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES(?,?,1700000000)`, p+"back", org)
		exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES(?,?,1700000000)`, p+"back-no-key", org)
		exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,?,?,?)`, p+"no-key", org, 2*i+101, time.Now().UTC())
		// Named by both tables, by the newer one alone (gone-now) and by the older one alone.
		exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES(?,?,1700000000)`, p+"gone", org)
		exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES(?,?,1700000000)`, p+"long-gone", org)
		// Named by a deletion and a tombstone, and by a tombstone alone.
		exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,?,?,?)`, p+"gone-erased", org, 2*i+1, time.Now().UTC())
		exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES(?,?,?,?)`, p+"never-had-one", org, 2*i+2, time.Now().UTC())
		want = append(want,
			AppKeyEntry{org, p + "live", int64(3 + i), AppKeyLive},
			AppKeyEntry{org, p + "revoked", 2, AppKeyRevoked},
			AppKeyEntry{org, p + "waiting", 1, AppKeyLive},
			AppKeyEntry{org, p + "back", 4, AppKeyLive},
			AppKeyEntry{org, p + "gone", 0, AppKeyDeleted},
			AppKeyEntry{org, p + "gone-now", 0, AppKeyDeleted},
			AppKeyEntry{org, p + "long-gone", 0, AppKeyDeleted},
			AppKeyEntry{org, p + "gone-erased", 0, AppKeyErased},
			AppKeyEntry{org, p + "never-had-one", 0, AppKeyErased})
	}
	// An ID counts only in its own organisation: neither an account nor a tombstone elsewhere hides it.
	a, b := want[0].OrgID, want[len(want)-1].OrgID
	exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES('b-live',?,1700000000)`, a)
	exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at) VALUES('a-live',?,201,?)`, b, time.Now().UTC())
	exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after) VALUES('b-never-had-one',?,1700000000)`, a)
	want = append(want, AppKeyEntry{a, "b-live", 0, AppKeyDeleted}, AppKeyEntry{b, "a-live", 0, AppKeyErased},
		AppKeyEntry{a, "b-never-had-one", 0, AppKeyDeleted})
	var got []AppKeyEntry
	if err := s.ListAppKeys(context.Background(), "vault", func(e AppKeyEntry) error { got = append(got, e); return nil }); err != nil {
		t.Fatal(err)
	}
	byUser := func(a, b AppKeyEntry) int { return strings.Compare(a.UserID+a.OrgID, b.UserID+b.OrgID) }
	slices.SortFunc(got, byUser)
	slices.SortFunc(want, byUser)
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}

	none := func(AppKeyEntry) error { t.Fatal("an entry for an unknown client"); return nil }
	if err := s.ListAppKeys(context.Background(), "nobody", none); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown client: %v", err)
	}
	full := errors.New("disk full")
	if err := s.ListAppKeys(context.Background(), "vault", func(AppKeyEntry) error { return full }); !errors.Is(err, full) {
		t.Fatalf("a failed write: %v", err)
	}
}
