package main

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func carry(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runCarryKeyrings(args, &out, &errOut)
	return out.String(), err
}

// The whole command on PostgreSQL: what it refuses, a trial run, the list of app keys at risk,
// and a run that carries one person's keyring.
func TestCarryKeyringsCommand(t *testing.T) {
	restoredURL, _ := replicaEnv(t)
	oldURL, err := store.PostgresURLForTest(filepath.Join(t.TempDir(), "old"))
	if err != nil {
		t.Fatal(err)
	}
	// Tests share one database, so other sessions are always there.
	sessions := 0
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)

	const userID, version = "3f0f9f6e-1f7a-4d0e-9d55-0d5c1f1b7a11", "version-one"
	created := time.Now().UTC().Truncate(time.Second)
	raw := map[string]*sql.DB{}
	exec := func(url, q string, args ...any) {
		t.Helper()
		if _, err := raw[url].Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, url := range []string{restoredURL, oldURL} { // the old database is used last
		t.Setenv("KYIDENTITY_DATABASE_URL", url)
		s, err := startCheck(t)
		if err != nil {
			t.Fatal(err)
		}
		if raw[url], err = sql.Open("kypg", url); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw[url].Close() })
		if err := s.DefaultOrg().CreateUser(&store.User{ID: userID, Username: "carried", Email: "carried@x.test", Role: "user", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		exec(url, `UPDATE users SET created_at=? WHERE id=?`, created, userID)
		if err := s.CreateOAuthClient(&store.OAuthClient{ID: "notes", ClientName: "notes", ClientType: "public", RedirectURIsJSON: `["https://x.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	exec(restoredURL, `INSERT INTO users SELECT (jsonb_populate_record(u,'{"id":"deleted-since","username":"since","email":"since@x.test"}')).* FROM users u WHERE id=?`, userID)
	exec(oldURL, `INSERT INTO keyrings(org_id,user_id,version) VALUES (?,?,?)`, store.DefaultOrgID, userID, version)
	sealed := strings.Repeat("s", 80)
	exec(oldURL, `INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES (?,?,'w','recovery',?,'','')`, store.DefaultOrgID, userID, sealed)
	exec(oldURL, `INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES (?,?,'notes',1,?)`, store.DefaultOrgID, userID, sealed)
	carried := func() (n int) {
		t.Helper()
		if err := raw[restoredURL].QueryRow(`SELECT count(*) FROM keyrings r JOIN keyring_wrappers w USING (org_id,user_id) JOIN keyring_app_keys k USING (org_id,user_id)
 WHERE r.version=? AND w.sealed=? AND k.sealed=?`, version, sealed, sealed).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	confirm := []string{"--confirm", "localhost", "--reason", "restore-24-Dec"}
	list := filepath.Join(t.TempDir(), "at-risk.tsv")
	again := filepath.Join(t.TempDir(), "again.tsv")
	refused := func(name, want string, args ...string) {
		t.Helper()
		out, err := carry(t, append(args, "--at-risk", list, "--erase-again", again)...)
		if !refusedWith(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, path := range []string{list, again} {
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Fatalf("%s left a list behind: %v", name, statErr)
			}
		}
		if out != "" || carried() != 0 {
			t.Fatalf("%s: a refusal printed %q or changed the database", name, out)
		}
	}
	t.Setenv("KYIDENTITY_DATABASE_URL", restoredURL)
	t.Setenv(carryFromVariable+"_FILE", "")
	t.Setenv(carryFromVariable, "")
	refused("no old database", carryFromVariable, confirm...)
	t.Setenv(carryFromVariable, "mysql://ky:hunter2@db.example.test/ky")
	refused("not PostgreSQL", carryFromVariable+" must be a postgres:// URL", confirm...)
	t.Setenv(carryFromVariable, oldURL)
	refused("not fenced", "isn't fenced", confirm...)
	// What the fence notes for each customer organisation is no use of the database, twice neither.
	hosted, err := store.NewPostgres(restoredURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hosted.Close() })
	if _, err := store.CreateOrgForTest(hosted, "customer"); err != nil {
		t.Fatal(err)
	}
	// This build starts single-tenant only, so the database turns multi-tenant once the command
	// has compared the two.
	tenancy := func(mode string) {
		t.Helper()
		if err := hosted.SetSetting(store.TenancySetting, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, again := range [][]string{nil, {"--again"}} {
		otherSessions = func(*store.Store, string) (int, error) { tenancy("multi"); return 0, nil }
		if out, err := fence(t, append(again, confirm...)...); err != nil || !strings.Contains(out, "carry-keyrings") {
			t.Fatal(out, err)
		}
		tenancy("single")
	}
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	var noted int
	if err := raw[restoredURL].QueryRow(`SELECT count(*) FROM audit_events WHERE action='org.restore_reconciliation_required'`).Scan(&noted); err != nil || noted != 2 {
		t.Fatalf("the fence noted %d organisations: %v", noted, err)
	}
	refused("another host", "this is localhost", "--confirm", "id.example.test", "--reason", "restore")
	refused("no reason", "needs --reason", "--confirm", "localhost")
	refused("an address in the reason", "needs --reason", "--confirm", "localhost", "--reason", "for a@example.test")
	sessions = 1
	refused("a server still runs", "1 other sessions use the restored database", confirm...)
	sessions = 0
	// One that comes after the first look is seen once nothing can write any more.
	looks := 0
	otherSessions = func(*store.Store, string) (int, error) {
		if looks++; looks > 2 {
			return 1, nil
		}
		return 0, nil
	}
	refused("a server starts meanwhile", "1 other sessions use the restored database", confirm...)
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }

	var recorded string
	if err := raw[oldURL].QueryRow(`SELECT value FROM system_settings WHERE key=?`, config.ReplicaConfigSetting).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	exec(oldURL, `DELETE FROM system_settings WHERE key=?`, config.ReplicaConfigSetting)
	refused("no server used the old one", "no server has recorded its configuration", confirm...)
	exec(oldURL, `INSERT INTO system_settings(key,value) VALUES (?,?)`, config.ReplicaConfigSetting, recorded)
	key := os.Getenv("KYIDENTITY_ENCRYPTION_KEY")
	t.Setenv("KYIDENTITY_ENCRYPTION_KEY", strings.Repeat("ab", 32))
	refused("another encryption key", "another "+config.EncryptionKeyField, confirm...)
	t.Setenv("KYIDENTITY_ENCRYPTION_KEY", key)
	t.Setenv("KYIDENTITY_ISSUER_URL", "http://localhost:5868")
	refused("another issuer", "another KYIDENTITY_ISSUER_URL", confirm...)
	t.Setenv("KYIDENTITY_ISSUER_URL", "http://localhost:5867")
	refused("a client that is there", "--without-client notes", append(confirm, "--without-client", "notes")...)

	out, err := carry(t, "--at-risk", list)
	if !refusedWith(err, "trial run") || !strings.Contains(out, "To carry over: 1\n") || !strings.Contains(out, "lacked: 1\n") || carried() != 0 {
		t.Fatalf("trial run: %q, %v", out, err)
	}
	info, err := os.Stat(list)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the list: %v, %v", info, err)
	}
	want := "org_id\tuser_id\tclient_id\tafter\n" + store.DefaultOrgID + "\t" + userID + "\tnotes\t" + store.AtRiskCarried + "\n" +
		store.DefaultOrgID + "\tdeleted-since\t\t" + store.AtRiskDeleteAgain + "\n"
	if got, err := os.ReadFile(list); err != nil || string(got) != want {
		t.Fatalf("the list: %q, %v", got, err)
	}
	if _, err := carry(t, append(confirm, "--at-risk", list)...); !refusedWith(err, "--at-risk") || carried() != 0 {
		t.Fatal("a second list replaced the first:", err)
	}
	if got, err := os.ReadFile(list); err != nil || string(got) != want {
		t.Fatalf("the first list was touched: %q, %v", got, err)
	}

	// The list stays when nobody can say whether the commit happened.
	t.Cleanup(func() { carryKeyrings = (*store.Store).CarryKeyrings })
	for _, end := range []error{store.ErrCarryUncertain, store.ErrCarryStale} {
		carryKeyrings = func(_, _ *store.Store, _ *store.AuditEvent, opt store.KeyringCarryOptions) (store.KeyringCarryReport, error) {
			return store.KeyringCarryReport{}, errors.Join(opt.AtRisk(nil), opt.EraseAgain(store.EraseAgainList{Restore: "1:2"}), end)
		}
		kept, keptAgain := filepath.Join(t.TempDir(), "kept.tsv"), filepath.Join(t.TempDir(), "again.tsv")
		if out, err := carry(t, append(confirm, "--at-risk", kept, "--erase-again", keptAgain)...); !refusedWith(err, "run the same command again") || out != "" {
			t.Fatalf("%v: %q, %v", end, out, err)
		}
		for _, path := range []string{kept, keptAgain} {
			if _, err := os.Stat(path); err != nil {
				t.Fatal("the list is gone:", err)
			}
		}
	}
	carryKeyrings = (*store.Store).CarryKeyrings

	out, err = carry(t, confirm...)
	if err != nil || !strings.Contains(out, "Carried over: 1\n") || !strings.Contains(out, "without a trace in the old database: 1\n") || !strings.Contains(out, "\nLet nobody") || !strings.Contains(out, "Done.") || carried() != 1 {
		t.Fatalf("carry: %q, %v", out, err)
	}
	for _, secret := range []string{userID, "carried@", version, sealed, store.DefaultOrgID} {
		if strings.Contains(out, secret) {
			t.Fatalf("the output holds %q", secret)
		}
	}
	if out, err = carry(t, confirm...); err != nil || !strings.Contains(out, "Carried over: 0\nAlready the same: 1\n") {
		t.Fatalf("second run: %q, %v", out, err)
	}
	// The servers start on it, and then it is too late to run again.
	if _, err := startCheck(t); err != nil {
		t.Fatal(err)
	}
	if _, err := carry(t, confirm...); !refusedWith(err, "a server has started") {
		t.Fatal(err)
	}
}

func TestCarryKeyringsNeedsPostgres(t *testing.T) {
	commandEnv(t)
	t.Setenv("KYIDENTITY_DATABASE_URL", "")
	t.Setenv(carryFromVariable, "postgres://ky:hunter2@db.example.test/ky")
	if _, err := carry(t); !refusedWith(err, "for PostgreSQL only") || strings.Contains(err.Error(), "hunter2") {
		t.Fatal(err)
	}
}
