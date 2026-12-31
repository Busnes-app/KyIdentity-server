package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func eraseRestored(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runEraseRestored(args, &out, &errOut)
	return out.String(), err
}

// The whole way on PostgreSQL: carry-keyrings writes the list, and this command refuses what isn't
// that list, tries it, does it once and finds it done.
func TestEraseRestoredCommand(t *testing.T) {
	restoredURL, _ := replicaEnv(t)
	oldURL, err := store.PostgresURLForTest(filepath.Join(t.TempDir(), "old"))
	if err != nil {
		t.Fatal(err)
	}
	sessions := 0
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	const gone, stays = "erased-since", "stays-here"
	for _, url := range []string{restoredURL, oldURL} { // the old database is used last
		t.Setenv("KYIDENTITY_DATABASE_URL", url)
		s, err := startCheck(t)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{gone, stays} {
			if err := s.DefaultOrg().CreateUser(&store.User{ID: id, Username: id, Email: id + "@x.test", Role: "user", Status: "active"}); err != nil {
				t.Fatal(err)
			}
		}
		if url == oldURL {
			if err := s.DefaultOrg().DeleteUserAtOnceForTest(gone, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	raw, err := sql.Open("kypg", restoredURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	people := func() (n int) {
		t.Helper()
		if err := raw.QueryRow(`SELECT count(*) FROM users WHERE id IN (?,?)`, gone, stays).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Setenv("KYIDENTITY_DATABASE_URL", restoredURL)
	t.Setenv(carryFromVariable+"_FILE", "")
	t.Setenv(carryFromVariable, oldURL)
	confirm := []string{"--confirm", "localhost", "--reason", "restore-24-Dec"}
	if _, err := fence(t, confirm...); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "again.tsv")
	out, err := carry(t, append(confirm, "--erase-again", file)...)
	if err != nil || !strings.Contains(out, "Erased since and here again: 1 accounts and 0 organisations\n") || !strings.Contains(out, "\nStart no server yet. Go on with `kyidentity erase-restored-accounts`.\n") {
		t.Fatalf("carry: %q, %v", out, err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the list: %v, %v", info, err)
	}
	whole, err := os.ReadFile(file)
	if err != nil || !strings.HasSuffix(string(whole), "\nerase\t"+store.DefaultOrgID+"\t"+gone+"\nend\t1\n") {
		t.Fatalf("the list: %q, %v", whole, err)
	}

	from := func(text string) string {
		t.Helper()
		f, err := os.CreateTemp(dir, "list-*")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}
	refused := func(name, want string, args ...string) {
		t.Helper()
		out, err := eraseRestored(t, args...)
		if !refusedWith(err, want) || strings.Contains(err.Error(), gone) || out != "" || people() != 2 {
			t.Fatalf("%s: %q, %v", name, out, err)
		}
	}
	doIt := append([]string{"--from", file}, confirm...)
	refused("no list", "needs --from", confirm...)
	refused("no such list", "--from", append([]string{"--from", filepath.Join(dir, "none")}, confirm...)...)
	refused("another host", "this is localhost", "--from", file, "--confirm", "id.example.test", "--reason", "restore")
	refused("no reason", "needs --reason", "--from", file, "--confirm", "localhost")
	sessions = 1
	refused("a server still runs", "1 other sessions", doIt...)
	sessions = 0
	text := string(whole)
	refused("a list that was cut off", "not a whole list", append([]string{"--from", from(strings.TrimSuffix(text, "end\t1\n"))}, confirm...)...)
	refused("another server's list", "another server", append([]string{"--from", from(strings.Replace(text, "http://localhost:5867", "http://localhost:5868", 1))}, confirm...)...)
	head := strings.Split(text, "\t")
	refused("another restore's list", "another restore", append([]string{"--from", from(strings.Replace(text, "\t"+head[2]+"\t", "\t1:1\t", 1))}, confirm...)...)

	// One entry that doesn't fit stops the whole list, and only a file names it.
	unknown := from(strings.Replace(text, "end\t1\n", "erase\t"+store.DefaultOrgID+"\tnever-here\nend\t2\n", 1))
	refused("an entry that doesn't fit", unknown+".refused names them", append([]string{"--from", unknown}, confirm...)...)
	names, err := os.ReadFile(unknown + ".refused")
	if want := "reason\torg_id\tuser_id\n" + store.RefusedNoAccount + "\t" + store.DefaultOrgID + "\tnever-here\n"; err != nil || string(names) != want {
		t.Fatalf("the names: %q, %v", names, err)
	}
	if info, err := os.Stat(unknown + ".refused"); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the names: %v, %v", info, err)
	}
	refused("names of an earlier refusal", "were not written", append([]string{"--from", unknown}, confirm...)...)

	if out, err := eraseRestored(t, "--from", file); !refusedWith(err, "trial run") || !strings.Contains(out, "To erase: 1 accounts and 0 organisations\n") || people() != 2 {
		t.Fatalf("trial run: %q, %v", out, err)
	}
	if out, err = eraseRestored(t, doIt...); err != nil || !strings.Contains(out, "Erased: 1 accounts and 0 organisations\n") || !strings.Contains(out, "Done.") || people() != 1 {
		t.Fatalf("run: %q, %v", out, err)
	}
	if strings.Contains(out, gone) || strings.Contains(out, store.DefaultOrgID) {
		t.Fatalf("the output names somebody: %q", out)
	}
	var audits int
	if err := raw.QueryRow(`SELECT count(*) FROM audit_events WHERE action='system.restored_accounts_erased' AND details_json LIKE '%restore-24-Dec%' AND details_json NOT LIKE '%erased-since%'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("%d audit rows, %v", audits, err)
	}
	if out, err = eraseRestored(t, doIt...); err != nil || !strings.Contains(out, "Erased: 0 accounts") || !strings.Contains(out, "earlier run: 1\n") {
		t.Fatalf("second run: %q, %v", out, err)
	}
	if _, err := startCheck(t); err != nil {
		t.Fatal(err)
	}
	if _, err := eraseRestored(t, doIt...); !refusedWith(err, "a server has started") {
		t.Fatal(err)
	}
}

func TestEraseRestoredNeedsPostgres(t *testing.T) {
	commandEnv(t)
	t.Setenv("KYIDENTITY_DATABASE_URL", "")
	if _, err := eraseRestored(t, "--from", "unused"); !refusedWith(err, "for PostgreSQL only") {
		t.Fatal(err)
	}
}

// Half a list of names would look like the whole one, and be in the way of the next run.
func TestEraseRestoredLeavesNoPartOfTheNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.refused")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // can't be written to
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRefused(f, []store.RefusedRow{{Reason: store.RefusedNoAccount, OrgID: "a", UserID: "b"}}); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
}

// What is written comes back as it was, and nothing but a whole list is read.
func TestEraseAgainListFormat(t *testing.T) {
	at := time.Date(2026, 12, 1, 2, 3, 4, 567000000, time.UTC)
	list := store.EraseAgainList{Restore: "3:99", OrgRevision: 7, ErasedRevision: 8, Lines: []store.EraseAgainLine{
		{Kind: store.AgainEndOrg, OrgID: "a"},
		{Kind: store.AgainHolder, OrgID: "b", UserID: "u1"},
		{Kind: store.AgainErase, OrgID: "b", UserID: "u2"},
		{Kind: store.AgainErasedOnly, OrgID: "b", UserID: "u3", At: at},
		{Kind: store.AgainOrgWaits, OrgID: "c", At: at},
		{Kind: store.AgainOrgMissing, OrgID: "d"},
		{Kind: store.AgainCancelled, OrgID: "b", UserID: "u4"},
	}}
	f, err := newOwnerFile(filepath.Join(t.TempDir(), "list"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const issuer = "https://id.example.test"
	if err := writeEraseAgain(f, issuer, list, at); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if got, err := readEraseAgain(strings.NewReader(text), issuer); err != nil || !reflect.DeepEqual(got, list) {
		t.Fatalf("%+v, %v", got, err)
	}
	end := "end\t7\n"
	for name, bad := range map[string]string{
		"empty":            "",
		"heading only":     text[:strings.Index(text, "\n")+1],
		"without its end":  strings.TrimSuffix(text, end),
		"last line cut":    strings.TrimSuffix(text, "\n"),
		"another number":   strings.Replace(text, end, "end\t6\n", 1),
		"more after it":    text + "erase\tb\tu5\n",
		"a line missing":   strings.Replace(text, "erase\tb\tu2\n", "", 1),
		"a line twice":     strings.Replace(text, "org_missing\td\n", "erase\tb\tu2\n", 1),
		"an unknown line":  strings.Replace(text, "org_missing\td", "forget\td", 1),
		"no person":        strings.Replace(text, "erase\tb\tu2", "erase\tb\t", 1),
		"a field too many": strings.Replace(text, "end_org\ta", "end_org\ta\tu1", 1),
		"a bad time":       strings.Replace(text, "org_waits\tc\t2026", "org_waits\tc\tx2026", 1),
		"another format":   strings.Replace(text, eraseAgainFormat, "ky-erase-again/2", 1),
		"a bad position":   strings.Replace(text, "\t7\t8\t", "\t7\tx\t", 1),
	} {
		if bad == text {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := readEraseAgain(strings.NewReader(bad), issuer); err != errNotEraseAgain {
			t.Errorf("%s: %v", name, err)
		}
	}
	list.Lines = []store.EraseAgainLine{{Kind: store.AgainErase, OrgID: "b", UserID: "u\tx"}}
	if err := writeEraseAgain(f, issuer, list, at); err == nil {
		t.Error("a value with a tab was written")
	}
}
