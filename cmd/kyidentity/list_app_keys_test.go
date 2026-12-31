package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func listKeys(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runListAppKeys(args, &out, &errOut)
	return out.String(), err
}

func addClient(t *testing.T, s *store.Store, id string) {
	t.Helper()
	if err := s.CreateOAuthClient(&store.OAuthClient{ID: id, ClientName: id, ClientType: "public", RedirectURIsJSON: `["https://x.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
}

// The file on both databases, and everything that must leave none behind.
func TestListAppKeysCommand(t *testing.T) {
	cfg, _ := commandInstance(t, false)
	sessions := 0
	otherSessions = func(*store.Store, string) (int, error) { return sessions, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	s, err := store.NewTest(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addClient(t, s, "vault")
	if err := s.DefaultOrg().CreateUser(&store.User{ID: "left", Username: "left", Email: "left@x.test", Role: "user", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().DeleteUserAtOnceForTest("left", nil); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	list := filepath.Join(dir, "keys.tsv")
	out, err := listKeys(t, "--client", "vault", "--out", list)
	if err != nil || out != "Rows written: 1\n" {
		t.Fatalf("%q %v", out, err)
	}
	raw, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(raw), "\n")
	h := strings.Split(head, "\t")
	if len(h) != 4 || h[0] != "ky-app-keys/1" || h[1] != cfg.IssuerURL || h[2] != "vault" {
		t.Fatalf("heading %q", head)
	}
	if at, err := time.Parse(time.RFC3339, h[3]); err != nil || !strings.HasSuffix(h[3], "Z") || time.Since(at) > time.Minute {
		t.Fatalf("time %q: %v", h[3], err)
	}
	if want := store.DefaultOrgID + "\tleft\t0\tdeleted\nend\t1\n"; rest != want {
		t.Fatalf("got %q, want %q", rest, want)
	}
	if info, err := os.Stat(list); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode(), err)
	}

	// A file that is there already stays as it is.
	if _, err := listKeys(t, "--client", "vault", "--out", list); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if again, err := os.ReadFile(list); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("the older list was changed: %v", err)
	}

	none := filepath.Join(dir, "none.tsv")
	refused := func(name, want string, args ...string) {
		t.Helper()
		out, err := listKeys(t, args...)
		if !refusedWith(err, want) || out != "" {
			t.Fatalf("%s: %q %v", name, out, err)
		}
		if _, err := os.Stat(none); !os.IsNotExist(err) {
			t.Fatalf("%s left a file: %v", name, err)
		}
	}
	refused("no client", "needs --client", "--out", none)
	refused("no file", "needs --client", "--client", "vault")
	refused("an unknown client", `"nobody"`, "--client", "nobody", "--out", none)
	sessions = 1
	refused("a running server", "1 other sessions", "--client", "vault", "--out", none)
	sessions = 0
	listAppKeys = func(_ *store.Store, _ context.Context, _ string, fn func(store.AppKeyEntry) error) error {
		if err := fn(store.AppKeyEntry{OrgID: "o", UserID: "u", Version: 1, State: store.AppKeyLive}); err != nil {
			return err
		}
		return errors.New("connection lost")
	}
	t.Cleanup(func() { listAppKeys = (*store.Store).ListAppKeys })
	refused("a read that breaks off", "connection lost", "--client", "vault", "--out", none)
	listAppKeys = func(_ *store.Store, _ context.Context, _ string, fn func(store.AppKeyEntry) error) error {
		return fn(store.AppKeyEntry{OrgID: "o", UserID: "u\tlive", Version: 1, State: store.AppKeyLive})
	}
	refused("a value with a tab", "tab-separated", "--client", "vault", "--out", none)
}

type brokenWriter struct{ left int }

func (w *brokenWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		n := w.left
		w.left = 0
		return n, io.ErrShortWrite
	}
	w.left -= len(p)
	return len(p), nil
}

// A write that breaks off anywhere is an error, also when only the closing line is missing.
func TestListAppKeysInterruptedWrite(t *testing.T) {
	listAppKeys = func(_ *store.Store, _ context.Context, _ string, fn func(store.AppKeyEntry) error) error {
		for range 500 {
			if err := fn(store.AppKeyEntry{OrgID: "org", UserID: "user", Version: 1, State: store.AppKeyLive}); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { listAppKeys = (*store.Store).ListAppKeys })
	var whole bytes.Buffer
	if rows, err := writeAppKeyList(&whole, nil, "https://id.example.test", "vault", time.Unix(0, 0)); err != nil || rows != 500 || !strings.HasSuffix(whole.String(), "\nend\t500\n") {
		t.Fatal(rows, err)
	}
	for _, room := range []int{0, 100, 5000, whole.Len() - 1} {
		if _, err := writeAppKeyList(&brokenWriter{room}, nil, "https://id.example.test", "vault", time.Unix(0, 0)); err == nil {
			t.Fatalf("room for %d of %d bytes: no error", room, whole.Len())
		}
	}
}

// On PostgreSQL it runs on a restored database, before and after the fence, and changes nothing
// a later start looks at.
func TestListAppKeysOnARestoredDatabase(t *testing.T) {
	replicaEnv(t)
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	s, err := startCheck(t)
	if err != nil {
		t.Fatal(err)
	}
	addClient(t, s, "vault")
	if err := s.SetSetting(store.DatabaseMarkSetting, `{"timeline":999999,"at":1}`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(name string) {
		t.Helper()
		if _, err := listKeys(t, "--client", "vault", "--out", filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	run("before")
	if err := checkDatabaseMark(s, func(string, ...any) {}); !errors.Is(err, store.ErrDatabaseRewound) {
		t.Fatalf("the list counted as a fence: %v", err)
	}
	if out, err := fence(t, "--confirm", "localhost", "--reason", "restore-30-Dec"); err != nil {
		t.Fatal(out, err)
	}
	run("after")
	if _, err := s.GetSetting(config.ReplicaConfigSetting); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the list counted as a start: %v", err)
	}
	t.Setenv("KYIDENTITY_TENANCY", "multi")
	if _, err := listKeys(t, "--client", "vault", "--out", filepath.Join(dir, "other")); err == nil {
		t.Fatal("another tenancy mode was accepted")
	}
}
