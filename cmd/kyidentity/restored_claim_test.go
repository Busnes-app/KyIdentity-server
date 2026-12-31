package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A start on SQLite has the database to itself, so its restore marks the logouts. On PostgreSQL an
// older server may still run beside it.
func TestStartAfterARestoreMarksLogoutsOnlyOnSQLite(t *testing.T) {
	dir, s := restoredDataDir(t)
	signInToApp(t, s)
	if err := os.WriteFile(filepath.Join(dir, restoreMarkerName), []byte(`{"capsule":"x.kycap"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyRestoreMarker(dir, s, audit.NewLogger(s)); err != nil {
		t.Fatal(err)
	}
	for _, d := range bothLogouts(t, s) {
		if d.Reason != store.LogoutSignInAgain || d.Restored == s.Postgres() {
			t.Fatalf("PostgreSQL %v: %s, restored %v", s.Postgres(), d.Reason, d.Restored)
		}
	}
}

// signInToApp gives u1 a login at an app that takes logouts.
func signInToApp(t *testing.T, s *store.Store) {
	t.Helper()
	c := &store.OAuthClient{ID: "app", ClientName: "App", ClientType: "public", RedirectURIsJSON: `["https://app.example/cb"]`, AllowedScopesJSON: `["openid"]`, BackchannelLogoutURI: "https://app.example/bc", Enabled: true}
	if err := s.CreateOAuthClient(c, nil); err != nil {
		t.Fatal(err)
	}
	apps, _, err := s.ListAppRecords("", 10, 0)
	if err != nil || len(apps) != 1 {
		t.Fatalf("%d apps, %v", len(apps), err)
	}
	if err := s.SetAppPolicy(apps[0].ID, "all_active_users", true, apps[0].Revision, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureClientSession("app", "s1", "u1"); err != nil {
		t.Fatal(err)
	}
}

// bothLogouts are the one of u1's login and the one for all of u1.
func bothLogouts(t *testing.T, s *store.Store) []store.LogoutDelivery {
	t.Helper()
	rows, err := s.DefaultOrg().ListLogoutDeliveries("u1", 0)
	if err != nil || len(rows) != 2 || (rows[0].SID == "") == (rows[1].SID == "") {
		t.Fatalf("logouts %+v, %v", rows, err)
	}
	return rows
}

// Other sessions stop the fence before it writes anything, also the update of an older schema, and it
// names them. With --allow-other-sessions it goes on, and says what its logouts leave out.
func TestFenceStopsBesideOtherSessions(t *testing.T) {
	for name, older := range map[string]bool{"this release's schema": false, "an older one": true} {
		t.Run(name, func(t *testing.T) {
			replicaEnv(t)
			t.Setenv("KYIDENTITY_REPLICATED", "false")
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			open := func() {
				t.Helper()
				s, err := openStore(cfg)
				if err != nil {
					t.Fatal(err)
				}
				_ = s.Close()
			}
			if older {
				store.WithOlderSchemaForTest(open)
			} else {
				open()
			}
			untouched := func(when string) {
				t.Helper()
				s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, "untouched")
				if err != nil {
					t.Fatal(when, err)
				}
				defer s.Close()
				if old, err := s.SchemaIsOlder(); err != nil || old != older {
					t.Fatalf("%s: the schema was updated: %v", when, err)
				}
				if mark, err := s.GetSetting(store.DatabaseMarkSetting); err == nil && strings.Contains(mark, "ending") {
					t.Fatalf("%s: a fence was begun: %s", when, mark)
				}
			}
			n, own := 1, 0
			otherSessions = func(*store.Store, string) (int, error) { return own, nil } // of this login
			anySessions = strangers(&n)
			t.Cleanup(func() {
				otherSessions, anySessions = (*store.Store).OtherSessions, (*store.Store).AnyOtherSessions
			})
			confirm := []string{"--confirm", "localhost", "--reason", "restore ticket 1"}
			names := `pid 4000, login "monitor", application "grafana\n"`
			if out, err := fence(t); !refusedWith(err, "nothing was changed") || !strings.Contains(out, "1 other sessions use this database") || !strings.Contains(out, names) || !strings.Contains(out, unmarkedLoss) {
				t.Fatalf("trial run: %v:\n%s", err, out)
			}
			untouched("a trial run")
			if out, err := fence(t, confirm...); !refusedWith(err, "refusing: 1 other sessions") || !refusedWith(err, names) || !refusedWith(err, unmarkedLoss) || !refusedWith(err, "--allow-other-sessions") || strings.Contains(out, "Done.") {
				t.Fatalf("%v:\n%s", err, out)
			}
			untouched("a refusal")
			own = 1 // a pooler's may be of this login, and so may a server's
			if out, err := fence(t, confirm...); !refusedWith(err, "as the same role") || !refusedWith(err, names) || !refusedWith(err, "--allow-other-sessions") || strings.Contains(out, "Done.") {
				t.Fatalf("of this login: %v:\n%s", err, out)
			}
			untouched("a refusal beside its own login")
			if _, err := fence(t, append(confirm, "--not-a-restore")...); !refusedWith(err, "as the same role") || refusedWith(err, "--allow-other-sessions") {
				t.Fatalf("not a restore: %v", err)
			}
			untouched("a refusal to accept")
			// A count that fails ends the command as well.
			anySessions = func(*store.Store, string) ([]store.DatabaseSession, error) { return nil, errors.New("no count") }
			if out, err := fence(t, append(confirm, "--allow-other-sessions")...); !refusedWith(err, "no count") || strings.Contains(out, "Done.") {
				t.Fatalf("failed count: %v:\n%s", err, out)
			}
			untouched("a failed count")
			anySessions = strangers(&n)
			out, err := fence(t, append(confirm, "--allow-other-sessions")...)
			if err != nil || !strings.Contains(out, "Done.") || !strings.Contains(out, plainLogouts(1)) || !strings.Contains(out, "WARNING: 1 of the other sessions") || !strings.Contains(out, "Every KyIdentity server has to be stopped") {
				t.Fatalf("%v:\n%s", err, out)
			}
		})
	}
}

// kyidentity restore goes on beside other sessions, but names them and says what is lost while they can
// still be closed, before anything is written.
func TestRestoreWarnsAboutOtherSessionsFirst(t *testing.T) {
	looked := 0
	sessionsOn = func(url, app string) ([]store.DatabaseSession, error) {
		looked++
		return strangers(&looked)(nil, app)
	}
	t.Cleanup(func() { sessionsOn = store.SessionsOn })
	capsule := filepath.Join(t.TempDir(), "missing.kycap")
	args := []string{"-capsule", capsule, "-to", filepath.Join(t.TempDir(), "to"), "-expect-digest", strings.Repeat("0", 64)}
	for url, want := range map[string]int{"postgres://nobody@127.0.0.1:1/none": 1, "": 0} {
		looked = 0
		t.Setenv("KYIDENTITY_DATABASE_URL", url)
		t.Setenv("KYIDENTITY_DATABASE_URL_FILE", "")
		var out, errOut bytes.Buffer
		if err := restoreCommand(args, strings.NewReader(""), &out, &errOut, false); err == nil {
			t.Fatal("a missing capsule was restored")
		}
		said := errOut.String()
		if looked != want || strings.Contains(said, unmarkedLoss) != (want == 1) || strings.Contains(said, `login "monitor"`) != (want == 1) {
			t.Fatalf("%q: looked %d times:\n%s", url, looked, said)
		}
	}
}
