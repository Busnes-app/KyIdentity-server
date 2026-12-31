package main

import (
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
	if d := onlyLogout(t, s); d.Reason != store.LogoutSignInAgain || d.Restored == s.Postgres() {
		t.Fatalf("PostgreSQL %v: %s, restored %v", s.Postgres(), d.Reason, d.Restored)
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

func onlyLogout(t *testing.T, s *store.Store) store.LogoutDelivery {
	t.Helper()
	rows, err := s.DefaultOrg().ListLogoutDeliveries("u1", 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d logouts, %v", len(rows), err)
	}
	return rows[0]
}

// A server of an older release may use another login than the command, or start before the schema is
// updated. The fence still ends everything, and says that the apps aren't told about the restore. A
// run that updated the schema stops once before that.
func TestFenceSaysWhenItsLogoutsAreUnmarked(t *testing.T) {
	for name, older := range map[string]bool{"this release's schema": false, "an older one": true} {
		t.Run(name, func(t *testing.T) {
			replicaEnv(t)
			t.Setenv("KYIDENTITY_REPLICATED", "false")
			open := func() *store.Store {
				cfg, err := config.Load()
				if err != nil {
					t.Fatal(err)
				}
				s, err := openStore(cfg)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			if older {
				store.WithOlderSchemaForTest(func() { _ = open().Close() })
			} else {
				_ = open().Close()
			}
			otherSessions = func(*store.Store, string) (int, error) { return 0, nil } // of this login
			anySessions = func(s *store.Store, app string) (int, error) {
				if old, err := s.SchemaIsOlder(); err != nil || old {
					t.Errorf("counted before the schema was updated: %v", err)
				}
				return 1, nil
			}
			t.Cleanup(func() {
				otherSessions, anySessions = (*store.Store).OtherSessions, (*store.Store).AnyOtherSessions
			})
			// The trial run says it while the sessions can still be closed. This stub is for both.
			seen := anySessions
			anySessions = func(*store.Store, string) (int, error) { return 3, nil }
			if out, err := fence(t); !refusedWith(err, "nothing was changed") || !strings.Contains(out, "3 other sessions use this database. Close them before") {
				t.Fatalf("trial run: %v:\n%s", err, out)
			}
			// A count that fails ends the command before it queues anything.
			if !older {
				anySessions = func(*store.Store, string) (int, error) { return 0, errors.New("no count") }
				if out, err := fence(t, "--confirm", "localhost", "--reason", "restore ticket 1"); !refusedWith(err, "no count") || strings.Contains(out, "Done.") {
					t.Fatalf("failed count: %v:\n%s", err, out)
				}
			}
			anySessions = seen
			if older {
				if out, err := fence(t, "--confirm", "localhost", "--reason", "restore ticket 1"); !refusedWith(err, "1 other sessions use the database") || strings.Contains(out, "Done.") {
					t.Fatalf("right after the update: %v:\n%s", err, out)
				}
			}
			out, err := fence(t, "--confirm", "localhost", "--reason", "restore ticket 1")
			if err != nil || !strings.Contains(out, "Done.") || !strings.Contains(out, plainLogouts(1)) {
				t.Fatalf("%v:\n%s", err, out)
			}
		})
	}
}
