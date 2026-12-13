package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"modernc.org/sqlite"
)

type orgAdmissionCrashFixture struct {
	Path, Org, Transition, User, Session, Proof, Phase string
}

// SQLite exits inside the final audit without running rollback defers. PostgreSQL
// loses its backend inside that write. A client exit after commit loses the ack.
func TestOrgPlanProcessCrash(t *testing.T) {
	if file := os.Getenv("KY_TEST_ORG_ADMISSION_CRASH"); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var f orgAdmissionCrashFixture
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		if f.Phase == "before-commit" && !OnPostgresTest() {
			sqlite.MustRegisterScalarFunction("org_admission_crash", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) { os.Exit(99); return nil, nil })
		}
		s, err := New(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		s.SetOrgAdminAdmission(true)
		if f.Phase == "before-commit" {
			ddl := `CREATE TRIGGER org_admission_crash BEFORE INSERT ON audit_events FOR EACH ROW WHEN NEW.action='org_admin.admitted' BEGIN SELECT org_admission_crash(); END;`
			if s.postgres {
				// Terminate only this test connection, inside its uncommitted audit.
				ddl = `CREATE FUNCTION org_admission_crash() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.action='org_admin.admitted' THEN PERFORM pg_terminate_backend(pg_backend_pid()); RAISE EXCEPTION 'injected crash'; END IF; RETURN NEW; END $$;
 CREATE TRIGGER org_admission_crash BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION org_admission_crash();`
			}
			if _, err := s.db.Exec(ddl); err != nil {
				t.Fatal(err)
			}
		}
		_, err = s.Org(OrgID{f.Org}).AdmitOrgPlan(context.Background(), f.Transition, f.User, f.Session, f.Proof)
		if f.Phase == "before-commit" && s.postgres && err != nil {
			os.Exit(99)
		}
		if err != nil {
			t.Fatal(err)
		}
		if f.Phase != "after-commit" {
			t.Fatal("crash hook did not execute")
		}
		os.Exit(99)
	}
	for _, phase := range []string{"before-commit", "after-commit"} {
		t.Run(phase, func(t *testing.T) {
			s, o, user, setup, transition := oaGuided(t)
			ctx := context.Background()
			if err := o.RecordOrgPlanReady(ctx, transition.ID, "ready", 1); err != nil {
				t.Fatal(err)
			}
			proof, err := o.StageOrgPlanAcceptance(ctx, transition.ID, OrgAdminActor{UserID: user}, setup)
			if err != nil {
				t.Fatal(err)
			}
			f := orgAdmissionCrashFixture{Path: s.path, Org: o.org, Transition: transition.ID, User: user, Session: setup, Proof: proof, Phase: phase}
			// Close the parent handle before crashing a new process on the same DB.
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "crash.json")
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestOrgPlanProcessCrash$", "-test.timeout=2m")
			child.Env = append(os.Environ(), "KY_TEST_ORG_ADMISSION_CRASH="+file, "PUSH_RELAY_URL=", "APNS_RELAY_URL=")
			out, err := child.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 99 {
				t.Fatalf("crash exit=%v: %s", err, out)
			}
			if phase == "before-commit" {
				raw, err := OpenRawForTest(f.Path)
				if err != nil {
					t.Fatal(err)
				}
				drop := `DROP TRIGGER org_admission_crash`
				if OnPostgresTest() {
					drop += ` ON audit_events; DROP FUNCTION org_admission_crash();`
				}
				_, err = raw.Exec(drop)
				raw.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			reopened, err := New(f.Path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			reopened.SetOrgAdminAdmission(true)
			if phase == "before-commit" {
				if count(t, reopened, `SELECT COUNT(*) FROM orgs WHERE id=? AND status='provisioning' AND plan='' AND admin_revision=0`, f.Org) != 1 {
					t.Fatal("uncommitted plan survived process crash")
				}
				if count(t, reopened, `SELECT COUNT(*) FROM users WHERE org_id=? AND id=? AND pending AND status='disabled'`, f.Org, f.User) != 1 {
					t.Fatal("uncommitted activation survived process crash")
				}
				if count(t, reopened, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='accepted'`, f.Org) != 0 {
					t.Fatal("uncommitted grant survived process crash")
				}
			}
			if _, err := reopened.Org(OrgID{f.Org}).AdmitOrgPlan(ctx, f.Transition, f.User, f.Session, f.Proof); err != nil {
				t.Fatal("crash recovery:", err)
			}
			oaPermanent(t, reopened, f.Org)
			if count(t, reopened, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.admitted'`, f.Org) != 1 {
				t.Fatal("process crash created duplicate admission")
			}
		})
	}
}

func TestOrgPlanProviderFailure(t *testing.T) {
	t.Run("before-admission", func(t *testing.T) {
		s, o, _, _, transition := oaGuided(t)
		ctx := context.Background()
		if err := o.CancelOrgPlan(ctx, transition.ID); err != nil {
			t.Fatal(err)
		}
		if count(t, s, `SELECT COUNT(*) FROM org_plan_transitions WHERE org_id=? AND state='compensating'`, o.org) != 1 {
			t.Fatal("uncertain compensation released slot")
		}
		if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND status='provisioning' AND plan=''`, o.org) != 1 {
			t.Fatal("provider failure exposed shared plan")
		}
		if err := o.ConfirmOrgPlanCancelled(ctx, transition.ID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("after-admission", func(t *testing.T) {
		s, o, user := oaLegacy(t)
		oaAdmit(t, s, o, user)
		if _, err := lifecycle(s, "payment-failure", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			return s.Platform().SuspendOrg(tx, now, testCaller, o.org, "payment", 2)
		}); err != nil {
			t.Fatal(err)
		}
		oaPermanent(t, s, o.org)
		if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='accepted'`, o.org) != 1 {
			t.Fatal("post-admission failure deleted appointment")
		}
	})
}
