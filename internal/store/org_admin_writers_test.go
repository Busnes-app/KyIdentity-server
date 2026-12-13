package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func oaSetAdmission(t *testing.T, s *Store, enabled bool) {
	t.Helper()
	if err := s.SetOrgAdminAdmission(enabled); err != nil {
		t.Fatal(err)
	}
}

func TestOrgPlanPatchAdmissionGuard(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, operation := range []string{"plan-couple", "plan-family", "plan-business", "app-insert", "app-update"} {
			t.Run(fmt.Sprintf("enabled=%t/%s", enabled, operation), func(t *testing.T) {
				t.Parallel()
				s, o, user := oaLegacy(t)
				oaSetAdmission(t, s, false)
				oaExec(t, s, `UPDATE orgs SET plan='personal' WHERE id=?`, o.org)
				oaExec(t, s, `UPDATE org_member_roles SET state='cancelled',grant_revision=grant_revision+1 WHERE org_id=?`, o.org)
				if err := s.CreateOAuthClient(&OAuthClient{ID: "guard-app", ClientName: "Guard app", ClientType: "public", RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
					t.Fatal(err)
				}
				var app string
				if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='guard-app'`).Scan(&app); err != nil {
					t.Fatal(err)
				}
				if operation == "app-update" {
					oaExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) VALUES(?,?,FALSE,'{}')`, o.org, app)
				}
				oaSetAdmission(t, s, enabled)
				var beforePlanRevision, beforeBillingRevision int64
				if err := s.db.QueryRow(`SELECT plan_revision,billing_revision FROM orgs WHERE id=?`, o.org).Scan(&beforePlanRevision, &beforeBillingRevision); err != nil {
					t.Fatal(err)
				}
				on := true
				patch := OrgPatch{Revision: 2}
				if strings.HasPrefix(operation, "plan-") {
					plan := strings.TrimPrefix(operation, "plan-")
					patch.Plan = &plan
				} else {
					patch.Apps = map[string]OrgApp{"guard-app": {Enabled: &on}}
				}
				_, err := lifecycle(s, "patch-guard", func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
					org, _, err := s.Platform().PatchOrg(tx, now, testCaller, o.org, patch)
					return org, err
				})
				if !enabled {
					if err != nil {
						t.Fatal(err)
					}
					if patch.Plan != nil && count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan=?`, o.org, *patch.Plan) != 1 {
						t.Fatal("legacy plan update missing")
					}
					if patch.Apps != nil && count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND app_id=? AND enabled`, o.org, app) != 1 {
						t.Fatal("legacy app enable missing")
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), msgOrgAdminPlan) {
					t.Fatalf("want admission refusal, got %v", err)
				}
				if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='personal' AND plan_revision=? AND billing_revision=?`, o.org, beforePlanRevision, beforeBillingRevision) != 1 {
					t.Fatal("refused patch changed org")
				}
				if count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND app_id=? AND enabled`, o.org, app) != 0 {
					t.Fatal("refused patch enabled app")
				}
				if operation == "app-insert" && count(t, s, `SELECT COUNT(*) FROM org_apps WHERE org_id=? AND app_id=?`, o.org, app) != 0 {
					t.Fatal("refused patch inserted row")
				}
				// Direct SQL uses the same guards, independently of the platform handler.
				var rawErr error
				if patch.Plan != nil {
					_, rawErr = s.db.Exec(`UPDATE orgs SET plan=? WHERE id=?`, *patch.Plan, o.org)
				} else if operation == "app-update" {
					_, rawErr = s.db.Exec(`UPDATE org_apps SET enabled=TRUE WHERE org_id=? AND app_id=?`, o.org, app)
				} else {
					_, rawErr = s.db.Exec(`INSERT INTO org_apps(org_id,app_id,enabled,quotas_json) VALUES(?,?,TRUE,'{}')`, o.org, app)
				}
				if rawErr == nil || !strings.Contains(rawErr.Error(), msgOrgAdminPlan) {
					t.Fatalf("raw writer: %v", rawErr)
				}
				oaAdmit(t, s, o, user)
				if count(t, s, `SELECT COUNT(*) FROM orgs WHERE id=? AND plan='family' AND org_admin_admission='admitted'`, o.org) != 1 {
					t.Fatal("valid admission missing")
				}
			})
		}
	}
}

func oaLifecycleSource(t *testing.T, s *Store, o *OrgStore, kind, target string) string {
	t.Helper()
	c, err := o.CreateSCIMConnector("lifecycle source", nil)
	if err != nil {
		t.Fatal(err)
	}
	if kind == "HR" {
		if err := s.CreatePairedSystem(&PairedSystem{ID: "post", Name: "Post", SystemType: "kypost", CallbackURL: "https://post.example/api/sync/webhook", Status: "active"}, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.ConfigureHR(HRConnection{ConnectorID: c.ID, SystemID: "post", Domain: "example.test", WritebackURL: "https://hr.example/writeback", WritebackSecret: "sealed"}, nil); err != nil {
			t.Fatal(err)
		}
		oaExec(t, s, `INSERT INTO hr_workers(id,connector_id,source_uid,preferred_name,display_name,source_active,source_version,email,state,next_attempt) VALUES(?,?,'source-id','recipient','Private Canary',TRUE,1,'recipient@test.invalid','complete',?)`, target, c.ID, rowTime())
	}
	oaExec(t, s, `UPDATE users SET source_connector_id=?,external_id='source-id',source_active=TRUE WHERE org_id=? AND id=?`, c.ID, o.org, target)
	return c.ID
}

func TestOrgAdminLifecycleAudit(t *testing.T) {
	for _, kind := range []string{"platform-disable", "platform-delete", "local-disable", "local-delete", "SCIM", "HR", "SCIM-delete", "end-schedule", "erasure"} {
		for _, denied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/denied=%t", kind, denied), func(t *testing.T) {
				t.Parallel()
				s, o, user := oaLegacy(t)
				oaAdmit(t, s, o, user)
				oaMember(t, s, o, "recipient")
				g := oaGrant(t, s, o, user, "recipient", true)
				var source string
				if kind == "SCIM" || kind == "HR" || kind == "SCIM-delete" {
					source = oaLifecycleSource(t, s, o, kind, "recipient")
				}
				if denied {
					var original string
					if err := s.db.QueryRow(`SELECT grant_id FROM org_member_roles WHERE org_id=? AND user_id=?`, o.org, user).Scan(&original); err != nil {
						t.Fatal(err)
					}
					rev := oaRevision(t, s, o.org)
					actor := oaActor(t, s, "recipient", orgAdminOperation("end", original, rev)+":2")
					if err := o.EndOrgAdminGrant(context.Background(), actor, original, 2, rev); err != nil {
						t.Fatal(err)
					}
				}
				before := oaRevision(t, s, o.org)
				var err error
				switch kind {
				case "platform-disable", "platform-delete":
					_, _, err = s.Platform().PlatformMemberWrite(context.Background(), o.org, "tok", "lifecycle-write", "lifecycle-write", func(tx *sql.Tx, now time.Time) (int, any, error) {
						if kind == "platform-disable" {
							result, _, err := s.Platform().SetMemberEnabled(tx, now, testCaller, o.org, "recipient", false)
							return 200, result, err
						}
						result, _, err := s.Platform().RemoveMember(tx, now, testCaller, o.org, "recipient")
						return 200, result, err
					})
				case "local-disable":
					_, err = o.EditUser("recipient", nil, func(u *User) (bool, error) { u.Status = "disabled"; return true, nil })
				case "local-delete":
					err = o.DeleteUserWithSyncEvents("recipient", nil)
				case "SCIM":
					_, err = s.UpdateUpstreamUser(source, "recipient", nil, func(u *User) error { u.SourceActive = false; return nil })
				case "SCIM-delete":
					_, err = o.DeleteSCIMConnector(source, true, nil)
				case "HR":
					_, err = s.ImportHR(source, HRInput{SourceUID: "source-id", PreferredName: "recipient", DisplayName: "Private Canary", Active: false, SourceVersion: 2}, nil)
				case "end-schedule":
					_, err = o.EditUser("recipient", nil, func(u *User) (bool, error) { end := rowTime().Add(time.Hour); u.EndsAt = &end; return false, nil })
				case "erasure":
					_, err = erase(t, s, o.org, "recipient", "totp")
				}
				action, outcome := "org_admin.lifecycle_removed", "success"
				if denied {
					action, outcome = "org_admin.lifecycle_refused", "denied"
					if !errors.Is(err, ErrLastOrgAdmin) {
						t.Fatalf("want last-admin refusal: %v", err)
					}
					if oaRevision(t, s, o.org) != before {
						t.Fatal("refusal changed revision")
					}
					if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND grant_id=? AND state='accepted'`, o.org, g.ID) != 1 {
						t.Fatal("refusal removed grant")
					}
				} else if err != nil {
					t.Fatal(err)
				}
				var details string
				if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE org_id=? AND target_id='recipient' AND action=? AND outcome=?`, o.org, action, outcome).Scan(&details); err != nil {
					t.Fatal("missing lifecycle audit", err)
				}
				var d struct {
					Grant  string `json:"grantId"`
					Target string `json:"targetUserId"`
					Cause  string `json:"cause"`
					Before int64  `json:"beforeAdminRevision"`
					After  int64  `json:"afterAdminRevision"`
				}
				if err := json.Unmarshal([]byte(details), &d); err != nil {
					t.Fatal(err)
				}
				if d.Grant != g.ID || d.Target != "recipient" || d.Cause == "" || d.Before < before || d.After < d.Before || strings.Contains(details, "Private Canary") || strings.Contains(details, "@") {
					t.Fatalf("invalid private lifecycle audit: %s", details)
				}
				if denied && (d.Before != before || d.After != before) {
					t.Fatalf("denial revisions: %s", details)
				}
				if !denied && d.After <= d.Before {
					t.Fatalf("removal did not record revision advance: %s", details)
				}
				oaPermanent(t, s, o.org)
			})
		}
	}
}

func TestOrgAdminDueExpiryAudit(t *testing.T) {
	t.Parallel()
	s, o, user := oaLegacy(t)
	oaAdmit(t, s, o, user)
	oaMember(t, s, o, "recipient")
	g := oaGrant(t, s, o, user, "recipient", true)
	end := rowTime().Add(time.Hour)
	if _, err := o.EditUser("recipient", nil, func(u *User) (bool, error) { u.EndsAt = &end; return false, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Platform().RunDueExpiries(end.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND target_id='recipient' AND action='org_admin.lifecycle_removed'`, o.org) != 2 {
		t.Fatal("schedule and due removal need separate audits")
	}
	if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND grant_id=? AND state='revoked'`, o.org, g.ID) != 1 {
		t.Fatal("expiry did not end grant")
	}
}

func TestOrgAdminBulkRefusalAuditRevision(t *testing.T) {
	for _, writer := range []string{"connector", "platform"} {
		t.Run(writer, func(t *testing.T) {
			t.Parallel()
			s, o, user := oaLegacy(t)
			oaAdmit(t, s, o, user)
			oaMember(t, s, o, "recipient")
			oaGrant(t, s, o, user, "recipient", true)
			source := oaLifecycleSource(t, s, o, "SCIM", "recipient")
			oaExec(t, s, `UPDATE users SET source_connector_id=?,external_id='holder-source',source_active=TRUE WHERE org_id=? AND id=?`, source, o.org, user)
			before := oaRevision(t, s, o.org)
			var err error
			if writer == "connector" {
				_, err = o.DeleteSCIMConnector(source, true, nil)
			} else {
				_, _, err = s.Platform().PlatformMemberWrite(context.Background(), o.org, "tok", "bulk-refusal", "bulk-refusal", func(tx *sql.Tx, now time.Time) (int, any, error) {
					for _, target := range []string{user, "recipient"} {
						_, err := updateUserTx(tx, o.org, target, nil, func(_ *sql.Tx, u *User) (bool, error) {
							u.Status, u.LocallyDisabled = "disabled", true
							return true, nil
						})
						if err != nil {
							return 0, nil, err
						}
					}
					return 200, nil, nil
				})
			}
			if !errors.Is(err, ErrLastOrgAdmin) {
				t.Fatalf("want last-admin refusal: %v", err)
			}
			if oaRevision(t, s, o.org) != before {
				t.Fatal("bulk refusal retained an intermediate revision")
			}
			if count(t, s, `SELECT COUNT(*) FROM org_member_roles WHERE org_id=? AND state='accepted'`, o.org) != 2 {
				t.Fatal("bulk refusal removed a grant")
			}
			var details string
			if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE org_id=? AND action='org_admin.lifecycle_refused'`, o.org).Scan(&details); err != nil {
				t.Fatal(err)
			}
			var d struct {
				Before int64 `json:"beforeAdminRevision"`
				After  int64 `json:"afterAdminRevision"`
			}
			if err := json.Unmarshal([]byte(details), &d); err != nil {
				t.Fatal(err)
			}
			if d.Before != before || d.After != before {
				t.Fatalf("audited rolled-back revision: %s", details)
			}
			if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.lifecycle_removed'`, o.org) != 0 {
				t.Fatal("bulk rollback left a success audit")
			}
		})
	}
}

func TestOrgAdminRefusalAuditAfterConcurrentWrite(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		t.Run(fmt.Sprintf("bulk=%t", bulk), func(t *testing.T) {
			t.Parallel()
			s, o, user := oaLegacy(t)
			oaAdmit(t, s, o, user)
			if bulk {
				oaMember(t, s, o, "recipient")
				oaGrant(t, s, o, user, "recipient", true)
			}
			oaMember(t, s, o, "next-admin")
			before := oaRevision(t, s, o.org)
			actor := oaActor(t, s, user, orgAdminOperation("grant", "next-admin", before))
			replicas := replicasOf(t, s, 2)
			other := replicas[1].Org(OrgID{o.org})
			oaSetAdmission(t, replicas[1], true)
			tx, err := o.beginWrite()
			if err != nil {
				t.Fatal(err)
			}
			finish, err := orgAdminRefusalRevisionTx(tx, o.org)
			if err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
			// Exercise the production mutation and rollback seam. A bulk write
			// advances revisions for its first member before the last is refused.
			refused := commitAuditedWrite(tx, o.org, nil, func(tx *sql.Tx) error {
				targets := []string{user}
				if bulk {
					targets = append(targets, "recipient")
				}
				for _, target := range targets {
					_, err := updateUserTx(tx, o.org, target, nil, func(_ *sql.Tx, u *User) (bool, error) { u.Status = "disabled"; return true, nil })
					if err != nil {
						return finish(err)
					}
				}
				return nil
			})
			if !errors.Is(refused, ErrLastOrgAdmin) {
				t.Fatalf("want last-admin refusal: %v", refused)
			}
			var denied *orgAdminLifecycleDenial
			if !errors.As(refused, &denied) || denied.Change.BeforeRevision != before {
				t.Fatalf("refusal lost transaction starting revision: %v", refused)
			}
			// A separate handle commits after refusal/rollback and before the
			// post-rollback audit. No sleeps or race-dependent lock scheduling.
			written := make(chan error, 1)
			go func() {
				_, err := other.IssueOrgAdminGrant(context.Background(), actor, "next-admin", before, rowTime().Add(time.Hour))
				written <- err
			}()
			if err := <-written; err != nil {
				t.Fatal(err)
			}
			observed := oaRevision(t, s, o.org)
			if observed <= before {
				t.Fatal("intervening write did not advance revision")
			}
			if err := s.auditOrgAdminDenial(refused, &AuditEvent{ActorID: "operator"}); !errors.Is(err, ErrLastOrgAdmin) {
				t.Fatal(err)
			}
			var details string
			if err := s.db.QueryRow(`SELECT details_json FROM audit_events WHERE org_id=? AND action='org_admin.lifecycle_refused' AND actor_id='operator'`, o.org).Scan(&details); err != nil {
				t.Fatal(err)
			}
			var d struct {
				Before   int64 `json:"beforeAdminRevision"`
				After    int64 `json:"afterAdminRevision"`
				Observed int64 `json:"observedAdminRevision"`
			}
			if err := json.Unmarshal([]byte(details), &d); err != nil {
				t.Fatal(err)
			}
			if d.Before != before || d.After != before || d.Observed != observed {
				t.Fatalf("denial conflated refusal and audit revisions: %s", details)
			}
			if oaRevision(t, s, o.org) != observed || count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='org_admin.lifecycle_removed'`, o.org) != 0 {
				t.Fatal("refusal audit changed revision or retained a rolled-back success audit")
			}
			oaPermanent(t, s, o.org)
		})
	}
}
