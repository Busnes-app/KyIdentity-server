package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func newSessionFor(s *Store, userID string) (*Session, error) {
	sess := &Session{ID: uuid.NewString(), UserID: userID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	return sess, s.CreateSession(sess)
}

func exportOnly(t *testing.T, s *Store, sess *Session) bool {
	t.Helper()
	on, err := s.SessionExportOnly(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// Who may sign in while an org is not active, and what goes with it: only as an export-only
// session, the same answer for a password reset, the recovery of a guided holder and the
// apps' organisation list. Every reason that isn't known to allow it is closed.
func TestExportOnlySessions(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const later, past = "4102444800", "1000000000"
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kydrive", ClientName: "d", ClientType: "confidential", RedirectURIsJSON: `["https://drive.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	members := map[string]string{"kid": "active", "invited": "pending", "left": "disabled"}
	open := map[string]bool{}
	for _, c := range []struct {
		org, state string
		open       bool
	}{
		{"cancelled", `status='deletion_scheduled',delete_after=` + later, true},
		{"unpaid", `status='deletion_scheduled',status_reason='payment',delete_after=` + later, true},
		{"restored", `status='deletion_scheduled',status_reason='restore_reconciliation',delete_after=` + later, true},
		{"paused", `status='suspended',status_reason='payment'`, true},
		{"blocked", `status='suspended',status_reason='abuse'`, false},
		{"blockedthengoing", `status='deletion_scheduled',status_reason='abuse',delete_after=` + later, false},
		{"unknown", `status='suspended'`, false},
		{"operator", `status='suspended',status_reason='operator'`, false},
		{"operatorgoing", `status='deletion_scheduled',status_reason='operator',delete_after=` + later, false},
		{"held", `status='suspended',status_reason='restore_reconciliation'`, false},
		{"due", `status='deletion_scheduled',delete_after=` + past, false},
	} {
		erasureOrg(t, s, c.org, members)
		tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE,onboarding_deadline=2,onboarding_completed_at=1 WHERE id='`+c.org+`'`,
			`UPDATE users SET hosted_guided=TRUE WHERE id='`+c.org+`-holder'`,
			`UPDATE orgs SET `+c.state+` WHERE id='`+c.org+`'`)
		open[c.org] = c.open
		for user, may := range map[string]bool{"holder": c.open, "kid": c.open, "invited": false, "left": false} {
			user = c.org + "-" + user
			sess, err := newSessionFor(s, user)
			if (err == nil) != may || may && !exportOnly(t, s, sess) {
				t.Errorf("%s: %v, may export %v", user, err, may)
			}
			if err != nil && strings.HasSuffix(user, "-kid") && !errors.Is(err, ErrOrgSuspended) {
				t.Errorf("%s: %v, want ErrOrgSuspended", user, err)
			}
			if n := rowCount(t, s, `SELECT COUNT(*) FROM sessions WHERE user_id='`+user+`'`); (n == 1) != may {
				t.Errorf("%s: %d sessions written", user, n)
			}
			if err != nil {
				continue
			}
			status, err := s.SessionEnrollmentStatus(user, sess.ID)
			if err != nil || !status.ExportOnly || status.PaymentPaused != (c.org == "paused") {
				t.Errorf("%s: status %+v %v", user, status, err)
			}
			if _, _, read, err := s.SessionSubject(sess.SessionTokenHash, time.Hour); err != nil || read == nil || read.PaymentPaused != status.PaymentPaused {
				t.Errorf("%s: session read %+v %v", user, read, err)
			}
		}
		// A password reset goes with the sign-in; an activation never does.
		o := s.Org(OrgID{c.org})
		raw, err := o.IssueAccountToken(c.org+"-kid", "reset", "manual", time.Hour, nil)
		if (err == nil) != c.open {
			t.Errorf("%s: reset link: %v, open %v", c.org, err, c.open)
		}
		if err == nil {
			if _, err := s.RedeemAccountToken(raw, "reset", 1, 0, []byte("fixture-record"), nil); err != nil {
				t.Errorf("%s: reset: %v", c.org, err)
			}
			// The org is blocked for abuse while a link is out.
			if raw, err = o.IssueAccountToken(c.org+"-kid", "reset", "manual", time.Hour, nil); err != nil {
				t.Fatal(err)
			}
			tenancyExec(t, s, `UPDATE orgs SET status_reason='abuse' WHERE id='`+c.org+`'`)
			if _, err := s.RedeemAccountToken(raw, "reset", 1, 1, []byte("fixture-record"), nil); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: reset after the block: %v", c.org, err)
			}
			tenancyExec(t, s, `UPDATE orgs SET `+c.state+` WHERE id='`+c.org+`'`)
			if !strings.Contains(c.state, "status_reason") {
				tenancyExec(t, s, `UPDATE orgs SET status_reason='' WHERE id='`+c.org+`'`)
			}
		}
		if _, err := o.IssueAccountToken(c.org+"-invited", "activation", "manual", time.Hour, nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: activation link: %v", c.org, err)
		}
		if u, err := s.RecoveryPasskeyHolder(c.org + "-holder"); err != nil || (u != nil) != c.open {
			t.Errorf("%s: guided holder's recovery %v %v, open %v", c.org, u != nil, err, c.open)
		}
	}
	// An invitation that was never taken up doesn't count as a member, whatever its status says.
	tenancyExec(t, s, `UPDATE users SET status='active' WHERE id='paused-invited'`)
	if n := rowCount(t, s, `SELECT COUNT(*) FROM users u JOIN orgs o ON o.id=u.org_id WHERE o.id='paused' AND u.status='active' AND `+exportOnlySQL("u", "o")); n != 2 {
		t.Errorf("%d people of the paused org may export, want the holder and the member", n)
	}
	// The holder asked for this one: every other activated member exports, the holder never.
	erasureOrg(t, s, "asked", members)
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='asked'`)
	if _, err := erase(t, s, "asked", "asked-holder", "totp"); err != nil {
		t.Fatal(err)
	}
	open["asked"] = true
	if _, err := newSessionFor(s, "asked-holder"); !errors.Is(err, ErrOrgSuspended) {
		t.Errorf("the holder who asked: %v", err)
	}
	if sess, err := newSessionFor(s, "asked-kid"); err != nil || !exportOnly(t, s, sess) {
		t.Errorf("the other member: %v", err)
	}
	erasureOrg(t, s, "open", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='open'`)
	open["open"] = false
	for _, user := range []string{"open-holder", "open-kid"} {
		if sess, err := newSessionFor(s, user); err != nil || exportOnly(t, s, sess) {
			t.Errorf("%s: %v", user, err)
		}
	}
	// The apps are told the same.
	orgs, err := s.Platform().SuiteOrgs("kydrive", 0, "", 100)
	if err != nil || len(orgs) != len(open) {
		t.Fatalf("%d orgs listed, want %d (%v)", len(orgs), len(open), err)
	}
	for _, o := range orgs {
		if o.Export != open[o.ID] {
			t.Errorf("%s listed with export %v, want %v", o.ID, o.Export, open[o.ID])
		}
	}
	if b, _ := json.Marshal(SuiteOrg{Export: true}); !strings.Contains(string(b), `"export":true`) {
		t.Errorf("wire form %s", b)
	}
	if b, _ := json.Marshal(SuiteOrg{}); strings.Contains(string(b), "export") {
		t.Errorf("wire form without it %s", b)
	}
	// An admitted user refused for another reason (the password changed after the sign-in
	// read it) gets that reason, not org_suspended.
	stale := &Session{ID: uuid.NewString(), UserID: "paused-holder", SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour), ProvenCredential: "an-older-hash"}
	if err := s.CreateSession(stale); !errors.Is(err, ErrAppAccessDenied) {
		t.Errorf("export-eligible user with a changed password: %v, want ErrAppAccessDenied", err)
	}
	// The single-tenant default org is always active.
	u := createTestUserNamed(t, s, "alice")
	if sess, err := newSessionFor(s, u.ID); err != nil || exportOnly(t, s, sess) {
		t.Fatalf("default org: %v", err)
	}
}

// A grant from a full session of an org that stopped being active is refused at every
// choke point: a new code, a new token, and a check of a token already issued.
func TestGrantsNeedAnActiveOrgOrExportOnly(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "home", map[string]string{"kid": "active"})
	if err := s.CreateOAuthClient(&OAuthClient{ID: "c", ClientName: "c", ClientType: "public", RedirectURIsJSON: `["https://example.com/cb"]`, AllowedScopesJSON: "[]", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='c'`,
		`INSERT INTO org_apps(org_id,app_id,enabled) SELECT 'home',id,TRUE FROM app_registry WHERE client_id='c'`)
	full, err := newSessionFor(s, "home-kid")
	if err != nil {
		t.Fatal(err)
	}
	code := func() error {
		return s.CreateAuthorizationCode(&AuthorizationCode{ID: uuid.NewString(), CodeHash: uuid.NewString(), ClientID: "c", UserID: "home-kid", RedirectURI: "https://example.com/cb", SessionID: full.ID, ExpiresAt: time.Now().UTC().Add(time.Minute)})
	}
	token := func() error {
		return s.RecordIssuedToken(&IssuedToken{JTI: uuid.NewString(), UserID: "home-kid", ClientID: "c", ExpiresAt: time.Now().UTC().Add(time.Minute), SessionID: full.ID})
	}
	if err := code(); err != nil {
		t.Fatalf("code in an active org: %v", err)
	}
	if err := token(); err != nil {
		t.Fatalf("token in an active org: %v", err)
	}
	jti := uuid.NewString()
	tenancyExec(t, s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,created_at,session_id) VALUES('`+jti+`','home-kid','c','2100-01-01 00:00:00','2026-01-01 00:00:00','`+full.ID+`')`)
	if revoked, err := s.IsTokenRevoked(jti); err != nil || revoked {
		t.Fatalf("an active org's token reads revoked: %v %v", revoked, err)
	}
	// Billing schedules deletion without revoking (as a stale replica might see it).
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='home'`)
	if revoked, err := s.IsTokenRevoked(jti); err != nil || !revoked {
		t.Fatalf("a token of a non-active org reads live: %v %v", revoked, err)
	}
	if err := token(); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("token from a full session of a non-active org: %v", err)
	}
	if err := code(); !errors.Is(err, ErrAppAccessDenied) {
		t.Fatalf("code from a full session of a non-active org: %v", err)
	}
	// The browser session itself is refused too; resuming the org restores it.
	if got, err := s.GetSessionByTokenHash(full.SessionTokenHash, time.Hour); err != nil || got != nil {
		t.Fatalf("browser session of a non-active org: %+v %v", got, err)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='active', delete_after=NULL WHERE id='home'`)
	if got, err := s.GetSessionByTokenHash(full.SessionTokenHash, time.Hour); err != nil || got == nil {
		t.Fatalf("browser session after the resume: %+v %v", got, err)
	}
}

// An export-only session and its tokens end with the exception itself: at a block for
// abuse, at the deletion date and when the holder asks for the deletion.
func TestExportOnlySessionEndsWithItsReason(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for org, end := range map[string]string{
		"blocked": `UPDATE orgs SET status_reason='abuse' WHERE id='blocked'`,
		"due":     `UPDATE orgs SET delete_after=1000000000 WHERE id='due'`,
	} {
		erasureOrg(t, s, org, map[string]string{"kid": "active"})
		tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled',status_reason='payment',delete_after=4102444800 WHERE id='`+org+`'`)
		sess, err := newSessionFor(s, org+"-kid")
		if err != nil {
			t.Fatal(err)
		}
		jti := uuid.NewString()
		tenancyExec(t, s, `INSERT INTO issued_tokens(jti,user_id,client_id,expires_at,created_at,session_id) VALUES('`+jti+`','`+org+`-kid','c','2100-01-01 00:00:00','2026-01-01 00:00:00','`+sess.ID+`')`)
		for _, live := range []bool{true, false} {
			if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, time.Hour); err != nil || (got != nil) != live {
				t.Errorf("%s: session live %v %v, want %v", org, got != nil, err, live)
			}
			if revoked, err := s.IsTokenRevoked(jti); err != nil || revoked == live {
				t.Errorf("%s: token revoked %v %v, want %v", org, revoked, err, !live)
			}
			if live {
				tenancyExec(t, s, end)
			}
		}
	}
}

// A session that was export-only is whole again once billing resumes its org.
func TestExportOnlyEndsWhenTheOrgResumes(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "billed", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='billed'`)
	sess, err := newSessionFor(s, "billed-holder")
	if err != nil || !exportOnly(t, s, sess) {
		t.Fatalf("scheduled: %v", err)
	}
	if got, err := s.GetSessionByTokenHash(sess.SessionTokenHash, time.Hour); err != nil || got == nil {
		t.Fatalf("export-only browser session: %+v %v", got, err)
	}
	tenancyExec(t, s, `UPDATE orgs SET status='active', delete_after=NULL WHERE id='billed'`)
	if exportOnly(t, s, sess) {
		t.Error("export_only outlived the resume")
	}
	if status, err := s.SessionEnrollmentStatus("billed-holder", sess.ID); err != nil || status.ExportOnly {
		t.Errorf("status after the resume: %+v %v", status, err)
	}
}
