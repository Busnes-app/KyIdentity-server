package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func planOrg(t *testing.T, s *Store, ref, plan string) (*PlatformOrg, *User) {
	t.Helper()
	var org *PlatformOrg
	_, _, err := s.Platform().PlatformWrite(context.Background(), "tok", "create-"+ref, "h-"+ref, func(tx *sql.Tx, now time.Time) (int, any, error) {
		status, o, _, err := s.Platform().CreateOrg(tx, now, testCaller, NewOrg{Name: "Org " + ref, HomeRegion: "us-east-2", Plan: plan, MaxSeats: 5,
			StorageBytes: 10 << 30, HolderEmail: ref + "-holder@example.test", HolderName: "H", BillingRef: ref, Revision: 1}, "hash-"+ref)
		org = o
		return status, o, err
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.GetUserByEmail(ref + "-holder@example.test")
	if err != nil || h == nil {
		t.Fatal(h, err)
	}
	return org, h
}

func orgPolicy(t *testing.T, s *Store, org string) EnrollmentPolicy {
	t.Helper()
	p, err := (&OrgStore{s: s, org: org}).OrgEnrollmentPolicies()
	if err != nil || len(p) != 1 {
		t.Fatal(p, err)
	}
	return p[0]
}

// Owner, 10 Dec 2026: every hosted plan, an unknown one included, requires a second
// factor with no grace, and a plan change never relaxes it.
func TestHostedTwoStepEveryPlan(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	for _, plan := range []string{"business", "personal", "couple", "family", "something-new"} {
		org, holder := planOrg(t, s, "p-"+plan, plan)
		if p := orgPolicy(t, s, org.ID); !p.Required || p.GraceSeconds != 0 {
			t.Fatalf("%s: policy %+v", plan, p)
		}
		st, err := s.SessionEnrollmentStatus(holder.ID, "")
		if err != nil || !st.Required || st.Deadline > time.Now().Unix() {
			t.Fatalf("%s: holder status %+v %v", plan, st, err)
		}
	}
	org, _ := planOrg(t, s, "moves", "business")
	for _, plan := range []string{"family", "personal"} {
		next, err := lifecycle(s, "to-"+plan, func(tx *sql.Tx, now time.Time) (*PlatformOrg, error) {
			o, _, err := s.Platform().PatchOrg(tx, now, testCaller, org.ID, OrgPatch{Revision: org.Revision + 1, Plan: &plan})
			return o, err
		})
		if err != nil {
			t.Fatal(err)
		}
		org = next
		if p := orgPolicy(t, s, org.ID); !p.Required || p.GraceSeconds != 0 {
			t.Fatalf("plan change to %s relaxed the policy %+v", plan, p)
		}
	}
}

// No hosted org's administrator can switch two-step off or give it a grace period.
func TestHostedTwoStepCannotBeRelaxed(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	for _, plan := range []string{"business", "personal", "couple", "family"} {
		org, _ := planOrg(t, s, "r-"+plan, plan)
		p := orgPolicy(t, s, org.ID)
		for _, change := range []func(*EnrollmentPolicy){
			func(p *EnrollmentPolicy) { p.Required = false },
			func(p *EnrollmentPolicy) { p.GraceSeconds = 86400 },
		} {
			q := p
			change(&q)
			if err := s.SetEnrollmentPolicy(q, "", nil); !errors.Is(err, ErrEnrollmentPolicy) {
				t.Fatalf("%s relaxed: %+v %v", plan, q, err)
			}
		}
		if got := orgPolicy(t, s, org.ID); !got.Required || got.GraceSeconds != 0 || got.Revision != p.Revision {
			t.Fatalf("%s policy changed %+v", plan, got)
		}
	}
}

// Schema version 40 moved existing hosted orgs to the 5 Dec plan default and kept an
// administrator's explicit consumer choice. Version 43 then requires every live hosted org
// with no grace, ends members' OAuth grants and changes nothing when run again. A
// self-hosted database is left alone by both.
func TestHostedTwoStepMigration(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	for _, multi := range []bool{true, false} {
		for len(migrations) > 0 && migrations[len(migrations)-1].version >= 40 {
			migrations = migrations[:len(migrations)-1]
		}
		path := filepath.Join(t.TempDir(), "twostep.db")
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		if multi {
			if err := s.SetSetting(TenancySetting, "multi"); err != nil {
				t.Fatal(err)
			}
		}
		orgs := map[string]OrgID{}
		for _, name := range []string{"business", "family-default", "personal-guided", "couple-chosen-on", "couple-chosen-off", "unknown"} {
			o, err := CreateOrgForTest(s, customerKind)
			if err != nil {
				t.Fatal(err)
			}
			orgs[name] = o
		}
		set := func(name, plan string, required bool, grace, revision int) {
			t.Helper()
			if _, err := s.db.Exec(`UPDATE orgs SET plan=? WHERE id=?`, plan, orgs[name].String()); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`INSERT INTO enrollment_policies(scope) VALUES(?) ON CONFLICT DO NOTHING`, "org:"+orgs[name].String()); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`UPDATE enrollment_policies SET required=?,grace_seconds=?,revision=? WHERE scope=?`, required, grace, revision, "org:"+orgs[name].String()); err != nil {
				t.Fatal(err)
			}
		}
		set("business", "business", true, 14*86400, 2) // the old platform default
		set("family-default", "family", true, 14*86400, 2)
		set("personal-guided", "personal", true, 0, 2)
		set("couple-chosen-on", "couple", true, 3600, 5)
		set("couple-chosen-off", "couple", false, 0, 3)
		set("unknown", "", false, 0, 1)
		// A Business org whose TOTP-only policy conflicts with a passkey-only group policy
		// one of its members falls under. Version 40 leaves it as it is and the server still
		// starts; version 43 widens both policies to every factor and requires it.
		conflict, err := CreateOrgForTest(s, customerKind)
		if err != nil {
			t.Fatal(err)
		}
		orgs["conflict"] = conflict
		set("conflict", "business", false, 0, 3)
		c := conflict.String()[:8]
		grouped := &User{ID: "grouped-" + c, Username: "grouped-" + c, DisplayName: "G", Email: "g-" + c + "@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
		if err := s.Org(conflict).CreateUser(grouped); err != nil {
			t.Fatal(err)
		}
		if err := s.Org(conflict).CreateGroup(&Group{ID: "keys-" + c, Name: "keys-" + c}, nil); err != nil {
			t.Fatal(err)
		}
		// Today's reconcileResourcesTx reads refused_at (version 41); lend it for the
		// pre-40 fixture and drop it before the real upgrade runs version 41.
		refusedType := "DATETIME"
		if s.postgres {
			refusedType = "TIMESTAMPTZ"
		}
		if _, err := s.db.Exec(`ALTER TABLE account_sync_events ADD COLUMN refused_at ` + refusedType); err != nil {
			t.Fatal(err)
		}
		takeBack := lendLogoutReason(t, s)
		// Its access check reads app_session_links and had_logout_receiver (version 61) too:
		// lend and drop them likewise.
		if _, err := s.db.Exec(`ALTER TABLE oauth_clients ADD COLUMN had_logout_receiver BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`CREATE TABLE app_session_links (sid TEXT, client_id TEXT, user_id TEXT, ended_at BIGINT)`); err != nil {
			t.Fatal(err)
		}
		if err := s.Org(conflict).SetGroupMembershipForSession("keys-"+c, grouped.ID, true, "", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`DROP TABLE app_session_links`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`ALTER TABLE oauth_clients DROP COLUMN had_logout_receiver`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`ALTER TABLE account_sync_events DROP COLUMN refused_at`); err != nil {
			t.Fatal(err)
		}
		takeBack()
		if _, err := s.db.Exec(`UPDATE enrollment_policies SET allowed_mask=1 WHERE scope=?`, "org:"+conflict.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE enrollment_policies SET required=TRUE,allowed_mask=4 WHERE scope=?`, "group:keys-"+c); err != nil {
			t.Fatal(err)
		}
		member := &User{ID: "member-" + orgs["business"].String()[:8], Username: "member-" + orgs["business"].String()[:8], DisplayName: "M",
			Email: "m-" + orgs["business"].String()[:8] + "@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
		if err := s.Org(orgs["business"]).CreateUser(member); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO enrollment_deadlines(user_id,scope,due_at) VALUES(?,?,?) ON CONFLICT(user_id,scope) DO UPDATE SET due_at=excluded.due_at`, member.ID, "org:"+orgs["business"].String(), time.Now().Add(10*24*time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
		before := map[string]EnrollmentPolicy{}
		for name, o := range orgs {
			before[name] = orgPolicy(t, s, o.String())
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		migrations = saved
		for migrations[len(migrations)-1].version > 40 {
			migrations = migrations[:len(migrations)-1]
		}
		s, err = New(path)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]EnrollmentPolicy{}
		for name, o := range orgs {
			got[name] = orgPolicy(t, s, o.String())
		}
		if !multi {
			s.Close()
			migrations = saved
			if s, err = New(path); err != nil {
				t.Fatal(err)
			}
			for name, o := range orgs {
				if b, g := before[name], orgPolicy(t, s, o.String()); b.Required != g.Required || b.GraceSeconds != g.GraceSeconds || b.Revision != g.Revision {
					t.Fatalf("self-hosted %s changed: %+v -> %+v", name, b, g)
				}
			}
			s.Close()
			continue
		}
		for name, want := range map[string]struct {
			required bool
			grace    int64
		}{"conflict": {false, 0}, "business": {true, 0}, "family-default": {false, 14 * 86400}, "personal-guided": {false, 0}, "couple-chosen-on": {true, 3600}, "couple-chosen-off": {false, 0}, "unknown": {true, 0}} {
			if g := got[name]; g.Required != want.required || g.GraceSeconds != want.grace {
				t.Fatalf("%s: %+v", name, g)
			}
		}
		// Schema is pinned at version 40 here (before migration 52 adds *_v2 views); check
		// enrollment_requirements directly just as a version-40 binary would.
		var req bool
		var due int64
		if err := s.db.QueryRow(`SELECT required, due_at FROM enrollment_requirements WHERE user_id=?`, member.ID).Scan(&req, &due); err != nil || !req || due > time.Now().Unix() {
			t.Fatalf("business member keeps a grace: required=%v due=%d err=%v", req, due, err)
		}
		famMember := &User{ID: "fam-" + orgs["family-default"].String()[:8], Username: "fam-" + orgs["family-default"].String()[:8], DisplayName: "F",
			Email: "f-" + orgs["family-default"].String()[:8] + "@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
		if err := s.Org(orgs["family-default"]).CreateUser(famMember); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO issued_tokens(jti,user_id,client_id,expires_at) VALUES('jti-fam2',?,'app',?)`, famMember.ID, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		migrations = saved
		if s, err = New(path); err != nil {
			t.Fatal(err)
		}
		for name, o := range orgs {
			if g := orgPolicy(t, s, o.String()); !g.Required || g.GraceSeconds != 0 {
				t.Fatalf("version 43 left %s optional: %+v", name, g)
			}
		}
		if g := orgPolicy(t, s, conflict.String()); len(g.AllowedMethods) != 3 {
			t.Fatalf("conflicting org policy not widened: %+v", g)
		}
		if g, err := s.GroupEnrollmentPolicy("keys-" + c); err != nil || !g.Required || len(g.AllowedMethods) != 3 {
			t.Fatalf("conflicting group policy not widened: %+v %v", g, err)
		}
		requireFactorOnly(t, s, grouped.ID, 3)
		if st, err := s.SessionEnrollmentStatus(famMember.ID, ""); err != nil || !st.Required || st.Deadline > time.Now().Unix() {
			t.Fatalf("family member keeps a grace: %+v %v", st, err)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM issued_tokens WHERE jti='jti-fam2' AND revoked_at IS NULL`); n != 0 {
			t.Fatal("version 43 left a family member's OAuth grant live")
		}
		// Run twice: nothing moves.
		after := map[string]EnrollmentPolicy{}
		for name, o := range orgs {
			after[name] = orgPolicy(t, s, o.String())
		}
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := migrateRequireTwoStep(tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		for name, o := range orgs {
			if g, a := orgPolicy(t, s, o.String()), after[name]; g.Required != a.Required || g.GraceSeconds != a.GraceSeconds || g.Revision != a.Revision {
				t.Fatalf("second run moved %s: %+v -> %+v", name, a, g)
			}
		}
		s.Close()
	}
}

// requireFactorOnly checks that user must enroll from allowed factors and that a session
// signed in with TOTP has full access only when TOTP is one of them.
func requireFactorOnly(t *testing.T, s *Store, user string, allowed int) {
	t.Helper()
	if err := s.SetMFAMethod(&MFAMethod{ID: "totp-" + user, UserID: user, MethodType: "totp", EncryptedSecret: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	for _, sess := range []struct {
		id     string
		factor bool
	}{{"pw-" + user, false}, {"totp-" + user, true}} {
		ev := AuthenticationEvidence{PrimaryAuthenticatedAt: &at}
		if sess.factor {
			ev.FactorAuthenticatedAt, ev.FactorMethod = &at, "totp"
		}
		if err := s.CreateSession(&Session{ID: sess.id, UserID: user, SessionTokenHash: sess.id, ExpiresAt: at.Add(time.Hour), AuthenticationEvidence: ev}); err != nil {
			t.Fatal(err)
		}
		st, err := s.SessionEnrollmentStatus(user, sess.id)
		if err != nil || !st.Required || len(st.AllowedMethods) != allowed {
			t.Fatalf("%s: %+v %v", sess.id, st, err)
		}
		if want := !sess.factor || allowed == 0; st.Restricted != want {
			t.Fatalf("%s: restricted=%v, want %v (%+v)", sess.id, st.Restricted, want, st)
		}
	}
}

// A hosted org can't reach a state where its policies share no factor: whichever of the
// org and group policies is set second is refused, and the org stays required.
func TestHostedTwoStepConflictingPoliciesRefused(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	platformTestTokenRow(t, s)
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	for i, orgFirst := range []bool{true, false} {
		ref := []string{"cf-org", "cf-group"}[i]
		org, holder := planOrg(t, s, ref, "family")
		o := &OrgStore{s: s, org: org.ID}
		if err := o.CreateGroup(&Group{ID: ref + "-g", Name: ref + "-g"}, nil); err != nil {
			t.Fatal(err)
		}
		if err := o.SetGroupMembershipForSession(ref+"-g", holder.ID, true, "", nil); err != nil {
			t.Fatal(err)
		}
		orgScope, groupScope := "org:"+org.ID, "group:"+ref+"-g"
		setOrg := func() error {
			p := orgPolicy(t, s, org.ID)
			p.AllowedMethods = []string{"totp"}
			return s.SetEnrollmentPolicy(p, "", nil)
		}
		setGroup := func() error {
			p, err := s.GroupEnrollmentPolicy(ref + "-g")
			if err != nil {
				return err
			}
			p.Required, p.AllowedMethods = true, []string{"webauthn"}
			return s.SetEnrollmentPolicy(p, "", nil)
		}
		// The first policy is seeded directly: a store edit needs an administrator session.
		seed, seedScope, second := `UPDATE enrollment_policies SET allowed_mask=1 WHERE scope=?`, orgScope, setGroup
		if !orgFirst {
			seed, seedScope, second = `UPDATE enrollment_policies SET required=TRUE,allowed_mask=4 WHERE scope=?`, groupScope, setOrg
		}
		if _, err := s.db.Exec(seed, seedScope); err != nil {
			t.Fatal(err)
		}
		if err := second(); !errors.Is(err, ErrEnrollmentPolicy) {
			t.Fatalf("%s: conflicting policy accepted: %v", ref, err)
		}
		if p := orgPolicy(t, s, org.ID); !p.Required || p.GraceSeconds != 0 {
			t.Fatalf("%s: org relaxed %+v", ref, p)
		}
		if st, err := s.SessionEnrollmentStatus(holder.ID, ""); err != nil || !st.Required || len(st.AllowedMethods) != 1 {
			t.Fatalf("%s: holder %+v %v", ref, st, err)
		}
	}
}

// A conflict version 43 can't widen away still leaves the org required: its members get
// only the enrollment session, never a password-only full one. Only the platform-wide
// policies can cause one, for an administrator; a customer org has none, so the test
// makes one with SQL.
func TestRequireTwoStepFailsClosed(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.SetSetting(TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	org, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	c := org.String()[:8]
	admin := &User{ID: "adm-" + c, Username: "adm-" + c, DisplayName: "A", Email: "a-" + c + "@test.invalid", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.Org(org).CreateUser(admin); err != nil {
		t.Fatal(err)
	}
	promote := `DROP TRIGGER users_staff_admin_update; UPDATE users SET role='admin' WHERE id='` + admin.ID + `'`
	if s.postgres {
		promote = `ALTER TABLE users DISABLE TRIGGER users_staff_admin_update; UPDATE users SET role='admin' WHERE id='` + admin.ID + `'; ALTER TABLE users ENABLE TRIGGER users_staff_admin_update`
	}
	for _, q := range []string{
		promote,
		`INSERT INTO enrollment_policies(scope) VALUES('org:` + org.String() + `') ON CONFLICT DO NOTHING`,
		`UPDATE enrollment_policies SET required=FALSE,grace_seconds=0 WHERE scope='org:` + org.String() + `'`,
		`UPDATE enrollment_policies SET required=TRUE,allowed_mask=1 WHERE scope='organization'`,
		`UPDATE enrollment_policies SET required=TRUE,allowed_mask=4 WHERE scope='administrators'`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := requireTwoStepTx(tx, org.String(), true); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if p := orgPolicy(t, s, org.String()); !p.Required || p.GraceSeconds != 0 {
		t.Fatalf("org left optional: %+v", p)
	}
	requireFactorOnly(t, s, admin.ID, 0)
}
