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
		// one of its members falls under: left as it is, and the server still starts.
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
		if err := s.Org(conflict).SetGroupMembershipForSession("keys-"+c, grouped.ID, true, "", nil); err != nil {
			t.Fatal(err)
		}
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
		if st, err := s.SessionEnrollmentStatus(member.ID, ""); err != nil || !st.Required || st.Deadline > time.Now().Unix() {
			t.Fatalf("business member keeps a grace: %+v %v", st, err)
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
			g := orgPolicy(t, s, o.String())
			if want := name != "conflict"; g.Required != want || want && g.GraceSeconds != 0 {
				t.Fatalf("version 43 %s: %+v", name, g)
			}
		}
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
