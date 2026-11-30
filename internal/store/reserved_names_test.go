package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

type nameCorpus struct {
	Policy     string      `json:"policy"`
	MustBlock  []NameClaim `json:"must_block"`
	MustAllow  []NameClaim `json:"must_allow"`
	Legitimate []struct {
		Value          string `json:"value"`
		StaffException bool   `json:"staff_exception"`
	} `json:"legitimate_baseline"`
}

func readNameCorpus(t *testing.T) nameCorpus {
	t.Helper()
	b, err := os.ReadFile("testdata/reserved-names-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus nameCorpus
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	return corpus
}

func TestReservedNameCorpus(t *testing.T) {
	corpus := readNameCorpus(t)
	p := namePolicy{domains: []string{"shared.example"}}
	for _, set := range []struct {
		claims []NameClaim
		block  bool
	}{{corpus.MustBlock, true}, {corpus.MustAllow, false}} {
		for _, c := range set.claims {
			t.Run(c.Field+"/"+c.Value, func(t *testing.T) {
				ids, _, err := p.matches(c)
				if err != nil || (len(ids) > 0) != set.block {
					t.Fatalf("matches=%v, error=%v, want blocked=%v", ids, err, set.block)
				}
			})
		}
	}
	falsePositives := 0
	for _, c := range corpus.Legitimate {
		ids, _, err := p.matches(NameClaim{Field: nameDisplay, Value: c.Value})
		if err != nil || (len(ids) > 0) != c.StaffException {
			t.Errorf("legitimate %q: matches=%v, err=%v, want staff exception=%v", c.Value, ids, err, c.StaffException)
		}
		if len(ids) > 0 {
			falsePositives++
		}
	}
	t.Logf("policy %s: %d false positives among %d deliberately mixed legitimate names (%0.1f%%; not population estimate)", corpus.Policy, falsePositives, len(corpus.Legitimate), 100*float64(falsePositives)/float64(len(corpus.Legitimate)))
	for _, value := range []string{"a\x00b", "‮ab", "​‌", "\xff"} {
		if _, _, err := p.matches(NameClaim{Field: nameDisplay, Value: value}); !errors.Is(err, errInvalidName) {
			t.Errorf("unsafe or empty %q: got %v", value, err)
		}
	}
}

func nameTestOrg(t *testing.T, s *Store, kind, username string) (OrgID, *User) {
	t.Helper()
	org, err := CreateOrgForTest(s, kind)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{ID: uuid.NewString(), Username: username, Email: username + "@outside.example", DisplayName: "Ordinary Name", Role: "user", Status: "active"}
	if kind == "staff" {
		u.Role = "admin"
	}
	if err := s.Org(org).CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return org, u
}

func TestReservedExceptionFence(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	ctx := context.Background()
	staff, admin := nameTestOrg(t, s, "staff", "manager")
	org, alice := nameTestOrg(t, s, customerKind, "alice")
	otherOrg, bob := nameTestOrg(t, s, customerKind, "bob")
	actor := &AuditEvent{ActorID: admin.ID}
	p := s.Platform()
	const original = "Ordinary Name"

	edit := func(id OrgID, u *User, v string, audit *AuditEvent) error {
		_, err := s.Org(id).EditUser(u.ID, audit, func(next *User) (bool, error) {
			next.DisplayName = v
			return false, nil
		})
		return err
	}
	grant := func(v string) string {
		t.Helper()
		id, err := p.GrantNameException(ctx, staff, NameException{Org: org.id, Target: alice.ID,
			Claim: NameClaim{Field: nameDisplay, Value: v}, Reason: "Verified surname or trading name", Case: "ticket-1"}, actor)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := grant("Appleby")
	for _, tc := range []struct {
		org   OrgID
		u     *User
		value string
	}{{org, alice, "APPLEBY"}, {otherOrg, bob, "Appleby"}} {
		if err := edit(tc.org, tc.u, tc.value, nil); !errors.Is(err, ErrReservedName) {
			t.Fatalf("exception crossed exact value or target: %v", err)
		}
	}
	// An identical value and field on the same target needs fresh approval when another rule matches.
	rule, err := p.EditNameRule(ctx, staff, org.id, "", "Appleby", actor)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Appleby", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("stale exception: %v", err)
	}
	if _, err := p.EditNameRule(ctx, staff, org.id, rule, "", actor); err != nil {
		t.Fatal(err)
	}
	if err := p.RevokeNameException(ctx, staff, id, actor); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Appleby", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("revoked exception: %v", err)
	}
	id = grant("Appleby")
	if _, err := s.db.Exec(`UPDATE reserved_name_exceptions SET expires_at=? WHERE id=?`, time.Now().Unix()-1, id); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Appleby", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("expired exception: %v", err)
	}
	grant("Appleby")
	audit := &AuditEvent{ID: uuid.NewString(), Action: "test.edit", Outcome: "success", CreatedAt: time.Now().UTC()}
	if err := edit(org, alice, original, audit); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Appleby", audit); err == nil {
		t.Fatal("edit with duplicate audit committed")
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='reserved_name.exception_used'`, org.id) != 0 {
		t.Fatal("failed edit left an exception-use audit")
	}
	if err := edit(org, alice, "Appleby", nil); err != nil {
		t.Fatalf("failed audit consumed the exception: %v", err)
	}
	if err := edit(org, alice, "Appleby", nil); err != nil {
		t.Fatalf("unchanged claim needs another grant: %v", err)
	}
	if err := edit(org, alice, original, nil); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Appleby", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("consumed exception reused: %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='reserved_name.exception_used'`, org.id); n != 1 {
		t.Fatalf("got %d successful use audits, want 1", n)
	}
	for i, c := range readNameCorpus(t).Legitimate {
		if c.StaffException {
			grant(c.Value)
		}
		if err := edit(org, alice, c.Value, nil); err != nil {
			t.Errorf("legitimate name %d failed its designated path: %v", i, err)
		}
	}
	if _, _, err := s.SetSuiteEmailDomains([]string{"shared.example"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GrantNameException(ctx, staff, NameException{Org: org.id, Target: alice.ID,
		Claim: NameClaim{Field: nameMailbox, Value: "postmaster@shared.example"}, Reason: "case", Case: "1"}, actor); err == nil {
		t.Fatal("operator mailbox was overridable")
	}
	if _, err := p.GrantNameException(ctx, otherOrg, NameException{Org: org.id, Target: alice.ID,
		Claim: NameClaim{Field: nameDisplay, Value: "Appleby"}, Reason: "case", Case: "1"}, &AuditEvent{ActorID: bob.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("customer called the grant sink: %v", err)
	}
}

func TestReservedReportOnly(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	org, u := nameTestOrg(t, s, customerKind, "legacy")
	foreign, v := nameTestOrg(t, s, customerKind, "foreign")
	if _, err := s.db.Exec(`UPDATE users SET display_name='Meta Support' WHERE id IN (?,?)`, u.ID, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE orgs SET name='Zentri Billing' WHERE id=?`, org.id); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		v := &User{ID: fmt.Sprintf("page-%03d", i), Username: fmt.Sprintf("reader-%d", i), Email: fmt.Sprintf("reader-%d@outside.example", i), Role: "user", DisplayName: "Acme Studio", Status: "active"}
		if err := s.Org(org).CreateUser(v); err != nil {
			t.Fatal(err)
		}
	}
	before, err := s.Org(org).GetUserByID(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.Org(org).ReservedNameReport(context.Background(), "")
	if err != nil || report.Revision != "1.1" || len(report.Matches) != 2 || report.Next == "" || report.Matches[0].Target != org.id || report.Matches[1].Target != u.ID {
		t.Fatalf("report: %+v, %v", report, err)
	}
	pageTwo, err := s.Org(org).ReservedNameReport(context.Background(), report.Next)
	if err != nil || len(pageTwo.Matches) != 0 || pageTwo.Next != "" {
		t.Fatalf("page two: %+v, %v", pageTwo, err)
	}
	after, err := s.Org(org).GetUserByID(u.ID)
	if err != nil || after.DisplayName != before.DisplayName || after.Status != before.Status || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("legacy profile changed: before=%+v after=%+v error=%v", before, after, err)
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=?`, org.id) != 0 || count(t, s, `SELECT COUNT(*) FROM users WHERE org_id=? AND id=? AND display_name='Meta Support'`, foreign.id, v.ID) != 1 {
		t.Fatal("inventory wrote state")
	}
}

func TestReservedHRDirectoryClaim(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	staff, _ := nameTestOrg(t, s, "staff", "staffing")
	c, err := s.Org(staff).CreateSCIMConnector("HR", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePairedSystem(&PairedSystem{ID: "post", Name: "KyPost", SystemType: "kypost", Status: "active", CallbackURL: "https://post.example/sync"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Org(staff).ConfigureHR(HRConnection{ConnectorID: c.ID, SystemID: "post", Domain: "shared.example", WritebackURL: "https://hr.example/writeback", WritebackSecret: "encrypted"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetSuiteEmailDomains([]string{"shared.example"}, nil); err != nil {
		t.Fatal(err)
	}
	w, err := s.ImportHR(c.ID, HRInput{SourceUID: "NEW", PreferredName: "alicia", DisplayName: "Alice", Active: true, SourceVersion: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimHR()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishHR(job, "support@shared.example", ""); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("reserved email reached the directory: %v", err)
	}
	if user, err := s.Org(staff).GetUserByID(w.ID); user != nil || err != nil {
		t.Fatalf("new identity after HR refusal: %+v %v", user, err)
	}
	if err := s.FinishHR(job, "alicia@shared.example", ""); err != nil {
		t.Fatal(err)
	}
}
