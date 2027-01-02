package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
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
	t.Parallel()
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
	if keys, err := reservedKeys("Ｍｅｔａ"); err != nil || keys[0] != "meta" {
		t.Fatalf("literal compatibility key: %v %v", keys, err)
	}
	// A reserved word is compared as it is written: "Ian" reserves neither "Lan" nor "Iane".
	reserved, err := reservedKeys("Ian")
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]bool{"IAN": true, "Lan": false, "Iane": false} {
		if keys, err := nameKeys(value); err != nil || matchReserved(keys, reservedRule{keys: reserved}) != want {
			t.Errorf("%q against a reserved Ian: want %v, error %v", value, want, err)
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

// A listed name is refused alone and never inside a longer one, and it says nothing about an
// address on the customer's own domain or about the domain itself.
func TestReservedWholeNames(t *testing.T) {
	t.Parallel()
	p := namePolicy{domains: []string{"shared.example"}, custom: []string{"theircompany.example"}}
	listed := 0
	for _, rule := range reservedDefaults {
		if strings.Contains(rule.id, ",") {
			t.Errorf("rule ID %q has a comma, which parts the IDs of an exception", rule.id)
		}
		name, ok := strings.CutPrefix(rule.id, reservedNamePrefix)
		if !ok {
			continue
		}
		listed++
		if rule.operator || rule.contains || rule.words {
			t.Errorf("%s: %+v, want the whole name only", rule.id, rule)
		}
		for value, want := range map[string]bool{name: true, strings.ToUpper(name): true, name + "ia": false, name + " Ohio": false, "Old " + name: false} {
			ids, _, err := p.matches(NameClaim{Field: nameDisplay, Value: value})
			if err != nil || slices.Contains(ids, rule.id) != want {
				t.Errorf("%q: %v, %v; want %s=%v", value, ids, err, rule.id, want)
			}
		}
	}
	if listed != len(strings.Split(reservedNames, ",")) {
		t.Errorf("%d listed names", listed)
	}
	for address, want := range map[string]bool{"supportteam@theircompany.example": false, "amazon@theircompany.example": false, "supportteam@shared.example": true} {
		if ids, _, err := p.matches(NameClaim{Field: nameNative, Value: address}); err != nil || (len(ids) > 0) != want {
			t.Errorf("%s: %v, %v; want refused=%v", address, ids, err, want)
		}
	}
}

// A name gives nothing of its own to the marks, and they stay what they are when it is folded.
func TestReservedWordMarks(t *testing.T) {
	t.Parallel()
	for _, r := range []rune{wordEnd, partEnd, partOpen, scriptEnd, scriptOpen} {
		if !partsWords(r) || lookAlike(nameLetters(string(r))) != string(r) || unicode.IsPunct(r) != (r != partOpen && r != scriptOpen) {
			t.Errorf("%U can't be a mark", r)
		}
	}
}

// spellings are all the ways to write word with any of its letters from one of alphabets.
func spellings(word string, alphabets ...map[rune]string) []string {
	all := []string{""}
	for _, letter := range word {
		var next []string
		for _, start := range all {
			next = append(next, start+string(letter))
			for _, alphabet := range alphabets {
				if other := alphabet[letter]; other != "" {
					next = append(next, start+other)
				}
			}
		}
		all = next
	}
	return all
}

var (
	digitFor    = map[rune]string{'a': "4", 'e': "3", 'i': "1", 'l': "1", 's': "5", 't': "7"}
	cyrillicFor = map[rune]string{'a': "\u0430", 'e': "\u0435", 'i': "\u0456", 'p': "\u0440", 's': "\u0455"}
)

// However its letters are written, a brand is a word of its own beside a word of another script.
func TestReservedBrandBesideOtherScript(t *testing.T) {
	t.Parallel()
	for _, brand := range []string{"apple", "meta", "visa"} {
		for _, name := range spellings(brand, digitFor, cyrillicFor) {
			for _, value := range []string{name + "\u5ba2\u670d", "\u5ba2\u670d" + name} {
				if ids, _, err := (namePolicy{}).matches(NameClaim{Field: nameDisplay, Value: value}); err != nil || !slices.Contains(ids, "brand:"+brand) {
					t.Errorf("%q: %v, %v", value, ids, err)
				}
			}
		}
	}
}

func TestReservedBrandJoinedWithRole(t *testing.T) {
	t.Parallel()
	for _, brand := range []string{"apple", "meta", "visa"} {
		for _, role := range []string{"billing", "helpdesk", "mailerdaemon", "legal", "security", "admin"} {
			for _, a := range spellings(brand, map[rune]string{'i': "1", 'l': "1"}) {
				for _, b := range spellings(role, map[rune]string{'i': "1", 'l': "1"}) {
					for _, value := range []string{a + b, b + a, "The " + b + a + " Desk"} {
						if ids, _, err := (namePolicy{}).matches(NameClaim{Field: nameDisplay, Value: value}); err != nil || !slices.Contains(ids, "brand:"+brand) {
							t.Errorf("%q: %v, %v", value, ids, err)
						}
					}
				}
			}
		}
	}
}

// hostileNames are as long as a name can be and made of places where a word may begin.
var hostileNames = []string{strings.Repeat("a|", 256), strings.Repeat("a\u0430", 170), strings.Repeat("\u03b1\u0430", 128), strings.Repeat("4\u0430", 170), strings.Repeat("a ", 256), strings.Repeat("apple|", 85), strings.Repeat("applex ", 73)}

// What one name costs grows with its length and not with its square: a report reads hundreds.
func TestReservedLongNameCost(t *testing.T) {
	for _, value := range append(hostileNames, strings.Repeat("\ufdfa", 170)) {
		runes := []rune(value)
		cost := func(v string) float64 {
			return testing.AllocsPerRun(5, func() {
				if _, err := readName(v); err != nil {
					t.Fatal(err)
				}
			})
		}
		if half, full := cost(string(runes[:len(runes)/2])), cost(value); full > 2.5*half+50 {
			t.Errorf("%.12q: %v allocations, %v for half of it", value, full, half)
		}
	}
}

func BenchmarkReservedLongName(b *testing.B) {
	for _, value := range append([]string{"Anna Appleby"}, hostileNames...) {
		b.Run(string([]rune(value)[:4]), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := (namePolicy{}).matches(NameClaim{Field: nameDisplay, Value: value}); err != nil {
					b.Fatal(err)
				}
			}
		})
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
	t.Parallel()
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
			Claim: NameClaim{Field: nameDisplay, Value: v}, Case: "ticket-1"}, actor)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := grant("Pinstripe")
	for _, tc := range []struct {
		org   OrgID
		u     *User
		value string
	}{{org, alice, "PINSTRIPE"}, {otherOrg, bob, "Pinstripe"}} {
		if err := edit(tc.org, tc.u, tc.value, nil); !errors.Is(err, ErrReservedName) {
			t.Fatalf("exception crossed exact value or target: %v", err)
		}
	}
	// An identical value and field on the same target needs fresh approval when another rule matches.
	rule, err := p.EditNameRule(ctx, staff, org.id, "", "Pinstripe", actor)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Pinstripe", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("stale exception: %v", err)
	}
	if _, err := p.EditNameRule(ctx, staff, org.id, rule, "", actor); err != nil {
		t.Fatal(err)
	}
	if err := p.RevokeNameException(ctx, staff, id, actor); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Pinstripe", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("revoked exception: %v", err)
	}
	id = grant("Pinstripe")
	if _, err := s.db.Exec(`UPDATE reserved_name_exceptions SET expires_at=? WHERE id=?`, time.Now().Unix()-1, id); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Pinstripe", nil); !errors.Is(err, ErrReservedName) {
		t.Fatalf("expired exception: %v", err)
	}
	grant("Pinstripe")
	audit := &AuditEvent{ID: uuid.NewString(), Action: "test.edit", Outcome: "success", CreatedAt: time.Now().UTC()}
	if err := edit(org, alice, original, audit); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Pinstripe", audit); err == nil {
		t.Fatal("edit with duplicate audit committed")
	}
	if count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='reserved_name.exception_used'`, org.id) != 0 {
		t.Fatal("failed edit left an exception-use audit")
	}
	if err := edit(org, alice, "Pinstripe", nil); err != nil {
		t.Fatalf("failed audit consumed the exception: %v", err)
	}
	if err := edit(org, alice, "Pinstripe", nil); err != nil {
		t.Fatalf("unchanged claim needs another grant: %v", err)
	}
	if err := edit(org, alice, original, nil); err != nil {
		t.Fatal(err)
	}
	if err := edit(org, alice, "Pinstripe", nil); !errors.Is(err, ErrReservedName) {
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
		Claim: NameClaim{Field: nameMailbox, Value: "postmaster@shared.example"}, Case: "1"}, actor); err == nil {
		t.Fatal("operator mailbox was overridable")
	}
	if _, err := p.GrantNameException(ctx, otherOrg, NameException{Org: org.id, Target: alice.ID,
		Claim: NameClaim{Field: nameDisplay, Value: "Pinstripe"}, Case: "1"}, &AuditEvent{ActorID: bob.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("customer called the grant sink: %v", err)
	}
}

func TestReservedReportOnly(t *testing.T) {
	t.Parallel()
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
	if err != nil || report.Revision != "2.1" || len(report.Matches) != 2 || report.Next == "" || report.Matches[0].Target != org.id || report.Matches[1].Target != u.ID {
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
	t.Parallel()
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

func TestReservedSuiteExceptionBinding(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	ctx := context.Background()
	staff, admin := nameTestOrg(t, s, "staff", "staffer")
	audit := &AuditEvent{ActorID: admin.ID, ID: uuid.NewString(), Action: "test.client_regions", Outcome: "success", CreatedAt: time.Now().UTC()}
	org, _ := nameTestOrg(t, s, customerKind, "claimed")
	other, _ := nameTestOrg(t, s, customerKind, "another")
	if err := s.CreateOAuthClient(&OAuthClient{ID: "kypost", ClientName: "KyPost", Enabled: true, ClientType: "confidential", ClientSecretHash: crypto.HashSHA256("test-secret"), RedirectURIsJSON: `["https://mail.example.test/cb"]`}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientRegionOrigins("kypost", map[string]string{HomeRegionLocal: "https://mail.example.test"}, audit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO org_apps(org_id,app_id,enabled) SELECT o.id,a.id,TRUE FROM orgs o CROSS JOIN app_registry a WHERE o.id IN (?,?) AND a.client_id='kypost'`, org.id, other.id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetSuiteEmailDomains([]string{"shared.example"}, nil); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	claim := NameClaim{Field: nameSender, Value: "Pinstripe", Address: "pinstripe@outside.example"}
	if _, err := s.Platform().GrantNameException(ctx, staff, NameException{Org: org.id, Target: id, Claim: claim, Case: "case-2"}, audit); err != nil {
		t.Fatal(err)
	}
	check := func(org, target string, claim NameClaim, want error) {
		t.Helper()
		revision, decision, err := s.CheckSuiteNames(ctx, "kypost", org, HomeRegionLocal, target, []NameClaim{claim})
		if !errors.Is(err, want) || want == nil && (revision == "" || decision == "") {
			t.Fatalf("claim in scope %s: revision=%q decision=%q error=%v; want %v", org, revision, decision, err, want)
		}
	}
	check(other.id, id, claim, ErrReservedName)
	check(org.id, uuid.NewString(), claim, ErrReservedName)
	check(org.id, id, NameClaim{Field: nameSender, Value: claim.Value, Address: "another@outside.example"}, ErrReservedName)
	check(org.id, id, claim, nil)
	check(org.id, id, claim, nil)
	if n := count(t, s, `SELECT COUNT(*) FROM audit_events WHERE org_id=? AND action='reserved_name.exception_used'`, org.id); n != 2 {
		t.Fatalf("remote audit correlation: %d uses, want 2", n)
	}
}

func TestReservedProvisionalSignup(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	ctx := context.Background()
	platformTestTokenRow(t, s)
	staff, admin := nameTestOrg(t, s, "staff", "manager")
	actor := &AuditEvent{ActorID: admin.ID}
	p := s.Platform()
	const ref, mail, name = "new-pinstripe", "alice@outside.example", "Pinstripe"
	if _, err := p.GrantNameException(ctx, staff, NameException{Target: provisionalName("holder-create", ref, mail),
		Claim: NameClaim{Field: nameDisplay, Value: name}, Case: "case-3"}, actor); err != nil {
		t.Fatal(err)
	}
	req := NewOrg{Name: "New Studio", HomeRegion: "us-east-2", Plan: "family", MaxSeats: 5, StorageBytes: 10 << 30, HolderEmail: mail, HolderName: name, BillingRef: ref, Revision: 1}
	create := func(key string, r NewOrg) (bool, error) {
		_, replay, err := p.PlatformWrite(ctx, "tok", key, key, func(tx *sql.Tx, now time.Time) (int, any, error) {
			status, o, _, err := p.CreateOrg(tx, now, testCaller, r, key)
			return status, o, err
		})
		return replay, err
	}
	foreign := req
	foreign.HolderEmail = "different@outside.example"
	if _, err := create("wrong-subject", foreign); !errors.Is(err, ErrReservedName) {
		t.Fatalf("provisional approval used by another signup: %v", err)
	}
	if _, err := create("right-subject", req); err != nil {
		t.Fatal(err)
	}
	if replay, err := create("right-subject", req); err != nil || !replay {
		t.Fatalf("replay returned %t, %v", replay, err)
	}
}

func TestReservedPolicyMigrationReplay(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	staff, admin := nameTestOrg(t, s, "staff", "staffer")
	id, err := s.Platform().EditNameRule(context.Background(), staff, "", "", "Fixture Name", &AuditEvent{ActorID: admin.ID})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	migrate := migrateReservedNames
	if s.postgres {
		migrate = migrateReservedNamesPostgres
	}
	if err := migrate(tx); err != nil {
		t.Fatal(err)
	}
	p, err := loadNamePolicy(tx, "")
	if err != nil || p.revision != "2.2" || len(p.additions) != 1 || p.additions[0].id != "addition:"+id {
		t.Fatalf("replayed migration changed the policy: %+v %v", p, err)
	}
}
