package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type staffBlockSuite struct {
	*platformSuite
	t      *testing.T
	staff  store.OrgID
	cookie string
	calls  int
}

func newStaffBlockSuite(t *testing.T) *staffBlockSuite {
	t.Helper()
	ps := newPlatformSuite(t)
	if err := ps.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	staff, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	return &staffBlockSuite{platformSuite: ps, t: t, staff: staff, cookie: newSession(t, ps.db, newOrgUser(t, ps.db, staff, "admin"), time.Now().UTC().Add(time.Hour))}
}

func (s *staffBlockSuite) exec(query string, args ...any) {
	s.t.Helper()
	raw, err := store.OpenRawForTest(s.srv.cfg.DBPath)
	if err != nil {
		s.t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(query, args...); err != nil {
		s.t.Fatal(err)
	}
}

// page is what the staff page has of the organisation.
func (s *staffBlockSuite) page(id string) (o store.PlatformOrg, raw string) {
	s.t.Helper()
	res := staffCall(s.t, s.srv, "GET", "/api/admin/org/limits", s.cookie, id, "")
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &o) != nil {
		s.t.Fatal(res.Code, res.Body.String())
	}
	return o, res.Body.String()
}

// decide presses a button of the page; rest is the body behind the revision.
func (s *staffBlockSuite) decide(id, path, rest string) (int, string) {
	s.t.Helper()
	o, _ := s.page(id)
	res := staffCall(s.t, s.srv, "POST", "/api/admin/org/"+path, s.cookie, id, fmt.Sprintf(`{"org_revision":%d,%s}`, o.OrgRevision, rest))
	return res.Code, res.Body.String()
}

func (s *staffBlockSuite) bill(id, path, body string) (int, string) {
	s.t.Helper()
	s.calls++
	o, _ := s.page(id)
	code, _, raw := s.call(s.billing, "POST", "/platform/v1/orgs/"+id+path, fmt.Sprint("call-", s.calls), fmt.Sprintf(`{"revision":%d%s}`, o.Revision+1, body))
	return code, raw
}

const aBlock = `"category":"spam","note":"Many reports about bulk mail"`

// Whatever closed the organisation, a platform token opens only what the platform closed, and
// the staff page opens the rest.
func TestWhoOpensAClosedOrganisation(t *testing.T) {
	t.Parallel()
	s := newStaffBlockSuite(t)
	for i, c := range []struct {
		reason          string
		platform, staff bool
	}{{"", true, false}, {"payment", true, false}, {"abuse", false, true}, {"operator", false, true}, {"restore_reconciliation", false, false}} {
		id := s.create(fmt.Sprint("ref", i), fmt.Sprintf("h%d@example.test", i))["id"].(string)
		set := func(status string) {
			after := any(nil)
			if status == "deletion_scheduled" {
				after = time.Now().Add(24 * time.Hour).Unix()
			}
			s.exec(`UPDATE orgs SET status=?,status_reason=?,delete_after=? WHERE id=?`, status, c.reason, after, id)
		}
		for _, status := range []string{"suspended", "deletion_scheduled"} {
			set(status)
			code, raw := s.bill(id, "/resume", "")
			if c.platform != (code == 200) || !c.platform && (code != 409 || !strings.Contains(raw, `"org_state"`)) {
				t.Errorf("%s for %q, the platform: %d %s", status, c.reason, code, raw)
			}
			set(status)
			to := map[string]string{"suspended": "active"}[status]
			if to == "" {
				to = status
			}
			code, raw = s.decide(id, "block/lift", `"status":"`+to+`"`)
			if c.staff != (code == 200) || !c.staff && (code != 409 || !strings.Contains(raw, `"org_state"`)) {
				t.Errorf("%s for %q, staff: %d %s", status, c.reason, code, raw)
			}
			if o, _ := s.page(id); c.staff && (o.Status != to || o.StatusReason != "") {
				t.Errorf("%s for %q: lifted to %s for %q", status, c.reason, o.Status, o.StatusReason)
			}
		}
	}
}

// Staff block an organisation while its members export. The session ends at once, billing can't
// open it, and the reason stays on the page.
func TestStaffBlockDuringAnExport(t *testing.T) {
	t.Parallel()
	s := newStaffBlockSuite(t)
	id := s.create("p1", "p1@example.test")["id"].(string)
	u := s.activate("p1@example.test")
	me := func(cookie string) (int, string) {
		t.Helper()
		rr := adminRequestNoStepUp(t, s.srv, "GET", "/api/auth/me", cookie, "")
		return rr.Code, rr.Body.String()
	}
	if code, raw := s.bill(id, "/schedule-deletion", `,"grace_days":30`); code != 200 {
		t.Fatal(code, raw)
	}
	before, _ := s.page(id)
	member := newSession(t, s.db, u, time.Now().UTC().Add(time.Hour))
	if code, raw := me(member); code != 200 || !strings.Contains(raw, `"exportOnly":true`) {
		t.Fatal(code, raw)
	}

	body := fmt.Sprintf(`{"org_revision":%d,%s}`, before.OrgRevision, aBlock)
	if res := staffRequest(t, s.srv, "POST", "/api/admin/org/block", s.cookie, id, body, false); res.Code != http.StatusForbidden {
		t.Fatal("without a step-up", res.Code, res.Body.String())
	}
	res := staffCall(t, s.srv, "POST", "/api/admin/org/block", s.cookie, id, body)
	if res.Code != 200 || strings.Contains(res.Body.String(), "bulk mail") {
		t.Fatal(res.Code, res.Body.String())
	}
	if res = staffCall(t, s.srv, "POST", "/api/admin/org/block", s.cookie, id, body); res.Code != 409 || !strings.Contains(res.Body.String(), `"stale_revision"`) {
		t.Fatal("a second click", res.Code, res.Body.String())
	}
	if code, raw := me(member); code != http.StatusUnauthorized {
		t.Fatal("the export went on", code, raw)
	}
	blocked, page := s.page(id)
	if blocked.Status != "deletion_scheduled" || blocked.StatusReason != "abuse" || *blocked.DeleteAfter != *before.DeleteAfter || blocked.Revision != before.Revision || blocked.Plan != before.Plan ||
		!strings.Contains(page, `"block":{"category":"spam","note":"Many reports about bulk mail","at":`) {
		t.Fatal(page)
	}
	// The note is for staff alone, and never in the activity log.
	if code, _, raw := s.call(s.billing, "GET", "/platform/v1/orgs/"+id, "", ""); code != 200 || strings.Contains(raw, "bulk mail") || strings.Contains(raw, `"block"`) {
		t.Fatal(code, raw)
	}
	for _, path := range []string{"/api/admin/audit-events", "/api/admin/org/export"} {
		if res := staffCall(t, s.srv, "GET", path, s.cookie, id, ""); res.Code != 200 || strings.Contains(res.Body.String(), "bulk mail") || !strings.Contains(res.Body.String(), "staff.org_blocked") {
			t.Fatal(path, res.Code, res.Body.String())
		}
	}

	if code, raw := s.decide(id, "block/lift", `"status":"deletion_scheduled"`); code != 200 {
		t.Fatal(code, raw)
	}
	if o, _ := s.page(id); o.Status != "deletion_scheduled" || o.StatusReason != "" || *o.DeleteAfter != *before.DeleteAfter {
		t.Fatalf("%+v", o)
	}
	if code, raw := me(newSession(t, s.db, u, time.Now().UTC().Add(time.Hour))); code != 200 || !strings.Contains(raw, `"exportOnly":true`) {
		t.Fatal("no export after the block", code, raw)
	}
	// Billing goes on where it was: it may take its own deletion back.
	if code, raw := s.bill(id, "/resume", ""); code != 200 {
		t.Fatal(code, raw)
	}
}

// Nobody but staff reaches the page's decisions, and staff's own organisation, which is also
// that of whoever acts, can't be blocked.
func TestStaffBlockIsForStaffAndCustomers(t *testing.T) {
	t.Parallel()
	s := newStaffBlockSuite(t)
	id := s.create("p1", "p1@example.test")["id"].(string)
	u := s.activate("p1@example.test")
	member := newSession(t, s.db, u, time.Now().UTC().Add(time.Hour))
	staff := newOrgUser(t, s.db, s.staff, "user")
	for name, cookie := range map[string]string{"a member": member, "staff without the role": newSession(t, s.db, staff, time.Now().UTC().Add(time.Hour))} {
		for _, path := range []string{"block", "block/lift"} {
			if res := staffCall(t, s.srv, "POST", "/api/admin/org/"+path, cookie, id, `{"org_revision":1,`+aBlock+`}`); res.Code != http.StatusForbidden && res.Code != http.StatusNotFound {
				t.Errorf("%s, %s: %d %s", name, path, res.Code, res.Body.String())
			}
		}
	}
	own := s.staff.String()
	for path, rest := range map[string]string{"block": aBlock, "block/lift": `"status":"active"`} {
		if res := staffCall(t, s.srv, "POST", "/api/admin/org/"+path, s.cookie, own, `{"org_revision":1,`+rest+`}`); res.Code != http.StatusNotFound {
			t.Errorf("staff's own organisation, %s: %d %s", path, res.Code, res.Body.String())
		}
	}
	if o, _ := s.page(id); o.Status != "active" {
		t.Fatalf("%+v", o)
	}
	for _, rest := range []string{`"category":"spam"`, `"category":"spam","note":"x","more":1`} {
		if code, raw := s.decide(id, "block", rest); code != 400 || !strings.Contains(raw, `"invalid_request"`) {
			t.Errorf("%s: %d %s", rest, code, raw)
		}
	}
}
