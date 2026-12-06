package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type wireGroupChanges struct {
	Groups []struct {
		OrgID    string   `json:"org_id"`
		ID       string   `json:"id"`
		State    string   `json:"state"`
		Members  []string `json:"members"`
		Revision int64    `json:"revision"`
	} `json:"groups"`
	Next              string `json:"next"`
	RestoreGeneration string `json:"restore_generation"`
}

func groupChanges(t *testing.T, srv *Server, query string) (int, wireGroupChanges, string) {
	t.Helper()
	rr := suiteGet(t, srv, "/api/suite/groups?"+query, "kycalendar", "cal-secret")
	var out wireGroupChanges
	if rr.Code == http.StatusOK {
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rr.Code, out, strings.TrimSpace(rr.Body.String())
}

// GET /api/suite/groups without org_id pages every org's changed groups by since and by
// cursor, in (revision, id) order, with next only on a full page.
func TestSuiteGroupChangesPaging(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	_, _, groupA := suiteOrgFixture(t, db, db.Org(orgA), "a")
	_, otherB, groupB := suiteOrgFixture(t, db, db.Org(orgB), "b")

	code, all, body := groupChanges(t, srv, "since=0")
	if code != 200 || len(all.Groups) != 2 || all.Next != "" {
		t.Fatal(code, body)
	}
	byID := map[string]string{all.Groups[0].ID: all.Groups[0].OrgID, all.Groups[1].ID: all.Groups[1].OrgID}
	if byID[groupA] != orgA.String() || byID[groupB] != orgB.String() || all.Groups[0].Revision >= all.Groups[1].Revision {
		t.Fatal(body)
	}
	// One per page by cursor.
	code, first, body := groupChanges(t, srv, "since=0&limit=1")
	if code != 200 || len(first.Groups) != 1 || first.Groups[0].ID != all.Groups[0].ID || first.Next == "" {
		t.Fatal(code, body)
	}
	code, second, body := groupChanges(t, srv, "cursor="+first.Next+"&limit=1")
	if code != 200 || len(second.Groups) != 1 || second.Groups[0].ID != all.Groups[1].ID {
		t.Fatal(code, body)
	}
	code, third, body := groupChanges(t, srv, "cursor="+second.Next+"&limit=1")
	if code != 200 || len(third.Groups) != 0 || third.Next != "" {
		t.Fatal(code, body)
	}
	// since: only what changed after it, as a full snapshot.
	last := all.Groups[1].Revision
	if code, none, body := groupChanges(t, srv, "since="+strconv.FormatInt(last, 10)); code != 200 || len(none.Groups) != 0 {
		t.Fatal(code, body)
	}
	if err := db.Org(orgB).SetGroupMembership(groupB, otherB.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	code, changed, body := groupChanges(t, srv, "since="+strconv.FormatInt(last, 10))
	if code != 200 || len(changed.Groups) != 1 || changed.Groups[0].ID != groupB || changed.Groups[0].Revision <= last ||
		strings.Join(changed.Groups[0].Members, ",") != "b-me" || changed.Groups[0].State != "active" {
		t.Fatal(code, body)
	}
	for _, bad := range []string{"since=-1", "since=x", "since=0&cursor=1.a", "cursor=1", "cursor=x.a", "cursor=1.", "since=0&limit=0", "since=0&limit=501", "since=0&limit=x"} {
		if code, _, body := groupChanges(t, srv, bad); code != http.StatusBadRequest || body != `{"error":"invalid_request"}` {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}
	// Without since or cursor, org_id is still required.
	if code, _, _ := groupChanges(t, srv, ""); code != http.StatusBadRequest {
		t.Fatal(code)
	}
}

// The bulk feed lists only orgs /api/suite/orgs tells the caller about, and each entry as
// the caller sees it.
func TestSuiteGroupChangesAreScopedToTheCaller(t *testing.T) {
	t.Parallel()
	srv, db, orgA, _, cleanup := multiSuite(t)
	defer cleanup()
	_, _, groupA := suiteOrgFixture(t, db, db.Org(orgA), "a")
	orgC, err := store.CreateOrgForTest(db, "customer") // no kycalendar
	if err != nil {
		t.Fatal(err)
	}
	suiteOrgFixture(t, db, db.Org(orgC), "c")
	code, out, body := groupChanges(t, srv, "since=0")
	if code != 200 || len(out.Groups) != 1 || out.Groups[0].ID != groupA || out.Groups[0].OrgID != orgA.String() {
		t.Fatal(code, body)
	}
	// kypost (off by default for groups) sees the group archived with no members.
	rr := suiteGet(t, srv, "/api/suite/groups?since=0", "kypost", "post-secret")
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "a-me") || strings.Contains(rr.Body.String(), "c-") {
		t.Fatal(rr.Code, rr.Body.String())
	}
	// No credential, no feed.
	if rr := suiteGet(t, srv, "/api/suite/groups?since=0", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatal(rr.Code)
	}
}

// Single-tenant installs have no bulk feed; the per-install answer is unchanged.
func TestSingleTenantHasNoGroupChanges(t *testing.T) {
	t.Parallel()
	srv, _, cleanup := suiteFixture(t)
	defer cleanup()
	for _, q := range []string{"since=0", "cursor=1.a"} {
		rr := suiteGet(t, srv, "/api/suite/groups?"+q, "kycalendar", "cal-secret")
		if rr.Code != http.StatusNotFound || strings.TrimSpace(rr.Body.String()) != `{"error":"not_found"}` {
			t.Fatal(q, rr.Code, rr.Body.String())
		}
	}
}

// After a restore a caller holding a cursor must resync from 0, as on /api/suite/orgs:
// the restored revisions are not the ones its cursor counted.
func TestSuiteGroupChangesRestoreGeneration(t *testing.T) {
	t.Parallel()
	srv, db, orgA, _, cleanup := multiSuite(t)
	defer cleanup()
	suiteOrgFixture(t, db, db.Org(orgA), "a")
	if code, out, body := groupChanges(t, srv, "since=0"); code != 200 || out.RestoreGeneration != "" || len(out.Groups) != 1 {
		t.Fatal(code, body)
	}
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	generation, err := db.Platform().OrgRestoreGeneration()
	if err != nil || generation == "" {
		t.Fatal(generation, err)
	}
	for _, q := range []string{"since=1", "cursor=1.a", "since=1&restore_generation=old"} {
		if code, _, body := groupChanges(t, srv, q); code != http.StatusConflict || body != `{"error":"org_resync_required","restore_generation":"`+generation+`"}` {
			t.Fatal(q, code, body)
		}
	}
	code, out, body := groupChanges(t, srv, "since=0")
	if code != 200 || out.RestoreGeneration != generation || len(out.Groups) != 1 {
		t.Fatal(code, body)
	}
	if code, _, body := groupChanges(t, srv, "since=1&restore_generation="+generation); code != 200 {
		t.Fatal(code, body)
	}
}
