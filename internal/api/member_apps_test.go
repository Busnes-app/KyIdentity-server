package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A member the holder adds in the billing portal, or staff add on the Users page, opens the
// org's apps once activated, with no further grant. Staff see the apps first and can
// withhold some; a list that no longer matches adds nobody.
func TestNewMemberOpensTheOrgsApps(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	createClient(t, ps.db, "kydrive", "confidential", crypto.HashSHA256("d"), "", "https://drive.example.test/cb")
	createClient(t, ps.db, "kynotes", "confidential", crypto.HashSHA256("n"), "", "https://notes.example.test/cb")
	createClient(t, ps.db, "kypulse", "confidential", crypto.HashSHA256("p"), "", "https://pulse.example.test/cb")
	code, created, raw := ps.call(ps.billing, "POST", "/platform/v1/orgs", "create", orgBody("m1", "holder-m1@example.test", 1, `,"apps":{"portal":{"enabled":true},"kydrive":{"enabled":true},"kynotes":{"enabled":true}}`))
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, raw)
	}
	org := created["id"].(string)
	ps.holderToken(org, ps.activate("holder-m1@example.test"))
	opens := func(u *store.User, want string) {
		t.Helper()
		got := []string{}
		for _, c := range []string{"kydrive", "kynotes", "kypulse"} {
			ok, err := ps.db.ClientAccessAllowed(u.ID, c)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				got = append(got, c)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s opens %v, want %q", u.Email, got, want)
		}
	}
	if code, out, _ := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "a1", `{"email":"kid@example.test","name":"Kid"}`); code != http.StatusCreated {
		t.Fatalf("portal add: %d %v", code, out)
	}
	pending, _ := ps.db.GetUserByEmail("kid@example.test")
	opens(pending, "")
	opens(ps.activate("kid@example.test"), "kydrive kynotes")

	staffOrg, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, ps.db, newOrgUser(t, ps.db, staffOrg, "admin"), time.Now().UTC().Add(time.Hour))
	list := staffCall(t, ps.srv, "GET", "/api/admin/users", cookie, org, "")
	var directory struct {
		MemberApps []struct{ ID, Name string }
	}
	if err := json.Unmarshal(list.Body.Bytes(), &directory); err != nil || len(directory.MemberApps) != 2 || strings.Contains(list.Body.String(), `"name":"portal"`) {
		t.Fatalf("offered apps: %v %s", err, list.Body)
	}
	if res := staffCall(t, ps.srv, "GET", "/api/admin/users", cookie, staffOrg.String(), ""); strings.Contains(res.Body.String(), "memberApps") {
		t.Fatalf("the staff org offers member apps: %s", res.Body)
	}
	add := func(name, apps string) (int, string) {
		res := staffCall(t, ps.srv, "POST", "/api/admin/users", cookie, org, `{"username":"`+name+`","displayName":"N","email":"`+name+`@example.test"`+apps+`}`)
		return res.Code, res.Body.String()
	}
	activated := func(name string) *store.User {
		t.Helper()
		u, err := ps.db.GetUserByEmail(name + "@example.test")
		if err != nil || u == nil {
			t.Fatal(u, err)
		}
		raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(`UPDATE users SET pending=FALSE,status='active' WHERE id=?`, u.ID); err != nil {
			t.Fatal(err)
		}
		return u
	}
	if code, body := add("everything", ""); code != http.StatusOK {
		t.Fatalf("add: %d %s", code, body)
	}
	opens(activated("everything"), "kydrive kynotes")
	drive := directory.MemberApps[0]
	if code, body := add("one", `,"apps":["`+drive.ID+`"]`); code != http.StatusOK {
		t.Fatalf("add with one app: %d %s", code, body)
	}
	opens(activated("one"), strings.ToLower(clientByApp(t, ps.db, drive.ID)))
	if code, body := add("nobody", `,"apps":["`+drive.ID+`","gone"]`); code != http.StatusConflict || !strings.Contains(body, `"apps_changed"`) {
		t.Fatalf("an app the org does not have: %d %s", code, body)
	}
	if u, _ := ps.db.GetUserByEmail("nobody@example.test"); u != nil {
		t.Fatal("a refused member was created")
	}
}

func clientByApp(t *testing.T, db *store.Store, id string) string {
	t.Helper()
	apps, _, err := db.ListAppRecords("", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.ID == id {
			return a.ClientID
		}
	}
	t.Fatalf("no app %s", id)
	return ""
}
