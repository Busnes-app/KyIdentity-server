package api

import (
	"context"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The client every app uses reads each organisation again after a restore, with a position the
// restored directory never reached, and the rule apps keep (an entry below the one they hold
// is old) takes every one of them.
func TestAppsCatchUpAfterARestore(t *testing.T) {
	t.Parallel()
	srv, db, orgA, orgB, cleanup := multiSuite(t)
	defer cleanup()
	if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.httpServer.Handler)
	defer ts.Close()
	client := &suitedir.Client{Issuer: ts.URL, ClientID: "kycalendar", ClientSecret: "cal-secret", HTTP: ts.Client()}
	held, position := map[string]suitedir.Org{}, int64(0)
	read := func() (applied []string) {
		t.Helper()
		orgs, next, err := client.Orgs(context.Background(), position)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range orgs {
			if o.Revision <= held[o.ID].Revision {
				t.Errorf("an app takes %+v for older than %+v", o, held[o.ID])
				continue
			}
			held[o.ID] = o
			applied = append(applied, o.ID)
		}
		position = next
		return applied
	}
	both := []string{orgA.String(), orgB.String()}
	slices.Sort(both)
	if got := read(); !slices.Equal(slices.Sorted(slices.Values(got)), both) {
		t.Fatal(got)
	}
	// The app has read changes the backup doesn't hold.
	position += 40
	for id, o := range maps.Clone(held) {
		o.Revision += 40
		held[id] = o
	}
	now := time.Now().UTC()
	if _, err := db.ApplyRestoredState(now, nil); err != nil {
		t.Fatal(err)
	}
	if got := read(); !slices.Equal(slices.Sorted(slices.Values(got)), both) || held[both[0]].Status != suitedir.OrgSuspended || position < now.UnixMilli() {
		t.Fatal(got, held, position)
	}
	if got := read(); len(got) != 0 {
		t.Fatal(got)
	}
	// What follows goes on from there.
	if err := store.SetOrgPlanForTest(db, orgA, "family"); err != nil {
		t.Fatal(err)
	}
	if got := read(); !slices.Equal(got, []string{orgA.String()}) {
		t.Fatal(got)
	}
}

// What docs/RESTORE.md has the operator do again while a restored organisation is still held.
func TestReapplyingToAHeldOrganisation(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	for k, v := range map[string]string{store.TenancySetting: "multi", store.CustomDomainsSetting: "true"} {
		if err := ps.db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	id := ps.create("reapply", "reapply-holder@example.test")["id"].(string)
	holder := ps.activate("reapply-holder@example.test")
	member := newOrgUser(t, ps.db, holder.Org(), "user")
	domain, err := ps.db.AddOrgDomain(context.Background(), id, holder.ID, "acme.com", &store.AuditEvent{ActorID: holder.ID})
	if err != nil {
		t.Fatal(err)
	}
	staffOrg, err := store.CreateOrgForTest(ps.db, "staff")
	if err != nil {
		t.Fatal(err)
	}
	admin := newOrgUser(t, ps.db, staffOrg, "admin")
	if _, err := ps.db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	held := func(when, status string) {
		t.Helper()
		code, org, out := ps.call(ps.billing, "GET", "/platform/v1/orgs/"+id, "", "")
		if code != 200 || org["status"] != status || org["status_reason"] != "restore_reconciliation" {
			t.Fatalf("%s: %d %s", when, code, out)
		}
	}
	held("restored", "suspended")
	session := newSession(t, ps.db, admin, time.Now().UTC().Add(time.Hour))
	for _, c := range []struct {
		path, org string
		want      int
		code      string
	}{
		{"/api/admin/users/" + member.ID, id, 200, "eraseAfter"},
		{"/api/admin/users/" + holder.ID, id, 409, `"account_holder"`},
	} {
		if w := staffCall(t, ps.srv, "DELETE", c.path, session, c.org, ""); w.Code != c.want || !strings.Contains(w.Body.String(), c.code) {
			t.Errorf("DELETE %s: %d %s, want %d %s", c.path, w.Code, w.Body, c.want, c.code)
		}
	}
	if u, err := ps.db.Org(holder.Org()).GetUserByID(member.ID); err != nil || u.Status != "disabled" || u.EraseAfter == nil {
		t.Errorf("the member: %+v %v", u, err)
	}
	if w := staffCall(t, ps.srv, "POST", "/api/admin/custom-domains/"+domain.ID+"/end", session, "", `{"state":"`+domain.State+`","case_reference":"case-9"}`); w.Code != 204 {
		t.Errorf("end the domain: %d %s", w.Code, w.Body)
	}
	left, err := ps.db.Platform().StaffListDomains(context.Background(), staffOrg, "acme.com", &store.AuditEvent{ActorID: admin.ID})
	if err != nil || len(left) != 0 {
		t.Errorf("the domain is still bound: %+v %v", left, err)
	}
	held("after both", "suspended")
	if code, _, out := ps.call(ps.billing, "POST", "/platform/v1/orgs/"+id+"/schedule-deletion", "reapply", `{"revision":9,"grace_days":7}`); code != 409 || !strings.Contains(out, "restore_reconciliation_required") {
		t.Fatalf("schedule the deletion before staff settled it: %d %s", code, out)
	}
	held("a refused deletion", "suspended")
}
