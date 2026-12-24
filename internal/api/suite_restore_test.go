package api

import (
	"context"
	"maps"
	"net/http/httptest"
	"slices"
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
