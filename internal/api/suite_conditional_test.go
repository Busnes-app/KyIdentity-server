package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestSuiteConditionalPolls(t *testing.T) {
	t.Parallel()
	for _, feed := range []string{"orgs", "groups"} {
		t.Run(feed, func(t *testing.T) {
			srv, db, org, _, cleanup := multiSuite(t)
			defer cleanup()
			_, member, group := suiteOrgFixture(t, db, db.Org(org), "a")
			unlisted, err := store.CreateOrgForTest(db, "customer")
			if err != nil {
				t.Fatal(err)
			}
			get := func(query, tag, secret string, want int) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest("GET", "/api/suite/"+feed+"?"+query, nil)
				req.SetBasicAuth("kycalendar", secret)
				req.Header.Set("If-None-Match", tag)
				rr := httptest.NewRecorder()
				srv.httpServer.Handler.ServeHTTP(rr, req)
				if rr.Code != want || rr.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s: status %d, want %d; %s", query, rr.Code, want, rr.Body.String())
				}
				return rr
			}
			full := get("since=0", "", "cal-secret", http.StatusOK)
			var data map[string][]struct{ Revision int64 }
			if err := json.Unmarshal(full.Body.Bytes(), &data); err != nil || len(data[feed]) == 0 {
				t.Fatal(full.Body.String(), err)
			}
			last := data[feed][len(data[feed])-1].Revision
			query := "since=" + strconv.FormatInt(last, 10)
			empty := get(query, "", "cal-secret", http.StatusOK)
			etag := empty.Header().Get("ETag")
			if etag == "" || strings.TrimSpace(empty.Body.String()) != `{"`+feed+`":[]}` {
				t.Fatalf("missing empty poll validator: %q %s", etag, empty.Body.String())
			}
			unchanged := get(query, `"older", `+strings.TrimPrefix(etag, "W/"), "cal-secret", http.StatusNotModified)
			if unchanged.Body.Len() != 0 || unchanged.Header().Get("ETag") != etag {
				t.Fatal(unchanged.Header(), unchanged.Body.String())
			}
			get(query, etag, "bad-secret", http.StatusUnauthorized)
			get("since=-1", etag, "cal-secret", http.StatusBadRequest)

			if feed == "groups" {
				if err := db.Org(org).SetGroupMembership(group, member.ID, false, nil); err != nil {
					t.Fatal(err)
				}
			} else if err := store.EnableOrgAppForTest(db, unlisted, suiteAppRecord(t, db, "kycalendar"), `{"storage_gb":7}`); err != nil {
				t.Fatal(err)
			}
			changed := get(query, etag, "cal-secret", http.StatusOK)
			if err := json.Unmarshal(changed.Body.Bytes(), &data); err != nil || len(data[feed]) != 1 || data[feed][0].Revision <= last {
				t.Fatal(changed.Body.String(), err)
			}
			if err := db.SetSetting(store.TenancySetting, "multi"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
				t.Fatal(err)
			}
			if feed == "orgs" { // renumbered by the restore, so an old position gets them all
				if again := get(query, etag, "cal-secret", http.StatusOK); again.Body.String() != get("since=0", "", "cal-secret", http.StatusOK).Body.String() {
					t.Fatal(again.Body.String())
				}
				query += "&restore_generation=old"
			}
			get(query, etag, "cal-secret", http.StatusConflict)
		})
	}
}
