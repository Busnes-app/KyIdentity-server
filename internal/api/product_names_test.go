package api

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// A product ID whose cards must read as the brand's product name.
var suiteProductIDs = []string{"kycalendar", "kydrive", "kymessage", "kymessages", "kynotes", "kypost", "kyvault"}

func launcherNames(t *testing.T, db *store.Store, hosted bool) map[string]string {
	t.Helper()
	apps, err := launcherApps(db, hosted, "", func(string) bool { return true }, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range apps {
		out[a.ID] = a.Name
	}
	return out
}

func TestLauncherShowsProductNames(t *testing.T) {
	t.Parallel()
	_, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	for _, id := range suiteProductIDs {
		createClient(t, db, id, "public", "", "https://"+id+".example.test/", "https://"+id+".example.test/cb")
	}
	// Admin-set name wins; a custom client name and an unknown client keep theirs.
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kydns", ClientName: "kydns", LauncherName: "Names", ClientType: "public",
		LaunchURL: "https://dns.example.test/", RedirectURIsJSON: `[]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	createClient(t, db, "other", "public", "", "https://other.example.test/", "https://other.example.test/cb")
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kyvault-ext", ClientName: "My vault", ClientType: "public",
		LaunchURL: "https://v.example.test/", RedirectURIsJSON: `[]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	named := &store.OAuthClient{ID: "kyvaultnamed", ClientName: "Team vault", LauncherName: "Our Vault", ClientType: "public",
		LaunchURL: "https://n.example.test/", RedirectURIsJSON: `[]`, AllowedScopesJSON: `["openid"]`, Enabled: true}
	if err := db.CreateOAuthClient(named, nil); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		hosted bool
		names  map[string]string
	}{{false, kyProductNames}, {true, krotriProductNames}} {
		got := launcherNames(t, db, tc.hosted)
		for _, id := range suiteProductIDs {
			if got[id] != tc.names[id] || got[id] == "" {
				t.Errorf("hosted=%v %s: %q, want %q", tc.hosted, id, got[id], tc.names[id])
			}
		}
		if got["kydns"] != "Names" || got["other"] != "other" || got["kyvault-ext"] != "My vault" || got["kyvaultnamed"] != "Our Vault" {
			t.Errorf("hosted=%v kept names wrong: %v", tc.hosted, got)
		}
	}
}

// The suite directory other apps' rails read shows the same names (public build: Ky names).
func TestSuiteDirectoryShowsProductNames(t *testing.T) {
	t.Parallel()
	srv, _, cleanup := suiteFixture(t)
	defer cleanup()
	rr := suiteGet(t, srv, "/api/suite/apps", "kycalendar", "cal-secret")
	if rr.Code != http.StatusOK {
		t.Fatalf("%d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Apps []suiteApp `json:"apps"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range resp.Apps {
		got[a.ID] = a.Name
	}
	if got["kycalendar"] != "KyCalendar" || got["kypost"] != "KyPost" || got["pub"] != "pub" {
		t.Fatalf("directory names: %v", got)
	}
}

// The Go tables are copies of the brand files' product titles; a rename there must fail here.
func TestProductNamesMatchBrand(t *testing.T) {
	t.Parallel()
	for file, names := range map[string]map[string]string{
		"brand-build.json": kyProductNames, "brand-build-krotri.json": krotriProductNames,
	} {
		raw, err := os.ReadFile("../../web/src/ky-ui/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var brand struct {
			Products map[string]struct {
				Title string `json:"title"`
			} `json:"products"`
		}
		if err := json.Unmarshal(raw, &brand); err != nil {
			t.Fatal(err)
		}
		for id, name := range names {
			key := id
			if id == "kymessages" {
				key = "kymessage"
			}
			if brand.Products[key].Title != name {
				t.Errorf("%s %s: brand %q, table %q", file, id, brand.Products[key].Title, name)
			}
		}
	}
}
