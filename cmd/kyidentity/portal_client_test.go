package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestWarnPortalClient(t *testing.T) {
	s, err := store.NewTest(filepath.Join(t.TempDir(), "portal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateOAuthClient(&store.OAuthClient{ID: "portal", ClientName: "portal", ClientType: "confidential", ClientSecretHash: "x", RedirectURIsJSON: `["https://billing.example.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tenancy, client, want string }{
		{"multi", "", "is empty"},
		{"multi", "gone", "names no registered client"},
		{"multi", "portal", ""},
		{"single", "", ""},
	} {
		var got string
		warnPortalClient(s, &config.Config{Tenancy: c.tenancy, PlatformPortalClientID: c.client}, func(f string, a ...any) { got += fmt.Sprintf(f, a...) })
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s %q logged %q, want %q", c.tenancy, c.client, got, c.want)
		}
	}
}
