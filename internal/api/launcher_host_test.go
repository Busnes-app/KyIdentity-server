package api

import (
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// With no launch URL a card opens a redirect URI on the issuer's own domain; a stale one on
// another domain is never the fallback.
func TestClientLaunchURLPrefersIssuerDomain(t *testing.T) {
	t.Parallel()
	client := func(launch string, uris string) store.OAuthClient {
		return store.OAuthClient{ID: "kypost", LaunchURL: launch, RedirectURIsJSON: uris}
	}
	const issuer = "https://id.staging.krotri.app"
	for name, c := range map[string]struct {
		client store.OAuthClient
		issuer string
		want   string
	}{
		"stale first, live second": {client("", `["https://mail.staging.zentri.test/cb","https://mail.krotri.app/cb"]`), issuer, "https://mail.krotri.app/api/auth/oidc/login"},
		"only a stale one":         {client("", `["https://mail.staging.zentri.test/cb"]`), issuer, ""},
		"an explicit launch URL":   {client("https://open.example/", `["https://mail.staging.zentri.test/cb"]`), issuer, "https://open.example/"},
		"issuer without a domain":  {client("", `["http://localhost:3000/cb"]`), "http://localhost:8080", "http://localhost:3000/api/auth/oidc/login"},
		"an IP issuer":             {client("", `["http://localhost:3000/cb"]`), "http://127.0.0.1:8080", "http://localhost:3000/api/auth/oidc/login"},
		"no issuer given":          {client("", `["https://mail.staging.zentri.test/cb"]`), "", "https://mail.staging.zentri.test/api/auth/oidc/login"},
	} {
		if got := clientLaunchURL(c.client, c.issuer); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
