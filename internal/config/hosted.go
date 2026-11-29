package config

import (
	"net/url"
	"slices"
	"strings"
)

// hostedIssuerHosts are the only issuers a hosted build serves (ky-kubernetes
// docs/HOSTED-BUILD.md): production and the qualification cell. Exact hosts, no suffixes.
var hostedIssuerHosts = []string{"id.zentri.me", "id.staging.zentri.me"}

// hostedIssuer reports whether u is exactly https://<a hosted issuer host>.
func hostedIssuer(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && u.Port() == "" && (u.Path == "" || u.Path == "/") &&
		u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery && u.Opaque == "" &&
		slices.Contains(hostedIssuerHosts, strings.ToLower(u.Hostname()))
}
