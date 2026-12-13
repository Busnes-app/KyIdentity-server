package api

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// These are the pre-admission responses: patch reports not found; termination
// and member writes first require a holder bound to the requested organisation.
func TestPlatformMissingOrgMutations(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("admission=%t", enabled), func(t *testing.T) {
			t.Parallel()
			ps := newPlatformSuite(t)
			if err := ps.db.SetOrgAdminAdmission(enabled); err != nil {
				t.Fatal(err)
			}
			const missing = "missing-org"
			// A signed token reaches the transaction's live holder lookup,
			// rather than failing the transport's signature check.
			holder := ps.signAccess("missing-user", "portal", "missing-token", missing, time.Now().Add(time.Hour))
			for _, tc := range []struct {
				name, token, method, suffix, body, code string
				status                                  int
			}{
				{"patch", ps.billing, "PATCH", "", `{"revision":2,"name":"Missing"}`, "not_found", http.StatusNotFound},
				{"terminate", ps.billing, "POST", "/terminate", "", "holder_token_invalid", http.StatusForbidden},
				{"member-write", ps.portal, "POST", "/members", `{"email":"missing@example.test","name":"Missing"}`, "holder_token_invalid", http.StatusForbidden},
			} {
				t.Run(tc.name, func(t *testing.T) {
					status, out, raw := ps.callHolder(tc.token, tc.method, "/platform/v1/orgs/"+missing+tc.suffix, tc.name, tc.body, holder)
					if status != tc.status || out["error"] != tc.code {
						t.Fatalf("got %d %s, want %d %s", status, raw, tc.status, tc.code)
					}
				})
			}
		})
	}
}
