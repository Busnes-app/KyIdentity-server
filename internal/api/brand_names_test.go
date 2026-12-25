package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestLogoutPageUsesFlavourBrand(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		hosted bool
		want   string
		forbid string
	}{
		{name: "self-hosted", hosted: false, want: "KyIdentity", forbid: "KySignOn"},
		{name: "hosted", hosted: true, want: "Krotri Account", forbid: "KySignOn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			brand := identityBrandName(tc.hosted)
			rr := httptest.NewRecorder()
			logoutPage(rr, http.StatusOK, logoutView{
				Brand:   brand,
				Title:   "Signed out",
				Message: "You are signed out of " + brand + " in this browser.",
			})
			body := rr.Body.String()
			if !strings.Contains(body, "<title>Signed out · "+tc.want+"</title>") {
				t.Fatalf("missing title brand %q in %s", tc.want, body)
			}
			if !strings.Contains(body, "You are signed out of "+tc.want+" in this browser.") {
				t.Fatalf("missing body brand %q in %s", tc.want, body)
			}
			if strings.Contains(body, tc.forbid) {
				t.Fatalf("unexpected legacy brand %q in %s", tc.forbid, body)
			}
		})
	}
}

func TestAccessRequestNoticeUsesFlavourBrand(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		hosted bool
		want   string
	}{
		{name: "self-hosted", hosted: false, want: "KyIdentity access request approved"},
		{name: "hosted", hosted: true, want: "Krotri Account access request approved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, db, _, _, _, cleanup := setupTestServer(t)
			defer cleanup()
			u := newOrgUser(t, db, db.DefaultOrg().ID(), "user")
			execRaw(t, srv, `UPDATE users SET email_unsettled=TRUE`)
			h := &AccessRequestHandler{
				store:  db,
				hosted: tc.hosted,
				mailSource: func() (*mail.Settings, error) {
					return &mail.Settings{Host: "127.0.0.1", Port: 25, From: "id@example.test", Security: "starttls"}, nil
				},
			}
			h.notify(db.DefaultOrg(), &store.AccessRequest{UserID: u.ID, AppName: "Drive", Status: "approved"})
			wantHeld(t, srv, db, u.Email, tc.want, "Your request for access to Drive was approved.")
		})
	}
}
