package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// An account given its password by an administrator signs in, MFA and all, but its session
// can only read itself, step up for the change, change the password or leave. No app
// sign-in, admin API or unrelated grant is reachable until the change, which clears the
// flag, ends every other session and is audited.
func TestPasswordChangeRequiredRestrictsTheSessionUntilChanged(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	adminCookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	newClient(t, db, "app", []string{"https://app.example/cb"}, []string{"openid"})
	_ = adminCookie
	flaggedUser(t, db, "newadmin", "temporary-password-1", "admin")

	other := login(t, srv, "newadmin", "temporary-password-1")
	r := login(t, srv, "newadmin", "temporary-password-1")
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"passwordChangeRequired":true`) {
		t.Fatalf("login: %d %s", r.Code, r.Body.String())
	}
	cookie := sessionCookie(r).Value

	if r := call(t, srv, cookie, "GET", "/api/auth/me"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"passwordChangeRequired":true`) {
		t.Fatalf("me: %d %s", r.Code, r.Body.String())
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/admin/users"}, {"POST", "/api/admin/users"}, {"GET", "/api/user/applications"},
		{"GET", "/api/user/sessions"}, {"POST", "/api/user/recovery-codes"}, {"GET", "/api/admin/audit-events"},
	} {
		if r := call(t, srv, cookie, route.method, route.path); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), `"password_change_required"`) {
			t.Fatalf("%s %s escaped: %d %s", route.method, route.path, r.Code, r.Body.String())
		}
	}
	for _, prompt := range []string{"", "none"} {
		q := appAuthQuery("app")
		if prompt != "" {
			q.Set("prompt", prompt)
		}
		r := call(t, srv, cookie, "GET", "/oauth/authorize?"+q.Encode())
		target, _ := url.Parse(r.Header().Get("Location"))
		if target.Query().Get("error") != "interaction_required" || !strings.HasPrefix(target.Query().Get("error_description"), "password_change_required") {
			t.Fatalf("authorize (prompt=%q) escaped: %d %s", prompt, r.Code, r.Header().Get("Location"))
		}
	}
	stepUp := func(operation string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": "temporary-password-1", "operation": operation})
		return adminRequestNoStepUp(t, srv, "POST", "/api/auth/step-up", cookie, string(body))
	}
	if r := stepUp("PUT /api/admin/users/{id}"); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), `"password_change_required"`) {
		t.Fatalf("unrelated grant: %d %s", r.Code, r.Body.String())
	}
	grant := func() string {
		r := stepUp("POST /api/user/password")
		var reply struct{ StepUpToken string }
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &reply) != nil || reply.StepUpToken == "" {
			t.Fatalf("password grant: %d %s", r.Code, r.Body.String())
		}
		return reply.StepUpToken
	}
	body := changePasswordBody(t, srv, cookie, "my-own-password-42")
	if r := adminRequestWithStepUp(t, srv, "POST", "/api/user/password", cookie, body, grant()); r.Code != http.StatusOK {
		t.Fatalf("change: %d %s", r.Code, r.Body.String())
	}

	if r := call(t, srv, cookie, "GET", "/api/auth/me"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"passwordChangeRequired":false`) {
		t.Fatalf("me after change: %d %s", r.Code, r.Body.String())
	}
	if r := call(t, srv, cookie, "GET", "/api/admin/users"); r.Code != http.StatusOK {
		t.Fatalf("admin API after change: %d %s", r.Code, r.Body.String())
	}
	q := appAuthQuery("app")
	if r := call(t, srv, cookie, "GET", "/oauth/authorize?"+q.Encode()); !strings.HasPrefix(r.Header().Get("Location"), "https://app.example/cb?code=") {
		t.Fatalf("authorize after change: %s", r.Header().Get("Location"))
	}
	if r := call(t, srv, sessionCookie(other).Value, "GET", "/api/auth/me"); r.Code != http.StatusUnauthorized {
		t.Fatalf("other session survived the change: %d", r.Code)
	}
	events, _, err := db.DefaultOrg().ListAuditEvents(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var audited bool
	for _, e := range events {
		audited = audited || (e.Action == "user.password_changed" && e.Outcome == "success" && strings.Contains(e.DetailsJSON, `"required":true`))
	}
	if !audited {
		t.Fatal("forced change not audited")
	}
}

// The SQL behind code creation, token registration and online token checks refuses a
// flagged account on its own, so a session or token minted before the flag was set
// (an upgraded install) cannot reach an app either.
func TestPasswordChangeRequiredGatesIssuedTokens(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "admin")
	cookie := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	sid := sessionIDFor(t, db, cookie)
	newClient(t, db, "app", []string{"https://example.com/cb"}, []string{"openid"})
	jti := uuid.NewString()
	if err := db.RecordIssuedToken(&store.IssuedToken{JTI: jti, UserID: u.ID, ClientID: "app", SessionID: sid, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	flag := func(on bool) {
		t.Helper()
		if _, err := raw.Exec(`UPDATE users SET password_change_required=? WHERE id=?`, on, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	flag(true)
	if revoked, err := db.IsTokenRevoked(jti); err != nil || !revoked {
		t.Fatalf("flagged account's token still valid: %v %v", revoked, err)
	}
	if err := db.RecordIssuedToken(&store.IssuedToken{JTI: uuid.NewString(), UserID: u.ID, ClientID: "app", SessionID: sid, ExpiresAt: time.Now().UTC().Add(time.Hour)}); !errors.Is(err, store.ErrAppAccessDenied) {
		t.Fatalf("token registered for a flagged account: %v", err)
	}
	if err := db.CreateAuthorizationCode(&store.AuthorizationCode{ID: uuid.NewString(), CodeHash: uuid.NewString(), ClientID: "app", UserID: u.ID, RedirectURI: "https://example.com/cb", Scope: "openid", SessionID: sid, ExpiresAt: time.Now().UTC().Add(time.Minute)}); !errors.Is(err, store.ErrAppAccessDenied) {
		t.Fatalf("code created for a flagged account: %v", err)
	}
	flag(false)
	if revoked, err := db.IsTokenRevoked(jti); err != nil || revoked {
		t.Fatalf("unflagged account's token refused: %v %v", revoked, err)
	}
}

// Issue #136: the spent step-up grant proves the password, so the forced change needs no
// second copy of it. Only this request's own grant counts: none, one for another route, user
// or session, and a bare handler call without one are all refused.
func TestPasswordChangeTakesItsOwnGrantAsProof(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	adminCookie := newSession(t, db, newUser(t, db, "admin"), time.Now().UTC().Add(time.Hour))
	_ = adminCookie
	flaggedUser(t, db, "alex", "temporary-password-1", "user")
	other := sessionCookie(login(t, srv, "alex", "temporary-password-1")).Value
	cookie := sessionCookie(login(t, srv, "alex", "temporary-password-1")).Value
	bystander := newSession(t, db, newUser(t, db, "user"), time.Now().UTC().Add(time.Hour))
	const op = "POST /api/user/password"
	change := func(body, grant string) *httptest.ResponseRecorder {
		return adminRequestWithStepUp(t, srv, "POST", "/api/user/password", cookie, body, grant)
	}
	flagged := func() bool {
		t.Helper()
		u, err := db.GetUserByUsername("alex")
		if err != nil || u == nil {
			t.Fatal(err)
		}
		return u.PasswordChangeRequired
	}
	fresh := changePasswordBody(t, srv, cookie, "my-own-password-42")

	for name, grant := range map[string]string{
		"no grant":      "",
		"other route":   mintStepUp(t, srv, cookie, "POST /api/user/mfa/totp/enable"),
		"other user":    mintStepUp(t, srv, bystander, op),
		"other session": mintStepUp(t, srv, other, op),
	} {
		if r := change(fresh, grant); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "step_up_required") {
			t.Fatalf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}

	// Defence in depth: the handler refuses a missing current password unless requireStepUp
	// spent a grant on this very request.
	u, err := db.GetUserByUsername("alex")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := db.GetSessionByTokenHash(crypto.HashSHA256(cookie), time.Hour)
	if err != nil || sess == nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/user/password", strings.NewReader(fresh))
	req = req.WithContext(context.WithValue(context.WithValue(req.Context(), userContextKey, u), sessionContextKey, sess))
	rr := httptest.NewRecorder()
	NewOnboardingHandler(srv.store, srv.audit, srv.middleware, srv.cfg.IssuerURL, srv.cfg.EncryptionKey).ChangePassword(srv.opaque)(rr, req)
	if rr.Code != http.StatusBadRequest || !flagged() {
		t.Fatalf("ungranted bare handler: %d %s", rr.Code, rr.Body.String())
	}

	if r := change(`{"currentPassword":"wrong-password-123","newPassword":"my-own-password-42"}`, mintStepUp(t, srv, cookie, op)); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "password_not_accepted") || !flagged() {
		t.Fatalf("a plaintext change body: %d %s", r.Code, r.Body.String())
	}

	// The grant the dialog obtains, through the real step-up endpoint.
	body, _ := json.Marshal(map[string]string{"password": "temporary-password-1", "operation": op})
	r := adminRequestNoStepUp(t, srv, "POST", "/api/auth/step-up", cookie, string(body))
	var reply struct{ StepUpToken string }
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &reply) != nil || reply.StepUpToken == "" {
		t.Fatalf("grant: %d %s", r.Code, r.Body.String())
	}
	if r := change(fresh, reply.StepUpToken); r.Code != http.StatusOK || flagged() {
		t.Fatalf("grant-only change: %d %s", r.Code, r.Body.String())
	}
	if r := login(t, srv, "alex", "my-own-password-42"); r.Code != http.StatusOK {
		t.Fatalf("new password does not sign in: %d %s", r.Code, r.Body.String())
	}
	if r := call(t, srv, other, "GET", "/api/auth/me"); r.Code != http.StatusUnauthorized {
		t.Fatalf("other session survived the change: %d", r.Code)
	}
}

// flaggedUser is an account whose password an administrator once set (data from before
// OPAQUE): it must choose its own at its first sign-in.
func flaggedUser(t *testing.T, db *store.Store, username, password, role string) *store.User {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{ID: uuid.New().String(), Username: username, DisplayName: username, Email: username + "@x.test",
		PasswordHash: hash, Role: role, Status: "active", PasswordChangeRequired: true}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return u
}
