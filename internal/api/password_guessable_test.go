package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

// guessable is what every set path must refuse for an account whose username is name
// and whose email is local@…: a listed password, its leetspeak and suffixed forms, the
// product's names and the account's own.
func guessable(name, local string) []string {
	return []string{"password1234", "P@ssw0rd1234", "Summer2024!!!", "qwertyuiop123", "MyKyIdentity-99", "zentri-rocks-42", name + "-2024-xyz", strings.ToUpper(local) + "!!secure!!"}
}

func refusedAsGuessable(t *testing.T, what, pw string, status int, body string) {
	t.Helper()
	var e map[string]string
	_ = json.Unmarshal([]byte(body), &e)
	if status != 400 || e["error"] != "password_policy" || e["error_description"] != string(auth.ErrGuessable) {
		t.Fatalf("%s with %q: %d %s", what, pw, status, body)
	}
	if strings.Contains(strings.ToLower(body), strings.ToLower(pw)) {
		t.Fatalf("%s echoed the password: %s", what, body)
	}
}

// Every way a password is set refuses common, breached and context-built passwords with
// the same message, and still accepts a strong one. (The CLI paths: cmd/kyidentity.)
func TestEveryPasswordSetPathRefusesGuessablePasswords(t *testing.T) {
	srv, db, admin, _, cleanup := covAdmin(t)
	defer cleanup()

	// Administrator creates an account with a password.
	for _, pw := range guessable("carol.jones", "cj.mail") {
		body, _ := json.Marshal(map[string]string{"username": "carol.jones", "email": "cj.mail@x.test", "password": pw})
		rr := adminRequest(t, srv, "POST", "/api/admin/users", admin, string(body))
		refusedAsGuessable(t, "admin create", pw, rr.Code, rr.Body.String())
	}
	if rr := adminRequest(t, srv, "POST", "/api/admin/users", admin, `{"username":"carol.jones","email":"cj.mail@x.test","password":"violet-tractor-lagoon"}`); rr.Code != 200 {
		t.Fatalf("admin create, strong: %d %s", rr.Code, rr.Body.String())
	}

	// Administrator sets an existing account's password.
	target := newUser(t, db, "user")
	local := target.Email[:strings.IndexByte(target.Email, '@')]
	for _, pw := range guessable(target.Username, local) {
		body, _ := json.Marshal(map[string]string{"password": pw})
		rr := adminRequest(t, srv, "PUT", "/api/admin/users/"+target.ID, admin, string(body))
		refusedAsGuessable(t, "admin set", pw, rr.Code, rr.Body.String())
	}

	// Activation (sign-up and hosted onboarding) and reset links.
	created := adminRequest(t, srv, "POST", "/api/admin/users", admin, `{"username":"dave.pending","email":"dp.home@x.test"}`)
	var resp struct{ User struct{ ID string } }
	if created.Code != 200 || json.Unmarshal(created.Body.Bytes(), &resp) != nil {
		t.Fatalf("invite: %d %s", created.Code, created.Body.String())
	}
	links := map[string]string{
		"/api/auth/activate":       "/api/admin/users/" + resp.User.ID + "/activation-link",
		"/api/auth/password/reset": "/api/admin/users/" + target.ID + "/reset-link",
	}
	names := map[string][2]string{"/api/auth/activate": {"dave.pending", "dp.home"}, "/api/auth/password/reset": {target.Username, local}}
	for route, issue := range links {
		issued := adminRequest(t, srv, "POST", issue, admin, "{}")
		if issued.Code != 200 {
			t.Fatalf("%s: %d %s", issue, issued.Code, issued.Body.String())
		}
		token := tokenFromLink(t, issued.Body.Bytes())
		for i, pw := range guessable(names[route][0], names[route][1]) {
			rr := anonPostFrom(t, srv, fmt.Sprintf("198.51.100.%d", i+1), route, map[string]string{"token": token, "password": pw})
			refusedAsGuessable(t, route, pw, rr.Code, rr.Body.String())
		}
		if rr := anonPostFrom(t, srv, "198.51.100.99", route, map[string]string{"token": token, "password": "violet-tractor-lagoon"}); rr.Code != 200 {
			t.Fatalf("%s, strong, after refusals: %d %s", route, rr.Code, rr.Body.String())
		}
	}
}

// Changing your own password applies the same rule.
func TestChangePasswordRefusesGuessablePasswords(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	const op = "POST /api/user/password"
	local := f.user.Email[:strings.IndexByte(f.user.Email, '@')]
	for _, pw := range guessable(f.user.Username, local) {
		rr := f.post(t, "/api/user/password", map[string]string{"currentPassword": f.pass, "newPassword": pw}, f.grant(t, op))
		refusedAsGuessable(t, "change", pw, rr.Code, rr.Body.String())
	}
	if rr := f.post(t, "/api/user/password", map[string]string{"currentPassword": f.pass, "newPassword": "violet-tractor-lagoon"}, f.grant(t, op)); rr.Code != 200 {
		t.Fatalf("change, strong: %d %s", rr.Code, rr.Body.String())
	}
}

// An existing account whose password is now on the list still signs in: nothing is
// re-checked at sign-in and no reset is forced.
func TestExistingGuessablePasswordStillSignsIn(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	// Hashed as an earlier release would have, before the list existed.
	p := auth.DefaultParams
	salt := []byte("sixteen-byte-slt")
	key := argon2.IDKey([]byte("password1234"), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	hash := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	u := &store.User{ID: uuid.NewString(), Username: "old-" + uuid.NewString()[:8], DisplayName: "Old", Email: uuid.NewString()[:8] + "@x.test",
		PasswordHash: hash, Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if rr := login(t, srv, u.Username, "password1234"); rr.Code != 200 || strings.Contains(rr.Body.String(), `"passwordChangeRequired":true`) {
		t.Fatalf("existing common password: %d %s", rr.Code, rr.Body.String())
	}
}
