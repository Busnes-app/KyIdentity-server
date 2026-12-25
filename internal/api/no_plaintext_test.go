package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// The owner's rule (1 Dec 2026): no server ever receives a password, or anything it can test
// a guess against offline (OPAQUE, docs/superpowers/specs/2026-12-01-opaque-design.md).
// These tests fail if a plaintext password path comes back.

// passwordTags are the JSON field names a password travelled in before OPAQUE.
var passwordTags = map[string]bool{"password": true, "currentpassword": true, "newpassword": true, "passphrase": true}

// passwordRoutes are every route that took a password, and every route that sets or proves
// one now. Each must refuse a password field unread.
var passwordRoutes = []struct{ method, path string }{
	{"POST", "/api/auth/login"}, {"POST", "/api/auth/activate"}, {"POST", "/api/auth/password/reset"},
	{"POST", "/api/auth/opaque/login/start"}, {"POST", "/api/auth/opaque/login/finish"},
	{"POST", "/api/auth/opaque/register/start"}, {"POST", "/api/auth/opaque/register/finish"},
	{"POST", "/api/auth/step-up/start"}, {"POST", "/api/auth/step-up"},
	{"POST", "/api/user/password/start"}, {"POST", "/api/user/password"},
	{"POST", "/api/admin/users"}, {"PUT", "/api/admin/users/{id}"},
}

func TestNoHandlerTakesAPasswordField(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok || field.Tag == nil {
				return true
			}
			tag, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				return true
			}
			name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			if passwordTags[strings.ToLower(name)] {
				t.Errorf("%s: a request or response field %q carries a password", fset.Position(field.Pos()), name)
			}
			return true
		})
	}
}

// Nothing on the server hashes or verifies a password: the server has none to hash.
func TestNoServerPathHashesAPassword(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{".", "../../cmd/kyidentity"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "auth" {
					switch sel.Sel.Name {
					case "HashPassword", "HashPasswordContext", "VerifyPassword", "VerifyPasswordContext", "DummyVerify", "DummyVerifyContext", "CheckPolicy":
						// apply-setup still reads the KyQuickStart bundle (spec §12, PR 5).
						if filepath.Base(file) != "setup.go" {
							t.Errorf("%s: auth.%s on a server path", fset.Position(sel.Pos()), sel.Sel.Name)
						}
					}
				}
				return true
			})
		}
	}
}

// Every password route refuses a body carrying a password with 400 password_not_accepted,
// and the sentinel reaches no log line and no audit row.
func TestPasswordRoutesRefuseAPasswordUnread(t *testing.T) {
	output := captureOutput(t)
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	admin := newUser(t, db, "admin")
	cookie := newSession(t, db, admin, time.Now().UTC().Add(time.Hour))
	const sentinel = "Sentinel-Password-7f3a9c"
	bodies := []string{
		`{"password":"` + sentinel + `"}`,
		`{"username":"` + admin.Username + `","Password":"` + sentinel + `"}`,
		`{"currentPassword":"` + sentinel + `","newPassword":"` + sentinel + `"}`,
		// encoding/json folds case as Unicode does: the long s still matches "password".
		`{"paſſword":"` + sentinel + `"}`,
	}
	for _, route := range passwordRoutes {
		path := strings.ReplaceAll(route.path, "{id}", admin.ID)
		for _, body := range bodies {
			for _, session := range []string{cookie, ""} {
				w := rawRequest(srv, route.method, path, session, body, mintStepUp(t, srv, cookie, route.method+" "+route.path))
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"password_not_accepted"`) {
					t.Errorf("%s %s (session %v) with %s: %d %s", route.method, path, session != "", body, w.Code, w.Body.String())
				}
			}
		}
	}
	if strings.Contains(output(), sentinel) {
		t.Error("the sentinel password reached a log line")
	}
	events, _, err := db.DefaultOrg().ListAuditEvents(1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if strings.Contains(e.DetailsJSON, sentinel) {
			t.Errorf("the sentinel password reached audit row %s", e.Action)
		}
	}
}

// rawRequest sends body byte for byte, with CSRF and, when given, the session and a grant:
// no test transport rewrites it.
func rawRequest(srv *Server, method, path, session, body, stepUp string) *httptest.ResponseRecorder {
	csrf := srv.middleware.IssueCSRFToken(session)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.77:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: session})
		req.Header.Set(StepUpHeader, stepUp)
	}
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}

// From KE2 alone an OPAQUE client learns whether its guess opened the envelope, so a guesser
// never needs to call finish. Every start therefore counts toward the lockout until a finish
// proves the password: with one failure left, a start that never finishes locks the account.
func TestUnfinishedSignInsCountTowardLockout(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
	const ip = "198.51.100.150"
	source := sourceOf(srv, ip)
	for range store.MaxFailedLogins - 1 {
		if _, err := db.RecordFailedLogin(u.ID, source); err != nil {
			t.Fatal(err)
		}
	}
	if w := anonPostFrom(t, srv, ip, "/api/auth/opaque/login/start", map[string]string{"username": u.Username, "ke1": opaqueB64.EncodeToString(fixtureKE1(t))}); w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	if locked, err := db.IsAccountLocked(u.ID, source); err != nil || !locked {
		t.Fatalf("an unfinished sign-in did not count: locked=%v %v", locked, err)
	}
	if w := loginWith(t, srv, ip, u.Username, "correct-horse-battery", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("the locked account signed in from that address: %d %s", w.Code, w.Body.String())
	}
	if w := loginWith(t, srv, "203.0.113.150", u.Username, "correct-horse-battery", ""); w.Code != http.StatusOK {
		t.Fatalf("guesses from one address locked the owner out elsewhere: %d %s", w.Code, w.Body.String())
	}
}

// The same holds for a password step-up: an unfinished start counts.
func TestUnfinishedStepUpsCountTowardLockout(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	registerFixturePassword(t, f.srv, f.user.ID, f.pass)
	source := sourceOf(f.srv, "192.0.2.1")
	for range store.MaxFailedLogins - 1 {
		if _, err := f.store.RecordFailedLogin(f.user.ID, source); err != nil {
			t.Fatal(err)
		}
	}
	if w := f.post(t, "/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(fixtureKE1(t)), "operation": "POST /api/user/recovery-codes"}, ""); w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	w := f.post(t, "/api/auth/step-up", map[string]string{"password": f.pass, "operation": "POST /api/user/recovery-codes"}, "")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "account_locked") {
		t.Fatalf("step-up after an unfinished start: %d %s", w.Code, w.Body.String())
	}
}

// sourceOf is the lockout source the server derives for a peer address.
func sourceOf(srv *Server, ip string) string {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.RemoteAddr = ip + ":1234"
	return srv.middleware.rateLimitIP(r)
}

// fixtureKE1 is a well-formed KE1 for a guess.
func fixtureKE1(t *testing.T) []byte {
	t.Helper()
	var ke1 []byte
	_, _ = testOpaque.Login([]byte("a-guess"), func(b []byte) ([]byte, error) {
		ke1 = b
		return nil, errStopExchange
	})
	if len(ke1) == 0 {
		t.Fatal("no KE1")
	}
	return ke1
}

// hasPasswordField finds the field a decoder would fill, and only that one, without copying the
// values it passes.
func TestHasPasswordField(t *testing.T) { // not parallel: it measures memory
	for body, want := range map[string]bool{
		`{"password":"x"}`: true, ` {"a":1, "newPassword" : null}`: true, `{"CURRENTPASSWORD":{}}`: true,
		`{"a":{"b":[1,{"c":"}"}]},"password":1}`: true, `{"a":"\\","password":1}`: true, `{"a":"\"","password":1}`: true,
		`{"pa\u017f\u017fword":1}`: true, `{"paſſword":1}`: true,
		`{"\u0063\u0075\u0072\u0072\u0065\u006e\u0074\u0070\u0061\u0073\u0073\u0077\u006f\u0072\u0064":1}`: true,
		`{"a":1,"password`: false, `{}`: false, ``: false, `null`: false, `"password"`: false, `["password","password"]`: false,
		`{"a":"password"}`: false, `{"a":["b","password"]}`: false, `{"a":{"password":1}}`: false, `{"a":"\",\"password\":1"}`: false,
		`{"passwords":1}`: false, `{} {"password":1}`: false,
	} {
		if got := hasPasswordField([]byte(body)); got != want {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
	large := []byte(`{"sealed":"` + strings.Repeat("a", 1<<20) + `","last":1}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	hasPasswordField(large)
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 512<<10 {
		t.Errorf("%d bytes copied", n)
	}
}
