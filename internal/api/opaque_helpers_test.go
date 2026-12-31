package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// testOpaque is the Go OPAQUE client with a cheap KSF: the server never runs or checks the
// KSF, so tests need not pay 64 MiB of Argon2id per sign-in.
var testOpaque = opaque.Client{KSF: struct{ MemoryKiB, Time, Threads uint32 }{8, 1, 1}}

var errStopExchange = errors.New("server refused the exchange")

// redeemLink registers password for the account an activation or reset link names, as the
// browser does, and returns the final answer (or the first refusal).
func redeemLink(t *testing.T, srv *Server, kind, token, password string) *httptest.ResponseRecorder {
	t.Helper()
	return redeemLinkFrom(t, srv, "192.0.2.1", kind, token, password)
}

// redeemLinkAgreed is redeemLink with what the person agreed to; nil sends nothing.
func redeemLinkAgreed(t *testing.T, srv *Server, kind, token, password string, agreed *store.Agreement) *httptest.ResponseRecorder {
	t.Helper()
	return redeemLinkWith(t, srv, "192.0.2.1", kind, token, password, agreed)
}

func redeemLinkFrom(t *testing.T, srv *Server, ip, kind, token, password string) *httptest.ResponseRecorder {
	t.Helper()
	return redeemLinkWith(t, srv, ip, kind, token, password, nil)
}

func redeemLinkWith(t *testing.T, srv *Server, ip, kind, token, password string, agreed *store.Agreement) *httptest.ResponseRecorder {
	t.Helper()
	authority := map[string]string{"kind": kind, "token": token}
	var refused *httptest.ResponseRecorder
	var context string
	record, err := testOpaque.Register([]byte(password), func(req []byte) ([]byte, error) {
		w := anonPostFrom(t, srv, ip, "/api/auth/opaque/register/start", map[string]any{"authority": authority, "registrationRequest": opaqueB64.EncodeToString(req)})
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		var out struct {
			Response string `json:"registrationResponse"`
			Context  string `json:"registrationContext"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("register/start answer: %v", err)
		}
		context = out.Context
		return opaqueB64.DecodeString(out.Response)
	})
	if refused != nil {
		return refused
	}
	if err != nil {
		t.Fatalf("OPAQUE registration: %v", err)
	}
	finish := map[string]any{"authority": authority, "registrationRecord": opaqueB64.EncodeToString(record), "registrationContext": context}
	if agreed != nil {
		finish["agreement"] = agreed
	}
	return anonPostFrom(t, srv, ip, "/api/auth/opaque/register/finish", finish)
}

// login signs in as the browser does: OPAQUE start and finish. A wrong password still sends
// a KE3 (it cannot verify), as a client that finishes anyway would, so the answer is 401.
func login(t *testing.T, srv *Server, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	return loginWith(t, srv, "192.0.2.1", username, password, "")
}

func loginWith(t *testing.T, srv *Server, ip, username, password, interaction string) *httptest.ResponseRecorder {
	t.Helper()
	return opaqueSignIn(t, srv, username, password, interaction, func(path string, body any) *httptest.ResponseRecorder {
		return anonPostFrom(t, srv, ip, path, body)
	})
}

// upgradeFixturePassword gives a fixture account created with a legacy Argon2id hash its
// OPAQUE record the first time the test uses its right password, as the legacy upgrade
// would. A wrong password changes nothing.
func upgradeFixturePassword(t *testing.T, srv *Server, username, password string) {
	t.Helper()
	u, err := srv.store.GetUserByUsername(username)
	if err != nil || u == nil || u.PasswordHash == "" {
		return
	}
	if ok, _ := auth.VerifyPassword(password, u.PasswordHash); !ok {
		return
	}
	registerFixturePassword(t, srv, u.ID, password)
}

// registerFixturePassword stores an OPAQUE record for password directly, without a link.
func registerFixturePassword(t *testing.T, srv *Server, userID, password string) {
	t.Helper()
	current, err := srv.store.CredentialVersion(userID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := testOpaque.Register([]byte(password), func(req []byte) ([]byte, error) {
		return srv.opaque.RegistrationResponse(store.OpaqueCredentialID(userID, current+1), req)
	})
	if err == nil {
		err = srv.store.SetOpaqueRecord(userID, opaque.Version, current+1, record)
	}
	if err != nil {
		t.Fatalf("fixture OPAQUE record: %v", err)
	}
}

// opaqueSignIn is login through the caller's own transport (a browser with its cookie jar,
// a fixture's post), for tests that sent {username, password} to the removed /api/auth/login.
func opaqueSignIn(t *testing.T, srv *Server, username, password, interaction string, post func(path string, body any) *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	upgradeFixturePassword(t, srv, username, password)
	var refused *httptest.ResponseRecorder
	var handle string
	ke3, err := testOpaque.Login([]byte(password), func(ke1 []byte) ([]byte, error) {
		w := post("/api/auth/opaque/login/start", map[string]string{"username": username, "ke1": opaqueB64.EncodeToString(ke1)})
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		var out struct{ Handle, KE2 string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("login/start answer: %v", err)
		}
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if refused != nil {
		return refused
	}
	if errors.Is(err, opaque.ErrAuth) {
		ke3 = make([]byte, 64)
	} else if err != nil {
		t.Fatalf("OPAQUE sign-in: %v", err)
	}
	return post("/api/auth/opaque/login/finish", map[string]string{"handle": handle, "ke3": opaqueB64.EncodeToString(ke3), "interaction": interaction})
}

// legacyPassword lets a test transport keep sending {username, password} to the removed
// /api/auth/login, or {password, ...} to /api/auth/step-up: it runs the OPAQUE exchange
// through that same transport instead. The server never sees the password either way.
func legacyPassword(t *testing.T, srv *Server, path string, body any, post func(string, any) *httptest.ResponseRecorder) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	if path != "/api/auth/login" && path != "/api/auth/step-up" {
		return nil, false
	}
	fields := map[string]any{}
	raw, _ := json.Marshal(body)
	password, ok := "", json.Unmarshal(raw, &fields) == nil
	if ok {
		password, ok = fields["password"].(string)
	}
	if path == "/api/auth/login" {
		if !ok {
			return post("/api/auth/opaque/login/start", body), true
		}
		username, _ := fields["username"].(string)
		interaction, _ := fields["interaction"].(string)
		return opaqueSignIn(t, srv, username, password, interaction, post), true
	}
	if !ok {
		return nil, false
	}
	// The session's account is not known here: upgrade any fixture whose legacy hash this is.
	if users, err := srv.store.DefaultOrg().ListUsers(); err == nil {
		for _, u := range users {
			upgradeFixturePassword(t, srv, u.Username, password)
		}
	}
	delete(fields, "password")
	var refused *httptest.ResponseRecorder
	ke3, err := testOpaque.Login([]byte(password), func(ke1 []byte) ([]byte, error) {
		op, _ := fields["operation"].(string)
		w := post("/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(ke1), "operation": op})
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		var out struct{ Handle, KE2 string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("step-up/start answer: %v", err)
		}
		fields["handle"] = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if refused != nil {
		return refused, true
	}
	if errors.Is(err, opaque.ErrAuth) {
		ke3 = make([]byte, 64)
	} else if err != nil {
		t.Fatalf("OPAQUE step-up: %v", err)
	}
	fields["ke3"] = opaqueB64.EncodeToString(ke3)
	return post(path, fields), true
}

// changePasswordBody registers newPassword for the session's account through
// /api/user/password/start and returns the body POST /api/user/password takes.
func changePasswordBody(t *testing.T, srv *Server, cookie, newPassword string) string {
	t.Helper()
	var context string
	record, err := testOpaque.Register([]byte(newPassword), func(req []byte) ([]byte, error) {
		w := adminRequestNoStepUp(t, srv, http.MethodPost, "/api/user/password/start", cookie, `{"registrationRequest":"`+opaqueB64.EncodeToString(req)+`"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("password/start: %d %s", w.Code, w.Body.String())
		}
		var out struct {
			Response string `json:"registrationResponse"`
			Context  string `json:"registrationContext"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		context = out.Context
		return opaqueB64.DecodeString(out.Response)
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"registrationRecord": opaqueB64.EncodeToString(record), "registrationContext": context})
	return string(body)
}
