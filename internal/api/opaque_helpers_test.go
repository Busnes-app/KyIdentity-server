package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/opaque"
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

func redeemLinkFrom(t *testing.T, srv *Server, ip, kind, token, password string) *httptest.ResponseRecorder {
	t.Helper()
	authority := map[string]string{"kind": kind, "token": token}
	var refused *httptest.ResponseRecorder
	record, err := testOpaque.Register([]byte(password), func(req []byte) ([]byte, error) {
		w := anonPostFrom(t, srv, ip, "/api/auth/opaque/register/start", map[string]any{"authority": authority, "registrationRequest": opaqueB64.EncodeToString(req)})
		if w.Code != http.StatusOK {
			refused = w
			return nil, errStopExchange
		}
		var out struct {
			Response string `json:"registrationResponse"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("register/start answer: %v", err)
		}
		return opaqueB64.DecodeString(out.Response)
	})
	if refused != nil {
		return refused
	}
	if err != nil {
		t.Fatalf("OPAQUE registration: %v", err)
	}
	return anonPostFrom(t, srv, ip, "/api/auth/opaque/register/finish", map[string]any{"authority": authority, "registrationRecord": opaqueB64.EncodeToString(record)})
}
