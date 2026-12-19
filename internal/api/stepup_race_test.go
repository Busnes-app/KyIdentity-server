package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Audit U1-2: concurrent wrong step-up TOTP codes, each behind its own proven password,
// must not all be checked before the account lockout fills. At most MaxFailedLogins are.
func TestConcurrentStepUpTOTPGuessesStayWithinLockout(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	registerFixturePassword(t, f.srv, f.user.ID, f.pass)
	secret := enrolTOTP(t, f)
	current := testTOTPCode(t, secret)
	// n is the most starts the account-wide step_up_password bucket admits at once (#477),
	// still twice the lockout.
	const op, n = "POST /api/user/recovery-codes", stepUpPasswordBurst
	type prepared struct{ ip, handle, ke3 string }
	preps := make([]prepared, 0, n)
	for i := range n {
		ip := fmt.Sprintf("198.18.%d.%d", i/200, i%200+1)
		var handle string
		ke3, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
			w := stepUpPostFrom(f, ip, "/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(ke1), "operation": op})
			if w.Code != http.StatusOK {
				return nil, fmt.Errorf("start %d: %s", w.Code, w.Body.String())
			}
			var out struct{ Handle, KE2 string }
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			handle = out.Handle
			return opaqueB64.DecodeString(out.KE2)
		})
		if err != nil {
			t.Fatalf("prepare %d: %v", i, err)
		}
		preps = append(preps, prepared{ip, handle, opaqueB64.EncodeToString(ke3)})
	}
	var mu sync.Mutex
	checked, locked := 0, 0
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i, p := range preps {
		code := fmt.Sprintf("%06d", 100000+i*7919)
		if code == current {
			code = "000000"
		}
		wg.Go(func() {
			<-gate
			w := stepUpPostFrom(f, p.ip, "/api/auth/step-up", map[string]string{"handle": p.handle, "ke3": p.ke3, "method": "totp", "code": code, "operation": op})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case w.Code == http.StatusUnauthorized && strings.Contains(w.Body.String(), "Re-authentication failed"):
				checked++
			case w.Code == http.StatusTooManyRequests:
				locked++
			default:
				t.Errorf("unexpected answer %d %s", w.Code, w.Body.String())
			}
		})
	}
	close(gate)
	wg.Wait()
	if checked > store.MaxFailedLogins || checked+locked != n {
		t.Fatalf("wrong TOTP codes checked: %d, locked: %d (limit %d)", checked, locked, store.MaxFailedLogins)
	}
}

// stepUpPostFrom posts as the fixture's signed-in browser from ip.
func stepUpPostFrom(f *stepUpFixture, ip, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	req.AddCookie(f.csrfCk)
	req.Header.Set("X-CSRF-Token", f.csrf)
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)
	return w
}
