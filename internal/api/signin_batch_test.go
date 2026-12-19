package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// openHandle runs login/start for the fixture's account from ip and returns the handle
// and the KE3 that finishes it, without finishing.
func openHandle(t *testing.T, f *powFixture, ip string) (handle, ke3 string) {
	t.Helper()
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	raw, err := testOpaque.Login([]byte(f.pass), func(ke1 []byte) ([]byte, error) {
		w := powPostFrom(t, f.srv, ip, "/api/auth/opaque/login/start", map[string]string{"username": f.user.Username, "ke1": opaqueB64.EncodeToString(ke1)},
			powProof(t, f.srv, ip, "login", f.user.Username))
		if w.Code != http.StatusOK {
			t.Fatalf("login/start: %d %s", w.Code, w.Body.String())
		}
		var out struct{ Handle, KE2 string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		handle = out.Handle
		return opaqueB64.DecodeString(out.KE2)
	})
	if err != nil {
		t.Fatal(err)
	}
	return handle, opaqueB64.EncodeToString(raw)
}

// exhaust empties a shared bucket as another replica's requests would, leaving this
// server's in-memory bucket full.
func exhaust(t *testing.T, s *store.Store, bucket string) {
	t.Helper()
	if ok, err := s.AllowRate(bucket, 1, 1.0/3600, time.Now(), true); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

// login/finish spends its shared bucket in the statement that spends the handle: a refused
// bucket answers 429 and leaves the handle for a later finish; a finish that never reaches
// that statement still spends the bucket, as when the middleware spent it first.
func TestLoginFinishSharedBucketGuardsTheHandle(t *testing.T) {
	f := newPoWFixture(t, func(c *config.Config) { c.Replicated = true })
	handle, ke3 := openHandle(t, f, "192.0.2.90")
	exhaust(t, f.store, "login_finish:"+f.srv.middleware.limiterKey("192.0.2.90"))
	finish := map[string]string{"handle": handle, "ke3": ke3}
	if w := powPostFrom(t, f.srv, "192.0.2.90", "/api/auth/opaque/login/finish", finish, ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("finish past the shared bucket: %d %s", w.Code, w.Body.String())
	}
	if w := powPostFrom(t, f.srv, "192.0.2.91", "/api/auth/opaque/login/finish", finish, ""); w.Code != http.StatusOK {
		t.Fatalf("the refused finish spent the handle: %d %s", w.Code, w.Body.String())
	}
	if w := powPostFrom(t, f.srv, "192.0.2.92", "/api/auth/opaque/login/finish", map[string]string{"handle": ""}, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed finish: %d %s", w.Code, w.Body.String())
	}
	if _, err := f.store.AllowRate("login_finish:"+f.srv.middleware.limiterKey("192.0.2.92"), 1, 1.0/3600, time.Now(), false); errors.Is(err, store.ErrNoBucket) {
		t.Fatal("a malformed finish did not spend the shared bucket")
	}
}

// login/start's shared address bucket refuses before anything is reserved: the lockout
// counter for that address is untouched.
func TestLoginStartSharedRefusalReservesNothing(t *testing.T) {
	f := newPoWFixture(t, func(c *config.Config) { c.Replicated = true })
	upgradeFixturePassword(t, f.srv, f.user.Username, f.pass)
	exhaust(t, f.store, "login:"+f.srv.middleware.limiterKey("192.0.2.93"))
	w := powSignIn(t, f.srv, "192.0.2.93", map[string]string{"username": f.user.Username, "password": f.pass}, powProof(t, f.srv, "192.0.2.93", "login", f.user.Username))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("start past the shared address bucket: %d %s", w.Code, w.Body.String())
	}
	if n, err := f.store.ReserveFailedLogin(f.user.ID, f.srv.middleware.limiterKey("192.0.2.93")); err != nil || n != 1 {
		t.Fatalf("a refused start reserved an attempt: the next is %d (%v)", n, err)
	}
}
