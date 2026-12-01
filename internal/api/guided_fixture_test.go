package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	kysync "github.com/Busnes-app/kyidentity-server/internal/sync"
)

// TestGuidedBillingFixture runs only on request, with a fresh test database and loopback
// listeners. It supplies synthetic proofs for steps not implemented in Build A.
func TestGuidedBillingFixture(t *testing.T) {
	target := os.Getenv("KY_TEST_GUIDED_BILLING_EVENTS_URL")
	if target == "" {
		t.Skip("set KY_TEST_GUIDED_BILLING_EVENTS_URL to run the loopback billing fixture")
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.User != nil || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" || u.Path != "/kyidentity/events" || u.RawQuery != "" || u.Fragment != "" {
		t.Fatal("fixture events URL must be HTTP with a literal loopback IP and path /kyidentity/events")
	}
	ps := newPlatformSuite(t)
	ps.noMail = true
	secret, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	control, err := crypto.GenerateRandomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	engine := kysync.NewEngine(ps.db, ps.srv.cfg.EncryptionKey)
	engine.SetPlatformEventsURL(target)
	web := httptest.NewUnstartedServer(ps.srv.httpServer.Handler)
	ps.srv.cfg.Origin = "https://" + web.Listener.Addr().String()
	web.StartTLS()
	defer web.Close()

	done := make(chan struct{}, 1)
	mux := http.NewServeMux()
	fixture := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+control {
				http.NotFound(w, r)
				return
			}
			fn(w, r)
		}
	}
	mux.Handle("/platform/", ps.h)
	// Stands in for OPAQUE register/finish (PR 3): the grant authorizes the credential step.
	mux.HandleFunc("POST /__fixture/onboarding/credential", fixture(func(w http.ResponseWriter, r *http.Request) {
		setup, err := completeFixtureGuidedCredential(ps.db, r.Header.Get("Ky-Test-Grant"))
		if err != nil {
			writeGuidedRefusal(w, err)
			return
		}
		writePlatformJSON(w, http.StatusOK, map[string]string{"setup": setup})
	}))
	mux.HandleFunc("POST /__fixture/onboarding/{channel}", fixture(func(w http.ResponseWriter, r *http.Request) {
		if channel := r.PathValue("channel"); channel != "email" && channel != "sms" {
			http.NotFound(w, r)
			return
		}
		if err := completeFixtureGuidedSetup(r.Context(), ps.db, r.Header.Get("Ky-Test-Setup")); err != nil {
			writeGuidedRefusal(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /__fixture/flush", fixture(func(w http.ResponseWriter, r *http.Request) {
		if err := engine.DeliverPlatformEvents(r.Context()); err != nil {
			stepUpInternalError(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /__fixture/stop", fixture(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	platform := httptest.NewServer(mux)
	defer platform.Close()
	fmt.Printf("GUIDED_FIXTURE platform=%s web=%s platform_token=%s control_token=%s signing_secret=%s\n", platform.URL, web.URL, ps.billing, control, secret)
	select {
	case <-done:
	case <-t.Context().Done():
	case <-time.After(10 * time.Minute):
		t.Fatal("guided billing fixture timed out")
	}
}

// completeFixtureGuidedCredential drives the store hook as OPAQUE register/finish will,
// and returns the setup credential the browser would hold.
func completeFixtureGuidedCredential(db *store.Store, grant string) (string, error) {
	user, err := db.GuidedGrantUser(context.Background(), grant)
	if err != nil {
		return "", err
	}
	if user == "" {
		return "", store.ErrNotFound
	}
	setup, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", err
	}
	return setup, db.UserWrite(user, func(tx *sql.Tx) error {
		return db.CompleteGuidedCredential(context.Background(), tx, user, crypto.HashSHA256(grant), crypto.HashSHA256(setup))
	})
}

func writeGuidedRefusal(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_setup", "")
		return
	}
	stepUpInternalError(w)
}

func completeFixtureGuidedSetup(ctx context.Context, db *store.Store, setup string) error {
	complete, err := db.ApplyGuidedSetupStep(ctx, setup, func(tx *sql.Tx, now time.Time, org store.OrgID, user string) error {
		q := []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_spki,sign_count,name,created_at,signed_in_at) VALUES(?,?,?,'fixture-not-a-key',0,'fixture',?,?)`, []any{user, user, user, now, now}},
			{`UPDATE users SET guided_recovery_verified_at=?,guided_factor_id=?,guided_factor_bit=4 WHERE org_id=? AND id=?`, []any{now.Unix(), user, org.String(), user}},
			{`INSERT INTO keyrings(org_id,user_id,version) VALUES(?,?,'fixture')`, []any{org.String(), user}},
			{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'device','device',?,?,'')`, []any{org.String(), user, strings.Repeat("a", 80), strings.Repeat("a", 64)}},
			{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES(?,?,'recovery','recovery',?,'','')`, []any{org.String(), user, strings.Repeat("b", 80)}},
		}
		for _, row := range q {
			if _, err := tx.Exec(row.sql, row.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && !complete {
		return fmt.Errorf("fixture did not complete onboarding")
	}
	return err
}
