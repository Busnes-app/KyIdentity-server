package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestHostedKyVaultRefreshAndCeiling(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	if err := f.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	f.e.SetMultiTenant(true)

	// Register confidential kyvault client in multi mode -> refresh enabled at 8h idle / 24h abs.
	f.client = f.newClient("kyvault", "confidential")
	f.session = f.newSession(time.Now().UTC().Add(-5 * time.Minute))

	resp := f.login("openid profile email")
	if resp.RefreshToken == "" {
		t.Fatal("kyvault did not receive a refresh token in multi mode")
	}
	fam, err := f.db.LookupRefreshFamily(crypto.HashSHA256(resp.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if fam.Idle != 8*time.Hour {
		t.Fatalf("kyvault refresh idle = %v, want 8h", fam.Idle)
	}
	if fam.ExpiresAt.After(time.Now().UTC().Add(24*time.Hour + 5*time.Second)) {
		t.Fatalf("kyvault refresh ExpiresAt = %v, want <= +24h", fam.ExpiresAt)
	}

	// Rotation works within 8h idle, slides, and fails past 8h idle or past 24h absolute.
	next, _, err := f.e.ExchangeRefreshToken(resp.RefreshToken, "kyvault", f.secret, "")
	if err != nil || next.RefreshToken == "" {
		t.Fatalf("first kyvault refresh failed: %v", err)
	}
	// At 7h59m idle on the refresh token, rotation succeeds and slides.
	now := time.Now().UTC()
	if _, err := f.raw.Exec(`UPDATE refresh_tokens SET expires_at=? WHERE token_hash=?`, now.Add(time.Minute), crypto.HashSHA256(next.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	slid, _, err := f.e.ExchangeRefreshToken(next.RefreshToken, "kyvault", f.secret, "")
	if err != nil || slid.RefreshToken == "" {
		t.Fatalf("refresh just before 8h idle failed: %v", err)
	}
	// Past 8h idle (expired token): rejected.
	if _, err := f.raw.Exec(`UPDATE refresh_tokens SET expires_at=? WHERE token_hash=?`, now.Add(-time.Second), crypto.HashSHA256(slid.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.e.ExchangeRefreshToken(slid.RefreshToken, "kyvault", f.secret, ""); !errors.Is(err, store.ErrRefreshInvalid) {
		t.Fatalf("refresh past 8h idle: err=%v, want ErrRefreshInvalid", err)
	}
	// Pre-existing over-ceiling policy (e.g. 24h idle / 7d lifetime in DB) is clamped at runtime in multi mode.
	if _, err := f.raw.Exec(`UPDATE app_registry SET auth_refresh_idle=86400, auth_refresh_lifetime=604800 WHERE client_id='kyvault'`); err != nil {
		t.Fatal(err)
	}
	// Session with 48h stored expires_at and default 24h limits: family must still be clamped to <= 24h abs and <= 8h idle.
	longSess := uuid.NewString()
	if err := f.db.CreateSession(&store.Session{
		ID: longSess, UserID: f.user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(48 * time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now},
	}); err != nil {
		t.Fatal(err)
	}
	f.session = longSess
	clamped := f.login("openid profile email")
	if clamped.RefreshToken == "" {
		t.Fatal("expected refresh token for clamped policy")
	}
	cfam, err := f.db.LookupRefreshFamily(crypto.HashSHA256(clamped.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if cfam.Idle > 8*time.Hour {
		t.Fatalf("runtime multi refresh idle = %v, want <= 8h", cfam.Idle)
	}
	if cfam.ExpiresAt.After(now.Add(24*time.Hour + 5*time.Second)) {
		t.Fatalf("runtime multi refresh ExpiresAt = %v, want <= +24h", cfam.ExpiresAt)
	}

	// Browser session shorter than 24h bounds the refresh family.
	shortSess := uuid.NewString()
	if err := f.db.CreateSession(&store.Session{
		ID: shortSess, UserID: f.user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: now.Add(2 * time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now},
	}); err != nil {
		t.Fatal(err)
	}
	f.session = shortSess
	shortResp := f.login("openid profile email")
	sfam, err := f.db.LookupRefreshFamily(crypto.HashSHA256(shortResp.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if sfam.ExpiresAt.After(now.Add(2*time.Hour + 5*time.Second)) {
		t.Fatalf("refresh family outlived browser session: %v", sfam.ExpiresAt)
	}

	// Export-only session never receives a refresh token for kyvault.
	if _, err := f.raw.Exec(`UPDATE sessions SET export_only=TRUE WHERE id=?`, shortSess); err != nil {
		t.Fatal(err)
	}
	if _, err := f.raw.Exec(`UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id=?`, store.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAccountHolderForTest(f.db, f.user.Org(), f.user.ID); err != nil {
		t.Fatal(err)
	}
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	code, err := f.e.CreateAuthorizationCodeWithNonce("kyvault", shortSess, "https://app.example/cb", "openid profile email", base64.RawURLEncoding.EncodeToString(h[:]), "S256", "n-exp")
	if err != nil {
		t.Fatal(err)
	}
	expResp, err := f.e.ExchangeAuthorizationCode(code, "kyvault", f.secret, "https://app.example/cb", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if expResp.RefreshToken != "" {
		t.Fatal("export-only session received a refresh token")
	}
	// Existing refresh token from before export-only cannot rotate either.
	if _, _, err := f.e.ExchangeRefreshToken(shortResp.RefreshToken, "kyvault", f.secret, ""); !errors.Is(err, store.ErrRefreshInvalid) {
		t.Fatalf("refresh on export-only org: err=%v, want ErrRefreshInvalid", err)
	}
}
