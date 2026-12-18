package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// accessJTI reads the jti of an access token this engine signed (no verification: the
// test only needs the ID the store registered).
func accessJTI(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.JTI == "" {
		t.Fatalf("access token jti: %q %v", claims.JTI, err)
	}
	return claims.JTI
}

// exchange runs a code exchange for clientID without requiring a refresh token.
func (f *refreshFixture) exchange(clientID string) *TokenResponse {
	f.t.Helper()
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	code, err := f.e.CreateAuthorizationCodeWithNonce(clientID, f.session, "https://app.example/cb", "openid profile email", base64.RawURLEncoding.EncodeToString(h[:]), "S256", "n-kd")
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := f.e.ExchangeAuthorizationCode(code, clientID, f.secret, "https://app.example/cb", verifier)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

// A hosted install's kydrive client gets refresh tokens, so the KyDrive server can still
// read the seen-heads record once its first 15-minute access token has expired. A
// confidential client without refresh (kypost) gets none and cannot use the grant.
func TestHostedKyDriveRefreshReadsSeenHeads(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	if err := f.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	f.e.SetMultiTenant(true)
	f.client = f.newClient("kydrive", "confidential")
	f.session = f.newSession(time.Now().UTC().Add(-5 * time.Minute))
	org := f.db.DefaultOrg()

	first := f.login("openid profile email")
	fam, err := f.db.LookupRefreshFamily(crypto.HashSHA256(first.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if fam.ClientID != "kydrive" || fam.Idle != 8*time.Hour {
		t.Fatalf("kydrive refresh family: client %q idle %v, want kydrive 8h", fam.ClientID, fam.Idle)
	}
	firstJTI := accessJTI(t, first.AccessToken)
	now := time.Now().UTC()
	if _, err := org.SeenHeadsRead(store.SeenCaller{UserID: f.user.ID, Client: "kydrive", JTI: firstJTI}, 0, 0, now); err != nil {
		t.Fatalf("seen-heads read with the first access token: %v", err)
	}

	// Sixteen minutes on, the first access token has expired and the read is refused.
	later := now.Add(AccessTokenTTL + time.Minute)
	if _, err := org.SeenHeadsRead(store.SeenCaller{UserID: f.user.ID, Client: "kydrive", JTI: firstJTI}, 0, 0, later); !errors.Is(err, store.ErrSeenHeadsDenied) {
		t.Fatalf("seen-heads read with an expired access token: %v, want ErrSeenHeadsDenied", err)
	}
	// The refresh grant mints a new access token that reads it.
	f.exec(`UPDATE issued_tokens SET expires_at=? WHERE jti=?`, now.Add(-time.Second), firstJTI)
	next, err := f.refresh(first.RefreshToken)
	if err != nil || next.RefreshToken == "" || next.AccessToken == "" {
		t.Fatalf("kydrive refresh: %v", err)
	}
	if _, err := org.SeenHeadsRead(store.SeenCaller{UserID: f.user.ID, Client: "kydrive", JTI: accessJTI(t, next.AccessToken)}, 0, 0, time.Now().UTC()); err != nil {
		t.Fatalf("seen-heads read with the refreshed access token: %v", err)
	}

	// kypost, confidential but without refresh, gets no refresh token at sign-in.
	kypost := f.newClient("kypost", "confidential")
	if p, err := f.db.ClientAuthenticationPolicy(kypost.ID); err != nil || p.RefreshEnabled() {
		t.Fatalf("kypost refresh policy: %+v %v", p, err)
	}
	if resp := f.exchange(kypost.ID); resp.RefreshToken != "" {
		t.Fatal("kypost received a refresh token")
	}
	// Nor can it use the grant: KyDrive's token presented by kypost is refused, and (client
	// binding) ends KyDrive's family.
	if _, _, err := f.e.ExchangeRefreshToken(next.RefreshToken, kypost.ID, f.secret, ""); err == nil {
		t.Fatal("kypost used the refresh grant with KyDrive's token")
	}
	if _, err := f.refresh(next.RefreshToken); err == nil {
		t.Fatal("KyDrive's family survived another client presenting its token")
	}
}

// A self-hosted install keeps refresh off for kydrive until an administrator turns it on.
func TestSingleTenantKyDriveHasNoRefreshByDefault(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	kydrive := f.newClient("kydrive", "confidential")
	if resp := f.exchange(kydrive.ID); resp.RefreshToken != "" {
		t.Fatal("single-tenant kydrive received a refresh token without an administrator turning it on")
	}
}
