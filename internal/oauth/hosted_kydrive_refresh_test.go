package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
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

// hostedKyDrive switches the fixture to a hosted install whose confidential kydrive client
// got refresh at registration, signed in on a fresh session.
func (f *refreshFixture) hostedKyDrive() {
	f.t.Helper()
	if err := f.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		f.t.Fatal(err)
	}
	f.e.SetMultiTenant(true)
	f.client = f.newClient("kydrive", "confidential")
	f.session = f.newSession(time.Now().UTC().Add(-5 * time.Minute))
}

// A public kydrive client on a hosted install gets no refresh token at sign-in, cannot
// have refresh turned on, and cannot redeem a refresh token, its own or another app's.
func TestHostedPublicKyDriveGetsNoRefresh(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	// A refresh token of another (confidential) app, issued before the switch.
	other := f.login("openid")
	if err := f.db.SetSetting(store.TenancySetting, "multi"); err != nil {
		t.Fatal(err)
	}
	f.e.SetMultiTenant(true)
	kydrive := f.newClient("kydrive", "public")
	if p, err := f.db.ClientAuthenticationPolicy(kydrive.ID); err != nil || p.RefreshEnabled() {
		t.Fatalf("hosted public kydrive refresh policy: %+v %v", p, err)
	}
	if resp := f.exchange(kydrive.ID); resp.RefreshToken != "" || resp.AccessToken == "" {
		t.Fatalf("hosted public kydrive sign-in: refresh %q, access %q", resp.RefreshToken, resp.AccessToken)
	}
	a := f.app(kydrive.ID)
	if err := f.db.SetAppAuthenticationPolicy(a.ID, refreshPolicy, a.Revision, nil); !errors.Is(err, store.ErrRefreshNeedsConfidential) {
		t.Fatalf("refresh turned on for a public kydrive: %v", err)
	}
	for _, token := range []string{other.RefreshToken, "not-a-refresh-token"} {
		if resp, _, err := f.e.ExchangeRefreshToken(token, kydrive.ID, "", ""); err == nil || resp != nil {
			t.Fatalf("public kydrive redeemed a refresh token: %v", err)
		}
	}
	// The refusal comes before the token is looked at, so it neither spends nor ends the
	// other app's family.
	if _, err := f.refresh(other.RefreshToken); err != nil {
		t.Fatalf("other app's family after a public kydrive presented its token: %v", err)
	}
}

// Two KyDrive replicas refresh one hosted sign-in at once (docs/refresh-tokens-and-reauth.md,
// Concurrent refreshes and sign in again). One rotates; the other is reuse and revokes
// the family. Afterwards both tokens fail (both answered invalid_grant on the wire, see
// api TestConcurrentRefreshRevokesTheFamilyViaHTTP) and nothing more is minted.
func TestHostedKyDriveConcurrentRefreshRevokesTheFamily(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t)
	f.hostedKyDrive()
	first := f.login("openid")

	type result struct {
		resp *TokenResponse
		err  error
	}
	results := make([]result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i].resp, results[i].err = f.refresh(first.RefreshToken)
		}()
	}
	close(start)
	wg.Wait()

	var won, lost result
	switch {
	case results[0].err == nil:
		won, lost = results[0], results[1]
	case results[1].err == nil:
		won, lost = results[1], results[0]
	default:
		t.Fatalf("neither racing refresh rotated: %v / %v", results[0].err, results[1].err)
	}
	if !errors.Is(lost.err, ErrRefreshReuse) {
		t.Fatalf("racing refresh that lost: %v, want ErrRefreshReuse", lost.err)
	}
	if won.resp.RefreshToken == "" || won.resp.RefreshToken == first.RefreshToken {
		t.Fatal("the winning refresh did not rotate")
	}

	live := func() int {
		t.Helper()
		var n int
		if err := f.raw.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=? AND client_id='kydrive' AND revoked_at IS NULL`, f.user.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	issued := func() int {
		t.Helper()
		var n int
		if err := f.raw.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id=?`, f.user.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := live(); n != 0 {
		t.Fatalf("%d KyDrive tokens survived the reuse", n)
	}
	if _, err := f.e.GetUserinfo(won.resp.AccessToken); err == nil {
		t.Fatal("the winner's access token outlived its family")
	}
	before := issued()
	for range 3 {
		if _, err := f.refresh(first.RefreshToken); !errors.Is(err, ErrRefreshReuse) {
			t.Fatalf("stale token after the family ended: %v", err)
		}
		if _, err := f.refresh(won.resp.RefreshToken); !errors.Is(err, store.ErrRefreshInvalid) {
			t.Fatalf("rotated token after the family ended: %v", err)
		}
	}
	if n := issued(); n != before || live() != 0 {
		t.Fatalf("tokens minted after the family ended: %d -> %d, %d live", before, n, live())
	}
}
