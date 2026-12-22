package api

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestOrgBlocksGrant(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	const address = "blocks-holder@example.test"
	org := ps.create("blocks", address)["id"].(string)
	holder := ps.activate(address)
	access, sourceID, sessionID := ps.holderToken(org, holder)
	otherOrg := ps.create("other", "blocks-other@example.test")["id"].(string)
	other, _, _ := ps.holderToken(otherOrg, ps.activate("blocks-other@example.test"))
	if status, _, _ := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "add", `{"email":"blocks-member@example.test","name":"Member"}`); status != http.StatusCreated {
		t.Fatalf("add member: %d", status)
	}
	member := ps.activate("blocks-member@example.test")
	memberAccess, _, _ := ps.holderToken(org, member)
	staff := newUser(t, ps.db, "admin")
	staffOrg := staff.Org().String()
	staffAccess, _, _ := ps.holderToken(staffOrg, staff)
	service := ps.token(store.ScopeKyPostOrgBlocks)
	serviceID, _, _ := strings.Cut(strings.TrimPrefix(service, "kyp_"), "_")
	path := func(id string) string { return "/platform/v1/orgs/" + id + "/kypost/org-blocks-grant" }

	for _, tc := range []struct {
		name, org, service, access, body string
		want                             int
	}{
		{"missing service token", org, "", access, "", 401},
		{"billing token", org, ps.billing, access, "", 403},
		{"member management token", org, ps.portal, access, "", 403},
		{"no holder", org, service, "", "", 403},
		{"member", org, service, memberAccess, "", 403},
		{"staff", staffOrg, service, staffAccess, "", 403},
		{"other org", org, service, other, "", 403},
		{"wrong signed org", org, service, ps.signAccess(holder.ID, "portal", sourceID, otherOrg, time.Now().Add(time.Minute)), "", 403},
		{"expired access", org, service, ps.signAccess(holder.ID, "portal", sourceID, org, time.Now().Add(-time.Minute)), "", 403},
		{"wrong portal audience", org, service, ps.signAccess(holder.ID, "kypost", sourceID, org, time.Now().Add(time.Minute)), "", 403},
		{"body cannot choose claims", org, service, access, `{"aud":"other"}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, out, _ := ps.callHolder(tc.service, "POST", path(tc.org), "", tc.body, tc.access)
			if status != tc.want || out["grant"] != nil {
				t.Fatalf("issue status %d, want %d, nonempty grant=%t", status, tc.want, out["grant"] != nil)
			}
		})
	}
	if status, _, _ := ps.callHolder(service, "POST", "/platform/v1/orgs/"+org+"/members", "denied", `{"email":"denied@example.test","name":"Denied"}`, access); status != 403 {
		t.Fatalf("grant-only token can manage members: %d", status)
	}
	public := httptest.NewRecorder()
	publicReq := httptest.NewRequest("POST", path(org), nil)
	publicReq.Header.Set("Authorization", "Bearer "+service)
	publicReq.Header.Set(holderHeader, access)
	csrf := ps.srv.middleware.IssueCSRFToken("")
	publicReq.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	publicReq.Header.Set("X-CSRF-Token", csrf)
	ps.srv.httpServer.Handler.ServeHTTP(public, publicReq)
	if public.Code != 404 && public.Code != 405 {
		t.Fatalf("public listener exposes issuance: %d", public.Code)
	}

	dbPath := ps.srv.cfg.DBPath + "?_pragma=busy_timeout(5000)"
	db, err := store.OpenRawForTest(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	denyCurrent := func() {
		t.Helper()
		status, out, _ := ps.callHolder(service, "POST", path(org), "same-key", "", access)
		if status != 403 || out["error"] != "holder_token_invalid" || out["grant"] != nil {
			t.Fatalf("stale or ineligible holder accepted (status %d)", status)
		}
	}
	exec(`UPDATE users SET email_verified_at=NULL WHERE id=?`, holder.ID)
	denyCurrent()
	exec(`UPDATE users SET email_verified_at=? WHERE id=?`, time.Now().UTC(), holder.ID)

	issue := func() string {
		t.Helper()
		r := httptest.NewRequest("POST", path(org), nil)
		r.Header.Set("Authorization", "Bearer "+service)
		r.Header.Set(holderHeader, access)
		r.Header.Set("Idempotency-Key", "same-key")
		w := httptest.NewRecorder()
		ps.h.ServeHTTP(w, r)
		var out struct{ Grant string }
		if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Grant == "" {
			t.Fatalf("holder did not receive an uncached grant: status %d", w.Code)
		}
		return out.Grant
	}
	w := httptest.NewRecorder()
	ps.srv.httpServer.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/jwks.json", nil))
	var keys crypto.JWKS
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &keys) != nil {
		t.Fatalf("could not fetch public keys: status %d", w.Code)
	}
	verify := func(raw, aud, target, cell string, now time.Time) string {
		return verifyOrgBlocksWire(raw, keys, ps.srv.cfg.IssuerURL, aud, holder.ID, target, cell, now)
	}
	first, second := issue(), issue()
	now := time.Now()
	id, id2 := verify(first, "kypost:org_blocks", org, "us-east-2", now), verify(second, "kypost:org_blocks", org, "us-east-2", now)
	if id == "" || id2 == "" || id == id2 {
		t.Fatal("grants were not independently verifiable with distinct IDs")
	}
	if verify(first, "kypost:forwarding", org, "us-east-2", now) != "" || verify(first, "kypost:org_blocks", otherOrg, "us-east-2", now) != "" ||
		verify(first, "kypost:org_blocks", org, "us-east-1", now) != "" || verify(first, "kypost:org_blocks", org, "us-east-2", now.Add(time.Minute)) != "" {
		t.Fatal("grant accepted outside its audience, org, cell or validity window")
	}
	if _, _, _, _, ok := ps.srv.oauthEngine.KeyringAccessToken(first); ok {
		t.Fatal("grant accepted as an access token")
	}
	rows, err := db.Query(`SELECT org_id,actor_id,target_id,details_json FROM audit_events WHERE action='platform.org_blocks_grant_issued'`)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for rows.Next() {
		var auditedOrg, actor, target, detail string
		var fields map[string]string
		if err := rows.Scan(&auditedOrg, &actor, &target, &detail); err != nil || json.Unmarshal([]byte(detail), &fields) != nil ||
			auditedOrg != org || actor != holder.ID || target != org || len(fields) != 2 || fields["platform_token_id"] != serviceID {
			rows.Close()
			t.Fatal("issuance audit did not bind holder, service and org without credentials")
		}
		seen[fields["grant_id"]] = true
	}
	if err := rows.Close(); err != nil || rows.Err() != nil || len(seen) != 2 || !seen[id] || !seen[id2] {
		t.Fatal("every grant must have its own audit record")
	}

	// The documented replay fence uses a database unique key, not a process-local cache.
	exec(`CREATE TABLE test_org_blocks_spends (issuer TEXT NOT NULL, jti TEXT NOT NULL, PRIMARY KEY(issuer, jti))`)
	var wg sync.WaitGroup
	winners := make(chan int64, 2)
	for i := 0; i < 2; i++ {
		wg.Go(func() {
			conn, err := store.OpenRawForTest(dbPath)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			result, err := conn.Exec(`INSERT INTO test_org_blocks_spends(issuer,jti) VALUES(?,?) ON CONFLICT DO NOTHING`, ps.srv.cfg.IssuerURL, id)
			if err != nil {
				t.Error(err)
				return
			}
			n, err := result.RowsAffected()
			if err != nil {
				t.Error(err)
			}
			winners <- n
		})
	}
	wg.Wait()
	close(winners)
	var successful int64
	for n := range winners {
		successful += n
	}
	if successful != 1 {
		t.Fatalf("expected one redemption across two connections, got %d", successful)
	}

	exec(`UPDATE issued_tokens SET revoked_at=? WHERE jti=?`, time.Now().UTC(), sourceID)
	denyCurrent()
	exec(`UPDATE issued_tokens SET revoked_at=NULL WHERE jti=?`, sourceID)
	exec(`UPDATE sessions SET expires_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute), sessionID)
	denyCurrent()
	exec(`UPDATE sessions SET expires_at=? WHERE id=?`, time.Now().UTC().Add(time.Hour), sessionID)
	exec(`UPDATE orgs SET account_holder_user_id=? WHERE id=?`, member.ID, org)
	denyCurrent()
	// The holder again, but under a new authority version: only a new sign-in counts.
	exec(`UPDATE orgs SET account_holder_user_id=? WHERE id=?`, holder.ID, org)
	denyCurrent()
	access, _, _ = ps.holderToken(org, holder)

	exec(dropAuditTable)
	if status, out, _ := ps.callHolder(service, "POST", path(org), "", "", access); status != 503 || out["grant"] != nil {
		t.Fatalf("grant released without durable audit, status %d", status)
	}
}

// Only public JWKS and the expected recipient context are needed to verify the wire claims.
func verifyOrgBlocksWire(raw string, keys crypto.JWKS, iss, aud, sub, org, cell string, now time.Time) string {
	var c struct {
		jwt.RegisteredClaims
		Use  string `json:"token_use"`
		Org  string `json:"org_id"`
		Cell string `json:"home_region"`
	}
	_, err := jwt.ParseWithClaims(raw, &c, func(tok *jwt.Token) (any, error) {
		for _, k := range keys.Keys {
			if k.Kid == tok.Header["kid"] && k.Kty == "RSA" && k.Alg == "RS256" && k.Use == "sig" && tok.Header["typ"] == "ky-org-blocks+jwt" {
				n, nerr := base64.RawURLEncoding.DecodeString(k.N)
				e, eerr := base64.RawURLEncoding.DecodeString(k.E)
				if nerr == nil && eerr == nil && len(e) > 0 && len(e) <= 4 {
					return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
				}
			}
		}
		return nil, fmt.Errorf("no matching signing key")
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(iss), jwt.WithAudience(aud), jwt.WithSubject(sub),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) != time.Minute || len(c.Audience) != 1 ||
		c.Use != "org_blocks_grant" || c.Org != org || c.Cell != cell || uuid.Validate(c.ID) != nil {
		return ""
	}
	return c.ID
}
