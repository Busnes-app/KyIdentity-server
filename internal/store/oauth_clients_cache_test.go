package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestGetOAuthClientByIDCacheHitTTLAndDefensiveCopy(t *testing.T) {
	t.Parallel()
	s, err := New(filepath.Join(t.TempDir(), "oauth-cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UTC()
	s.oauthClientCache.now = func() time.Time { return now }

	client := &OAuthClient{
		ID:                "cache-app",
		ClientName:        "Original Name",
		ClientType:        "confidential",
		ClientSecretHash:  "hash-1",
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid","profile"]`,
		Enabled:           true,
	}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}

	// First read populates cache; mutating the returned pointer must not affect cached state.
	got1, err := s.GetOAuthClientByID(client.ID)
	if err != nil || got1 == nil || got1.ClientName != "Original Name" {
		t.Fatalf("first read = %+v, err=%v", got1, err)
	}
	got1.ClientName = "Caller Mutated On Miss"
	got1.Enabled = false

	// Bypass Store via raw SQL so only a cache hit returns "Original Name".
	if _, err := s.db.Exec(`UPDATE oauth_clients SET client_name='Raw SQL Name' WHERE id=?`, client.ID); err != nil {
		t.Fatal(err)
	}

	got2, err := s.GetOAuthClientByID(client.ID)
	if err != nil || got2 == nil {
		t.Fatalf("cached read = %+v, err=%v", got2, err)
	}
	if got2.ClientName != "Original Name" || !got2.Enabled {
		t.Fatalf("cache hit returned wrong or mutated client: %+v", got2)
	}
	// Mutating the cache-hit copy must also leave the cache untouched.
	got2.ClientName = "Caller Mutated On Hit"

	got3, err := s.GetOAuthClientByID(client.ID)
	if err != nil || got3 == nil || got3.ClientName != "Original Name" {
		t.Fatalf("second cache hit was mutated by prior caller: %+v, err=%v", got3, err)
	}

	// Once TTL elapses, GetOAuthClientByID reloads from DB.
	now = now.Add(oauthClientCacheTTL)
	got4, err := s.GetOAuthClientByID(client.ID)
	if err != nil || got4 == nil || got4.ClientName != "Raw SQL Name" {
		t.Fatalf("post-TTL read = %+v, err=%v, want Raw SQL Name", got4, err)
	}
}

func TestGetOAuthClientByIDCacheInvalidatesOnWrites(t *testing.T) {
	t.Parallel()
	s, err := New(filepath.Join(t.TempDir(), "oauth-cache-inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Freeze clock so every test assertion proves immediate invalidation rather than TTL expiry.
	fixed := time.Now().UTC()
	s.oauthClientCache.now = func() time.Time { return fixed }

	// Missing client is never cached: creating it immediately makes it visible.
	if missing, err := s.GetOAuthClientByID("dyn-app"); err != nil || missing != nil {
		t.Fatalf("missing lookup = %+v, err=%v", missing, err)
	}
	client := &OAuthClient{
		ID:                "dyn-app",
		ClientName:        "V1",
		ClientType:        "confidential",
		ClientSecretHash:  "secret-1",
		RedirectURIsJSON:  `["https://app.example/cb"]`,
		AllowedScopesJSON: `["openid"]`,
		Enabled:           true,
	}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetOAuthClientByID(client.ID)
	if err != nil || got == nil || got.ClientName != "V1" {
		t.Fatalf("after create = %+v, err=%v", got, err)
	}

	// UpdateOAuthClient immediately invalidates the cached entry.
	client.ClientName = "V2"
	client.ClientSecretHash = "secret-2"
	client.Enabled = false
	if err := s.UpdateOAuthClient(client); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetOAuthClientByID(client.ID)
	if err != nil || got == nil || got.ClientName != "V2" || got.ClientSecretHash != "secret-2" || got.Enabled {
		t.Fatalf("after update = %+v, err=%v", got, err)
	}

	// DeleteOAuthClient immediately invalidates the cached entry.
	deleted, err := s.DeleteOAuthClient(client.ID, nil)
	if err != nil || !deleted {
		t.Fatalf("delete = %v, err=%v", deleted, err)
	}
	got, err = s.GetOAuthClientByID(client.ID)
	if err != nil || got != nil {
		t.Fatalf("after delete = %+v, err=%v, want nil", got, err)
	}

	// Workstation app updates immediately invalidate redirect_uris_json.
	ws := &OAuthClient{ID: "ws-app", ClientName: "Workstation"}
	if err := s.CreateWorkstationApp(ws, nil); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetOAuthClientByID(ws.ID)
	if err != nil || got == nil || got.RedirectURIsJSON != "[]" {
		t.Fatalf("workstation initial = %+v, err=%v", got, err)
	}
	if err := s.UpdateWorkstationApp(ws.ID, WorkstationSettings{
		DeviceGrant:   true,
		DeviceCodeTTL: 300,
		OfflineWindow: 3600,
		MacSignIn:     true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetOAuthClientByID(ws.ID)
	if err != nil || got == nil || got.RedirectURIsJSON != xcredsRedirectsJSON {
		t.Fatalf("workstation after update = %+v, err=%v", got, err)
	}
}

func TestOAuthClientCacheGenerationGuardAndBound(t *testing.T) {
	t.Parallel()
	var c oauthClientCache
	now := time.Now().UTC()
	c.now = func() time.Time { return now }

	// A stale read whose generation predates an invalidation must not repopulate the cache.
	_, staleGen, ok := c.get("app")
	if ok {
		t.Fatal("expected cache miss")
	}
	c.invalidate("app")
	c.set("app", &OAuthClient{ID: "app", ClientName: "Stale"}, staleGen)
	if got, _, ok := c.get("app"); ok || got != nil {
		t.Fatalf("stale write populated cache: %+v", got)
	}

	// Bounded cache size never exceeds oauthClientCacheMax.
	for i := range oauthClientCacheMax + 20 {
		id := fmt.Sprintf("client-%d", i)
		_, gen, _ := c.get(id)
		c.set(id, &OAuthClient{ID: id, ClientName: id}, gen)
	}
	c.mu.RLock()
	size := len(c.entries)
	c.mu.RUnlock()
	if size > oauthClientCacheMax {
		t.Fatalf("cache size %d exceeded max %d", size, oauthClientCacheMax)
	}
}
