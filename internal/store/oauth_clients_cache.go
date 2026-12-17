package store

import (
	"sync"
	"time"
)

const (
	// oauthClientCacheTTL bounds how long a replica may serve a cached OAuthClient
	// row after another replica updates or disables it; local writes invalidate at once.
	oauthClientCacheTTL = 5 * time.Second
	// oauthClientCacheMax bounds memory even if many distinct clients are created.
	oauthClientCacheMax = 256
)

type oauthClientCacheEntry struct {
	client    OAuthClient
	expiresAt time.Time
}

type oauthClientCache struct {
	mu      sync.RWMutex
	gen     uint64
	entries map[string]oauthClientCacheEntry
	now     func() time.Time
}

func (c *oauthClientCache) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// get returns a defensive copy of a non-expired cached client and the cache's
// invalidation generation at the time of lookup.
func (c *oauthClientCache) get(id string) (*OAuthClient, uint64, bool) {
	now := c.currentTime()
	c.mu.RLock()
	gen := c.gen
	e, ok := c.entries[id]
	c.mu.RUnlock()
	if !ok || !now.Before(e.expiresAt) {
		return nil, gen, false
	}
	cp := e.client
	return &cp, gen, true
}

// set caches a defensive copy of client if no invalidation occurred since gen was read.
func (c *oauthClientCache) set(id string, client *OAuthClient, gen uint64) {
	if client == nil {
		return
	}
	now := c.currentTime()
	val := *client
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	if c.entries == nil {
		c.entries = make(map[string]oauthClientCacheEntry, 16)
	} else if len(c.entries) >= oauthClientCacheMax {
		if _, exists := c.entries[id]; !exists {
			for k, e := range c.entries {
				if !now.Before(e.expiresAt) {
					delete(c.entries, k)
				}
			}
			if len(c.entries) >= oauthClientCacheMax {
				clear(c.entries)
			}
		}
	}
	c.entries[id] = oauthClientCacheEntry{
		client:    val,
		expiresAt: now.Add(oauthClientCacheTTL),
	}
}

func (c *oauthClientCache) invalidate(id string) {
	c.mu.Lock()
	c.gen++
	delete(c.entries, id)
	c.mu.Unlock()
}

func (c *oauthClientCache) invalidateAll() {
	c.mu.Lock()
	c.gen++
	clear(c.entries)
	c.mu.Unlock()
}

func (s *Store) invalidateOAuthClient(id string) {
	s.oauthClientCache.invalidate(id)
}

// InvalidateOAuthClientCache drops every cached GetOAuthClientByID entry.
func (s *Store) InvalidateOAuthClientCache() {
	s.oauthClientCache.invalidateAll()
}
