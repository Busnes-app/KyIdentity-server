package api

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An app's servers reach KyIdentity from their node's address, which every app on that
// node shares, so an authenticated confidential client is limited per client_id instead.
// The cap only stops a runaway: 100 calls a second, shared by every replica, is 360,000
// an hour per app, many times one app's legitimate peak (a code exchange and a userinfo
// per sign-in, a refresh per user every few minutes, suite reads per launcher load) even
// for one client serving every org of a multi-tenant install. A retry loop running at
// thousands a second is cut to it, and the admission gate bounds the rest. The burst
// absorbs a fleet of app replicas restarting together.
const (
	appClientBurst = 1000
	appClientRate  = 100
)

func rateLimited(w http.ResponseWriter) {
	http.Error(w, `{"error":"rate_limit_exceeded","error_description":"Too many requests"}`, http.StatusTooManyRequests)
}

// allowApp spends from the app's own bucket.
func (m *MiddlewareManager) allowApp(clientID string) bool {
	return m.allowRateLimit("app_client:"+clientID, appClientBurst, appClientRate)
}

// Failed client authentications have budgets of their own, apart from the per-IP request
// bucket: one per address and client ID for a confidential client that exists, so a stale
// secret only slows its own app, and one per address for any other ID, so guessed IDs
// cannot buy unbounded lookups. Both are checked before the lookup.
const appAuthFailBurst, appAuthFailRate = 30, 1

// appIDCache holds the confidential client IDs, re-read at most once a minute; an app
// created since then shares its address's budget until the next read.
type appIDCache struct {
	mu  sync.Mutex
	ids map[string]bool
	at  time.Time
}

func (m *MiddlewareManager) confidentialApp(id string) bool {
	c := &m.appIDs
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := m.now(); c.ids == nil || now.Sub(c.at) > time.Minute || now.Before(c.at) {
		clients, err := m.store.ListOAuthClients()
		if err != nil {
			return c.ids[id] // keep the last list
		}
		c.ids, c.at = map[string]bool{}, now
		for _, cl := range clients {
			if cl.ClientType == "confidential" {
				c.ids[cl.ID] = true
			}
		}
	}
	return c.ids[id]
}

// authenticateApp is AuthenticateConfidentialClient behind those failure budgets: the
// client, or nil for a failed authentication, with refused set when the budget was spent
// and nothing was checked (err only for a lookup that failed).
func (m *MiddlewareManager) authenticateApp(engine *oauth.Engine, r *http.Request, id, secret string) (client *store.OAuthClient, refused bool, err error) {
	key := "app_auth_fail:" + m.rateLimitIP(r)
	if m.confidentialApp(id) {
		key += ":" + id
	}
	if !m.peekLocal(key, appAuthFailBurst, appAuthFailRate) {
		return nil, true, nil
	}
	client, err = engine.AuthenticateConfidentialClient(id, secret)
	if errors.Is(err, oauth.ErrInvalidClient) {
		m.allowLocal(key, appAuthFailBurst, appAuthFailRate, m.now())
		return nil, false, nil
	}
	return client, false, err
}

// clientRateLimit limits a request that authenticates a confidential client (HTTP Basic,
// else the form's client_id and client_secret, as the handlers read them) by that client;
// any other request, including a public client's or a failed authentication, keeps the
// per-IP limit.
func (h *OAuthHandler) clientRateLimit(bucket string, maxTokens, refillRate float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := h.middleware
			id, secret, ok := r.BasicAuth()
			if !ok {
				id, secret = r.FormValue("client_id"), r.FormValue("client_secret")
			}
			if secret != "" {
				if c, _, err := m.authenticateApp(h.oauthEngine, r, id, secret); err == nil && c != nil {
					if !m.allowApp(c.ID) {
						rateLimited(w)
						return
					}
					next.ServeHTTP(w, r)
					return
				}
			}
			if !m.allowRateLimit(bucket+":"+m.rateLimitIP(r), maxTokens, refillRate) {
				rateLimited(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bearerRateLimit is clientRateLimit for a bearer access token: one validly signed for a
// confidential client is limited by that client. Public clients' tokens, held by apps on
// users' devices, keep the per-IP limit.
func (h *OAuthHandler) bearerRateLimit(bucket string, maxTokens, refillRate float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := h.middleware
			if raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				if id, ok := h.oauthEngine.AccessTokenClient(raw); ok {
					c, err := h.store.GetOAuthClientByID(id)
					if err == nil && c != nil && c.Enabled && c.ClientType == "confidential" {
						if !m.allowApp(id) {
							rateLimited(w)
							return
						}
						next.ServeHTTP(w, r)
						return
					}
				}
			}
			if !m.allowRateLimit(bucket+":"+m.rateLimitIP(r), maxTokens, refillRate) {
				rateLimited(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// suiteClient admits an enabled confidential client by HTTP Basic and limits it by that
// client; a missing or failed authentication spends the per-IP suite budget.
func (h *SuiteHandler) suiteClient(r *http.Request) (*store.OAuthClient, int) {
	m := h.middleware
	var client *store.OAuthClient
	var refused bool
	var err error
	if id, secret, ok := r.BasicAuth(); ok {
		client, refused, err = m.authenticateApp(h.oauthEngine, r, id, secret)
	}
	switch {
	case err != nil:
		return nil, http.StatusInternalServerError
	case refused:
		return nil, http.StatusTooManyRequests
	case client == nil:
		if !m.allowRateLimit("suite:"+m.rateLimitIP(r), suiteIPBurst, suiteIPRate) {
			return nil, http.StatusTooManyRequests
		}
		return nil, http.StatusUnauthorized
	case !m.allowApp(client.ID):
		return nil, http.StatusTooManyRequests
	}
	return client, http.StatusOK
}

const suiteIPBurst, suiteIPRate = 120, 2
