package api

import (
	"errors"
	"net/http"
	"strings"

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

// clientRateLimit limits a request that authenticates a confidential client (HTTP Basic,
// else the form's client_id and client_secret, as the handlers read them) by that client;
// any other request, including a public client's or a failed authentication, keeps the
// per-IP limit. Credentials are checked only while that per-IP bucket has tokens, so
// guessing secrets cannot buy lookups past it.
func (h *OAuthHandler) clientRateLimit(bucket string, maxTokens, refillRate float64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := h.middleware
			key := bucket + ":" + m.rateLimitIP(r)
			id, secret, ok := r.BasicAuth()
			if !ok {
				id, secret = r.FormValue("client_id"), r.FormValue("client_secret")
			}
			if secret != "" && m.peekLocal(key, maxTokens, refillRate) {
				if _, err := h.oauthEngine.AuthenticateConfidentialClient(id, secret); err == nil {
					if !m.allowApp(id) {
						rateLimited(w)
						return
					}
					next.ServeHTTP(w, r)
					return
				}
			}
			if !m.allowRateLimit(key, maxTokens, refillRate) {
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
// client; a missing or failed authentication spends the per-IP suite budget, checked
// before the lookup.
func (h *SuiteHandler) suiteClient(r *http.Request) (*store.OAuthClient, int) {
	m := h.middleware
	key := "suite:" + m.rateLimitIP(r)
	id, secret, ok := r.BasicAuth()
	if !ok || !m.peekLocal(key, suiteIPBurst, suiteIPRate) {
		if !m.allowRateLimit(key, suiteIPBurst, suiteIPRate) {
			return nil, http.StatusTooManyRequests
		}
		return nil, http.StatusUnauthorized
	}
	client, err := h.oauthEngine.AuthenticateConfidentialClient(id, secret)
	if errors.Is(err, oauth.ErrInvalidClient) {
		if !m.allowRateLimit(key, suiteIPBurst, suiteIPRate) {
			return nil, http.StatusTooManyRequests
		}
		return nil, http.StatusUnauthorized
	}
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	if !m.allowApp(client.ID) {
		return nil, http.StatusTooManyRequests
	}
	return client, http.StatusOK
}

const suiteIPBurst, suiteIPRate = 120, 2
