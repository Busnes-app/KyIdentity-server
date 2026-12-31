package oauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// LogoutTokenTTL bounds how long a logout token is accepted by receivers. Each attempt
// mints a fresh one, so a short life costs nothing.
const LogoutTokenTTL = 2 * time.Minute

const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// SignLogoutToken mints an OpenID Connect Back-Channel Logout token for one client and
// one login, or, without a sid, for all that subject signed in to there before now. The
// `logout+jwt` type, the events claim and the absence of both `nonce` and `token_use` keep it
// from ever passing as an ID or access token here or downstream.
// org is the logged-out user's org, carried as org_id in multi-tenant mode only.
// reason (store.LogoutOrgNotActive or LogoutSignInAgain) is carried as ky_reason; a logout without one has no such claim.
// restored (store.LogoutDelivery.Restored) is carried as ky_restored, and only when true.
func (e *Engine) SignLogoutToken(clientID, subject, sid, org, reason string, restored bool) (string, error) {
	now := time.Now().UTC()
	claims := map[string]any{
		"iss":    e.issuerURL,
		"sub":    subject,
		"aud":    clientID,
		"iat":    now.Unix(),
		"exp":    now.Add(LogoutTokenTTL).Unix(),
		"jti":    uuid.NewString(),
		"events": map[string]any{backchannelLogoutEvent: map[string]any{}},
	}
	if sid != "" {
		claims["sid"] = sid
	}
	e.addOrg(claims, org)
	if reason != "" {
		claims["ky_reason"] = reason
	}
	if restored {
		claims["ky_restored"] = true
	}
	alg, err := e.clientSigningAlg(clientID)
	if err != nil {
		return "", err
	}
	return e.keyManager.SignJWTWithAlg(alg, "logout+jwt", claims)
}

// deliveryLease bounds one attempt. The HTTP timeout is shorter, so a lapsed lease means
// the worker died, not that the receiver is slow.
const deliveryLease = 60 * time.Second

// DeliverPendingLogout performs one queued back-channel logout and records the outcome.
// It reports whether there was anything to do.
func (e *Engine) DeliverPendingLogout(ctx context.Context) (bool, error) {
	d, err := e.store.Platform().ClaimLogoutDelivery(deliveryLease)
	if err != nil || d == nil {
		return false, err
	}
	// Stopping the server doesn't cancel a request it has begun: the app would get the logout
	// twice, and the outcome would say that the app didn't answer.
	attemptErr := e.postLogout(context.WithoutCancel(ctx), d.BackchannelLogoutURI, d.ClientID, d.UserID, d.SID, d.OrgID, d.Reason, d.Restored)
	if err := e.store.Platform().FinishLogoutDelivery(d, attemptErr); err != nil {
		return true, err
	}
	return true, nil
}

func (e *Engine) postLogout(ctx context.Context, target, clientID, subject, sid, org, reason string, restored bool) error {
	if err := netguard.ValidateURL(target, "backchannel_logout_uri"); err != nil {
		return err
	}
	token, err := e.SignLogoutToken(clientID, subject, sid, org, reason, restored)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := netguard.Client(10 * time.Second).Do(req)
	if err != nil {
		return &store.LogoutBusy{Err: fmt.Errorf("delivery failed: %w", err)}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	refused := errors.New("receiver answered " + resp.Status)
	// Every 5xx: an app whose database is down often answers 500, and a proxy that can't reach
	// the app 502, 504 or a number of its own.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return &store.LogoutBusy{Err: refused, RetryAfter: netguard.RetryAfter(resp.Header.Get("Retry-After"))}
	}
	return refused
}

// logoutWorkers bounds concurrent deliveries. Claims are exclusive per client, so a
// receiver that never answers ties up one worker while the others keep serving.
const logoutWorkers = 4

var logoutPollInterval = 3 * time.Second

// logoutRepeatEvery is how often the clients of logoutRepeatClients are looked at, and
// logoutRepeatWaits how many polls one run waits for a client that is busy.
var logoutRepeatEvery = time.Hour

const logoutRepeatWaits = 100

// logoutRepeatClients are the apps that are told twice more of a login that ended, in case they
// lost it: each ends only the login that a logout names, however often it comes. KyMessages
// is registered under either name. KyPost and KyNotes are told by account updates (store.ReplayRemovals).
var logoutRepeatClients = []string{"kydrive", "kycalendar", "kymessage", "kymessages"}

// StartLogoutWorker delivers queued logouts, and repeats some, until ctx ends. It returns once the requests begun by
// then have their outcome.
func (e *Engine) StartLogoutWorker(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < logoutWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.deliverLoop(ctx)
		}()
	}
	for _, client := range logoutRepeatClients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for wait := logoutPollInterval; pause(ctx, wait); wait = logoutRepeatEvery {
				if err := e.repeatLogouts(ctx, client); err != nil {
					log.Printf("back-channel logout repeat: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

// pause waits for d and reports whether ctx is still alive.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// repeatLogouts sends one client the repeats that are due. It stops at the first sign that the app
// can't take them now, and never pauses or reports the app's queue for it.
func (e *Engine) repeatLogouts(ctx context.Context, clientID string) error {
	p := e.store.Platform()
	for waits := 0; ctx.Err() == nil; {
		d, busy, err := p.ClaimLogoutRepeat(clientID, deliveryLease)
		if err != nil {
			return err
		}
		if d == nil {
			if waits++; !busy || waits > logoutRepeatWaits || !pause(ctx, logoutPollInterval) {
				return nil
			}
			continue
		}
		holds, err := p.LogoutRepeatHolds(d)
		if err != nil {
			return err
		}
		if !holds {
			if err := p.FinishLogoutRepeat(d, false); err != nil {
				return err
			}
			continue
		}
		attemptErr := e.postLogout(context.WithoutCancel(ctx), d.BackchannelLogoutURI, d.ClientID, d.UserID, d.SID, d.OrgID, d.Reason, d.Restored)
		if err := p.FinishLogoutRepeat(d, attemptErr == nil); err != nil {
			return err
		}
		var tooBusy *store.LogoutBusy
		if errors.As(attemptErr, &tooBusy) {
			return nil
		}
	}
	return nil
}

func (e *Engine) deliverLoop(ctx context.Context) {
	ticker := time.NewTicker(logoutPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for ctx.Err() == nil {
				did, err := e.DeliverPendingLogout(ctx)
				if err != nil {
					log.Printf("back-channel logout: %v", err)
				}
				if !did {
					break
				}
			}
		}
	}
}
