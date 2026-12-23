package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func supportedSystemType(kind string) bool {
	switch kind {
	case "scim", "suite_webhook", "kypost", "kypasswords", "kybookmarks", "kynotes", adSystemType:
		return true
	}
	return false
}

func validateSCIMConfig(raw, token string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return scim.ErrInsecureURL
	}
	if len(token) == 0 || len(token) > 8192 || strings.IndexFunc(token, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 {
		return errors.New("bearer token must contain 1–8192 visible ASCII characters without spaces")
	}
	return nil
}

func (e *Engine) scimClient(sys *store.PairedSystem, secret string) *scim.Client {
	// Migrate the old UI's /Users endpoint form without changing the stored target.
	return &scim.Client{BaseURL: strings.TrimSuffix(strings.TrimRight(sys.CallbackURL, "/"), "/Users"), Token: secret, HTTPClient: e.httpClient}
}

// Never store remote text, URLs, or wrapped transport errors here: a server can echo
// credentials in a Location or error body. A webhook body is stored apart (answerBody).
func deliveryError(err error) string {
	if text, ok := adDeliveryError(err); ok {
		return text
	}
	var remote *scim.Error
	if errors.As(err, &remote) {
		return fmt.Sprintf("SCIM HTTP %d", remote.Status)
	}
	var answer *receiverError
	if errors.As(err, &answer) {
		return fmt.Sprintf("receiver answered HTTP %d", answer.status)
	}
	for _, kind := range []error{scim.ErrAmbiguous, scim.ErrMalformedResponse, scim.ErrUnauthorized, scim.ErrInsecureURL, scim.ErrNotFound, errCreateUncertain} {
		if errors.Is(err, kind) {
			return kind.Error()
		}
	}
	return "delivery failed; check connector configuration and downstream availability"
}

// createRefused reports whether a failed create cannot have been applied, read the way
// the delivery fence reads it: the target refused it (4xx other than 408, or 503), or the
// request never wrote its headers (DNS, refused dial, TLS). Only then may the create
// marker go; anything else stays uncertain until reconciled.
func (e *Engine) createRefused(err error) bool {
	var rejection *scim.Error
	if errors.As(err, &rejection) {
		s := rejection.Status
		return s == http.StatusServiceUnavailable || s >= 400 && s < 500 && s != http.StatusRequestTimeout
	}
	var transportErr *url.Error
	t, ok := e.httpClient.Transport.(*deliveryTransport)
	return ok && errors.As(err, &transportErr) && !t.uncertain.Load()
}

var errCreateUncertain = errors.New("SCIM create outcome unresolved; reconcile externalId at the target before retrying")

func (e *Engine) findSCIMUser(ctx context.Context, c *scim.Client, localID string) (scim.User, error) {
	id, err := e.findSCIMResource(ctx, c, "Users", localID)
	return scim.User{ID: id, ExternalID: localID}, err
}

// The released primitive's FindUser treats an empty page as not-found regardless
// of totalResults. Own the bounded collection read until the library supports
// strict pagination; all user writes still use the shared client. The same read
// identifies a remote Group by externalId.
func (e *Engine) findSCIMResource(ctx context.Context, c *scim.Client, collection, localID string) (string, error) {
	if err := validateSCIMConfig(c.BaseURL, c.Token); err != nil {
		return "", err
	}
	u, _ := url.Parse(c.BaseURL)
	u = u.JoinPath(collection)
	quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(localID)
	u.RawQuery = url.Values{"filter": {`externalId eq "` + quoted + `"`}, "startIndex": {"1"}, "count": {"2"}}.Encode()
	status, raw, err := e.scimRequest(ctx, c, http.MethodGet, u.String(), nil)
	// A missing collection is a misconfigured target, never an empty directory.
	if status == http.StatusNotFound {
		return "", scim.ErrMalformedResponse
	}
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", scim.ErrMalformedResponse
	}
	var page struct {
		Total     *int `json:"totalResults"`
		Start     *int `json:"startIndex"`
		Resources []struct {
			ID         string `json:"id"`
			ExternalID string `json:"externalId"`
		} `json:"Resources"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Total == nil || *page.Total < 0 || (page.Start != nil && *page.Start != 1) {
		return "", scim.ErrMalformedResponse
	}
	if *page.Total > 1 || len(page.Resources) > 1 {
		return "", scim.ErrAmbiguous
	}
	// A unique filtered result fits on the first page. Partial/contradictory pages
	// must fail closed rather than create a duplicate or select an unrelated resource.
	if *page.Total != len(page.Resources) {
		return "", scim.ErrMalformedResponse
	}
	if *page.Total == 0 {
		return "", scim.ErrNotFound
	}
	found := page.Resources[0]
	if found.ID == "" || found.ID == "." || found.ID == ".." || found.ExternalID != localID {
		return "", scim.ErrMalformedResponse
	}
	return found.ID, nil
}

// scimRequest is the bounded, redirect-refusing request used for collection reads and
// Group writes. Non-2xx responses come back as *scim.Error carrying Retry-After.
func (e *Engine) scimRequest(ctx context.Context, c *scim.Client, method, target string, body []byte) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/scim+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	client := *e.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err != nil || len(raw) > 1<<20 {
			return resp.StatusCode, nil, scim.ErrMalformedResponse
		}
		return resp.StatusCode, raw, nil
	}
	// A refusal is its status: an unreadable error body must not hide a 503 or 4xx that
	// proves the request was not applied. ExtractErrorCode keeps only allowlisted codes
	// so an echoed bearer token can never enter the error or store.
	return resp.StatusCode, nil, &scim.Error{
		Status:     resp.StatusCode,
		ScimType:   store.ExtractErrorCode(raw),
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
	}
}

// parseRetryAfter parses a Retry-After header (delta-seconds or HTTP-date), clamped to [0, 1h].
func parseRetryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(h, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds >= 3600 {
			return time.Hour
		}
		return time.Duration(seconds) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		return max(0, min(time.Until(t), time.Hour))
	}
	return 0
}

func (e *Engine) deliverSCIM(ctx context.Context, sys *store.PairedSystem, secret, eventType, localID string, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if localID == "" {
		return errors.New("missing local user ID")
	}
	switch eventType {
	case "user.created", "user.updated", "user.deleted", "user.mfa_reset":
	default:
		return errors.New("unsupported user event")
	}
	// MFA credentials are never provisioned through generic SCIM.
	if eventType == "user.mfa_reset" {
		return nil
	}
	c := e.scimClient(sys, secret)
	if err := validateSCIMConfig(c.BaseURL, secret); err != nil {
		return err
	}
	remoteID, started, err := e.store.SCIMUserLink(sys.ID, localID)
	verifyMapping := remoteID != ""
	if err != nil {
		return err
	}
	var desired scimUserBody
	if err = json.Unmarshal(payload, &desired); err != nil {
		return scim.ErrMalformedResponse
	}
	if desired.Roles == nil {
		desired.Roles = []scim.MultiValue{}
	}
	// Scope loss and local disablement both arrive as an inactive update. Neither may
	// create an account, so they follow the deletion path: deactivate when present.
	deactivate := eventType == "user.deleted" || !desired.Active
	if !deactivate {
		if desired.UserName == "" {
			return scim.ErrMalformedResponse
		}
		desired.ID = ""
		desired.Meta = nil
		desired.ExternalID = localID
	}
	if remoteID == "" {
		found, lookupErr := e.findSCIMUser(ctx, c, localID)
		if lookupErr == nil {
			remoteID = found.ID
			if err = e.store.SaveSCIMUserLink(sys.ID, localID, remoteID); err != nil {
				return err
			}
		} else if !errors.Is(lookupErr, scim.ErrNotFound) {
			return lookupErr
		} else {
			if started {
				return errCreateUncertain
			}
			if deactivate {
				return nil
			}
			won, err := e.store.StartSCIMCreate(sys.ID, "user", localID)
			if err != nil {
				return err
			}
			if !won {
				return errCreateUncertain
			}
			created, err := e.createSCIMUser(ctx, c, desired)
			if err != nil {
				if e.createRefused(err) {
					if clearErr := e.store.RejectSCIMCreate(sys.ID, "user", localID); clearErr != nil {
						return clearErr
					}
				}
				// Conflict may be our create whose response was lost, but an unrelated
				// conflict is never success. Other uncertain failures reconcile next retry.
				if !errors.Is(err, scim.ErrConflict) {
					return err
				}
				found, lookupErr := e.findSCIMUser(ctx, c, localID)
				if lookupErr != nil {
					return err
				}
				remoteID = found.ID
			} else {
				if created.ExternalID != "" && created.ExternalID != localID {
					return scim.ErrMalformedResponse
				}
				return e.store.SaveSCIMUserLink(sys.ID, localID, created.ID)
			}
			if err = e.store.SaveSCIMUserLink(sys.ID, localID, remoteID); err != nil {
				return err
			}
		}
	}
	// A stored mapping may outlive a target restore or account reassignment.
	// IDs established by this call's externalId lookup have already been checked.
	if verifyMapping {
		current, err := c.GetUser(ctx, remoteID)
		// 404 is a SCIM service's normal answer for an account that is gone (RFC 7644, 3.12).
		// Unlike a suite app (postWebhook) it has no other way to say so.
		if deactivate && errors.Is(err, scim.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if current.ID != remoteID || current.ExternalID != localID {
			return scim.ErrMalformedResponse
		}
	}
	if deactivate {
		// Deactivate rather than erase the downstream user's data.
		_, err = c.PatchUser(ctx, remoteID, scim.PatchOperation{Op: "replace", Path: "active", Value: false})
		if errors.Is(err, scim.ErrNotFound) {
			return nil
		}
		return err
	}
	body, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	// Only a completion status proves the profile was applied; 202 stays pending.
	base, _ := url.Parse(c.BaseURL)
	status, _, err := e.scimRequest(ctx, c, http.MethodPut, base.JoinPath("Users", url.PathEscape(remoteID)).String(), body)
	if err == nil && status != http.StatusOK && status != http.StatusCreated && status != http.StatusNoContent {
		return scim.ErrMalformedResponse
	}
	return err
}

// scimUserBody is a scim.User whose roles are always written, empty included. The
// client's User type omits an empty list, so both create and replace send this body
// through the bounded raw request: a receiver that merges attributes or applies a
// default role on create must see "no roles" stated.
type scimUserBody struct {
	scim.User
	Roles []scim.MultiValue `json:"roles"`
}

// createSCIMUser posts the user and returns what the target created. Non-2xx answers
// come back as *scim.Error, so the caller's rejection and conflict handling still apply.
func (e *Engine) createSCIMUser(ctx context.Context, c *scim.Client, desired scimUserBody) (scim.User, error) {
	body, err := json.Marshal(desired)
	if err != nil {
		return scim.User{}, err
	}
	base, _ := url.Parse(c.BaseURL)
	status, raw, err := e.scimRequest(ctx, c, http.MethodPost, base.JoinPath("Users").String(), body)
	if err != nil {
		return scim.User{}, err
	}
	var created scim.User
	if status != http.StatusCreated && status != http.StatusOK || json.Unmarshal(raw, &created) != nil || created.ID == "" || created.ID == "." || created.ID == ".." {
		return scim.User{}, scim.ErrMalformedResponse
	}
	return created, nil
}

func (e *Engine) TestSystem(ctx context.Context, sys *store.PairedSystem) error {
	if sys.SystemType == adSystemType {
		secret, err := e.SigningSecret(sys)
		if err != nil {
			return err
		}
		return e.testAD(sys, secret)
	}
	if sys.SystemType != "scim" {
		return errors.New("connection testing is available for generic SCIM connectors")
	}
	secret, err := e.SigningSecret(sys)
	if err != nil {
		return err
	}
	// A filtered Users read checks authenticated directory access; discovery may
	// be public. An empty result is a valid authenticated collection response.
	_, err = e.findSCIMUser(ctx, e.scimClient(sys, secret), "kyidentity-connection-test")
	if errors.Is(err, scim.ErrNotFound) {
		return nil
	}
	return err
}

// ReviewSystem permits an explicit choice for legacy custom connectors, token
// replacement for SCIM, and the SCIM group-delivery flag. An established SCIM connector
// keeps its token when none is supplied. Suite protocols cannot be switched or deliver groups.
func (e *Engine) ReviewSystem(sys *store.PairedSystem, kind, token string, groups bool, reconcileHours int, audit *store.AuditEvent) error {
	if sys.SystemType == adSystemType {
		return store.InputError("configure an Active Directory connector in its own settings")
	}
	if kind != "scim" && kind != "suite_webhook" {
		return store.InputError("choose scim or suite_webhook")
	}
	if supportedSystemType(sys.SystemType) && sys.SystemType != kind {
		return store.InputError("an established connector cannot change protocol")
	}
	if (groups || reconcileHours > 0) && kind != "scim" {
		return store.InputError("group delivery and reconciliation require a generic SCIM connector")
	}
	encrypted := sys.HMACSecretEncrypted
	if kind == "scim" && (token != "" || sys.SystemType != "scim") {
		if err := validateSCIMConfig(sys.CallbackURL, token); err != nil {
			return store.InputError(err.Error())
		}
		var err error
		encrypted, err = crypto.Seal(e.encryptionKey, store.SealConnector, sys.ID, []byte(token))
		if err != nil {
			return err
		}
	} else if kind != "scim" && token != "" {
		return store.InputError("suite webhook retains its existing signing secret")
	}
	return e.store.ConfigureSystem(sys.ID, sys.SystemType, kind, encrypted, groups, reconcileHours, audit)
}
