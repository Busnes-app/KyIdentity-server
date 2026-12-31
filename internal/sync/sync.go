package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	stdsync "sync"
	"time"
	"unicode"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type Engine struct {
	store         *store.Store
	httpClient    *http.Client
	encryptionKey []byte
	mailSource    mail.Source
	// multiTenant adds org_id to signed suite webhook bodies; see SetMultiTenant.
	multiTenant bool
	// eraseEarlier also erases people deleted before schema version 71; see SetEraseEarlierDeletions.
	eraseEarlier bool
	// issuerURL is where an erase notice tells members to sign in; see SetIssuerURL.
	issuerURL string
	// platformEventsURL receives the events to billing; see SetPlatformEventsURL.
	platformEventsURL string
	platformClient    *http.Client
}

// SetIssuerURL sets the sign-in address erase notices give. Call it before the worker.
func (e *Engine) SetIssuerURL(u string) { e.issuerURL = u }

// SetMultiTenant turns on org_id in signed suite webhook bodies. Call it before the worker.
func (e *Engine) SetMultiTenant(on bool) { e.multiTenant = on }

// SetEraseEarlierDeletions allows the erasure of people deleted before schema version 71. Call it
// before the worker.
func (e *Engine) SetEraseEarlierDeletions(on bool) { e.eraseEarlier = on }

// SetMailSource must run before starting the worker.
func (e *Engine) SetMailSource(source mail.Source) { e.mailSource = source }

func NewEngine(s *store.Store, encryptionKey []byte) *Engine {
	return &Engine{
		store:         s,
		mailSource:    mail.RuntimeSource(s, encryptionKey, false, "", nil),
		encryptionKey: encryptionKey,
		httpClient:    netguard.Client(5 * time.Second),
	}
}

// ValidateCallbackURL rejects anything the server should not be made to POST the user
// directory at.
func ValidateCallbackURL(raw string) error {
	return netguard.ValidateURL(raw, "callbackUrl")
}

// SigningSecret recovers the encrypted connector credential (signing secret or SCIM Bearer token).
func (e *Engine) SigningSecret(sys *store.PairedSystem) (string, error) {
	if sys.HMACSecretEncrypted == "" {
		return "", errors.New("paired system has no signing secret; re-pair it")
	}
	plain, err := crypto.Open(e.encryptionKey, store.SealConnector, sys.ID, sys.HMACSecretEncrypted)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt signing secret for %s: %w", sys.Name, err)
	}
	return string(plain), nil
}

// The store computes each connector's desired state from effective access inside the
// mutation transaction; these wrappers exist so handlers keep one entry point.
func (e *Engine) CreateUserAndQueueSyncEvents(org *store.OrgStore, user *store.User, apps store.MemberApps, audit *store.AuditEvent) error {
	return org.CreateMemberWithSyncEvents(user, apps, audit)
}

// ResetUserMFAAndRevoke atomically strips every factor, revokes everything those factors
// were protecting, and notifies every connector holding the account.
func (e *Engine) ResetUserMFAAndRevoke(org *store.OrgStore, userID string, audit *store.AuditEvent) error {
	return org.ResetUserMFA(userID, audit)
}

// SCIM Schema URIs and standard types (RFC 7643 / RFC 7644)
const (
	SCIMUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User"
)

type SCIMName struct {
	Formatted  string `json:"formatted,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
}

type SCIMEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary"`
}

type SCIMRole struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

type SCIMMeta struct {
	ResourceType string     `json:"resourceType"`
	Created      *time.Time `json:"created,omitempty"`
	LastModified *time.Time `json:"lastModified,omitempty"`
	Location     string     `json:"location,omitempty"`
	// Version carries the resource's monotonic revision to suite receivers as a weak
	// ETag, so a receiver can refuse a write older than one it already applied.
	Version string `json:"version,omitempty"`
}

type SCIMUserResource struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	DisplayName string      `json:"displayName,omitempty"`
	Name        *SCIMName   `json:"name,omitempty"`
	Emails      []SCIMEmail `json:"emails,omitempty"`
	Roles       []SCIMRole  `json:"roles"`
	Active      bool        `json:"active"`
	Meta        *SCIMMeta   `json:"meta,omitempty"`
	// OrgID is set on signed suite webhooks in multi-tenant mode only (tenancy design D4).
	OrgID string `json:"org_id,omitempty"`
	// KyReason says why an account is inactive (store.LogoutOrgNotActive,
	// store.UpdateAccessEnded). Only suite webhooks send it: a generic SCIM or Active
	// Directory delivery builds its own body.
	KyReason string `json:"ky_reason,omitempty"`
	// KyEventAt is when an update that ends sign-ins happened, in Unix seconds, the same at every
	// attempt (store.withEventTime). Suite webhooks only, as KyReason.
	KyEventAt int64 `json:"ky_event_at,omitempty"`
}

// UserToSCIMResource converts an internal KySignOn user into a standard SCIM 2.0 User resource.
func UserToSCIMResource(u *store.User) *SCIMUserResource {
	if u == nil {
		return nil
	}
	res := &SCIMUserResource{
		Schemas:     []string{SCIMUserSchema},
		ID:          u.ID,
		ExternalID:  u.ID,
		UserName:    u.Username,
		DisplayName: u.DisplayName,
		Name: &SCIMName{
			Formatted: u.DisplayName,
		},
		Active: u.Status == "active",
		Meta: &SCIMMeta{
			ResourceType: "User",
			Created:      &u.CreatedAt,
			LastModified: &u.UpdatedAt,
		},
	}
	if u.Email != "" {
		res.Emails = []SCIMEmail{
			{
				Value:   u.Email,
				Type:    "work",
				Primary: true,
			},
		}
	}
	if u.Role != "" {
		res.Roles = []SCIMRole{
			{
				Value:   u.Role,
				Primary: true,
			},
		}
	}
	return res
}

// FormatUserAsSCIM parses arbitrary user payload data into a SCIM 2.0 User resource.
func FormatUserAsSCIM(userPayload any) (*SCIMUserResource, error) {
	if userPayload == nil {
		return nil, errors.New("nil user payload")
	}
	switch v := userPayload.(type) {
	case *SCIMUserResource:
		return v, nil
	case SCIMUserResource:
		return &v, nil
	case *store.User:
		return UserToSCIMResource(v), nil
	case store.User:
		return UserToSCIMResource(&v), nil
	default:
		data, err := json.Marshal(userPayload)
		if err != nil {
			return nil, err
		}
		var temp struct {
			Schemas     []string   `json:"schemas"`
			ID          string     `json:"id"`
			UserName    string     `json:"userName"`
			DisplayName string     `json:"displayName"`
			Email       string     `json:"email"`
			Username    string     `json:"username"`
			Role        string     `json:"role"`
			Roles       []SCIMRole `json:"roles"`
			Status      string     `json:"status"`
			Active      *bool      `json:"active"`
		}
		if err := json.Unmarshal(data, &temp); err != nil {
			return nil, err
		}
		if len(temp.Schemas) > 0 {
			var scimRes SCIMUserResource
			if err := json.Unmarshal(data, &scimRes); err == nil {
				return &scimRes, nil
			}
		}
		uname := temp.UserName
		if uname == "" {
			uname = temp.Username
		}
		active := true
		if temp.Active != nil {
			active = *temp.Active
		} else if temp.Status != "" {
			active = (temp.Status == "active")
		}

		res := &SCIMUserResource{
			Schemas:     []string{SCIMUserSchema},
			ID:          temp.ID,
			ExternalID:  temp.ID,
			UserName:    uname,
			DisplayName: temp.DisplayName,
			Name: &SCIMName{
				Formatted: temp.DisplayName,
			},
			Active: active,
			Meta: &SCIMMeta{
				ResourceType: "User",
			},
		}
		if temp.Email != "" {
			res.Emails = []SCIMEmail{
				{Value: temp.Email, Type: "work", Primary: true},
			}
		}
		// A refreshed explicit list, including [], overrides the historical
		// singular directory role on schema-less queued profiles.
		if temp.Roles != nil {
			res.Roles = temp.Roles
		} else if temp.Role != "" {
			res.Roles = []SCIMRole{
				{Value: temp.Role, Primary: true},
			}
		}
		return res, nil
	}
}

type SyncWebhookPayload struct {
	Schemas     []string        `json:"schemas,omitempty"`
	ID          string          `json:"id,omitempty"`
	EventID     string          `json:"eventId"`
	EventType   string          `json:"eventType"`
	Timestamp   string          `json:"timestamp"`
	User        json.RawMessage `json:"user"`
	UserName    string          `json:"userName,omitempty"`
	DisplayName string          `json:"displayName,omitempty"`
	Name        *SCIMName       `json:"name,omitempty"`
	Emails      []SCIMEmail     `json:"emails,omitempty"`
	Roles       []SCIMRole      `json:"roles,omitempty"`
	Active      bool            `json:"active"`
	Meta        *SCIMMeta       `json:"meta,omitempty"`
}

type CreateSystemRequest struct {
	Name        string `json:"name"`
	SystemType  string `json:"systemType"`
	Description string `json:"description,omitempty"`
	IconURL     string `json:"iconUrl,omitempty"`
	CallbackURL string `json:"callbackUrl"`
	BearerToken string `json:"bearerToken,omitempty"`
	// ActiveDirectory holds a directory connector's settings; BearerToken is its bind password.
	ActiveDirectory *ADSettings `json:"activeDirectory,omitempty"`
}

// CreateSystem stores a supplied SCIM token or generates a suite webhook signing secret.
// audit, when set, builds the audit row for the new connector; it commits with it.
func (e *Engine) CreateSystem(req *CreateSystemRequest, audit func(*store.PairedSystem) *store.AuditEvent) (*store.PairedSystem, string, error) {
	if req.Name == "" {
		req.Name = req.SystemType
	}
	if req.Name == "" {
		return nil, "", store.InputError("name is required")
	}
	if req.SystemType == "" {
		req.SystemType = "scim"
	}
	if req.SystemType == adSystemType {
		ps, err := e.CreateADSystem(req, audit)
		return ps, "", err
	}
	if err := ValidateCallbackURL(req.CallbackURL); err != nil {
		return nil, "", store.InputError(err.Error())
	}

	if !supportedSystemType(req.SystemType) {
		return nil, "", store.InputError("select scim or suite_webhook explicitly for a custom service")
	}
	token := req.BearerToken
	var err error
	if req.SystemType == "scim" {
		if err = validateSCIMConfig(req.CallbackURL, token); err != nil {
			return nil, "", store.InputError(err.Error())
		}
	} else {
		if token != "" {
			return nil, "", store.InputError("suite webhooks use a generated signing secret")
		}
		token, err = crypto.GenerateRandomHex(32)
		if err != nil {
			return nil, "", err
		}
	}

	id := uuid.New().String()
	encrypted, err := crypto.Seal(e.encryptionKey, store.SealConnector, id, []byte(token))
	if err != nil {
		return nil, "", fmt.Errorf("failed to encrypt bearer token: %w", err)
	}

	ps := &store.PairedSystem{
		ID:                  id,
		Name:                req.Name,
		SystemType:          req.SystemType,
		Description:         req.Description,
		IconURL:             req.IconURL,
		CallbackURL:         req.CallbackURL,
		HMACSecretEncrypted: encrypted,
		Status:              "active",
	}
	var row *store.AuditEvent
	if audit != nil {
		row = audit(ps)
	}
	if err := e.store.CreatePairedSystem(ps, row); err != nil {
		return nil, "", err
	}
	if req.SystemType == "scim" {
		return ps, "", nil
	}
	return ps, token, nil
}

// retryDelay is exponential with a ceiling, so a system that is down is not hammered every
// tick until its attempt budget runs out.
// Removals retry without limit, so the shift is capped before it can overflow.
func retryDelay(attempts int) time.Duration {
	return store.RetryDelay(attempts)
}

// deliveryLease bounds unsent claims. Once delivery begins, its durable resource
// fence survives this deadline until a known outcome or operator recovery.
const deliveryLease = 60 * time.Second

// DispatchPendingEvents delivers due events to the system each was queued for.
//
// Events are claimed before any network I/O. Reading without claiming let two dispatchers —
// overlapping ticks, or two instances during a rolling deploy — both deliver the same
// user.created and create duplicate downstream accounts.
func (e *Engine) DispatchPendingEvents(ctx context.Context) error {
	events, err := e.store.ClaimDueSyncEvents(50, deliveryLease)
	if err != nil || len(events) == 0 {
		return err
	}
	// A claim holds at most one event per connector/user, so connectors run concurrently
	// while each keeps claim order. One slow target then costs only its own slot.
	var order []string
	bySystem := map[string][]store.AccountSyncEvent{}
	for _, ev := range events {
		if bySystem[ev.SystemID] == nil {
			order = append(order, ev.SystemID)
		}
		bySystem[ev.SystemID] = append(bySystem[ev.SystemID], ev)
	}
	errs := make([]error, len(order))
	slots := make(chan struct{}, dispatchConcurrency)
	var wg stdsync.WaitGroup
	for i, id := range order {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			errs[i] = e.dispatchSystem(ctx, bySystem[id])
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// dispatchConcurrency bounds connectors delivered at once in one pass.
const dispatchConcurrency = 4

// finishBusyWait is how long finish tries at most. finishLockLimit is how long one try may
// wait for another writer (busy_timeout, lock_timeout), with some room: the last one still ends
// within the attempt's deliveryLease, after which somebody else may take the event.
const (
	finishBusyWait  = 20 * time.Second
	finishLockLimit = 10 * time.Second
)

// finish ends an attempt. While the database is unavailable, as behind another writer's lock,
// it tries again: the receiver may have answered already, and a lost answer would hold the
// person's next update at a receiver that does not count versions. A stopping server tries once.
func (e *Engine) finish(ctx context.Context, began time.Time, ev store.AccountSyncEvent, status, message string, attempts int, next *time.Time, ans store.DeliveryAnswer) error {
	until := time.Now().Add(finishBusyWait)
	if last := began.Add(deliveryLease - finishLockLimit); last.Before(until) {
		until = last
	}
	for {
		err := e.store.FinishSyncDeliveryAnswer(ev, status, message, attempts, next, ans)
		if !store.IsUnavailable(err) || !time.Now().Before(until) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// dispatchSystem delivers one connector's claimed events in order. A store failure
// stops this connector only; its unsent claims expire with their leases.
func (e *Engine) dispatchSystem(ctx context.Context, events []store.AccountSyncEvent) error {
	var sys *store.PairedSystem
	var secret string
	loaded, haveSecret, busy := false, false, false
	for _, ev := range events {
		if ctx.Err() != nil {
			return nil
		}
		if busy {
			if released, err := e.store.ReleaseIfBusy(ev); err != nil {
				return err
			} else if released {
				continue
			}
		}
		began := time.Now()
		begun, err := e.store.BeginSyncDelivery(ev, deliveryLease)
		if err != nil {
			return err
		}
		if !begun {
			continue
		}

		if !loaded {
			sys, err = e.store.GetPairedSystemByID(ev.SystemID)
			if err != nil {
				// Nothing was sent, and the database has just failed: one try.
				_ = e.store.FinishSyncDelivery(ev, "pending", "", ev.Attempts, ev.NextAttempt)
				return err
			}
			loaded = true
			if sys != nil {
				var serr error
				secret, serr = e.SigningSecret(sys)
				haveSecret = serr == nil
			}
		}

		// A system that has been deleted can never receive this event. Anything else stays
		// queued: "nobody is listening yet" is not the same as "delivered".
		if sys == nil {
			if err := e.finish(ctx, began, ev, "failed", "paired system no longer exists", ev.Attempts, nil, store.DeliveryAnswer{}); err != nil {
				return err
			}
			continue
		}
		// The connector may have been put on hold since the claim.
		if sys.Status == "disabled" || sys.ProvisioningHold || !supportedSystemType(sys.SystemType) {
			if err := e.finish(ctx, began, ev, "pending", "", ev.Attempts, ev.NextAttempt, store.DeliveryAnswer{}); err != nil {
				return err
			}
			continue
		}
		if !haveSecret {
			next := time.Now().UTC().Add(retryDelay(ev.Attempts))
			if err := e.finish(ctx, began, ev, "pending", "signing secret unavailable", ev.Attempts+1, &next, store.DeliveryAnswer{}); err != nil {
				return err
			}
			continue
		}

		var scimUser *SCIMUserResource
		if !strings.HasPrefix(ev.EventType, "group.") {
			scimUser, _ = FormatUserAsSCIM(json.RawMessage(ev.PayloadJSON))
		}
		// Scoped to this event on purpose. Assigning to the function-scoped err let a
		// marshal failure on one event survive into the next iteration and fail an event
		// that was perfectly deliverable.
		var payloadBytes []byte
		var merr error
		if scimUser != nil {
			if scimUser.Meta == nil {
				scimUser.Meta = &SCIMMeta{ResourceType: "User"}
			}
			scimUser.Meta.Version = fmt.Sprintf(`W/"%d"`, ev.DeliveryRevision)
			// "No roles" is an assertion the receiver must see, never a missing field.
			if scimUser.Roles == nil {
				scimUser.Roles = []SCIMRole{}
			}
			// The event row's org, from its user when queued; syncauth.Sign covers the body.
			// The mailbox address goes only there, beside it (tenancy design).
			if scimUser.OrgID = store.UpdateOrgID(e.multiTenant, sys.SystemType, ev.OrgID); scimUser.OrgID == "" {
				scimUser.Emails = slices.DeleteFunc(scimUser.Emails, func(m SCIMEmail) bool { return m.Type == store.MailboxEmailType })
			}
			payloadBytes, merr = json.Marshal(scimUser)
		} else {
			payloadBytes = []byte(ev.PayloadJSON)
		}
		if merr != nil {
			if serr := e.finish(ctx, began, ev, "failed", merr.Error(), ev.Attempts+1, nil, store.DeliveryAnswer{}); serr != nil {
				return serr
			}
			continue
		}

		if dropped, err := e.store.DropStaleRoleReplay(ev); err != nil {
			// Nothing was sent, and the database has just failed: one try.
			_ = e.store.FinishSyncDelivery(ev, "pending", "", ev.Attempts, ev.NextAttempt)
			return err
		} else if dropped {
			continue
		}

		// Clone the client so simultaneous dispatchers never share outcome tracking.
		delivery := *e
		client := *e.httpClient
		transport := client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		outcome := &deliveryTransport{base: transport}
		client.Transport = outcome
		delivery.httpClient = &client
		if derr := delivery.deliver(ctx, sys, secret, ev.ID, ev.EventType, ev.UserID, payloadBytes); derr != nil {
			if outcome.uncertain.Load() && !ev.Removal() {
				// Keep the fence: the remote may still commit this write after a newer one
				// would otherwise be sent. The store releases it after the lease if the
				// receiver applies by version. A removal is always safe to resend, so it
				// backs off instead.
				if err := e.store.MarkSyncDeliveryUncertain(ev); err != nil {
					return err
				}
				continue
			}
			if ctx.Err() != nil {
				// Shutdown before the request was written spends no attempt.
				return e.finish(ctx, began, ev, "pending", "", ev.Attempts, ev.NextAttempt, store.DeliveryAnswer{})
			}
			attempts := ev.Attempts + 1
			ans := store.DeliveryAnswer{
				HTTPStatus: int(outcome.status.Load()),
				ErrorCode:  answerErrorCode(derr),
				Body:       answerBody(derr),
				RetryAfter: answerRetryAfter(derr),
			}
			var rerr *receiverError
			if errors.As(derr, &rerr) {
				ans.HTTPStatus = rerr.status // the returned refusal's own status, not the last fallback's
			}
			var remoteErr *scim.Error
			if errors.As(derr, &remoteErr) {
				if ans.HTTPStatus == 0 {
					ans.HTTPStatus = remoteErr.Status
				}
				if ans.ErrorCode == "" {
					ans.ErrorCode = store.NormalizeKnownErrorCode(remoteErr.ScimType)
				}
			}
			if ans.HTTPStatus == http.StatusConflict && attempts < store.SyncAttemptBudget && !ev.Removal() && store.PermanentRefusal(ans.HTTPStatus, ans.ErrorCode, ans.Body) {
				may, err := e.store.NameMayBeFreed(ev)
				if err != nil {
					// The answer is written all the same, or the attempt would stay held. The
					// attempt budget still ends it.
					log.Printf("sync: could not read whether a conflict may end by itself: system %s: %v", ev.SystemID, err)
				}
				if may || err != nil {
					ans.ErrorCode = "retry_later"
				}
			}
			refused := store.PermanentRefusal(ans.HTTPStatus, ans.ErrorCode, ans.Body)
			busy = busy || ans.HTTPStatus == http.StatusServiceUnavailable
			if ev.Removal() && refused {
				// The fleet's log alerting matches this event; IDs only, no remote text.
				log.Printf(`{"level":"ERROR","component":"sync","event":"directory_removal_refused","system_id":%q,"event_id":%q,"event_type":%q,"http_status":%d,"attempts":%d}`, ev.SystemID, ev.ID, ev.EventType, ans.HTTPStatus, attempts)
			}
			if refused || (attempts >= store.SyncAttemptBudget && !ev.Removal() && ev.EventType != "user.mfa_reset") {
				if serr := e.finish(ctx, began, ev, "failed", deliveryError(derr), attempts, nil, ans); serr != nil {
					return serr
				}
			} else {
				delay := retryDelay(ev.Attempts)
				if ra := answerRetryAfter(derr); ra > 0 {
					delay = min(max(delay, ra), 30*time.Minute)
				}
				next := time.Now().UTC().Add(delay)
				if serr := e.finish(ctx, began, ev, "pending", deliveryError(derr), attempts, &next, ans); serr != nil {
					return serr
				}
			}
			continue
		}

		// Persist acknowledgment and release the resource in one transaction.
		if serr := e.finish(ctx, began, ev, "delivered", "", ev.Attempts+1, nil, store.DeliveryAnswer{HTTPStatus: int(outcome.status.Load())}); serr != nil {
			return serr
		}
	}

	return nil
}

// resolveSCIMURL calculates the RESTful SCIM 2.0 route and HTTP method according to RFC 7644.
func resolveSCIMURL(sys *store.PairedSystem, eventType, userID string) (method string, targetURL string, isBodyRequired bool) {
	trimmed := strings.TrimRight(sys.CallbackURL, "/")
	if sys.SystemType == "kybookmarks" {
		// The historical UI preset named a conventional SCIM path even though
		// KyBookmarks implements the suite's signed webhook. Normalize stored
		// preset rows as well as new ones so upgrades do not require re-pairing.
		if u, err := url.Parse(trimmed); err == nil && strings.TrimRight(u.Path, "/") == "/scim/v2" {
			u.Path = "/api/sync/events"
			u.RawPath = ""
			trimmed = u.String()
		}
		return http.MethodPost, trimmed, true
	}

	// For legacy webhooks, default to POST callback URL directly
	return http.MethodPost, trimmed, true
}

func (e *Engine) deliver(ctx context.Context, sys *store.PairedSystem, secret, eventID, eventType, userID string, payload []byte) error {
	if sys.SystemType == adSystemType {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return e.deliverAD(ctx, sys, secret, eventType, userID, payload)
	}
	if strings.HasPrefix(eventType, "group.") {
		if sys.SystemType != "scim" || !sys.GroupsEnabled {
			return errors.New("group delivery is not enabled for this connector")
		}
		return e.deliverSCIMGroup(ctx, sys, secret, eventType, userID)
	}
	if sys.SystemType == "scim" {
		return e.deliverSCIM(ctx, sys, secret, eventType, userID, payload)
	}
	if !supportedSystemType(sys.SystemType) {
		return errors.New("connector protocol requires administrator review")
	}
	err := e.postWebhook(ctx, sys, secret, eventID, eventType, userID, payload)
	var refusal *receiverError
	if !errors.As(err, &refusal) {
		return err
	}
	// At most one fallback, never chained. A create the receiver already holds (409,
	// e.g. a lost answer) must apply as an update; an update for an active user the
	// receiver lost (404) must apply as a create. Only a 200/201/204 is delivery.
	var kind, key string
	switch {
	case eventType == "user.created" && refusal.status == http.StatusConflict:
		kind, key = "user.updated", eventID+":update"
	case eventType == "user.updated" && refusal.status == http.StatusNotFound && !inactiveUser(payload) &&
		!store.PermanentRefusal(refusal.status, refusal.code, refusal.body):
		kind, key = "user.created", eventID+":create"
	default:
		return err
	}
	fallback := e.postWebhook(ctx, sys, secret, key, kind, userID, payload)
	var fr *receiverError
	// A create's 409 stays the refusal (permanent) when the update finds no user: the username is held by another account.
	if refusal.status == http.StatusConflict && errors.As(fallback, &fr) && fr.status == http.StatusNotFound {
		return err
	}
	return fallback
}

// postWebhook sends one signed suite webhook and returns nil only when the receiver
// confirmed it with 200, 201 or 204. Every suite app answers that for a person it does not
// know too, so nothing else is a confirmation, whatever the event.
func (e *Engine) postWebhook(ctx context.Context, sys *store.PairedSystem, secret, eventID, eventType, userID string, payload []byte) error {
	method, targetURL, isBodyRequired := resolveSCIMURL(sys, eventType, userID)

	var bodyReader *bytes.Reader
	var signPayload []byte
	if isBodyRequired && payload != nil {
		bodyReader = bytes.NewReader(payload)
		signPayload = payload
	} else {
		bodyReader = bytes.NewReader(nil)
		signPayload = []byte{}
	}

	headers, err := syncauth.Sign([]byte(secret), time.Now().UTC(), eventType, eventID, signPayload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return err
	}
	if isBodyRequired {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	req.Header.Set("Accept", "application/scim+json, application/json")
	headers.Apply(req)
	// A stable key per queued event. Retries reuse it, so a recipient that saw the request
	// but whose response was lost can recognise the replay instead of acting twice.
	req.Header.Set("Idempotency-Key", eventID)

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("system %s error: %w", sys.Name, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	}

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	code := store.ExtractErrorCode(raw)
	if resp.StatusCode == http.StatusNotFound && code == "" {
		// The address leads to no app, or to one that is not set up. That passes, so it is
		// tried again like an outage and is no refusal.
		code = "temporarily_unavailable"
	}
	return &receiverError{
		system:     sys.Name,
		status:     resp.StatusCode,
		code:       code,
		body:       sanitizeAnswerBody(raw),
		retryAfter: netguard.RetryAfter(resp.Header.Get("Retry-After")),
	}
}

// inactiveUser reports a user payload that ends access.
func inactiveUser(payload []byte) bool {
	var body struct{ Active *bool }
	return json.Unmarshal(payload, &body) == nil && body.Active != nil && !*body.Active
}

// receiverError is a signed webhook's refusal. The request carries no credential (only
// an HMAC over it), so the body cannot echo one back.
type receiverError struct {
	system, code, body string
	status             int
	retryAfter         time.Duration
}

func (e *receiverError) Error() string {
	return fmt.Sprintf("system %s returned status %d", e.system, e.status)
}

// answerBodyLimit bounds the stored start of a receiver's error body, in runes.
const answerBodyLimit = 200

// sanitizeAnswerBody keeps at most answerBodyLimit printable runes from a bounded raw body.
func sanitizeAnswerBody(raw []byte) string {
	var b strings.Builder
	n := 0
	for _, c := range strings.ToValidUTF8(string(raw), "") {
		if n == answerBodyLimit {
			break
		}
		if !unicode.IsPrint(c) {
			c = ' '
		}
		b.WriteRune(c)
		n++
	}
	return strings.TrimSpace(b.String())
}

// answerBody is the stored body of a webhook refusal; SCIM bodies are never stored
// (a bearer-token target may echo the credential).
func answerBody(err error) string {
	var r *receiverError
	if errors.As(err, &r) {
		return r.body
	}
	return ""
}

// answerErrorCode returns an allowlisted machine-readable receiver error code, if any.
func answerErrorCode(err error) string {
	var r *receiverError
	if errors.As(err, &r) {
		return r.code
	}
	return ""
}

// answerRetryAfter returns the Retry-After duration from either a SCIM or webhook error.
func answerRetryAfter(err error) time.Duration {
	var remote *scim.Error
	if errors.As(err, &remote) {
		return remote.RetryAfter
	}
	var r *receiverError
	if errors.As(err, &r) {
		return r.retryAfter
	}
	return 0
}

// ResyncAllAccounts re-sends every held account (removals included) and group to one paired system.
func (e *Engine) ResyncAllAccounts(systemID string, audit *store.AuditEvent) (store.ResyncCounts, error) {
	return e.store.ResyncSystem(systemID, audit)
}

// StartWorker runs the background sync dispatcher. The slower reconcile tick catches
// effective-access changes that arrived through cascades rather than a mutation path.
// alertPassBudget bounds one alert pass; a stuck relay costs the alert goroutine one
// budget, never the dispatcher. alertSender is the mail hook tests replace.
var (
	alertPassBudget = 20 * time.Second
	alertSender     = func(s *mail.Settings, kind mail.Kind) func(to, subject, body string) error { return s.For(kind) }
)

// runAlerts derives alerts from the audit queue and connector state, then mails what
// is due within the pass budget. A missing mail configuration is a visible delivery
// failure, not a silent skip.
func (e *Engine) runAlerts(worker context.Context) {
	ctx, cancel := context.WithTimeout(worker, alertPassBudget)
	defer cancel()
	now := time.Now().UTC()
	if err := e.store.EvaluateAlerts(now); err != nil && ctx.Err() == nil {
		log.Printf("alert evaluation failed: %v", err)
		return
	}
	settings, err := e.mailSource()
	if err != nil && ctx.Err() == nil {
		log.Printf("alert mail settings unreadable: %v", err)
		return
	}
	var from store.NoticeSource
	each := func(source store.NoticeSource) { from = source }
	if _, err := e.store.DeliverAlerts(ctx, now, func(to, subject, body string) error {
		if err := alertSender(settings.Once(from), mail.Alert)(to, subject, body); err != nil {
			return mail.Safe(err) // stored and shown: a relay's answer can repeat the address
		}
		return nil
	}, each); err != nil && ctx.Err() == nil {
		log.Printf("alert delivery failed: %v", err)
	}
	if settings == nil {
		return
	}
	if err := e.store.DeliverHeldNotices(ctx, now, func(to, subject, body string) error {
		err := alertSender(settings.Once(from), mail.Notice)(to, subject, body)
		if err != nil {
			log.Printf("sending a held notice failed: %s", mail.SafeError(err))
		}
		return err
	}, each); err != nil && ctx.Err() == nil {
		log.Printf("held notices: %v", err)
	}
	// A budget of their own: neither a backlog of these nor one of the others keeps the rest waiting.
	ctx, done := context.WithTimeout(worker, alertPassBudget)
	defer done()
	if err := e.sendKeyringNotices(ctx, time.Now().UTC(), settings); err != nil && ctx.Err() == nil {
		log.Printf("notices of new keyring devices: %v", err)
	}
}

// alertWorker runs alert passes on its own goroutine so mail latency never holds up
// dispatch or expiry follow-up. Passes are sequential, so they cannot overlap.
func (e *Engine) alertWorker(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runAlerts(ctx)
		}
	}
}

// reconcileTick is the minute's housekeeping. RunDueExpiries always ends with the
// provisioning repair, even when one of its steps fails, and each erasure reconciles in
// its own transaction, so the tick runs no second provisioning pass.
func (e *Engine) reconcileTick(ctx context.Context) {
	e.endRaisedAuthority(ctx)
	if _, err := e.store.Platform().RunDueExpiries(time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("expiry follow-up failed: %v", err)
	}
	if e.multiTenant {
		if _, err := e.store.Platform().FinishDueErasures(); err != nil && ctx.Err() == nil {
			log.Printf("erasure follow-up failed: %v", err)
		}
		if _, err := e.store.Platform().EndDueExports(); err != nil && ctx.Err() == nil {
			log.Printf("export follow-up failed: %v", err)
		}
	}
	if n, err := e.store.Platform().EraseDueUsers(ctx, e.eraseEarlier); err != nil && ctx.Err() == nil {
		log.Printf("erasure of deleted accounts failed: %v", err)
	} else if n > 0 {
		log.Printf("erased %d deleted accounts", n)
	}
	if err := e.store.ScheduleReconcileJobs(time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("reconciliation scheduling failed: %v", err)
	}
	if _, err := e.store.ExpireADPasswords(time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("directory password expiry failed: %v", err)
	}
}

// endRaisedAuthority ends the sign-ins of accounts whose rights an older replica changed
// during a rolling update (store.EndRaisedAuthority), at start and every minute.
func (e *Engine) endRaisedAuthority(ctx context.Context) {
	if _, err := e.store.Platform().EndRaisedAuthority(time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("ending sign-ins after a change of rights failed: %v", err)
	}
}

func (e *Engine) StartWorker(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	reconcile := time.NewTicker(time.Minute)
	defer reconcile.Stop()
	go e.reconcileWorker(ctx)
	go e.alertWorker(ctx)
	if e.multiTenant {
		go e.eraseNoticeWorker(ctx)
		if e.platformEventsURL != "" {
			go e.platformEventsWorker(ctx)
		}
	}
	go e.hrWorker(ctx)
	// The reconcile tick's passes run on every replica with no lease. Each re-checks its rows
	// inside a write transaction, and writes are serialised across replicas, so passes that
	// overlap apply each change once (TestProofConcurrentWorkerPassesDoNotDuplicate).
	// Overdue expiries are applied at start, so a restart drains them before anything else.
	e.endRaisedAuthority(ctx)
	if _, err := e.store.Platform().RunDueExpiries(time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Printf("expiry follow-up failed: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-reconcile.C:
			e.reconcileTick(ctx)
		case <-ticker.C:
			if err := e.DispatchPendingEvents(ctx); err != nil && ctx.Err() == nil {
				// Delivery failures are recorded per event; this is the local persistence
				// layer failing. An attempt already begun remains fenced for recovery;
				// only unsent claims become available when their leases expire.
				log.Printf(`{"level":"ERROR","component":"sync","error":%q}`, err.Error())
			}
		}
	}
}

// eraseNoticeWorker mails Delete everything notices on its own goroutine, each pass under
// alertPassBudget, so a slow relay never holds up the dispatch loop.
func (e *Engine) eraseNoticeWorker(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass, cancel := context.WithTimeout(ctx, alertPassBudget)
			if err := e.SendEraseNotices(pass, time.Now().UTC()); err != nil && ctx.Err() == nil {
				log.Printf("erase notices failed: %v", err)
			}
			cancel()
		}
	}
}

// SendEraseNotices mails the members owed a notice that their org will be deleted. Mail
// that is not set up yet counts as a failed send, so the notice waits for it.
func (e *Engine) SendEraseNotices(ctx context.Context, now time.Time) error {
	settings, err := e.mailSource()
	if err != nil {
		return err
	}
	var from store.NoticeSource
	_, err = e.store.Platform().SendEraseNotices(ctx, now, func(n store.EraseNotice) error {
		to, err := e.noticeAddress(n)
		if err != nil {
			return err
		}
		n.Email = to
		return sendEraseNotice(settings.Once(from), e.issuerURL, n)
	}, func(source store.NoticeSource) { from = source })
	return err
}

// noticeAddress is the member's sign-in email, or the recovery email the store chose instead.
func (e *Engine) noticeAddress(n store.EraseNotice) (string, error) {
	if n.RecoveryID == "" {
		return n.Email, nil
	}
	to, err := crypto.Open(e.encryptionKey, "recovery_contact", n.RecoveryID, n.RecoverySealed)
	return string(to), err
}

// sendEraseNotice fails so the notice is retried, except after an uncertain submission, which is
// never repeated.
func sendEraseNotice(settings *mail.Settings, issuer string, n store.EraseNotice) error {
	if settings == nil {
		return errors.New("mail not configured")
	}
	subject, body := eraseNoticeMail(issuer, n)
	err := settings.Send(mail.Notice, n.Email, subject, body)
	if errors.Is(err, mail.ErrEmailUncertain) {
		return nil
	}
	return err
}

func eraseNoticeMail(issuer string, n store.EraseNotice) (subject, body string) {
	day := func(at time.Time) string { return at.UTC().Format("2 January 2006") }
	at, until, can := day(n.DeleteAfter), day(n.DeleteAfter), "Until then"
	if !n.AccessEnds.IsZero() {
		until = day(n.AccessEnds)
		can = "Until " + until + ", when your own account ends,"
	}
	// Why the organisation is deleted, in a word for the subject and in a sentence.
	short, why := "Your organisation is being deleted", "Your organisation is being deleted."
	switch n.Reason {
	case store.EndReasonTrial:
		short, why = "Your free trial has ended", "Your organisation's free trial has ended without a plan."
	case store.EndReasonPlan, store.EndReasonPayment:
		short, why = "Your plan has ended", "Your organisation's plan has ended."
	}
	subject = short + ": export your data until " + until
	why += " Your account and everything in it will be deleted on " + at + "."
	if n.Reason == store.EndReasonHolder {
		subject = short
		why = "The account holder of your organisation asked for everything in it to be deleted. " +
			"Your account and everything in it will be deleted on " + at + ". This cannot be undone."
	}
	if n.Reminder {
		subject = "Your data will be deleted on " + at
		why = "This is a reminder. " + why
	}
	return subject, "Hello " + n.Name + ",\r\n\r\n" + why + "\r\n\r\n" +
		can + " you can sign in at " + issuer + " and export your data from each app. Mail sent to you is no longer delivered.\r\n"
}
