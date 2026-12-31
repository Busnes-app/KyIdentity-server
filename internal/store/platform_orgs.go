package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// The platform provisioning API's org lifecycle (tenancy design, "Platform provisioning
// API", build plan PR 4). Every write runs in PlatformWrite: its idempotency row, the
// change, the org's audit row and the event to billing commit together.

// PlatformRequestTTL is how long a stored answer replays.
const PlatformRequestTTL = 30 * 24 * time.Hour

// ActivationTTL is the life of an activation link mailed by the platform API.
const PlatformActivationTTL = 7 * 24 * time.Hour

var (
	ErrIdempotencyConflict   = errors.New("the idempotency key was used with another request")
	ErrBillingRefConflict    = errors.New("billing_ref belongs to an org created by another request")
	ErrRestoreReconciliation = errors.New("confirm the current restore generation before resuming")
	ErrOrgState              = errors.New("the org is not in a state that allows this")
	ErrInvalidHomeRegion     = errors.New("invalid home_region")
	ErrInvalidOrg            = InputError("name 1-200 characters, plan up to 64, billing_ref 1-128, revision at least 1")
	ErrHolderNotMember       = errors.New("the account holder must be a live member of the org")
	ErrEmailInUse            = errors.New("the email or mailbox address is in use")
)

// StaleRevisionError: a lifecycle write whose revision is at or below the org's.
type StaleRevisionError struct{ Current int64 }

func (e *StaleRevisionError) Error() string { return "stale_revision" }

// PlatformCaller is the token behind a call, for the audit row.
type PlatformCaller struct{ TokenID, IP, UserAgent, ActorUsername string }

func (c PlatformCaller) audit(action, targetID, targetType string, now time.Time) *AuditEvent {
	name := c.ActorUsername
	if name == "" {
		name = "platform-token"
	}
	return &AuditEvent{ID: uuid.NewString(), ActorID: c.TokenID, ActorUsername: name, Action: action, TargetID: targetID,
		TargetType: targetType, IPAddress: c.IP, UserAgent: c.UserAgent, Outcome: "success", CreatedAt: now}
}

// PlatformAnswer is a stored response: its status and JSON body.
type PlatformAnswer struct {
	Status int
	Body   json.RawMessage
}

// PlatformWrite runs fn once per (token, key). The same key and request hash gets the
// stored answer, whatever happened since; another hash is ErrIdempotencyConflict. fn's
// answer is stored in its transaction; a refusal (an error) changes and stores nothing.
// ctx bounds the transaction, its wait for the writer lock included.
func (p *PlatformStore) PlatformWrite(ctx context.Context, tokenID, key, hash string, fn func(tx *sql.Tx, now time.Time) (int, any, error)) (*PlatformAnswer, bool, error) {
	return p.platformWrite(ctx, "", tokenID, key, hash, fn)
}

// PlatformMemberWrite is only for member mutations confined to org, with no mailbox edit.
func (p *PlatformStore) PlatformMemberWrite(ctx context.Context, org, tokenID, key, hash string, fn func(tx *sql.Tx, now time.Time) (int, any, error)) (*PlatformAnswer, bool, error) {
	return p.platformWrite(ctx, org, tokenID, key, hash, fn)
}

func (p *PlatformStore) platformWrite(ctx context.Context, org, tokenID, key, hash string, fn func(tx *sql.Tx, now time.Time) (int, any, error)) (*PlatformAnswer, bool, error) {
	var orgs []string
	if org != "" {
		orgs = append(orgs, org)
	}
	tx, err := p.s.beginOrgWrite(ctx, orgs...)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if org != "" && p.s.postgres {
		// The key belongs to the platform token, not the org in the URL.
		hi, lo := pgdialect.RequestLockKey(p.s.writerKey, tokenID, key)
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?, ?)`, hi, lo); err != nil {
			return nil, false, err
		}
	}
	now := rowTime()
	var stored PlatformAnswer
	var storedHash, body string
	err = tx.QueryRow(`SELECT request_hash,status,response_json FROM platform_requests WHERE token_id=? AND idempotency_key=? AND created_at>?`,
		tokenID, key, now.Add(-PlatformRequestTTL)).Scan(&storedHash, &stored.Status, &body)
	switch {
	case err == nil && storedHash == hash:
		stored.Body = json.RawMessage(body)
		return &stored, true, nil
	case err == nil:
		return nil, false, ErrIdempotencyConflict
	case !errors.Is(err, sql.ErrNoRows):
		return nil, false, err
	}
	status, out, err := fn(tx, now)
	if err != nil {
		return nil, false, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, false, err
	}
	// An expired row under the same key gives way to the new answer.
	if _, err := tx.Exec(`DELETE FROM platform_requests WHERE token_id=? AND idempotency_key=?`, tokenID, key); err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(`INSERT INTO platform_requests(token_id,idempotency_key,request_hash,status,response_json,created_at) VALUES(?,?,?,?,?,?)`,
		tokenID, key, hash, status, string(b), now); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &PlatformAnswer{Status: status, Body: b}, false, nil
}

// RecordPlatformAudit writes a platform API audit row in the org's log when org names a
// live customer org, else as a platform row.
func (p *PlatformStore) RecordPlatformAudit(org string, e *AuditEvent) error {
	p.s.prepareAuditForWrite(e)
	_, err := p.s.atomicDB().Exec(`INSERT INTO audit_events(org_id,id,actor_id,actor_username,action,target_id,target_type,ip_address,user_agent,outcome,details_json,created_at)
 VALUES((SELECT id FROM orgs WHERE id=? AND kind='`+customerKind+`' AND status<>'deleted'),?,?,?,?,?,?,?,?,?,?,?)`,
		org, e.ID, e.ActorID, "", e.Action, e.TargetID, e.TargetType, storedAuditIP(e.Outcome, e.IPAddress), "", e.Outcome, e.DetailsJSON, e.CreatedAt)
	return err
}

// DeleteExpiredPlatformRequests drops answers past their replay window.
func (p *PlatformStore) DeleteExpiredPlatformRequests(now time.Time) error {
	_, err := p.s.db.Exec(`DELETE FROM platform_requests WHERE created_at<=?`, now.Add(-PlatformRequestTTL))
	return err
}

// ReportedStorage is one app’s last accepted report, not a live storage scan.
type ReportedStorage struct {
	UsedBytes    int64 `json:"used_bytes"`
	Seq          int64 `json:"seq"`
	CeilingBytes int64 `json:"ceiling_bytes"`
	ReportedAt   int64 `json:"reported_at"`
}

// PlatformOrg is GET /platform/v1/orgs/{id}: no user's name or email.
type PlatformOrg struct {
	RestoreGeneration string `json:"restore_generation,omitempty"`
	// RestoreHold is the restore that still holds the organisation (restore_holds.go).
	RestoreHold             string                     `json:"restore_hold,omitempty"`
	StorageUsage            map[string]ReportedStorage `json:"storage_usage"`
	UsedBytes               int64                      `json:"used_bytes"`
	ID                      string                     `json:"id"`
	Name                    string                     `json:"name"`
	Status                  string                     `json:"status"`
	StatusReason            string                     `json:"status_reason"`
	HomeRegion              string                     `json:"home_region"`
	Plan                    string                     `json:"plan"`
	BillingRef              string                     `json:"billing_ref"`
	Revision                int64                      `json:"revision"`
	OrgRevision             int64                      `json:"org_revision"`
	MaxSeats                int64                      `json:"max_seats"`
	SeatsUsed               int64                      `json:"seats_used"`
	PendingInvites          int64                      `json:"pending_invites"`
	AccountHolderUserID     string                     `json:"account_holder_user_id,omitempty"`
	HostedHolderActivatedAt *int64                     `json:"hosted_holder_activated_at,omitempty"`
	HostedSignupMode        string                     `json:"hosted_signup_mode,omitempty"`
	OnboardingCompletedAt   *int64                     `json:"onboarding_completed_at,omitempty"`
	FirstPaymentCompletedAt *int64                     `json:"first_payment_completed_at,omitempty"`
	ExternalSendUntil       int64                      `json:"external_send_until,omitempty"`
	HolderActivated         bool                       `json:"holder_activated"`
	DeleteAfter             *int64                     `json:"delete_after"`
	StorageBytes            int64                      `json:"storage_bytes"`
	StoragePerSeatBytes     int64                      `json:"storage_per_seat_bytes"`
	PoolBytes               int64                      `json:"pool_bytes"`
	StorageOverSince        *int64                     `json:"storage_over_since"`

	onboardingDeadline *int64
}

var platformOrgColumns = `o.id,o.name,o.status,o.status_reason,o.home_region,o.plan,COALESCE(o.billing_ref,''),o.billing_revision,o.revision,o.max_seats,
 (SELECT COUNT(*) FROM users u WHERE u.org_id=o.id AND ` + seatSQL("u") + `),
 (SELECT COUNT(*) FROM users u WHERE u.org_id=o.id AND u.pending),
 COALESCE(o.account_holder_user_id,''),
 EXISTS(SELECT 1 FROM users u WHERE u.id=o.account_holder_user_id AND NOT u.pending),
 o.delete_after,o.storage_bytes,o.storage_per_seat_bytes,o.storage_over_since,
 (SELECT hosted_passkey_activated_at FROM users WHERE org_id=o.id AND id=o.account_holder_user_id),o.onboarding_deadline,o.onboarding_completed_at,o.first_payment_completed_at,o.external_send_until,o.restore_hold`

func scanPlatformOrg(r interface{ Scan(...any) error }) (*PlatformOrg, error) {
	var o PlatformOrg
	var del, over sql.NullInt64
	if err := r.Scan(&o.ID, &o.Name, &o.Status, &o.StatusReason, &o.HomeRegion, &o.Plan, &o.BillingRef, &o.Revision, &o.OrgRevision, &o.MaxSeats,
		&o.SeatsUsed, &o.PendingInvites, &o.AccountHolderUserID, &o.HolderActivated, &del, &o.StorageBytes, &o.StoragePerSeatBytes, &over, &o.HostedHolderActivatedAt, &o.onboardingDeadline, &o.OnboardingCompletedAt, &o.FirstPaymentCompletedAt, &o.ExternalSendUntil, &o.RestoreHold); err != nil {
		return nil, err
	}
	if del.Valid {
		o.DeleteAfter = &del.Int64
	}
	if over.Valid {
		o.StorageOverSince = &over.Int64
	}
	if o.onboardingDeadline != nil {
		o.HostedSignupMode = "guided"
	}
	o.PoolBytes = PoolBytes(o.StorageBytes, o.StoragePerSeatBytes, o.MaxSeats)
	return &o, nil
}

func platformOrgTx(q interface {
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
}, id string) (*PlatformOrg, error) {
	o, err := scanPlatformOrg(q.QueryRow(`SELECT `+platformOrgColumns+` FROM orgs o WHERE o.id=? AND o.kind='`+customerKind+`'`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := platformUsage(q, o); err != nil {
		return nil, err
	}
	return o, nil
}

func platformUsage(q interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}, o *PlatformOrg) error {
	if err := q.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'')`, RestoreGenerationSetting).Scan(&o.RestoreGeneration); err != nil {
		return err
	}
	rows, err := q.Query(`SELECT COALESCE(a.client_id,a.id),s.used_bytes,s.seq,s.ceiling_bytes,s.reported_at FROM org_storage s JOIN app_registry a ON a.id=s.app_id WHERE s.org_id=? ORDER BY a.id`, o.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	o.StorageUsage = map[string]ReportedStorage{}
	for rows.Next() {
		var app string
		var u ReportedStorage
		if err := rows.Scan(&app, &u.UsedBytes, &u.Seq, &u.CeilingBytes, &u.ReportedAt); err != nil {
			return err
		}
		o.StorageUsage[app] = u
		o.UsedBytes += u.UsedBytes
	}
	return rows.Err()
}

// PlatformOrg reads one customer org; any other ID is ErrNotFound.
func (p *PlatformStore) PlatformOrg(id string) (*PlatformOrg, error) {
	return platformOrgTx(p.s.db, id)
}

// PlatformOrgs lists customer orgs by ID after cursor, optionally by status or billing_ref.
func (p *PlatformStore) PlatformOrgs(status, billingRef, cursor string, limit int) ([]PlatformOrg, error) {
	rows, err := p.s.db.Query(`SELECT `+platformOrgColumns+` FROM orgs o WHERE o.kind='`+customerKind+`' AND o.id>?
 AND (?='' OR o.status=?) AND (?='' OR o.billing_ref=?) ORDER BY o.id LIMIT ?`, cursor, status, status, billingRef, billingRef, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlatformOrg{}
	for rows.Next() {
		o, err := scanPlatformOrg(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err := platformUsage(p.s.db, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// NewOrg is POST /platform/v1/orgs.
type NewOrg struct {
	Name                 string `json:"name"`
	HomeRegion           string `json:"home_region"`
	Plan                 string `json:"plan"`
	MaxSeats             int64  `json:"max_seats"`
	StorageBytes         int64  `json:"storage_bytes"`
	StoragePerSeatBytes  int64  `json:"storage_per_seat_bytes"`
	HolderEmail          string `json:"holder_email"`
	HolderName           string `json:"holder_name"`
	HolderMailboxAddress string `json:"holder_mailbox_address,omitempty"`
	BillingRef           string `json:"billing_ref"`
	Revision             int64  `json:"revision"`
	// Apps is omitted from the create hash when empty, so a create without it hashes as before.
	Apps                    map[string]OrgApp `json:"apps,omitempty"`
	PasskeyGrantHash        string            `json:"passkey_grant_hash,omitempty"`
	FirstPaymentCompletedAt *int64            `json:"first_payment_completed_at,omitempty"`
	// HolderAgreement is what the holder agreed to at sign-up; without it they are asked at first setup.
	HolderAgreement *HolderAgreement `json:"holder_agreement,omitempty"`
}

// guidedSetupTime is the furthest ahead billing may set a guided holder's deadline. Until
// then an abandoned signup keeps its address.
const guidedSetupTime = 2 * time.Hour

// billingClockSkew is how far billing's clock may run ahead of this server's.
const billingClockSkew = time.Minute

type NewGuidedOrg struct {
	NewOrg
	OnboardingGrantHash string `json:"onboarding_grant_hash"`
	OnboardingDeadline  int64  `json:"onboarding_deadline"`
}

// Invite is an activation link to mail after the transaction commits. Raw is never stored.
// Member is false for the org's account holder.
type Invite struct {
	UserID, Email, Name, Raw string
	Member                   bool
	// Proof is the hash stored for the code of a termination grant.
	Proof string
}

func validOrgText(name, plan string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= 200 && len(plan) <= 64
}

// CreateOrg creates a customer org with a pending account holder and its activation
// link, under the caller's idempotency row. A billing_ref that exists answers by the
// org's create hash: the same is 200 with the org, another ErrBillingRefConflict.
func (p *PlatformStore) CreateOrg(tx *sql.Tx, now time.Time, c PlatformCaller, req NewOrg, hash string) (int, *PlatformOrg, *Invite, error) {
	return p.createOrg(tx, now, c, req, hash, nil)
}

func (p *PlatformStore) CreateGuidedOrg(tx *sql.Tx, now time.Time, c PlatformCaller, req NewGuidedOrg, hash string) (int, *PlatformOrg, error) {
	status, org, _, err := p.createOrg(tx, now, c, req.NewOrg, hash, &req)
	return status, org, err
}

func (p *PlatformStore) createOrg(tx *sql.Tx, now time.Time, c PlatformCaller, req NewOrg, hash string, guided *NewGuidedOrg) (int, *PlatformOrg, *Invite, error) {
	if !validOrgText(req.Name, req.Plan) || req.BillingRef == "" || len(req.BillingRef) > 128 || req.Revision < 1 {
		return 0, nil, nil, ErrInvalidOrg
	}
	var existing, existingHash string
	err := tx.QueryRow(`SELECT id,COALESCE(create_request_hash,'') FROM orgs WHERE billing_ref=?`, req.BillingRef).Scan(&existing, &existingHash)
	switch {
	case err == nil && existingHash == hash:
		o, err := platformOrgTx(tx, existing)
		return 200, o, nil, err
	case err == nil:
		return 0, nil, nil, ErrBillingRefConflict
	case !errors.Is(err, sql.ErrNoRows):
		return 0, nil, nil, err
	}
	if !ValidHomeRegion(req.HomeRegion) {
		return 0, nil, nil, ErrInvalidHomeRegion
	}
	if err := (OrgLimits{req.MaxSeats, req.StorageBytes, req.StoragePerSeatBytes}).valid(); err != nil {
		return 0, nil, nil, err
	}
	email := strings.ToLower(strings.TrimSpace(req.HolderEmail))
	if !validMemberEmail(email) || !validOrgText(req.HolderName, "") {
		return 0, nil, nil, InputError("holder_email must be an address and holder_name 1-200 characters")
	}
	if req.HolderAgreement != nil && !req.HolderAgreement.valid(now) {
		return 0, nil, nil, InputError("holder_agreement must have agreed_at, not in the future, and the three versions as YYYY-MM-DD")
	}
	if req.PasskeyGrantHash != "" && (req.HolderMailboxAddress != email || !validPasskeyGrant(req.PasskeyGrantHash)) {
		return 0, nil, nil, ErrInvalidOrg
	}
	if guided != nil {
		if req.PasskeyGrantHash != "" || req.HolderMailboxAddress != email || !validPasskeyGrant(guided.OnboardingGrantHash) ||
			guided.OnboardingDeadline <= now.Unix() || guided.OnboardingDeadline > now.Add(guidedSetupTime+billingClockSkew).Unix() {
			return 0, nil, nil, ErrInvalidOrg
		}
		switch req.Plan {
		case "personal", "couple", "family":
		default:
			return 0, nil, nil, ErrInvalidOrg
		}
	}
	id := uuid.NewString()
	if _, err := tx.Exec(`INSERT INTO orgs(id,name,kind,status,home_region,plan,max_seats,storage_bytes,storage_per_seat_bytes,billing_ref,create_request_hash,billing_revision,revision,created_at,updated_at)
 VALUES(?,?,'`+customerKind+`','active',?,?,?,?,?,?,?,?,`+nextOrgRevisionSQL+`,?,?)`,
		id, strings.TrimSpace(req.Name), req.HomeRegion, req.Plan, req.MaxSeats, req.StorageBytes, req.StoragePerSeatBytes, req.BillingRef, hash, req.Revision, now, now); err != nil {
		return 0, nil, nil, err
	}
	if err := recordFirstPaymentTx(tx, id, req.FirstPaymentCompletedAt, now); err != nil {
		return 0, nil, nil, err
	}
	// Every hosted org requires a second factor with no grace (owner, 10 Dec 2026).
	if _, err := tx.Exec(`UPDATE enrollment_policies SET required=TRUE, grace_seconds=0, revision=revision+1 WHERE scope=?`, "org:"+id); err != nil {
		return 0, nil, nil, err
	}
	actor := c.audit("", id, "org", now)
	if err := p.s.checkNamesTx(tx, id, provisionalName("org-create", req.BillingRef, email), actor, NameClaim{Field: nameOrg, Value: strings.TrimSpace(req.Name)}); err != nil {
		return 0, nil, nil, err
	}
	claim := nameAdmission{provisionalName("holder-create", req.BillingRef, email), actor}
	inv, err := p.s.addPendingMember(tx, id, email, strings.TrimSpace(req.HolderName), req.HolderMailboxAddress, req.PasskeyGrantHash, guided != nil, now, claim)
	if err != nil {
		return 0, nil, nil, err
	}
	if _, err := tx.Exec(`UPDATE orgs SET account_holder_user_id=? WHERE id=?`, inv.UserID, id); err != nil {
		return 0, nil, nil, err
	}
	if req.HolderAgreement != nil {
		if err := putAgreementTx(tx, inv.UserID, *req.HolderAgreement); err != nil {
			return 0, nil, nil, err
		}
	}
	if guided != nil {
		if err := stageGuidedOnboarding(tx, id, inv.UserID, guided.OnboardingGrantHash, guided.OnboardingDeadline, now); err != nil {
			return 0, nil, nil, err
		}
	}
	apps, err := setOrgAppsTx(tx, id, req.Apps)
	if err != nil {
		return 0, nil, nil, err
	}
	if _, err := assignHolderAppsTx(tx, id, inv.UserID, c.audit("platform.holder_apps_assigned", inv.UserID, "user", now), now); err != nil {
		return 0, nil, nil, err
	}
	if err := queuePlatformEventTx(tx, id, "org.created", "", "", now); err != nil {
		return 0, nil, nil, err
	}
	details := map[string]any{"billing_ref": req.BillingRef, "plan": req.Plan, "max_seats": req.MaxSeats, "home_region": req.HomeRegion, "revision": req.Revision}
	if req.FirstPaymentCompletedAt != nil {
		details["first_payment_completed_at"] = firstPayment(*req.FirstPaymentCompletedAt, now)
	}
	if len(apps) > 0 {
		details["apps"] = apps
	}
	if err := orgAuditTx(tx, id, c.audit("platform.org_created", id, "org", now), details, now); err != nil {
		return 0, nil, nil, err
	}
	o, err := platformOrgTx(tx, id)
	return 201, o, inv, err
}

// validMemberEmail is a bare address (net/mail, no display name), one @, a dotted
// domain; delivery proves the rest.
func validMemberEmail(e string) bool {
	a, err := mail.ParseAddress(e)
	at := strings.IndexByte(e, '@')
	return err == nil && a.Address == e && a.Name == "" && len(e) <= 254 && strings.Count(e, "@") == 1 &&
		strings.Contains(e[at+1:], ".") && !strings.ContainsAny(e, " \t\r\n<>,;\"()[]\\")
}

// addPendingMemberTx creates a pending everyday account (username = email, D5), with its
// mailbox address when given, and its activation link. An email or mailbox address in use
// anywhere is ErrEmailInUse; a full org is ErrSeatLimit.
func (s *Store) addPendingMemberTx(tx *sql.Tx, org, email, name, mailbox string, now time.Time) (*Invite, error) {
	return s.addPendingMember(tx, org, email, name, mailbox, "", false, now, nameAdmission{target: provisionalName("member-create", email)})
}

type nameAdmission struct {
	target string
	actor  *AuditEvent
}

func (s *Store) addPendingMember(tx *sql.Tx, org, email, name, mailbox, grantHash string, guided bool, now time.Time, claim nameAdmission) (*Invite, error) {
	u := &User{ID: uuid.NewString(), Username: email, DisplayName: name, Email: email, Role: "user", Status: "disabled", Pending: true}
	if err := s.checkNamesTx(tx, org, claim.target, claim.actor, accountNameClaims(nil, u)...); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(insertUserSQL, org, u.ID, u.Username, u.DisplayName, u.Email, "", u.Role, u.Status, u.Pending, false, now, now, adminSince(u.Role, now)); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrEmailInUse
		}
		return nil, staffOrgError(err)
	}
	if mailbox != "" {
		addr, err := NormalizeMailboxAddress(mailbox)
		if err != nil {
			return nil, ErrMailboxDomain
		}
		if _, _, err := s.setMailboxAddressTx(tx, org, u.ID, addr, false, nil, claim); err != nil {
			if errors.Is(err, ErrMailboxAddressTaken) || errors.Is(err, ErrReservedName) {
				return nil, ErrEmailInUse
			}
			return nil, err
		}
	}
	if err := reconcileOrgProvisioningTx(tx, now, org); err != nil {
		return nil, err
	}
	if guided {
		return &Invite{UserID: u.ID}, nil
	}
	if grantHash != "" {
		if err := stageHostedPasskey(tx, org, u.ID, grantHash, now); err != nil {
			return nil, err
		}
		return &Invite{UserID: u.ID}, nil
	}
	raw, recipient, err := issueActivationTx(tx, u.ID, now)
	if err != nil {
		return nil, err
	}
	return &Invite{UserID: u.ID, Email: recipient, Name: name, Raw: raw}, nil
}

// issueActivationTx ends the user's open activation links and issues a new one, mailed.
// ErrEmailUnsettled if the email may be somebody else's: whoever reads the link gets the account.
func issueActivationTx(tx *sql.Tx, userID string, now time.Time) (string, string, error) {
	var primary string
	var unsettled bool
	if err := tx.QueryRow(`SELECT email,email_unsettled FROM users WHERE id=?`, userID).Scan(&primary, &unsettled); err != nil {
		return "", "", err
	}
	if unsettled {
		return "", "", ErrEmailUnsettled
	}
	recipient, err := canonicalAccountRecipient(primary)
	if err != nil {
		return "", "", err
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", "", err
	}
	if err := expireAccountTokensTx(tx, now, `user_id=? AND kind='activation'`, userID); err != nil {
		return "", "", err
	}
	_, err = tx.Exec(`INSERT INTO account_tokens (id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at) VALUES (?,?,'activation',?,'email',?,?,?)`, uuid.NewString(), userID, crypto.HashSHA256(raw), recipient, now.Add(PlatformActivationTTL), now)
	return raw, recipient, err
}

// lifecycleOrgTx reads a customer org for a lifecycle write and applies the revision rule:
// one at or below billing_revision is StaleRevisionError, else it becomes the new one.
func lifecycleOrgTx(tx *sql.Tx, id string, revision int64) (*PlatformOrg, error) {
	o, err := platformOrgTx(tx, id)
	if err != nil {
		return nil, err
	}
	if revision <= o.Revision {
		return nil, &StaleRevisionError{Current: o.Revision}
	}
	if o.Status == "deleted" {
		return nil, ErrOrgState
	}
	_, err = tx.Exec(`UPDATE orgs SET billing_revision=? WHERE id=?`, revision, id)
	return o, err
}

// OrgPatch is PATCH /platform/v1/orgs/{id}; nil leaves a field as it is.
type OrgPatch struct {
	Revision                int64             `json:"revision"`
	Name                    *string           `json:"name"`
	Plan                    *string           `json:"plan"`
	MaxSeats                *int64            `json:"max_seats"`
	StorageBytes            *int64            `json:"storage_bytes"`
	StoragePerSeatBytes     *int64            `json:"storage_per_seat_bytes"`
	StorageOverPoolAck      bool              `json:"storage_over_pool_ack"`
	AccountHolderUserID     *string           `json:"account_holder_user_id"`
	Apps                    map[string]OrgApp `json:"apps"`
	FirstPaymentCompletedAt *int64            `json:"first_payment_completed_at"`
	ExternalSendUntil       *int64            `json:"external_send_until"`
}

// PatchOrg changes an org's plan, limits, name, account holder or apps.
// A new account holder comes with a notice for the previous one (H4), nil when there is
// none to tell.
func (p *PlatformStore) PatchOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, req OrgPatch) (*PlatformOrg, *HolderNotice, error) {
	var notice *HolderNotice
	out, err := p.patchOrg(tx, now, c, id, req, &notice)
	return out, notice, err
}

func (p *PlatformStore) patchOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, req OrgPatch, notice **HolderNotice) (*PlatformOrg, error) {
	o, err := lifecycleOrgTx(tx, id, req.Revision)
	if err != nil {
		return nil, err
	}
	if err := recordFirstPaymentTx(tx, id, req.FirstPaymentCompletedAt, now); err != nil {
		return nil, err
	}
	details := map[string]any{"revision": req.Revision}
	if req.FirstPaymentCompletedAt != nil && o.FirstPaymentCompletedAt == nil {
		details["first_payment_completed_at"] = firstPayment(*req.FirstPaymentCompletedAt, now)
	}
	granted, err := recordExternalSendUntilTx(tx, id, req.ExternalSendUntil, now)
	if err != nil {
		return nil, err
	}
	if granted {
		details["external_send_until"] = *req.ExternalSendUntil
	}
	name, plan := o.Name, o.Plan
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if req.Plan != nil {
		plan = *req.Plan
	}
	if !validOrgText(name, plan) {
		return nil, ErrInvalidOrg
	}
	if name != o.Name {
		if err := p.s.checkNamesTx(tx, id, id, c.audit("", id, "org", now), NameClaim{Field: nameOrg, Value: name}); err != nil {
			return nil, err
		}
	}
	if name != o.Name || plan != o.Plan {
		details["plan"] = plan
		if _, err := tx.Exec(`UPDATE orgs SET name=?,plan=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, name, plan, now, id); err != nil {
			return nil, err
		}
	}
	if req.MaxSeats != nil || req.StorageBytes != nil || req.StoragePerSeatBytes != nil {
		l := OrgLimits{o.MaxSeats, o.StorageBytes, o.StoragePerSeatBytes}
		for dst, v := range map[*int64]*int64{&l.MaxSeats: req.MaxSeats, &l.StorageBytes: req.StorageBytes, &l.StoragePerSeatBytes: req.StoragePerSeatBytes} {
			if v != nil {
				*dst = *v
			}
		}
		limits, err := setOrgLimitsTx(tx, id, l, req.StorageOverPoolAck, now)
		if err != nil {
			return nil, err
		}
		for k, v := range limits {
			details[k] = v
		}
	}
	if req.AccountHolderUserID != nil && *req.AccountHolderUserID != o.AccountHolderUserID {
		if o.onboardingDeadline != nil && o.OnboardingCompletedAt == nil {
			return nil, ErrOrgState
		}
		if _, err := tx.Exec(`UPDATE orgs SET account_holder_user_id=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, *req.AccountHolderUserID, now, id); err != nil {
			if strings.Contains(err.Error(), msgHolderNotLive) {
				return nil, ErrHolderNotMember
			}
			return nil, erasureError(err)
		}
		details["account_holder_user_id"] = *req.AccountHolderUserID
		// The holder's rights are read live (CheckHolderToken), so a portal token either
		// holder already has would gain or keep them: both lose their sign-ins here. Their
		// activation and reset links, passkey grant and recovery steps stay, so a pending
		// new holder can still finish the hand-over.
		for _, uid := range []string{o.AccountHolderUserID, *req.AccountHolderUserID} {
			if err := endSignInsTx(tx, uid, now); err != nil {
				return nil, err
			}
		}
		if _, err := endRaisedAuthorityTx(tx, now); err != nil {
			return nil, err
		}
		old, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=? AND NOT pending AND status='active'`, id, o.AccountHolderUserID))
		if err != nil {
			return nil, err
		}
		next, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, id, *req.AccountHolderUserID))
		if err != nil {
			return nil, err
		}
		if old != nil && next != nil {
			// The old holder is a member like any other now, and never learns the sign-in address.
			member := next.MailboxAddress
			if member == "" {
				member = next.DisplayName
			}
			if member == "" {
				member = "another member"
			}
			*notice = &HolderNotice{User: old.ID, Email: old.Email, Name: old.DisplayName, Change: "made the account holder in your place", Member: member}
		}
	}
	if apps, err := setOrgAppsTx(tx, id, req.Apps); err != nil {
		return nil, err
	} else if len(apps) > 0 {
		details["apps"] = apps
	}
	if err := orgAuditTx(tx, id, c.audit("platform.org_updated", id, "org", now), details, now); err != nil {
		return nil, err
	}
	return platformOrgTx(tx, id)
}

// endSignInsTx ends a user's sessions (queuing their back-channel logouts), tokens, codes,
// step-up grants, pending second-factor steps and approved device codes: everything a
// sign-in already holds, and nothing a person needs to sign in again.
func endSignInsTx(tx *sql.Tx, userID string, now time.Time) error {
	if userID == "" {
		return nil
	}
	if err := settleLogoutReasonTx(tx, now, logoutRightsChanged, `user_id=?`, userID); err != nil {
		return err
	}
	if _, err := revokeSessionsTx(tx, now, logoutRightsChanged, keptLinksOf(userID), `user_id=?`, userID); err != nil {
		return err
	}
	if err := revokeSessionGrantsTx(tx, `user_id=?`, now, userID); err != nil {
		return err
	}
	if err := spendMFATokensTx(tx, now, []string{userID}); err != nil {
		return err
	}
	return denyApprovedDeviceCodesTx(tx, []string{userID}, "")
}

// endOrgAccessTx ends every grant of every user of the org, queuing their back-channel
// logouts with the reason that the organisation is the cause, and expires their outstanding
// links (suspension step 2 and 3).
func endOrgAccessTx(tx *sql.Tx, org string, now time.Time) error {
	ids, err := scanStrings(tx.Query(`SELECT id FROM users WHERE org_id=? ORDER BY id`, org))
	if err != nil {
		return err
	}
	return revokeUsersAccessTx(tx, ids, logoutOrgNotActive, now)
}

// SuspendOrg suspends an active or suspended org (payment or abuse) and ends every grant.
// A payment suspension opens the export-only sign-in, so it never replaces another reason.
// An org that waits for its deletion can still be closed for abuse: its status and date stay.
func (p *PlatformStore) SuspendOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id, reason string, revision int64) (*PlatformOrg, error) {
	if reason != "payment" && reason != "abuse" {
		return nil, InputError("reason must be payment or abuse")
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	status, deleteAfter := "suspended", (*int64)(nil)
	switch {
	case o.Status == "deletion_scheduled" && reason == "abuse":
		status, deleteAfter = o.Status, o.DeleteAfter
	case o.Status != "active" && o.Status != "suspended":
		return nil, ErrOrgState
	case reason == "payment" && o.StatusReason != "":
		reason = o.StatusReason
	}
	return p.setOrgStatusTx(tx, now, c, o, status, reason, deleteAfter, "org.suspended", revision)
}

// ResumeOrg makes a suspended org, or one scheduled for deletion before delete_after,
// active again. Sessions do not come back; pending members need a new invite.
// It lifts only what the platform closed itself: a block for abuse or by an operator, and any
// reason added later, are staff's to lift.
func (p *PlatformStore) ResumeOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string, revision int64) (*PlatformOrg, error) {
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	if o.Status != "suspended" && !(o.Status == "deletion_scheduled" && o.DeleteAfter != nil && *o.DeleteAfter > now.Unix()) {
		return nil, ErrOrgState
	}
	if o.StatusReason != "" && o.StatusReason != "payment" {
		return nil, ErrOrgState
	}
	return p.setOrgStatusTx(tx, now, c, o, "active", "", nil, "org.resumed", revision)
}

// ScheduleDeletion suspends the org and sets delete_after grace days on. Its members keep
// an export-only sign-in until then, unless it was suspended for abuse (orgExportSQL).
func (p *PlatformStore) ScheduleDeletion(tx *sql.Tx, now time.Time, c PlatformCaller, id string, graceDays int, revision int64) (*PlatformOrg, error) {
	if graceDays < 7 || graceDays > 90 {
		return nil, InputError("grace_days must be 7 to 90")
	}
	o, err := lifecycleOrgTx(tx, id, revision)
	if err != nil {
		return nil, err
	}
	if o.Status != "active" && o.Status != "suspended" {
		return nil, ErrOrgState
	}
	after := now.Add(time.Duration(graceDays) * 24 * time.Hour).Unix()
	return p.setOrgStatusTx(tx, now, c, o, "deletion_scheduled", o.StatusReason, &after, "org.deletion_scheduled", revision)
}

// applyOrgStatusTx makes an organisation what the caller decided, and queues event unless it
// is empty. A trial's end (ResumeHostedOrg) stays tied to the date of a deletion that stays.
func applyOrgStatusTx(tx *sql.Tx, now time.Time, o *PlatformOrg, status, reason string, deleteAfter *int64, event string) error {
	if _, err := tx.Exec(`UPDATE orgs SET status=?,status_reason=?,delete_after=?,
 hosted_expiry_at=CASE WHEN hosted_expiry_at IS NOT NULL AND status='deletion_scheduled' AND ?='deletion_scheduled' THEN CAST(? AS BIGINT) END,
 revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, status, reason, deleteAfter, status, deleteAfter, now, o.ID); err != nil {
		return erasureError(err)
	}
	if status != "active" {
		if err := endOrgAccessTx(tx, o.ID, now); err != nil {
			return err
		}
	} else if err := endExportCodesTx(tx, o.ID); err != nil {
		return err
	}
	if status == "deletion_scheduled" {
		if _, err := queueDeletionNoticesTx(tx, o.ID, now); err != nil {
			return err
		}
	}
	if event == "" {
		return nil
	}
	return queuePlatformEventTx(tx, o.ID, event, "", "", now)
}

func (p *PlatformStore) setOrgStatusTx(tx *sql.Tx, now time.Time, c PlatformCaller, o *PlatformOrg, status, reason string, deleteAfter *int64, event string, revision int64) (*PlatformOrg, error) {
	// The end of a hold leaves a scheduled deletion as it was: billing takes this event as a new
	// cancellation, so it hears nothing and sees restore_hold gone.
	told := event
	if o.RestoreHold != "" && status == "deletion_scheduled" {
		told = ""
	}
	if err := applyOrgStatusTx(tx, now, o, status, reason, deleteAfter, told); err != nil {
		return nil, err
	}
	action := "platform." + strings.TrimPrefix(event, "org.")
	details := map[string]any{"from": o.Status, "to": status, "reason": reason, "revision": revision}
	if (event == "org.resumed" || o.RestoreHold != "") && o.RestoreGeneration != "" {
		details["restore_generation"] = o.RestoreGeneration
	}
	if err := orgAuditTx(tx, o.ID, c.audit(action, o.ID, "org", now), details, now); err != nil {
		return nil, err
	}
	return platformOrgTx(tx, o.ID)
}

// DeleteOrg deletes a deletion_scheduled org whose delete_after has passed: every org row
// in this transaction, the tombstone kept, and the platform audit row with the row counts.
// No revision: the state gate refuses a late call after a resume.
func (p *PlatformStore) DeleteOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id string) (*PlatformOrg, error) {
	o, err := platformOrgTx(tx, id)
	if err != nil {
		return nil, err
	}
	if o.Status != "deletion_scheduled" || o.DeleteAfter == nil || *o.DeleteAfter > now.Unix() {
		return nil, ErrOrgState
	}
	audit := c.audit("platform.org_deleted", id, "org", now)
	setAuditDetails(audit, map[string]any{"org_id": id})
	if err := p.s.deleteOrgTx(tx, id, audit, now); err != nil {
		return nil, err
	}
	return platformOrgTx(tx, id)
}

// TerminateOrg is the holder's immediate termination through billing (tenancy design,
// "Immediate termination"): Delete everything. Other activated members keep its 7 days to
// export, unless the org is suspended for a reason that closes exports too (abuse); else it
// is deleted now.
// Suspended orgs redeem a kyt_ grant; active orgs verify fresh real-factor step-up on the
// holder's live portal token inside tx.
func (p *PlatformStore) TerminateOrg(tx *sql.Tx, now time.Time, c PlatformCaller, id, grant string, holder *HolderTokenProof) (*PlatformOrg, error) {
	wantStatus := "active"
	if grant != "" {
		if err := consumeTerminationGrantTx(tx, now, id, grant); err != nil {
			return nil, err
		}
		wantStatus = "suspended"
	} else {
		if holder == nil {
			return nil, ErrHolderToken
		}
		if err := p.CheckHolderStepUp(tx, now, id, holder.UserID, holder.ClientID, holder.JTI); err != nil {
			return nil, err
		}
	}
	o, err := platformOrgTx(tx, id)
	if err != nil {
		return nil, err
	}
	if o.Status != wantStatus || o.AccountHolderUserID == "" {
		return nil, ErrOrgState
	}
	audit := c.audit("platform.org_terminated", id, "org", now)
	var wait bool
	if err := tx.QueryRow(`SELECT (o.status='active' OR `+orgExportSQL("o")+`) AND EXISTS(SELECT 1 FROM users u WHERE u.org_id=o.id AND u.id<>o.account_holder_user_id AND NOT u.pending AND `+otherMemberRow("u", "unixepoch()")+`)
 FROM orgs o WHERE o.id=?`, id).Scan(&wait); err != nil {
		return nil, err
	}
	if wait {
		if _, _, err := scheduleErasureTx(tx, id, o.AccountHolderUserID, now); err != nil {
			return nil, err
		}
		if err := orgAuditTx(tx, id, audit, map[string]any{"org_id": id, "immediate": false}, now); err != nil {
			return nil, err
		}
		return platformOrgTx(tx, id)
	}
	// The other members stop being live first, so the holder-alone path applies; they are
	// offboarded and deleted with the org below. One who never activated leaves no address.
	if _, err := tx.Exec(`UPDATE users SET mailbox_address=CASE WHEN pending THEN NULL ELSE mailbox_address END,status='disabled',pending=FALSE WHERE org_id=? AND id<>?`, id, o.AccountHolderUserID); err != nil {
		return nil, err
	}
	if err := askErasureTx(tx, id, o.AccountHolderUserID, true, now); err != nil {
		return nil, err
	}
	setAuditDetails(audit, map[string]any{"org_id": id})
	if err := p.s.deleteOrgTx(tx, id, audit, now); err != nil {
		return nil, err
	}
	return platformOrgTx(tx, id)
}
