package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// The platform API's member endpoints (tenancy design, "Member endpoints", build plan
// PR 4): the customer portal invites, re-invites, disables, enables and removes a customer
// org's everyday accounts for its account holder. Each write is audited in the org's log,
// queues org.member_changed and returns a notice for the holder, mailed after commit.

var (
	ErrOrgNotActive = errors.New("the org is not active")
	ErrNotPending   = errors.New("the member is not pending")
	ErrMemberState  = errors.New("the member is not in a state that allows this")
)

// PlatformMember is one row of GET /orgs/{id}/members: no name, session or factor.
type PlatformMember struct {
	UserID        string `json:"user_id"`
	Email         string `json:"email"`
	Status        string `json:"status"` // pending, active or disabled
	AccountHolder bool   `json:"account_holder"`
}

// MemberResult is a member write's answer.
type MemberResult struct {
	UserID string `json:"user_id"`
	Status string `json:"status"`
}

// HolderNotice is a mail to the account holder about a member change; no link.
type HolderNotice struct{ User, Email, Name, Change, Member string }

func memberStatus(u *User) string {
	switch {
	case u.Pending:
		return "pending"
	case u.Status == "active":
		return "active"
	}
	return "disabled"
}

// customerOrgTx reads a customer org's status; a missing, deleted or other kind is ErrNotFound.
func customerOrgTx(q interface {
	QueryRow(string, ...any) *sql.Row
}, org string) (status, holder string, err error) {
	err = q.QueryRow(`SELECT status,COALESCE(account_holder_user_id,'') FROM orgs WHERE id=? AND kind='`+customerKind+`' AND status<>'deleted'`, org).Scan(&status, &holder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return status, holder, err
}

// PlatformMembers lists a customer org's everyday accounts.
func (p *PlatformStore) PlatformMembers(org string) ([]PlatformMember, error) {
	_, holder, err := customerOrgTx(p.s.db, org)
	if err != nil {
		return nil, err
	}
	rows, err := p.s.db.Query(`SELECT `+userColumns+` FROM users WHERE org_id=? AND role='user' AND erase_after IS NULL ORDER BY email, id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlatformMember{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, PlatformMember{UserID: u.ID, Email: u.Email, Status: memberStatus(u), AccountHolder: u.ID == holder})
	}
	return out, rows.Err()
}

// memberWriteTx is what every member write ends with: the event, the audit row and the
// holder's notice (nil when the holder is the member, or has not activated).
func memberWriteTx(tx *sql.Tx, now time.Time, c PlatformCaller, org, holder string, u *User, change string) (*HolderNotice, error) {
	if err := queuePlatformEventTx(tx, org, "org.member_changed", u.ID, change, now); err != nil {
		return nil, err
	}
	if err := orgAuditTx(tx, org, c.audit("platform.member_"+change, u.ID, "user", now), map[string]any{"user_id": u.ID, "change": change}, now); err != nil {
		return nil, err
	}
	if holder == "" || holder == u.ID {
		return nil, nil
	}
	h, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=? AND NOT pending AND status='active'`, org, holder))
	if err != nil || h == nil {
		return nil, err
	}
	return &HolderNotice{User: h.ID, Email: h.Email, Name: h.DisplayName, Change: change, Member: u.Email}, nil
}

// ErrHolderToken refuses a member write without a live access token of the org's holder.
var ErrHolderToken = errors.New("the account holder's access token is not valid for this org")

// ErrStepUpRequired refuses an active-org termination whose holder session lacks fresh
// real-factor authentication evidence (resolved via OIDC fresh MFA re-authentication).
var ErrStepUpRequired = errors.New("fresh second-factor authentication is required")

// HolderTokenProof identifies a verified portal access token for a live holder check in tx.
type HolderTokenProof struct {
	UserID, ClientID, JTI string
}

// HolderStepUpWindow bounds how recent the holder's primary and second-factor login
// proofs must be for an active-org termination (5 minutes).
const HolderStepUpWindow = 5 * time.Minute

const holderTokenSQL = `
 AND o.kind='customer' AND o.account_holder_user_id=u.id
 AND EXISTS(SELECT 1 FROM issued_tokens t WHERE t.user_id=u.id AND t.client_id=? AND t.session_id=s.id AND t.jti=? AND t.revoked_at IS NULL AND t.expires_at>?)`

// CheckHolderToken admits a member write only with a live access token of the org's
// account holder issued to the portal's client, read in the write's own transaction: the
// token row, its session (unexpired, not export-only, not restricted), the holder (active,
// not pending or end-dated) and the org (an active customer org naming them as holder).
func (p *PlatformStore) CheckHolderToken(tx *sql.Tx, now time.Time, org, user, client, jti string) error {
	var ok bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1`+keyringPrincipalSQL+holderTokenSQL+`)`,
		org, user, now, client, jti, now).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHolderToken
	}
	return nil
}

// CheckHolderStepUp enforces CheckHolderToken plus fresh real-factor authentication
// evidence bound to the presented token: primary and factor proofs within
// HolderStepUpWindow, a real second factor (totp, push or webauthn — never password-only
// or a recovery code) that is still enrolled on the account, and no workstation session.
// Tokens minted before a session's in-place re-authentication are refused, and tokens
// belonging to a refresh family are evaluated against the family's immutable auth evidence.
func (p *PlatformStore) CheckHolderStepUp(tx *sql.Tx, now time.Time, org, user, client, jti string) error {
	var sessCreated, tokenCreated time.Time
	var sessPrimary, sessFactor, famPrimary, famFactor *time.Time
	var sessMethod, famMethod, workstation, familyJTI, familyRow string
	var enrolled bool
	err := tx.QueryRow(`SELECT sess.created_at,sess.primary_authenticated_at,sess.factor_authenticated_at,sess.factor_method,
 COALESCE(sess.workstation_client_id,''),t.created_at,COALESCE(t.family_jti,''),COALESCE(rf.jti,''),
 rf.primary_authenticated_at,rf.factor_authenticated_at,COALESCE(rf.factor_method,''),
 EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=t.user_id AND f.bit=CASE
  WHEN COALESCE(t.family_jti,'')<>'' THEN CASE rf.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END
  ELSE CASE sess.factor_method WHEN 'totp' THEN 1 WHEN 'push' THEN 2 WHEN 'webauthn' THEN 4 ELSE 0 END
 END)
 FROM issued_tokens t
 JOIN sessions sess ON sess.id=t.session_id AND sess.user_id=t.user_id
 LEFT JOIN refresh_families rf ON rf.jti=t.family_jti
 WHERE t.jti=? AND t.user_id=? AND t.client_id=? AND t.revoked_at IS NULL AND t.expires_at>?
 AND EXISTS(SELECT 1`+keyringPrincipalSQL+` AND s.id=t.session_id AND o.kind='customer' AND o.account_holder_user_id=u.id)`,
		jti, user, client, now, org, user, now).Scan(
		&sessCreated, &sessPrimary, &sessFactor, &sessMethod,
		&workstation, &tokenCreated, &familyJTI, &familyRow,
		&famPrimary, &famFactor, &famMethod, &enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHolderToken
	}
	if err != nil {
		return err
	}
	primary, factor, method := sessPrimary, sessFactor, sessMethod
	if familyJTI != "" {
		if familyRow == "" {
			return ErrStepUpRequired
		}
		primary, factor, method = famPrimary, famFactor, famMethod
	}
	cutoff := now.Add(-HolderStepUpWindow)
	if workstation != "" || !enrolled || factorBit(method) == 0 ||
		primary == nil || factor == nil ||
		primary.After(now) || factor.After(now) || factor.Before(*primary) ||
		!primary.After(cutoff) || !factor.After(cutoff) ||
		tokenCreated.Before(*primary) || tokenCreated.Before(*factor) ||
		(familyJTI == "" && tokenCreated.Before(sessCreated)) {
		return ErrStepUpRequired
	}
	return nil
}

// EmailAvailable reports whether CreateOrg could take email as holder_email: no account's
// sign-in email, username or mailbox address is it, in any org (D5), its mail would reach
// nobody's mailbox, and no account left it behind. A pending account holds its address. Not an address is an InputError.
func (p *PlatformStore) EmailAvailable(email string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !validMemberEmail(email) {
		return false, InputError("not an address")
	}
	tx, err := p.s.nameReadTx(context.Background())
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	policy, err := loadNamePolicy(tx, "")
	if err != nil {
		return false, err
	}
	matches, _, err := policy.matches(NameClaim{Field: nameLogin, Value: email})
	if err != nil {
		return false, err
	}
	hosted, err := customHostedTx(tx, email)
	if err != nil {
		return false, err
	}
	retired, err := p.s.addressRetiredTx(tx, email, "", false)
	if err != nil {
		return false, err
	}
	inUse, err := mailboxInUseTx(tx, email, "")
	if err != nil {
		return false, err
	}
	var taken bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE email=? OR username=? OR mailbox_address=?)`, email, email, email).Scan(&taken)
	return !taken && !inUse && !retired && !hosted && len(matches) == 0, err
}

// AddMember creates a pending member with its activation link. An existing member of this
// org with that email is the same answer (200), its mailbox address set if it has none and
// its app grants untouched. A new member is granted the org's enabled apps, never portal
// (the billing portal's client).
func (p *PlatformStore) AddMember(tx *sql.Tx, now time.Time, c PlatformCaller, org, email, name, mailbox, portal string) (int, *MemberResult, *Invite, *HolderNotice, error) {
	status, holder, err := customerOrgTx(tx, org)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	if status != "active" {
		return 0, nil, nil, nil, ErrOrgNotActive
	}
	email = strings.ToLower(strings.TrimSpace(email))
	name = strings.TrimSpace(name)
	if !validMemberEmail(email) || !validOrgText(name, "") {
		return 0, nil, nil, nil, InputError("email must be an address and name 1-200 characters")
	}
	existing, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE email=? OR username=?`, email, email))
	if err != nil {
		return 0, nil, nil, nil, err
	}
	if existing != nil {
		if existing.Org().id == org && existing.EraseAfter != nil {
			return 0, nil, nil, nil, ErrUserDeleted // RestoreMember or EraseMember first
		}
		// The same member only by sign-in email: a username left at an old address is not.
		if existing.Org().id != org || existing.Role != "user" || existing.Email != email {
			return 0, nil, nil, nil, ErrEmailInUse
		}
		if mailbox != "" {
			addr, err := NormalizeMailboxAddress(mailbox)
			if err != nil {
				return 0, nil, nil, nil, ErrMailboxDomain
			}
			claim := nameAdmission{existing.ID, c.audit("", existing.ID, "user", now)}
			if _, _, err := p.s.setMailboxAddressTx(tx, org, existing.ID, addr, false, nil, claim); err != nil {
				if errors.Is(err, ErrMailboxAddressTaken) || errors.Is(err, ErrReservedName) {
					return 0, nil, nil, nil, ErrEmailInUse
				}
				return 0, nil, nil, nil, err
			}
		}
		return 200, &MemberResult{existing.ID, memberStatus(existing)}, nil, nil, nil
	}
	claim := nameAdmission{provisionalName("member-create", email), c.audit("", org, "org", now)}
	inv, err := p.s.addPendingMember(tx, org, email, name, mailbox, "", false, now, claim)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	if err := grantMemberAppsTx(tx, org, inv.UserID, MemberApps{Portal: portal}, c.audit("platform.member_apps_assigned", inv.UserID, "user", now), now); err != nil {
		return 0, nil, nil, nil, err
	}
	inv.Member = true
	u := &User{ID: inv.UserID, Email: email}
	notice, err := memberWriteTx(tx, now, c, org, holder, u, "added")
	if err != nil {
		return 0, nil, nil, nil, err
	}
	return 201, &MemberResult{inv.UserID, "pending"}, inv, notice, nil
}

// memberTx reads one of the org's everyday accounts for a member write.
func memberTx(tx *sql.Tx, org, userID string) (*User, string, string, error) {
	status, holder, err := customerOrgTx(tx, org)
	if err != nil {
		return nil, "", "", err
	}
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=? AND role='user'`, org, userID))
	if err == nil && u == nil {
		err = ErrNotFound
	}
	return u, status, holder, err
}

// ResendInvite issues a pending member a new activation link, which ends the old one.
func (p *PlatformStore) ResendInvite(tx *sql.Tx, now time.Time, c PlatformCaller, org, userID string) (*MemberResult, *Invite, *HolderNotice, error) {
	u, status, holder, err := memberTx(tx, org, userID)
	if err != nil {
		return nil, nil, nil, err
	}
	if status != "active" {
		return nil, nil, nil, ErrOrgNotActive
	}
	if !u.Pending {
		return nil, nil, nil, ErrNotPending
	}
	raw, recipient, err := issueActivationTx(tx, u.ID, now)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := orgAuditTx(tx, org, c.audit("platform.member_invite_resent", u.ID, "user", now), map[string]any{"user_id": u.ID}, now); err != nil {
		return nil, nil, nil, err
	}
	return &MemberResult{u.ID, "pending"}, &Invite{UserID: u.ID, Email: recipient, Name: u.DisplayName, Raw: raw, Member: u.ID != holder}, nil, nil
}

// ResendHolderActivation is the self-service resend (tenancy design, "Self-service
// activation resend"): a new activation link, which ends the old one, for the pending
// account holder of an active customer org whose sign-in email is email, if allow admits
// them. Nil, nil for anyone else, so the caller answers alike.
func (p *PlatformStore) ResendHolderActivation(email, ip, ua string, now time.Time, allow func(userID string) bool) (*Invite, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	q := `SELECT ` + userColumns + ` FROM users WHERE email=? AND role='user' AND pending AND NOT email_unsettled AND NOT hosted_passkey AND NOT hosted_guided AND ends_at IS NULL
 AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=users.org_id AND o.account_holder_user_id=users.id AND o.status='active' AND o.kind='` + customerKind + `')`
	if u, err := scanUser(p.s.db.QueryRow(q, email)); err != nil || u == nil || !allow(u.ID) {
		return nil, err
	}
	var inv *Invite
	err := p.s.auditedTx(nil, func(tx *sql.Tx) error {
		u, err := scanUser(tx.QueryRow(q, email)) // again: they may have activated since
		if err != nil || u == nil {
			return err
		}
		raw, recipient, err := issueActivationTx(tx, u.ID, now)
		if err != nil {
			return err
		}
		e := &AuditEvent{ActorID: u.ID, Action: "account.activation_resent", TargetID: u.ID, TargetType: "user", IPAddress: ip, UserAgent: ua}
		if err := orgAuditTx(tx, u.Org().id, e, map[string]any{"delivery": "email"}, now); err != nil {
			return err
		}
		inv = &Invite{UserID: u.ID, Email: recipient, Name: u.DisplayName, Raw: raw}
		return nil
	})
	if err != nil {
		return nil, err // never a link that did not commit
	}
	return inv, nil
}

// SetMemberEnabled disables an activated member, ending every grant, or enables a
// disabled one, which takes a seat. The account holder cannot be disabled (ErrAccountHolder).
func (p *PlatformStore) SetMemberEnabled(tx *sql.Tx, now time.Time, c PlatformCaller, org, userID string, enable bool) (*MemberResult, *HolderNotice, error) {
	u, status, holder, err := memberTx(tx, org, userID)
	if err != nil {
		return nil, nil, err
	}
	if enable && status != "active" {
		return nil, nil, ErrOrgNotActive
	}
	if u.EraseAfter != nil {
		return nil, nil, ErrUserDeleted
	}
	if u.Pending || u.SourceConnectorID != "" {
		return nil, nil, ErrMemberState
	}
	want, change := "disabled", "disabled"
	if enable {
		want, change = "active", "enabled"
	}
	if u.Status == want {
		return &MemberResult{u.ID, want}, nil, nil
	}
	stored, err := p.s.updateUserTx(tx, org, u.ID, nil, func(_ *sql.Tx, row *User) (bool, error) { row.Status = want; return !enable, nil })
	if err != nil {
		return nil, nil, erasureError(err)
	}
	notice, err := memberWriteTx(tx, now, c, org, holder, stored, change)
	if err != nil {
		return nil, nil, err
	}
	return &MemberResult{u.ID, memberStatus(stored)}, notice, nil
}

// DeletedMember is one row of GET /orgs/{id}/deleted-members.
type DeletedMember struct {
	UserID     string    `json:"user_id"`
	Email      string    `json:"email"`
	DeletedAt  time.Time `json:"deleted_at"`
	EraseAfter time.Time `json:"erase_after"`
}

// DeletedMembers lists a customer org's removed members who wait for their erasure.
func (p *PlatformStore) DeletedMembers(org string) ([]DeletedMember, error) {
	if _, _, err := customerOrgTx(p.s.db, org); err != nil {
		return nil, err
	}
	users, err := p.s.Org(OrgID{org}).DeletedUsers()
	out := []DeletedMember{}
	for _, u := range users {
		if u.Role == "user" {
			out = append(out, DeletedMember{u.ID, u.Email, u.DeletedAt, u.EraseAfter})
		}
	}
	return out, err
}

// RemovedMember is the answer of RemoveMember: EraseAfter is when the account is erased,
// absent for one that was never activated and is erased already.
type RemovedMember struct {
	MemberResult
	EraseAfter *time.Time `json:"erase_after,omitempty"`
}

// RemoveMember deletes a member through the usual deletion: their access ends in every app,
// and RestoreMember can give the account back until it is erased.
// The account holder cannot be removed (ErrAccountHolder).
func (p *PlatformStore) RemoveMember(tx *sql.Tx, now time.Time, c PlatformCaller, org, userID string) (*RemovedMember, *HolderNotice, error) {
	u, _, holder, err := memberTx(tx, org, userID)
	if err != nil {
		return nil, nil, err
	}
	if u.ID == holder {
		return nil, nil, ErrAccountHolder
	}
	at, err := p.s.deleteUserTx(tx, org, u, c.TokenID, now)
	if err != nil {
		return nil, nil, erasureError(err)
	}
	notice, err := memberWriteTx(tx, now, c, org, holder, u, "removed")
	if err != nil {
		return nil, nil, err
	}
	return &RemovedMember{MemberResult{u.ID, "removed"}, at}, notice, nil
}

// RestoreMember gives a removed member's account back; it needs a free seat.
func (p *PlatformStore) RestoreMember(tx *sql.Tx, now time.Time, c PlatformCaller, org, userID string) (*MemberResult, *HolderNotice, error) {
	_, _, holder, err := memberTx(tx, org, userID)
	if err != nil {
		return nil, nil, err
	}
	u, err := p.s.restoreUserTx(tx, org, userID, nil)
	if err != nil {
		return nil, nil, err
	}
	notice, err := memberWriteTx(tx, now, c, org, holder, u, "restored")
	if err != nil {
		return nil, nil, err
	}
	return &MemberResult{u.ID, memberStatus(u)}, notice, nil
}

// EraseMember erases a removed member now. The holder proved a second factor just now
// (CheckHolderStepUp) and typed the member's address.
func (p *PlatformStore) EraseMember(tx *sql.Tx, now time.Time, c PlatformCaller, org, userID, confirm string, proof HolderTokenProof) (*MemberResult, error) {
	if err := p.CheckHolderStepUp(tx, now, org, proof.UserID, proof.ClientID, proof.JTI); err != nil {
		return nil, err
	}
	if _, _, _, err := memberTx(tx, org, userID); err != nil {
		return nil, err
	}
	audit := c.audit("account.erased", userID, "user", now)
	setAuditDetails(audit, map[string]any{"by": proof.UserID})
	if err := p.s.eraseDeletedUserTx(tx, org, userID, confirm, audit, now); err != nil {
		return nil, err
	}
	return &MemberResult{userID, "erased"}, nil
}

// queueCustomerMemberEventTx queues org.member_changed for a customer org's member; other
// orgs have no billing.
func queueCustomerMemberEventTx(tx *sql.Tx, u *User, change string, now time.Time) error {
	var customer bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='`+customerKind+`')`, u.orgID).Scan(&customer); err != nil || !customer {
		return err
	}
	return queuePlatformEventTx(tx, u.orgID, "org.member_changed", u.ID, change, now)
}
