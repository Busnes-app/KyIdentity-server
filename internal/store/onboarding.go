package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

// Account links (activation and password reset) are single-use, expiring, and stored
// only as hashes: the raw token exists in the link handed or mailed to the owner and
// nowhere else. A new link of the same kind retires the previous one.
func (s *Store) migrateOnboarding() error {
	for _, c := range []struct{ probe, ddl string }{
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='pending'`, `ALTER TABLE users ADD COLUMN pending BOOLEAN NOT NULL DEFAULT 0`},
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='email_verified_at'`, `ALTER TABLE users ADD COLUMN email_verified_at DATETIME`},
	} {
		var n int
		if err := s.db.QueryRow(c.probe).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := s.db.Exec(c.ddl); err != nil {
				return err
			}
		}
	}
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS account_tokens (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK (kind IN ('activation','reset')), token_hash TEXT NOT NULL UNIQUE,
 delivery TEXT NOT NULL CHECK (delivery IN ('manual','email')),
 expires_at DATETIME NOT NULL, used_at DATETIME, created_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_account_tokens_user ON account_tokens(user_id, kind)`)
	return err
}

// IssueAccountToken mints a link token for userID and retires any earlier link of the
// same kind. Activation needs a pending account; reset needs an active one. The raw
// token is returned once and never stored. Mail senders must use the recipient
// returned by IssueAccountTokenToEmail (or the verified self-service variant).
// Another org's user is ErrNotFound, as an ineligible one is.
func (o *OrgStore) IssueAccountToken(userID, kind, delivery string, ttl time.Duration, audit *AuditEvent) (string, error) {
	raw, _, err := o.issueAccountToken(userID, kind, delivery, ttl, audit, nil, false, false)
	return raw, err
}

// ErrAddressChanged means the recorded address no longer satisfies the caller's check.
var ErrAddressChanged = errors.New("store: recorded address changed")

// ErrAdminAccount means the account has administrator rights, so only an administrator may
// have a link for it.
var ErrAdminAccount = errors.New("store: the account has administrator rights")

// IssueManualTokenIf issues a hand-over token only if accept (nil: any) approves the address
// read in the issuing transaction, else it is ErrAddressChanged. For somebody who is no
// administrator (ordinaryOnly) it is ErrAdminAccount if the account has administrator rights
// by then, also in an app. Refused, nothing is written.
func (o *OrgStore) IssueManualTokenIf(userID, kind string, ttl time.Duration, audit *AuditEvent, ordinaryOnly bool, accept func(email string) bool) (string, error) {
	raw, _, err := o.issueAccountToken(userID, kind, "manual", ttl, audit, accept, false, ordinaryOnly)
	return raw, err
}

// IssueAccountTokenToEmail returns an email-delivered token and its canonical recipient
// read in the issuing transaction. Callers do not choose the recipient.
func (o *OrgStore) IssueAccountTokenToEmail(userID, kind string, ttl time.Duration, audit *AuditEvent) (string, string, error) {
	return o.issueAccountToken(userID, kind, "email", ttl, audit, nil, false, false)
}

// IssueVerifiedResetTokenToEmail rechecks self-service admission and the address
// from the initial lookup under the issuing lock. Only its returned recipient may
// be mailed; a concurrent profile edit requires a new reset request.
func (o *OrgStore) IssueVerifiedResetTokenToEmail(userID, expectedEmail string, ttl time.Duration, audit *AuditEvent) (string, string, error) {
	expected, err := canonicalAccountRecipient(expectedEmail)
	if err != nil {
		return "", "", ErrAddressChanged
	}
	return o.issueAccountToken(userID, "reset", "email", ttl, audit, func(email string) bool { return email == expected }, true, false)
}

// canonicalAccountRecipient preserves every local-part byte and canonicalizes
// only the domain. Unlike suite mailbox admission, external
// recipients may contain plus addressing and other ordinary mail local characters.
func canonicalAccountRecipient(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if !validMemberEmail(addr) {
		return "", ErrAddressChanged
	}
	at := strings.LastIndexByte(addr, '@')
	domain, err := NormalizeEmailDomain(addr[at+1:])
	if err != nil {
		return "", ErrAddressChanged
	}
	return addr[:at] + "@" + domain, nil
}

func sameAccountRecipient(first, second string) bool {
	canonical, err := canonicalAccountRecipient(first)
	return err == nil && accountTokenRecipientMatches(canonical, second)
}

func accountTokenRecipientMatches(recipient, primary string) bool {
	canonical, err := canonicalAccountRecipient(primary)
	return err == nil && recipient != "" && recipient == canonical
}

func (o *OrgStore) issueAccountToken(userID, kind, delivery string, ttl time.Duration, audit *AuditEvent, accept func(string) bool, verifiedReset, ordinaryOnly bool) (string, string, error) {
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", "", err
	}
	var email string
	err = o.auditedOrgWrite(audit, func(tx *sql.Tx) (err error) {
		if ordinaryOnly {
			if admin, err := hasAdminRights(tx, o.org, userID, true); err != nil {
				return err
			} else if admin {
				return ErrAdminAccount
			}
		}
		email, err = issueAccountTokenTx(tx, o.org, userID, kind, delivery, raw, ttl, accept, verifiedReset)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return raw, email, nil
}

// issueAccountTokenTx stores raw as userID's only link of kind and returns the address it is
// for. The caller holds the org's write lock.
func issueAccountTokenTx(tx *sql.Tx, org, userID, kind, delivery, raw string, ttl time.Duration, accept func(string) bool, verifiedReset bool) (string, error) {
	// An owned account the upstream marks inactive, or a local override holds down, gets
	// no activation link: redeeming it could only produce a disabled account.
	eligible := `SELECT email,email_unsettled FROM users WHERE org_id=? AND id=? AND pending AND NOT hosted_passkey AND NOT hosted_guided AND (source_connector_id IS NULL OR (source_active AND NOT locally_disabled)) AND ` + orgActiveSQL("users")
	if kind == "reset" {
		eligible = `SELECT email,email_unsettled FROM users WHERE org_id=? AND id=? AND status='active' AND NOT pending AND NOT hosted_passkey AND NOT hosted_guided AND ` + orgSignInSQL("users")
	}
	if verifiedReset {
		eligible += ` AND email_verified_at IS NOT NULL`
	}
	var email string
	var unsettled bool
	err := tx.QueryRow(eligible, org, userID).Scan(&email, &unsettled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if delivery == "email" {
		if unsettled {
			return "", ErrEmailUnsettled
		}
		email, err = canonicalAccountRecipient(email)
		if err != nil {
			return "", ErrAddressChanged
		}
	}
	if verifiedReset {
		hosted, err := customHostedTx(tx, email)
		if err != nil {
			return "", err
		}
		if hosted {
			return "", ErrAddressChanged
		}
	}
	if accept != nil && !accept(email) {
		return "", ErrAddressChanged
	}
	now := time.Now().UTC()
	if err := expireAccountTokensTx(tx, now, `user_id=? AND kind=?`, userID, kind); err != nil {
		return "", err
	}
	_, err = tx.Exec(`INSERT INTO account_tokens (id, user_id, kind, token_hash, delivery, recipient, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		uuid.NewString(), userID, kind, crypto.HashSHA256(raw), delivery, recipientForDelivery(delivery, email), now.Add(ttl), now)
	return email, err
}

func recipientForDelivery(delivery, email string) string {
	if delivery == "email" {
		return email
	}
	return ""
}

func expireAccountTokensTx(tx *sql.Tx, now time.Time, where string, args ...any) error {
	_, err := tx.Exec(`UPDATE account_tokens SET expires_at=? WHERE used_at IS NULL AND expires_at>? AND `+where, append([]any{now, now}, args...)...)
	return err
}

// AccountTokenLive reports whether raw is an unspent, unexpired link of kind, without
// spending it: redemption checks it before paying for a password hash.
func (s *Store) AccountTokenLive(raw, kind string) (bool, error) {
	user, err := s.AccountTokenUser(raw, kind)
	return user != "", err
}

// AccountTokenUser names the account a live link of kind is for, or "". It is the OPAQUE
// credential identifier register/start answers for.
func (s *Store) AccountTokenUser(raw, kind string) (string, error) {
	var user, delivery, recipient, primary string
	err := s.rdb.QueryRow(`SELECT t.user_id,t.delivery,t.recipient,u.email FROM account_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind=? AND t.used_at IS NULL AND t.expires_at>? AND NOT (t.delivery='email' AND u.email_unsettled)`, crypto.HashSHA256(raw), kind, time.Now().UTC()).Scan(&user, &delivery, &recipient, &primary)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err == nil && delivery == "email" && !accountTokenRecipientMatches(recipient, primary) {
		return "", nil
	}
	return user, err
}

// RedeemAccountToken spends a live link of the given kind and sets the password in the
// same transaction (an OPAQUE record; the server never sees the password). The account must still be in the state the link was issued for
// (pending for activation, active for reset): a link outlives neither a cancelled
// invitation nor a password an administrator set meanwhile. Activation makes the
// account active; a link that was mailed proves the address. Every session, grant and
// remaining link ends, so a reset also evicts whoever held the old password. Anything
// but a live link for an eligible account is ErrNotFound.
func (s *Store) RedeemAccountToken(raw, kind string, version int, next int64, record []byte, audit *AuditEvent) (*User, error) {
	return s.RedeemAccountTokenAgreed(raw, kind, version, next, record, nil, audit)
}

// RedeemAccountTokenAgreed is RedeemAccountToken with what the person agreed to. An activation
// that needs an agreement and lacks it is ErrAgreementRequired, and the link stays good.
func (s *Store) RedeemAccountTokenAgreed(raw, kind string, version int, next int64, record []byte, agreed *Agreement, audit *AuditEvent) (*User, error) {
	if len(record) == 0 {
		return nil, ErrNotFound
	}
	hash := crypto.HashSHA256(raw)
	tx, err := s.beginPrincipalWrite(`SELECT u.org_id FROM account_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=?`, hash)
	if err != nil {
		return nil, err
	}
	var user *User
	err = commitAuditedWrite(tx, "", audit, func(tx *sql.Tx) error {
		// Read the clock under the write lock: a time taken while waiting behind a
		// revocation would pass the expiry that revocation just set.
		now := time.Now().UTC()
		var id, userID, delivery, recipient, primary string
		err := tx.QueryRow(`SELECT t.id,t.user_id,t.delivery,t.recipient,u.email FROM account_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind=? AND t.used_at IS NULL AND t.expires_at>? AND NOT (t.delivery='email' AND u.email_unsettled)`, hash, kind, now).Scan(&id, &userID, &delivery, &recipient, &primary)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if delivery == "email" && !accountTokenRecipientMatches(recipient, primary) {
			return ErrNotFound
		}
		res, err := tx.Exec(`UPDATE account_tokens SET used_at=? WHERE id=? AND used_at IS NULL`, now, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		// Activation derives status from the source state, never a bare 'active': an owned
		// account stays disabled while the upstream says inactive or a local override holds.
		res, err = tx.Exec(`UPDATE users SET pending=FALSE, password_change_required=FALSE,
 status=CASE WHEN ?='activation' THEN CASE WHEN source_connector_id IS NULL OR (source_active AND NOT locally_disabled) THEN 'active' ELSE 'disabled' END ELSE status END,
 email_verified_at=CASE WHEN email_verified_at IS NOT NULL THEN email_verified_at WHEN ?='email' THEN ? END,
 email_verified_source=CASE WHEN ?='email' THEN 'email' ELSE email_verified_source END, updated_at=?
 WHERE id=? AND NOT hosted_passkey AND NOT hosted_guided AND ((?='activation' AND pending AND `+orgActiveSQL("users")+`) OR (?='reset' AND status='active' AND NOT pending AND `+orgSignInSQL("users")+`))`, kind, delivery, now, delivery, now, userID, kind, kind)
		if errors.Is(staffOrgError(err), ErrSeatLimit) {
			return ErrNotFound // the seat-cap backstop at activation reads as an expired link
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		var org string
		if err := tx.QueryRow(`SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
			return err
		}
		if kind == "activation" {
			if err := s.agreeTx(tx, userID, agreed, now); err != nil {
				return err
			}
		}
		if err := putOpaqueRecordTx(tx, org, userID, version, next, record, now); err != nil {
			return err
		}
		event := logoutActivation
		if kind == "reset" {
			event = logoutPasswordReset
			if err := recordPasswordResetTx(tx, userID, now); err != nil {
				return err
			}
		}
		if err := revokeUserAccessTx(tx, userID, event, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM login_failures WHERE user_id=?`, userID); err != nil {
			return err
		}
		if user, err = scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=?`, userID)); err != nil {
			return err
		}
		if err := reconcileOrgProvisioningTx(tx, now, user.orgID); err != nil {
			return err
		}
		// Billing hears of a customer member's activation (Events back to billing).
		if kind == "activation" {
			if err := queueCustomerMemberEventTx(tx, user, "activated", now); err != nil {
				return err
			}
		}
		// The row commits in this transaction, so it must name the account before it does.
		if audit != nil {
			audit.ActorID, audit.ActorUsername, audit.TargetID = user.ID, user.Username, user.ID
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user, nil
}

// ChangePassword stores a new OPAQUE record for a signed-in owner: the session that proved
// itself stays, every other session, token, code and outstanding link ends. It touches
// only userID's rows, so it takes the user-scoped narrow write lock rather than serializing
// every sign-in in the organisation.
func (o *OrgStore) ChangePassword(userID, keepSessionID string, version int, next int64, record []byte, audit *AuditEvent) error {
	if len(record) == 0 {
		return ErrNotFound
	}
	now := time.Now().UTC()
	o.s.prepareAuditForWrite(audit)
	tx, err := o.s.beginNarrowWrite(o.org, "user:"+userID)
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, "", audit, func(tx *sql.Tx) error {
		// The session that proved itself must still be live under the write lock: a request
		// held open past a reset or revocation must not overwrite the recovered password.
		// A change replaces a password the account holds; it never adds a first one.
		res, err := tx.Exec(`UPDATE users SET password_change_required=FALSE, updated_at=? WHERE org_id=? AND id=? AND status='active' AND NOT pending
 AND (password_hash<>'' OR EXISTS(SELECT 1 FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id))
 AND EXISTS(SELECT 1 FROM sessions WHERE id=? AND user_id=? AND expires_at>? AND `+sessionAuthoritySQL("sessions")+`)`, now, o.org, userID, keepSessionID, userID, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		if err := putOpaqueRecordTx(tx, o.org, userID, version, next, record, now); err != nil {
			return err
		}
		if _, err := revokeSessionsPipelineTx(tx, o.s.postgres, now, logoutPasswordChange, keptLinksOf(userID), `user_id=? AND id<>?`, userID, keepSessionID); err != nil {
			return err
		}
		if err := settleLogoutReasonTx(tx, now, logoutPasswordChange, `user_id=? AND session_id<>?`, userID, keepSessionID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE device_pairing_tokens SET expires_at=? WHERE user_id=? AND used_at IS NULL`, now, userID); err != nil {
			return err
		}
		if err := revokeSessionGrantsPipelineTx(tx, o.s.postgres, `user_id=?`, now, userID); err != nil {
			return err
		}
		if err := spendMFATokensTx(tx, now, []string{userID}); err != nil {
			return err
		}
		if err := denyApprovedDeviceCodesTx(tx, []string{userID}, ""); err != nil {
			return err
		}
		return expireAccountTokensTx(tx, now, `user_id=?`, userID)
	})
}

// An expired, unused activation link of a pending account holder of an active customer
// org with no other live link queues org.holder_invite_expired as it goes, once: the row
// goes in the same transaction. The holder stays; billing re-invites or names another.
func (s *Store) DeleteExpiredAccountTokens() error {
	now := time.Now().UTC()
	// Sweep spent tokens and expired non-activation (reset) tokens on s.atomicDB() without
	// taking the global writer lock.
	if err := s.deleteExpiredBatched(
		`DELETE FROM account_tokens WHERE used_at IS NOT NULL OR (kind<>'activation' AND expires_at<?)`,
		`DELETE FROM account_tokens WHERE ctid IN (SELECT ctid FROM account_tokens WHERE used_at IS NOT NULL OR (kind<>'activation' AND expires_at<?) LIMIT 1000)`,
		now); err != nil {
		return err
	}
	// Only take the writer transaction when expired unused activation tokens actually exist.
	ready, err := s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM account_tokens WHERE kind='activation' AND used_at IS NULL AND expires_at<?)`, now)
	if err != nil || !ready {
		return err
	}
	return s.auditedTx(nil, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		orgs, err := scanStrings(tx.Query(`SELECT DISTINCT o.id FROM account_tokens t JOIN users u ON u.id=t.user_id JOIN orgs o ON o.account_holder_user_id=u.id
 WHERE t.kind='activation' AND t.used_at IS NULL AND t.expires_at<? AND u.pending AND o.status='active' AND o.kind='`+customerKind+`'
 AND NOT EXISTS(SELECT 1 FROM account_tokens l WHERE l.user_id=u.id AND l.kind='activation' AND l.used_at IS NULL AND l.expires_at>=?) ORDER BY o.id`, now, now))
		if err != nil {
			return err
		}
		for _, org := range orgs {
			if err := queuePlatformEventTx(tx, org, "org.holder_invite_expired", "", "", now); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`DELETE FROM account_tokens WHERE expires_at<? OR used_at IS NOT NULL`, now)
		return err
	})
}
