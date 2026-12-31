package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// Verified recovery contacts, recovery proofs, send budgets and the delivery queue for the
// guided hosted lane (#347). The store never sees a contact, code or link in the clear:
// callers pass sealed values, keyed digests and proof digests.

const recoverySchema = `
CREATE TABLE IF NOT EXISTS recovery_contacts (
 org_id TEXT NOT NULL, user_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK (kind IN ('email','sms')),
 id TEXT NOT NULL UNIQUE, sealed TEXT NOT NULL, digest TEXT NOT NULL, verified_at BIGINT NOT NULL,
 PRIMARY KEY (org_id, user_id, kind),
 FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS recovery_proofs (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL, user_id TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset','ticket')),
 kind TEXT NOT NULL CHECK (kind IN ('email','sms','passkey')),
 contact_id TEXT NOT NULL DEFAULT '', sealed TEXT NOT NULL DEFAULT '', digest TEXT NOT NULL DEFAULT '',
 proof TEXT NOT NULL UNIQUE, attempts BIGINT NOT NULL DEFAULT 0,
 expires_at BIGINT NOT NULL, created_at BIGINT NOT NULL,
 FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS recovery_proofs_user ON recovery_proofs(user_id, purpose);
CREATE TABLE IF NOT EXISTS recovery_sends (
 id TEXT PRIMARY KEY, channel TEXT NOT NULL, user_id TEXT NOT NULL, dest TEXT NOT NULL,
 source TEXT NOT NULL, prefix TEXT NOT NULL, notice BOOLEAN NOT NULL, at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_sends_at ON recovery_sends(channel, at);
CREATE TABLE IF NOT EXISTS recovery_outbox (
 id TEXT PRIMARY KEY, channel TEXT NOT NULL CHECK (channel IN ('email','sms')),
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, dest TEXT NOT NULL, notice BOOLEAN NOT NULL, sealed TEXT NOT NULL,
 expires_at BIGINT NOT NULL, next_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_outbox_due ON recovery_outbox(next_at);
`

func migrateRecovery(tx *sql.Tx) error {
	_, err := tx.Exec(recoverySchema)
	return err
}

var (
	// ErrRecoveryBudget is a spent send budget (#347 owner decision 4).
	ErrRecoveryBudget = errors.New("recovery send budget spent")
	// ErrProofRejected is a wrong code: the attempt is recorded and committed.
	ErrProofRejected = errors.New("recovery proof rejected")
)

const (
	RecoveryMaxAttempts = 5
	recoveryDay         = 24 * time.Hour
)

// Send caps per rolling day (owner decision 4, 30 Nov 2026). Texts and calls of everyone
// together stop at Store.recoveryTexts a UTC day.
const (
	sendsPerDest    = 3
	sendsPerSource  = 10
	sendsPerAccount = 3
	// ponytail: email shares the destination, account and source caps; its global bound is
	// a fixed daily count. Make it configurable when hosted mail volume needs it.
	emailDailyCap = 2000
)

// RecoverySend is one outbound message counted against the send budgets. Dest is the
// destination's keyed digest; Source the trusted client IP and Prefix its IPv6 /64.
type RecoverySend struct {
	// ID is the ledger row; empty mints one. A notice uses its message ID.
	ID, Channel, User, Dest, Source, Prefix string
	Notice                                  bool
	Voice                                   bool
	ProofID                                 string
	// Country is a text's or call's destination country, empty for email.
	Country string
}

// RecoveryProof is a pending verification, a reset proof or a reset ticket. Proof is the
// digest of a high-entropy token, or a keyed MAC over the proof ID and a short code.
type RecoveryProof struct {
	ID, Org, User, Purpose, Kind, ContactID, Sealed, Digest, Proof string
	Attempts                                                       int
	Expires                                                        time.Time
}

// RecoveryMessage is one queued delivery. Sealed holds the recipient and text.
type RecoveryMessage struct {
	ID, Channel, User, Dest, Sealed string
	Notice                          bool
	Voice                           bool
	ProofID                         string
	Expires                         time.Time
}

// RecoveryContact is a verified contact; ID changes whenever the contact does.
type RecoveryContact struct {
	ID, Kind, Sealed string
}

// SetRecoveryTextLimit sets how many recovery texts and calls the install sends a UTC day,
// all customers together. Call it before the store serves a request.
func (s *Store) SetRecoveryTextLimit(n int) { s.recoveryTexts = n }

// recoveryTextLimit is that limit, and the count at which operators are told: 90 % of it.
func (s *Store) recoveryTextLimit() (limit, alertAt int) {
	limit = s.recoveryTexts
	if limit == 0 {
		limit = config.DefaultRecoveryTextsPerDay
	}
	return limit, (limit*9 + 9) / 10
}

// SetRecoveryCountryLimit sets how many of those one country gets, so that one expensive
// country can't use up the day for all. The US has only the limit for everyone together.
func (s *Store) SetRecoveryCountryLimit(n int) { s.recoveryCountry = n }

// recoveryCountryLimit is that limit, and the count at which operators are told.
func (s *Store) recoveryCountryLimit() (limit, alertAt int) {
	limit = s.recoveryCountry
	if limit == 0 {
		limit = config.DefaultRecoveryCountryPerDay
	}
	return limit, (limit*9 + 9) / 10
}

// recoveryCountryFullTx reports whether a country has used up its texts and calls of the UTC
// day, not counting the reservation except. One without a country is an older server's, which
// doesn't say where it went: it counts for every country but the US.
func (s *Store) recoveryCountryFullTx(tx *sql.Tx, now time.Time, country, except string) (bool, error) {
	if country == "" || country == "US" {
		return false, nil
	}
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM recovery_sends WHERE channel='sms' AND at>=? AND country IN (?,'') AND id<>?`, now.Truncate(recoveryDay).Unix(), country, except).Scan(&n)
	limit, _ := s.recoveryCountryLimit()
	return n >= limit, err
}

func (s *Store) reserveRecoverySendTx(tx *sql.Tx, now time.Time, send RecoverySend) error {
	day := now.Add(-recoveryDay).Unix()
	utcDay := now.Truncate(recoveryDay).Unix()
	count := func(where string, args ...any) (int, error) {
		var n int
		err := tx.QueryRow(`SELECT COUNT(*) FROM recovery_sends WHERE channel=? AND `+where, append([]any{send.Channel}, args...)...).Scan(&n)
		return n, err
	}
	limit := emailDailyCap
	if send.Channel == "sms" {
		limit, _ = s.recoveryTextLimit()
	}
	n, err := count(`at>=?`, utcDay)
	if err != nil {
		return err
	}
	if n >= limit {
		return ErrRecoveryBudget
	}
	if full, err := s.recoveryCountryFullTx(tx, now, send.Country, ""); err != nil {
		return err
	} else if full {
		return ErrRecoveryBudget
	}
	if !send.Notice {
		for _, c := range []struct {
			where string
			arg   any
			since int64
			max   int
		}{
			{"dest=?", send.Dest, now.Add(-time.Minute).Unix(), 1},
			{"dest=?", send.Dest, day, sendsPerDest},
			{"user_id=?", send.User, day, sendsPerAccount},
			{"source=?", send.Source, day, sendsPerSource},
			{"prefix=? AND prefix<>''", send.Prefix, day, sendsPerSource},
		} {
			n, err := count(c.where+` AND NOT notice AND at>=?`, c.arg, c.since)
			if err != nil {
				return err
			}
			if n >= c.max {
				return ErrRecoveryBudget
			}
		}
	}
	if send.ID == "" {
		if send.ID, err = crypto.GenerateRandomHex(16); err != nil {
			return err
		}
	}
	if send.Voice {
		// A proof's own earlier reservation does not count: it is re-reserved only after an
		// explicit refusal (no call placed) or a UTC-day rollover, never after an uncertain send.
		for _, c := range []struct{ field, value string }{{"dest", send.Dest}, {"user_id", send.User}} {
			n, err := count(c.field+`=? AND voice AND at>=? AND (?='' OR proof_id<>?)`, c.value, day, send.ProofID, send.ProofID)
			if err != nil {
				return err
			}
			if n >= 1 {
				return ErrRecoveryBudget
			}
		}
	}
	_, err = tx.Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,voice,proof_id,country) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		send.ID, send.Channel, send.User, send.Dest, send.Source, send.Prefix, send.Notice, now.Unix(), send.Voice, send.ProofID, send.Country)
	return err
}

func queueRecoveryMessageTx(tx *sql.Tx, now time.Time, m RecoveryMessage) error {
	_, err := tx.Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,proof_id,voice,queued_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		m.ID, m.Channel, m.User, m.Dest, m.Notice, m.Sealed, m.Expires.Unix(), now.Unix(), m.ProofID, m.Voice, now.Unix())
	return err
}

// putRecoveryProofTx reserves the send, replaces the holder's earlier proofs of the same
// purpose and queues the message, in the caller's transaction. A resend is a new proof
// with its own expiry; it never extends an earlier one.
func (s *Store) putRecoveryProofTx(tx *sql.Tx, now time.Time, p RecoveryProof, send RecoverySend, m RecoveryMessage) error {
	send.User, m.User = p.User, p.User
	send.ID, send.ProofID, m.ProofID = m.ID, p.ID, p.ID
	send.Voice = m.Voice
	if err := s.reserveRecoverySendTx(tx, now, send); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM recovery_proofs WHERE user_id=? AND purpose=?`, p.User, p.Purpose); err != nil {
		return err
	}
	// The replaced code's message must not go out after this one.
	if _, err := tx.Exec(`DELETE FROM recovery_outbox WHERE user_id=? AND `+recoveryMessageSQL, p.User); err != nil {
		return err
	}
	if err := insertRecoveryProofTx(tx, now, p); err != nil {
		return err
	}
	return queueRecoveryMessageTx(tx, now, m)
}

// endRecoveryTx ends every reset link, code and ticket of users and drops their unsent
// messages. Notices stay queued.
func endRecoveryTx(tx *sql.Tx, users []string) error {
	theirs, ids := inListSQL(`user_id`, users)
	if _, err := tx.Exec(`DELETE FROM recovery_proofs WHERE `+theirs, ids); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM recovery_outbox WHERE `+theirs+` AND `+recoveryMessageSQL, ids)
	return err
}

func insertRecoveryProofTx(tx *sql.Tx, now time.Time, p RecoveryProof) error {
	_, err := tx.Exec(`INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,contact_id,sealed,digest,proof,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Org, p.User, p.Purpose, p.Kind, p.ContactID, p.Sealed, p.Digest, p.Proof, p.Expires.Unix(), now.Unix())
	return err
}

// StartGuidedRecoveryTx issues a verification code for a pending contact. It runs inside
// ApplyGuidedSetupStep, so the holder and setup credential are already checked.
func (s *Store) StartGuidedRecoveryTx(tx *sql.Tx, now time.Time, p RecoveryProof, send RecoverySend, m RecoveryMessage) error {
	if err := guidedOpenTx(tx, OrgID{id: p.Org}, p.User, "guided_recovery_verified_at"); err != nil {
		return err
	}
	p.Purpose = "verify"
	return s.putRecoveryProofTx(tx, now, p, send, m)
}

// liveProofTx is the holder's live proof of purpose that still has attempts left.
func liveProofTx(tx *sql.Tx, now time.Time, user, purpose string) (*RecoveryProof, error) {
	var p RecoveryProof
	var expires int64
	err := tx.QueryRow(`SELECT id,org_id,user_id,purpose,kind,contact_id,sealed,digest,proof,attempts,expires_at FROM recovery_proofs
 WHERE user_id=? AND purpose=? AND expires_at>? AND attempts<? ORDER BY created_at DESC, id LIMIT 1`, user, purpose, now.Unix(), RecoveryMaxAttempts).
		Scan(&p.ID, &p.Org, &p.User, &p.Purpose, &p.Kind, &p.ContactID, &p.Sealed, &p.Digest, &p.Proof, &p.Attempts, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	p.Expires = time.Unix(expires, 0).UTC()
	p.Purpose = purpose
	return &p, err
}

// checkProofTx spends one attempt on p: a wrong code is ErrProofRejected and the attempt
// commits; the right one deletes the proof.
func checkProofTx(tx *sql.Tx, p *RecoveryProof, check func(RecoveryProof) bool) error {
	if p == nil {
		return ErrProofRejected
	}
	res, err := tx.Exec(`UPDATE recovery_proofs SET attempts=attempts+1 WHERE id=? AND attempts<?`, p.ID, RecoveryMaxAttempts)
	if err := keyringAffected(res, err, ErrProofRejected); err != nil {
		return err
	}
	if !check(*p) {
		return ErrProofRejected
	}
	_, err = tx.Exec(`DELETE FROM recovery_proofs WHERE id=?`, p.ID)
	return err
}

// VerifyGuidedRecoveryTx checks the code for the holder's pending contact. On success the
// contact is verified (replacing one of its kind) and the step is recorded. A wrong code
// is ErrProofRejected; ApplyGuidedSetupStep commits the spent attempt.
// RecoveryOpener opens a sealed contact; the key stays in the API layer.
type RecoveryOpener func(id, sealed string) (string, error)

// ErrRecoveryContactRefused is an email contact whose domain the policy now refuses.
var ErrRecoveryContactRefused = errors.New("recovery contact refused")

func emailAllowedTx(tx *sql.Tx, open RecoveryOpener, id, sealed string) (bool, error) {
	address, err := open(id, sealed)
	if err != nil {
		return false, err
	}
	blocked, err := recoveryEmailBlocked(tx, address)
	return !blocked, err
}

func VerifyGuidedRecoveryTx(tx *sql.Tx, now time.Time, org OrgID, user string, check func(RecoveryProof) bool, open RecoveryOpener) error {
	if err := guidedOpenTx(tx, org, user, "guided_recovery_verified_at"); err != nil {
		return err
	}
	p, err := liveProofTx(tx, now, user, "verify")
	if err != nil {
		return err
	}
	if p != nil && p.Kind == "email" {
		if allowed, err := emailAllowedTx(tx, open, p.ID, p.Sealed); err != nil {
			return err
		} else if !allowed {
			return ErrRecoveryContactRefused
		}
	}
	if err := checkProofTx(tx, p, check); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM recovery_contacts WHERE org_id=? AND user_id=? AND kind=?`, org.id, user, p.Kind); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) VALUES(?,?,?,?,?,?,?)`,
		org.id, user, p.Kind, p.ID, p.Sealed, p.Digest, now.Unix()); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE users SET guided_recovery_verified_at=?,updated_at=? WHERE org_id=? AND id=?`, now.Unix(), now, org.id, user)
	if err := keyringAffected(res, err, ErrNotFound); err != nil {
		return err
	}
	return orgAuditTx(tx, org.id, &AuditEvent{ActorID: user, TargetID: user, TargetType: "user", Action: "onboarding.recovery_verified", Outcome: "success"},
		map[string]any{"kind": p.Kind}, now)
}

// recoveryHolder is a completed guided holder who can recover sign-in, if only to export.
var recoveryHolder = `hosted_guided AND NOT pending AND status='active' AND role='user' AND NOT locally_disabled AND (ends_at IS NULL OR ends_at>unixepoch())
 AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=users.org_id AND o.kind='customer' AND (o.status='active' AND o.status_reason='' OR ` + orgExportSQL("o") + `)
 AND o.account_holder_user_id=users.id AND o.onboarding_completed_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=o.id))`

// recoveryWrite is a write transaction under the global writer lock: the send budgets are
// shared by every org and replica.
func (s *Store) recoveryWrite(fn func(*sql.Tx, time.Time) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx, rowTime()); err != nil {
		return err
	}
	return tx.Commit()
}

// StartRecoveryReset issues a reset proof when address names an eligible holder with a
// verified contact of p.Kind whose digest is digest. Every other case, including a spent
// budget, returns nil with nothing issued: the caller answers the same either way.
func (s *Store) StartRecoveryReset(address, digest string, p RecoveryProof, send RecoverySend, m RecoveryMessage) (bool, error) {
	issued := false
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRow(`SELECT u.id,u.org_id,c.id,c.sealed FROM users u JOIN recovery_contacts c ON c.org_id=u.org_id AND c.user_id=u.id AND c.kind=? AND c.digest=?
 WHERE u.username=? AND `+recoveryHolderAs("u"), p.Kind, digest, address).Scan(&p.User, &p.Org, &p.ContactID, &p.Sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		p.Purpose, p.Digest = "reset", ""
		if err := s.putRecoveryProofTx(tx, now, p, send, m); err != nil {
			if errors.Is(err, ErrRecoveryBudget) {
				return nil
			}
			return err
		}
		issued = true
		return nil
	})
	return issued, err
}

// StartMemberReset queues the ordinary reset link for somebody without a recovery contact, an
// invited member: raw goes to userID's own verified address, which must still be email. The
// link, its send budgets (as for a recovery contact) and its message commit together; m
// builds the message for the address the link was issued for. ErrRecoveryBudget is a spent
// budget; ErrNotFound, ErrAddressChanged and ErrEmailUnsettled an account that gets no link.
func (s *Store) StartMemberReset(org OrgID, userID, email, raw string, ttl time.Duration, send RecoverySend, m func(recipient string) (RecoveryMessage, error), audit *AuditEvent) error {
	expected, err := canonicalAccountRecipient(email)
	if err != nil {
		return ErrAddressChanged
	}
	s.prepareAuditForWrite(audit)
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		recipient, err := issueAccountTokenTx(tx, org.id, userID, "reset", "email", raw, ttl, func(email string) bool { return email == expected }, true)
		if err != nil {
			return err
		}
		msg, err := m(recipient)
		if err != nil {
			return err
		}
		msg.User, send.User, send.ID = userID, userID, msg.ID
		if err := s.reserveRecoverySendTx(tx, now, send); err != nil {
			return err
		}
		// The replaced link's message must not go out after this one.
		if _, err := tx.Exec(`DELETE FROM recovery_outbox WHERE user_id=? AND `+recoveryMessageSQL, userID); err != nil {
			return err
		}
		if err := queueRecoveryMessageTx(tx, now, msg); err != nil {
			return err
		}
		return recordAuditInOrgTx(tx, org.id, audit)
	})
}

func recoveryHolderAs(alias string) string {
	return `EXISTS(SELECT 1 FROM users WHERE users.id=` + alias + `.id AND users.org_id=` + alias + `.org_id AND ` + recoveryHolder + `)`
}

// ticketTx spends nothing: it records a reset ticket for a holder who just proved a reset
// factor. The ticket is the only thing OPAQUE registration accepts for a reset.
func ticketTx(tx *sql.Tx, now time.Time, ticket RecoveryProof) error {
	ticket.Purpose = "ticket"
	if _, err := tx.Exec(`DELETE FROM recovery_proofs WHERE user_id=? AND purpose='ticket'`, ticket.User); err != nil {
		return err
	}
	return insertRecoveryProofTx(tx, now, ticket)
}

// RedeemRecoveryLink spends an emailed reset link (by its digest) for a ticket.
func (s *Store) RedeemRecoveryLink(linkDigest string, open RecoveryOpener, ticket RecoveryProof) (bool, error) {
	ok := false
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var p RecoveryProof
		var sealed string
		err := tx.QueryRow(`SELECT p.id,p.org_id,p.user_id,p.contact_id,c.sealed FROM recovery_proofs p JOIN users u ON u.id=p.user_id
 JOIN recovery_contacts c ON c.id=p.contact_id AND c.user_id=p.user_id
 WHERE p.proof=? AND p.purpose='reset' AND p.kind='email' AND p.expires_at>? AND `+recoveryHolderAs("u"), linkDigest, now.Unix()).
			Scan(&p.ID, &p.Org, &p.User, &p.ContactID, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM recovery_proofs WHERE id=?`, p.ID); err != nil {
			return err
		}
		// The domain may have become hosted since the contact was verified: the link is spent.
		if allowed, err := emailAllowedTx(tx, open, p.ContactID, sealed); err != nil || !allowed {
			return err
		}
		ticket.Org, ticket.User, ticket.Kind, ticket.ContactID = p.Org, p.User, "email", p.ContactID
		ok = true
		return ticketTx(tx, now, ticket)
	})
	return ok, err
}

// RedeemRecoveryCode checks an SMS reset code for address's holder and issues a ticket.
// A wrong code spends one of the proof's attempts; every failure reads the same.
func (s *Store) RedeemRecoveryCode(address string, check func(RecoveryProof) bool, ticket RecoveryProof) (bool, error) {
	ok := false
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var user string
		err := tx.QueryRow(`SELECT u.id FROM users u WHERE u.username=? AND `+recoveryHolderAs("u"), address).Scan(&user)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		p, err := liveProofTx(tx, now, user, "reset")
		if err != nil || p == nil || p.Kind != "sms" {
			return err
		}
		var current bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM recovery_contacts WHERE id=? AND user_id=?)`, p.ContactID, user).Scan(&current); err != nil || !current {
			return err
		}
		if err := checkProofTx(tx, p, check); errors.Is(err, ErrProofRejected) {
			return nil
		} else if err != nil {
			return err
		}
		ticket.Org, ticket.User, ticket.Kind, ticket.ContactID = p.Org, user, "sms", p.ContactID
		ok = true
		return ticketTx(tx, now, ticket)
	})
	if err == nil && !ok {
		return false, nil
	}
	return ok, err
}

// RecoveryPasskeyHolder is the completed guided holder at address, or nil.
func (s *Store) RecoveryPasskeyHolder(address string) (*User, error) {
	return scanUser(s.rdb.QueryRow(`SELECT `+userColumns+` FROM users WHERE username=? AND `+recoveryHolder, address))
}

// IssuePasskeyTicket records a reset ticket for a holder who just made a fresh,
// user-verified passkey assertion (#347 owner decision 3). KyAuth never reaches this.
func (s *Store) IssuePasskeyTicket(userID string, ticket RecoveryProof) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRow(`SELECT org_id FROM users WHERE id=? AND `+recoveryHolder, userID).Scan(&ticket.Org)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		ticket.User, ticket.Kind, ticket.ContactID = userID, "passkey", ""
		return ticketTx(tx, now, ticket)
	})
}

const liveTicket = `p.proof=? AND p.purpose='ticket' AND p.expires_at>? AND (p.kind='passkey' OR EXISTS(
 SELECT 1 FROM recovery_contacts c WHERE c.id=p.contact_id AND c.user_id=p.user_id))`

// RecoveryTicketUser names the holder a live reset ticket is for, or "".
func (s *Store) RecoveryTicketUser(_ context.Context, raw string) (string, error) {
	if !validPasskeyGrant(raw) {
		return "", nil
	}
	now := time.Now().UTC()
	var user string
	err := s.rdb.QueryRow(`SELECT u.id FROM recovery_proofs p JOIN users u ON u.id=p.user_id WHERE `+liveTicket+` AND `+recoveryHolderAs("u"),
		crypto.HashSHA256(raw), now.Unix()).Scan(&user)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return user, err
}

// RedeemRecoveryTicket is OPAQUE register/finish under authority recovery_ticket. In one
// transaction it spends the ticket, rechecks the holder and the contact it was bound to,
// replaces the password record, ends every session, grant and recovery proof, and queues
// a notice to every verified contact. Factors, wrappers and app envelopes are untouched.
func (s *Store) RedeemRecoveryTicket(raw string, version int, next int64, record []byte, phoneAllowed func(id, sealed string) bool, notices func([]RecoveryContact) ([]RecoveryMessage, error), audit *AuditEvent) (string, error) {
	if !validPasskeyGrant(raw) || len(record) == 0 {
		return "", ErrNotFound
	}
	var user string
	err := s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		var org, id, kind, contactID string
		err := tx.QueryRow(`SELECT p.id,p.user_id,p.org_id,p.kind,p.contact_id FROM recovery_proofs p JOIN users u ON u.id=p.user_id WHERE `+liveTicket+` AND `+recoveryHolderAs("u"),
			crypto.HashSHA256(raw), now.Unix()).Scan(&id, &user, &org, &kind, &contactID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if kind == "sms" {
			var sealed string
			if err := tx.QueryRow(`SELECT sealed FROM recovery_contacts WHERE org_id=? AND user_id=? AND id=?`, org, user, contactID).Scan(&sealed); err != nil {
				return err
			}
			if phoneAllowed == nil || !phoneAllowed(contactID, sealed) {
				return ErrNotFound
			}
		}
		if err := putOpaqueRecordTx(tx, org, user, version, next, record, now); err != nil {
			return err
		}
		if err := revokeUserAccessTx(tx, user, logoutPasswordReset, now); err != nil {
			return err
		}
		if err := recordPasswordResetTx(tx, user, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM login_failures WHERE user_id=?`, user); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT id,kind,sealed FROM recovery_contacts WHERE org_id=? AND user_id=? ORDER BY kind`, org, user)
		if err != nil {
			return err
		}
		var contacts []RecoveryContact
		for rows.Next() {
			var c RecoveryContact
			if err := rows.Scan(&c.ID, &c.Kind, &c.Sealed); err != nil {
				rows.Close()
				return err
			}
			contacts = append(contacts, c)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		msgs, err := notices(contacts)
		if err != nil {
			return err
		}
		for _, m := range msgs {
			m.User, m.Notice = user, true
			if err := queueRecoveryMessageTx(tx, now, m); err != nil {
				return err
			}
		}
		if audit == nil {
			audit = &AuditEvent{Action: "auth.password_reset", Outcome: "success", TargetType: "user"}
		}
		audit.ActorID, audit.TargetID = user, user
		return orgAuditTx(tx, org, audit, map[string]any{"method": kind}, now)
	})
	return user, err
}

var recoveryDeliveryScope = workerScope(pgdialect.LockRecoveryDelivery, "recovery-delivery")

// DueRecoveryMessages leases one channel's due messages for a minute. The worker key
// serializes claims across replicas; global proof/revocation writers still exclude it.
// The delivery loop claims one message immediately before its send.
func (s *Store) DueRecoveryMessages(channel string, limit int) ([]RecoveryMessage, error) {
	var queued bool
	if err := s.rdb.QueryRow(`SELECT EXISTS(SELECT 1 FROM recovery_outbox WHERE channel=? AND ((next_at<=? AND NOT attempted AND expires_at>?) OR (expires_at<=? AND NOT notice)))`,
		channel, time.Now().Unix(), time.Now().Unix(), time.Now().Unix()).Scan(&queued); err != nil || !queued {
		return nil, err
	}
	tx, err := s.db.BeginTx(recoveryDeliveryScope, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := rowTime()
	if _, err := tx.Exec(`DELETE FROM recovery_outbox WHERE expires_at<=? AND NOT notice`, now.Unix()); err != nil {
		return nil, err
	}
	if channel == "email" {
		if err := dropUselessMailTx(tx, now); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(`UPDATE recovery_outbox SET next_at=? WHERE id IN (
 SELECT id FROM recovery_outbox WHERE channel=? AND next_at<=? AND NOT attempted AND expires_at>? ORDER BY notice,next_at,id LIMIT ?)
 RETURNING id,channel,user_id,dest,notice,sealed,expires_at,proof_id,voice`, now.Add(time.Minute).Unix(), channel, now.Unix(), now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	var out []RecoveryMessage
	for rows.Next() {
		var m RecoveryMessage
		var expires int64
		if err := rows.Scan(&m.ID, &m.Channel, &m.User, &m.Dest, &m.Notice, &m.Sealed, &expires, &m.ProofID, &m.Voice); err != nil {
			rows.Close()
			return nil, err
		}
		m.Expires = time.Unix(expires, 0).UTC()
		out = append(out, m)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// ReserveRecoveryNotice counts a queued SMS notice against the daily cap just before it
// is sent. A spent cap leaves the notice queued for a later pass, never dropped.
func (s *Store) ReserveRecoveryNotice(m RecoveryMessage) error {
	return s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
		// A retry reuses the reservation it already holds.
		var held bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM recovery_sends WHERE id=?)`, m.ID).Scan(&held); err != nil || held {
			return err
		}
		return s.reserveRecoverySendTx(tx, now, RecoverySend{ID: m.ID, Channel: m.Channel, User: m.User, Dest: m.Dest, Notice: true})
	})
}

// RecoveryMessageSent removes a delivered message and its sealed text.
func (s *Store) RecoveryMessageSent(id string) error {
	_, err := s.db.ExecContext(recoveryDeliveryScope, `DELETE FROM recovery_outbox WHERE id=?`, id)
	return err
}

// DeleteExpiredRecoveryRows purges spent budgets older than two days and dead proofs.
func (s *Store) DeleteExpiredRecoveryRows() error {
	now := time.Now().UTC()
	if _, err := s.db.Exec(`DELETE FROM recovery_sends WHERE at<?`, now.Add(-2*recoveryDay).Unix()); err != nil {
		return err
	}
	// Held notices that never reached a mailbox alerted operators for seven days after
	// expiry. The account's own security notice remains; the queued copy goes.
	if _, err := s.db.Exec(`DELETE FROM recovery_outbox WHERE notice AND expires_at<=?`, now.Add(-7*recoveryDay).Unix()); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM recovery_outbox WHERE proof_id=? AND next_at<=?`, noticeAttempt, now.Add(-noticeAttemptLife).Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM recovery_proofs WHERE expires_at<=?`, now.Unix())
	return err
}

// RecoveryEmailBlocked reports whether address is on, or under, a platform, suite mail or
// proved custom domain (#347 owner decision 5). A failed lookup is an error: fail closed.
func (s *Store) RecoveryEmailBlocked(address string) (bool, error) {
	return recoveryEmailBlocked(s.rdb, address)
}

// recoveryEmailBlocked reads the policy through q, so a write can recheck it in its own
// transaction. Any read error blocks.
func recoveryEmailBlocked(q settingsQuerier, address string) (bool, error) {
	d := addressDomain(address)
	if d == "" {
		return true, nil
	}
	suite := []string{}
	raw, err := getSetting(q, SuiteEmailDomainsSetting)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &suite)
	} else if errors.Is(err, ErrNotFound) {
		err = nil
	}
	if err != nil {
		return true, err
	}
	for _, parent := range domainParents(d) {
		for _, blocked := range append(append([]string{}, platformDomains...), suite...) {
			if parent == blocked {
				return true, nil
			}
		}
	}
	hosted, err := customHostedTx(q, address)
	if err != nil {
		return true, err
	}
	return hosted, nil
}
