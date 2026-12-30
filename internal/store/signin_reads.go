package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// Sign-in reads, one round trip each on the read pool (Run 16 Part A: ten read-pool
// acquisitions per OPAQUE sign-in queued on two connections). They read what
// GetUserByUsername, IsAccountLocked, OpaqueRecord, ListUserMFAMethods,
// ListUserWebAuthnCredentials and SessionEnrollmentStatus read, with the same predicates.

// LoginSubject is what login/start decides on: the account the name finds (nil if none),
// whether it is locked for the address (IsAccountLocked), its OPAQUE record and the
// credential version it was registered under (OpaqueRecord; nil when it has none), its
// legacy salt and parameters (LegacyCredential) and whether it is a pending guided holder
// who may resume setup (GuidedResumable), so no name needs a second read.
type LoginSubject struct {
	User                     *User
	Locked                   bool
	Record                   []byte
	RecordVersion            int64
	LegacySalt, LegacyParams string
	GuidedResumable          bool
}

func (s *Store) LoginSubject(username, source string) (LoginSubject, error) {
	var out LoginSubject
	var record sql.NullString
	var version sql.NullInt64
	u, err := scanUser(extraScan(s.rdb.QueryRow(`SELECT `+userColumns+`,
 EXISTS(SELECT 1 FROM login_failures f WHERE f.user_id=users.id AND f.source IN (?, '') AND f.failures>=? AND f.last_failure_at>?),
 (SELECT r.record FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id),
 (SELECT r.credential_version FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id),
 legacy_salt, legacy_params, COALESCE((`+guidedEligible+` AND `+guidedResumable+`), FALSE)
 FROM users WHERE username=?`, source, MaxFailedLogins, time.Now().UTC().Add(-LockoutDuration), rowTime().Unix(), username),
		&out.Locked, &record, &version, &out.LegacySalt, &out.LegacyParams, &out.GuidedResumable))
	if u == nil || err != nil {
		return out, err
	}
	out.User = u
	if record.Valid {
		if out.Record, err = base64.RawURLEncoding.DecodeString(record.String); err != nil {
			return out, err
		}
		out.RecordVersion = version.Int64
	}
	return out, nil
}

// PrimaryFacts is what a sign-in checks once the password is proven: the enrolled
// mfa_methods types (totp before push), whether the account has a passkey, and its
// enrollment requirement without a session (Restricted and ExportOnly are not read).
type PrimaryFacts struct {
	Factors    []string
	Passkeys   bool
	Enrollment EnrollmentStatus
}

const primaryFactsSQL = `,
 EXISTS(SELECT 1 FROM mfa_methods m WHERE m.user_id=users.id AND m.method_type='totp'),
 EXISTS(SELECT 1 FROM mfa_methods m WHERE m.user_id=users.id AND m.method_type='push'),
 EXISTS(SELECT 1 FROM webauthn_credentials c WHERE c.user_id=users.id),
 r.required, r.allowed_mask, r.due_at, EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=r.user_id AND (f.bit&r.allowed_mask)<>0)
 FROM users JOIN enrollment_requirements r ON r.user_id=users.id`

// SignInSubject is login/finish's one read: the account the name finds (nil if none) and
// its PrimaryFacts.
func (s *Store) SignInSubject(username string) (*User, PrimaryFacts, error) {
	var f primaryFactsRow
	u, err := scanUser(extraScan(s.rdb.QueryRow(`SELECT `+userColumns+primaryFactsSQL+` WHERE users.username=?`, username), f.dest()...))
	return u, f.facts(), err
}

// PrimaryFactsFor is PrimaryFacts for a user already loaded; ErrNotFound if it is gone.
func (s *Store) PrimaryFactsFor(userID string) (PrimaryFacts, error) {
	var f primaryFactsRow
	u, err := scanUser(extraScan(s.rdb.QueryRow(`SELECT `+userColumns+primaryFactsSQL+` WHERE users.id=?`, userID), f.dest()...))
	if err == nil && u == nil {
		err = ErrNotFound
	}
	return f.facts(), err
}

type primaryFactsRow struct {
	totp, push, passkeys, required, enrolled bool
	mask                                     int
	due                                      int64
}

func (f *primaryFactsRow) dest() []any {
	return []any{&f.totp, &f.push, &f.passkeys, &f.required, &f.mask, &f.due, &f.enrolled}
}

func (f *primaryFactsRow) facts() PrimaryFacts {
	out := PrimaryFacts{Passkeys: f.passkeys, Enrollment: EnrollmentStatus{Required: f.required, AllowedMethods: factorNames(f.mask), Deadline: f.due, Enrolled: f.enrolled}}
	if f.totp {
		out.Factors = append(out.Factors, "totp")
	}
	if f.push {
		out.Factors = append(out.Factors, "push")
	}
	return out
}

// extraScan lets scanUser read a row that has more columns after userColumns.
func extraScan(row *sql.Row, extra ...any) scanner {
	return scanner(func(dest ...any) error { return row.Scan(append(dest, extra...)...) })
}

type scanner func(...any) error

func (f scanner) Scan(dest ...any) error { return f(dest...) }

// CountReadsForTest makes every read-pool acquisition open its own connection (none is
// kept idle) and returns how many were taken since the call. Test binaries only; a store
// whose reads share the write pool (:memory:) is refused.
func (s *Store) CountReadsForTest() (func() int64, error) {
	if !testing.Testing() {
		panic("store: CountReadsForTest outside a test binary")
	}
	if s.rdb == s.db {
		return nil, errors.New("store: this store has no separate read pool")
	}
	s.rdb.SetMaxIdleConns(0)
	start := s.rdb.Stats().MaxIdleClosed
	return func() int64 { return s.rdb.Stats().MaxIdleClosed - start }, nil
}

// CountWritesForTest is CountReadsForTest for the pools statements that write go through:
// the write pool and, on Postgres, the atomic pool. Each statement outside a transaction is
// one acquisition. Test binaries only.
func (s *Store) CountWritesForTest() (func() int64, error) {
	if !testing.Testing() {
		panic("store: CountWritesForTest outside a test binary")
	}
	if s.rdb == s.db {
		return nil, errors.New("store: this store has no separate read pool")
	}
	pools := []*sql.DB{s.db}
	if s.free != nil && s.free != s.db {
		pools = append(pools, s.free)
	}
	closed := func() (n int64) {
		for _, p := range pools {
			n += p.Stats().MaxIdleClosed
		}
		return n
	}
	for _, p := range pools {
		p.SetMaxIdleConns(0)
	}
	start := closed()
	return func() int64 { return closed() - start }, nil
}

// SessionSubject is what RequireAuth reads, in one statement: the session the token hash
// names (GetSessionByTokenHash, same predicates), its user (PrincipalByID; nil with the
// session when the user is gone) and the session's enrollment status
// (SessionEnrollmentStatus; nil when the user has no requirement row, which that read
// reports as sql.ErrNoRows).
func (s *Store) SessionSubject(tokenHash string, idleTTL time.Duration) (*Session, *User, *EnrollmentStatus, error) {
	now := time.Now().UTC()
	sess := &Session{}
	var required sql.NullBool
	var mask, due sql.NullInt64
	var st EnrollmentStatus
	u, err := scanUser(extraScan(s.rdb.QueryRow(`SELECT `+userColumns+`, s.sid, s.suser, s.shash, s.sip, s.sua, s.sexp, s.screated, s.sactive, s.sprimary, s.sfactor, s.smethod,
 r.rreq, r.rmask, r.rdue, EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=r.ruser AND (f.bit&r.rmask)<>0),
 NOT COALESCE((SELECT allowed FROM mfa_session_access_v2 WHERE id=s.sid AND user_id=r.ruser),FALSE),
 COALESCE((SELECT `+exportOnlyNowSQL("xs")+` FROM sessions xs WHERE xs.id=s.sid AND xs.user_id=r.ruser),FALSE),
 COALESCE((SELECT xs.export_only AND `+paymentPausedSQL("xs")+` FROM sessions xs WHERE xs.id=s.sid AND xs.user_id=r.ruser),FALSE),
 COALESCE((SELECT `+exportUntilSQL("xs")+` FROM sessions xs WHERE xs.id=s.sid AND xs.user_id=r.ruser AND xs.export_only),0),
 COALESCE((SELECT xs.export_only AND `+orgHolderSQL("xs")+` FROM sessions xs WHERE xs.id=s.sid AND xs.user_id=r.ruser),FALSE),
 COALESCE((SELECT `+endReasonSQL("xs")+` FROM sessions xs WHERE xs.id=s.sid AND xs.user_id=r.ruser AND xs.export_only),'')
 FROM (SELECT id AS sid, user_id AS suser, session_token_hash AS shash, ip_address AS sip, user_agent AS sua, expires_at AS sexp, created_at AS screated,
  last_active_at AS sactive, primary_authenticated_at AS sprimary, factor_authenticated_at AS sfactor, factor_method AS smethod
  FROM sessions WHERE session_token_hash = ? AND expires_at > ? AND last_active_at > ? AND created_at > ? AND workstation_client_id IS NULL AND `+sessionOrgSQL("sessions")+` AND `+exportOnlyAgeSQL("sessions")+`) s
 JOIN users ON users.id=s.suser
 LEFT JOIN (SELECT user_id AS ruser, required AS rreq, allowed_mask AS rmask, due_at AS rdue FROM enrollment_requirements) r ON r.ruser=users.id`,
		tokenHash, now, now.Add(-idleTTL), now.Add(-s.SessionLimits().AbsoluteTTL()), now.Add(-ExportOnlySessionTTL)),
		&sess.ID, &sess.UserID, &sess.SessionTokenHash, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt, &sess.CreatedAt, &sess.LastActiveAt,
		&sess.PrimaryAuthenticatedAt, &sess.FactorAuthenticatedAt, &sess.FactorMethod,
		&required, &mask, &due, &st.Enrolled, &st.Restricted, &st.ExportOnly, &st.PaymentPaused, &st.ExportUntil, &st.AccountHolder, &st.EndReason))
	if u == nil || err != nil {
		return nil, nil, nil, err
	}
	if !required.Valid {
		return sess, u, nil, nil
	}
	st.Required, st.Deadline, st.AllowedMethods = required.Bool, due.Int64, factorNames(int(mask.Int64))
	return sess, u, &st, nil
}

// AccountFacts is what Me shows beside the profile, read in one statement.
type AccountFacts struct {
	MFAMethods      []string // ListUserMFAMethods' types, plus webauthn for a passkey; nil when none
	LegacyRecovery  bool     // HasLegacyRecoveryCodes
	KeyringEligible bool     // Set only for a hosted browser session.
	CustomDomains   bool     // Whether the hosted session's user may manage email domains.
	RecoveryState   string   // recoveryStateSQL, for a hosted browser session.
	// Guided is the account's hosted_guided flag: RecoveryNotice is always empty without it.
	Guided bool
}

// AccountFacts reads the AccountFacts of the org's user.
func (o *OrgStore) AccountFacts(userID, hostedSessionID string) (AccountFacts, error) {
	agg := `group_concat(method_type, ',')`
	if o.s.postgres {
		agg = `string_agg(method_type, ',')`
	}
	var f AccountFacts
	var methods sql.NullString
	var passkey bool
	args := []any{userID, o.org, userID, userID, o.org, userID}
	eligible, domains, recovery := "FALSE", "FALSE", "''"
	if hostedSessionID != "" {
		eligible = sessionKeyringEligibleSQL
		domains = customDomainHolderSQL
		args = append(args, hostedSessionID, time.Now().UTC(), CustomDomainsSetting, o.org, userID, userID)
		recovery = `COALESCE((` + recoveryStateSQL + `), '')`
	}
	err := o.s.rdb.QueryRow(`SELECT (SELECT `+agg+` FROM mfa_methods WHERE user_id=?),
 EXISTS(SELECT 1 FROM webauthn_credentials c JOIN users pu ON pu.id=c.user_id WHERE pu.org_id=? AND pu.id=?), `+legacyRecoveryCodesSQL+`,
 COALESCE((SELECT hosted_guided FROM users WHERE org_id=? AND id=?), FALSE), `+eligible+`, `+domains+`, `+recovery, args...).Scan(&methods, &passkey, &f.LegacyRecovery, &f.Guided, &f.KeyringEligible, &f.CustomDomains, &f.RecoveryState)
	if methods.String != "" {
		f.MFAMethods = strings.Split(methods.String, ",")
	}
	if passkey {
		f.MFAMethods = append(f.MFAMethods, "webauthn")
	}
	return f, err
}
