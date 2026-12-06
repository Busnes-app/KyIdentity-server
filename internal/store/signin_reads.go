package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// Sign-in reads, one round trip each on the read pool (Run 16 Part A: ten read-pool
// acquisitions per OPAQUE sign-in queued on two connections). They read what
// GetUserByUsername, IsAccountLocked, OpaqueRecord, ListUserMFAMethods,
// ListUserWebAuthnCredentials and SessionEnrollmentStatus read, with the same predicates.

// LoginSubject is what login/start decides on: the account the name finds (nil if none),
// whether it is locked for the address (IsAccountLocked) and its OPAQUE record and the
// credential version it was registered under (OpaqueRecord; nil when it has none).
type LoginSubject struct {
	User          *User
	Locked        bool
	Record        []byte
	RecordVersion int64
}

func (s *Store) LoginSubject(username, source string) (LoginSubject, error) {
	var out LoginSubject
	var record sql.NullString
	var version sql.NullInt64
	u, err := scanUser(extraScan(s.rdb.QueryRow(`SELECT `+userColumns+`,
 EXISTS(SELECT 1 FROM login_failures f WHERE f.user_id=users.id AND f.source IN (?, '') AND f.failures>=? AND f.last_failure_at>?),
 (SELECT r.record FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id),
 (SELECT r.credential_version FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id)
 FROM users WHERE username=?`, source, MaxFailedLogins, time.Now().UTC().Add(-LockoutDuration), username), &out.Locked, &record, &version))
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
 r.required, r.allowed_mask, r.due_at, EXISTS(SELECT 1 FROM enrolled_factors f WHERE f.user_id=r.user_id AND (f.bit&r.allowed_mask)<>0)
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
