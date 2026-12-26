package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

// Inbound SCIM: an upstream directory owns some accounts. A connector is the upstream's
// identity here; its Bearer tokens are stored as hashes with a scope and a last-use
// stamp. An owned user is keyed by connector plus the upstream's immutable externalId;
// its profile fields are the upstream's to write, while a local administrator keeps a
// disable override the upstream cannot undo.

var ErrUserConflict = errors.New("username, email or external id already in use")

// ErrPrivilegedIdentity refuses an upstream rename or re-address of an administrator or
// delegated account: whoever controls the address controls its password reset.
var ErrPrivilegedIdentity = errors.New("the username and email of a privileged account are not upstream-managed")

type SCIMConnector struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"` // active, disabled
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type SCIMConnectorToken struct {
	ID         string     `json:"id"`
	Scope      string     `json:"scope"` // read, write
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

func (s *Store) migrateInboundSCIM() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS scim_connectors (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('active','disabled')),
 created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);
 CREATE TABLE IF NOT EXISTS scim_connector_tokens (
 id TEXT PRIMARY KEY, connector_id TEXT NOT NULL REFERENCES scim_connectors(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, scope TEXT NOT NULL CHECK (scope IN ('read','write')),
 created_at DATETIME NOT NULL, last_used_at DATETIME, revoked_at DATETIME)`); err != nil {
		return err
	}
	for _, c := range []struct{ probe, ddl string }{
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='source_connector_id'`, `ALTER TABLE users ADD COLUMN source_connector_id TEXT`},
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='external_id'`, `ALTER TABLE users ADD COLUMN external_id TEXT`},
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='source_active'`, `ALTER TABLE users ADD COLUMN source_active BOOLEAN NOT NULL DEFAULT 1`},
		{`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='locally_disabled'`, `ALTER TABLE users ADD COLUMN locally_disabled BOOLEAN NOT NULL DEFAULT 0`},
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
	_, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS users_source_external ON users(source_connector_id, external_id) WHERE source_connector_id IS NOT NULL`)
	return err
}

// ApplySourceState derives the effective status of an upstream-owned account: active
// only while the upstream says so, no local override is in force, and a password has
// been set. Local accounts are untouched; a deleted one stays disabled whoever owns it.
func (u *User) ApplySourceState() {
	if u.EraseAfter != nil {
		u.Status = "disabled"
		return
	}
	if u.SourceConnectorID == "" {
		return
	}
	if u.SourceActive && !u.LocallyDisabled && !u.Pending {
		u.Status = "active"
		return
	}
	u.Status = "disabled"
}

// rejectCrossIdentityTx refuses a username or email that any other account already uses
// as either its username or its email: an upstream must not shadow a local identifier.
func rejectCrossIdentityTx(tx *sql.Tx, excludeID, username, email string) error {
	var clash bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE id<>? AND (username=? OR email=? OR username=? OR email=?))`,
		excludeID, username, username, email, email).Scan(&clash); err != nil {
		return err
	}
	if clash {
		return ErrUserConflict
	}
	return nil
}

func (o *OrgStore) CreateSCIMConnector(name string, audit *AuditEvent) (*SCIMConnector, error) {
	now := rowTime()
	c := &SCIMConnector{ID: uuid.NewString(), Name: strings.TrimSpace(name), Status: "active", CreatedAt: now, UpdatedAt: now}
	if c.Name == "" {
		return nil, InputError("name is required")
	}
	err := o.auditedTx(audit, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO scim_connectors (org_id, id, name, status, created_at, updated_at) VALUES (?,?,?,?,?,?)`, o.org, c.ID, c.Name, c.Status, now, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (o *OrgStore) UpdateSCIMConnector(id, name, status string, audit *AuditEvent) error {
	if status != "active" && status != "disabled" {
		return InputError("status must be active or disabled")
	}
	if name = strings.TrimSpace(name); name == "" {
		return InputError("name is required")
	}
	return o.auditedTx(audit, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE scim_connectors SET name=?, status=?, updated_at=? WHERE org_id=? AND id=?`, name, status, time.Now().UTC(), o.org, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return nil
	})
}

func scanConnector(row interface{ Scan(...any) error }) (*SCIMConnector, error) {
	c := &SCIMConnector{}
	err := row.Scan(&c.ID, &c.Name, &c.Status, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

func (o *OrgStore) GetSCIMConnector(id string) (*SCIMConnector, error) {
	return scanConnector(o.s.db.QueryRow(`SELECT id, name, status, created_at, updated_at FROM scim_connectors WHERE org_id=? AND id=?`, o.org, id))
}

func (o *OrgStore) ListSCIMConnectors() ([]SCIMConnector, error) {
	rows, err := o.s.db.Query(`SELECT id, name, status, created_at, updated_at FROM scim_connectors WHERE org_id=? ORDER BY lower(name), id`, o.org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SCIMConnector{}
	for rows.Next() {
		c, err := scanConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ListSCIMConnectorTokens returns every token ever issued, revoked ones included, so an
// operator can see what was rotated and when it was last used.
func (s *Store) ListSCIMConnectorTokens(connectorID string) ([]SCIMConnectorToken, error) {
	rows, err := s.db.Query(`SELECT id, scope, created_at, last_used_at, revoked_at FROM scim_connector_tokens WHERE connector_id=? ORDER BY created_at DESC, id`, connectorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SCIMConnectorToken{}
	for rows.Next() {
		var t SCIMConnectorToken
		var used, revoked sql.NullTime
		if err := rows.Scan(&t.ID, &t.Scope, &t.CreatedAt, &used, &revoked); err != nil {
			return nil, err
		}
		if used.Valid {
			at := used.Time
			t.LastUsedAt = &at
		}
		if revoked.Valid {
			at := revoked.Time
			t.RevokedAt = &at
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CountSCIMConnectorUsers reports how many accounts a connector owns.
func (s *Store) CountSCIMConnectorUsers(connectorID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE source_connector_id=?`, connectorID).Scan(&n)
	return n, err
}

// IssueSCIMToken mints a Bearer credential for a connector. The raw value is returned
// once; only its hash is stored. Earlier tokens stay valid until revoked, so a rotation
// can overlap the upstream's cut-over.
func (o *OrgStore) IssueSCIMToken(connectorID, scope string, audit *AuditEvent) (string, *SCIMConnectorToken, error) {
	if scope != "read" && scope != "write" {
		return "", nil, InputError("scope must be read or write")
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return "", nil, err
	}
	t := &SCIMConnectorToken{ID: uuid.NewString(), Scope: scope, CreatedAt: time.Now().UTC()}
	err = o.auditedTx(audit, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM scim_connectors WHERE org_id=? AND id=?)`, o.org, connectorID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		_, err := tx.Exec(`INSERT INTO scim_connector_tokens (id, connector_id, token_hash, scope, created_at) VALUES (?,?,?,?,?)`, t.ID, connectorID, crypto.HashSHA256(raw), scope, t.CreatedAt)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return "scim_" + raw, t, nil
}

func (o *OrgStore) RevokeSCIMToken(connectorID, tokenID string, audit *AuditEvent) error {
	return o.auditedTx(audit, func(tx *sql.Tx) error {
		if err := requireOrgConnectorTx(tx, o.org, connectorID); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE scim_connector_tokens SET revoked_at=? WHERE id=? AND connector_id=? AND revoked_at IS NULL`, time.Now().UTC(), tokenID, connectorID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return nil
	})
}

// AuthenticateSCIMToken resolves a presented Bearer value to its live connector and
// scope, stamping last use at most once a minute. Anything else is ErrNotFound.
func (s *Store) AuthenticateSCIMToken(raw string) (*SCIMConnector, string, error) {
	raw = strings.TrimPrefix(raw, "scim_")
	if raw == "" {
		return nil, "", ErrNotFound
	}
	var id, scope string
	var used sql.NullTime
	c := &SCIMConnector{}
	err := s.db.QueryRow(`SELECT t.id, t.scope, t.last_used_at, c.id, c.name, c.status, c.created_at, c.updated_at
 FROM scim_connector_tokens t JOIN scim_connectors c ON c.id=t.connector_id
 WHERE t.token_hash=? AND t.revoked_at IS NULL AND c.status='active'`, crypto.HashSHA256(raw)).Scan(&id, &scope, &used, &c.ID, &c.Name, &c.Status, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	now := rowTime()
	if !used.Valid || now.Sub(used.Time) > time.Minute {
		if _, err := s.db.Exec(`UPDATE scim_connector_tokens SET last_used_at=? WHERE id=?`, now, id); err != nil {
			return nil, "", err
		}
	}
	return c, scope, nil
}

// CreateUpstreamUser creates an account the connector owns. It is pending until an
// activation link sets a password; the upstream never supplies one. Any clash with an
// existing username, email or (connector, externalId) is ErrUserConflict: an upstream
// account never takes over a local one.
func (s *Store) CreateUpstreamUser(u *User, audit *AuditEvent) error {
	if u.SourceConnectorID == "" || u.ExternalID == "" {
		return errors.New("connector and external id are required")
	}
	u.ID, u.Role, u.Pending, u.PasswordHash, u.LocallyDisabled = uuid.NewString(), "user", true, "", false
	u.ApplySourceState()
	now := rowTime()
	u.CreatedAt, u.UpdatedAt = now, now
	if audit != nil {
		audit.TargetID = u.ID // so erasing the user also erases this row
	}
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		if err := requireSCIMSourceTx(tx, u.SourceConnectorID); err != nil {
			return err
		}
		if err := rejectCrossIdentityTx(tx, u.ID, u.Username, u.Email); err != nil {
			return err
		}
		org, err := connectorOrgTx(tx, u.SourceConnectorID)
		if err != nil {
			return err
		}
		target := provisionalName("scim-create", u.SourceConnectorID, u.ExternalID)
		if err := s.checkNamesTx(tx, org, target, audit, accountNameClaims(nil, u)...); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO users (org_id, id, username, display_name, email, password_hash, role, status, pending, source_connector_id, external_id, source_active, locally_disabled, created_at, updated_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, org, u.ID, u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Role, u.Status, u.Pending, u.SourceConnectorID, u.ExternalID, u.SourceActive, u.LocallyDisabled, now, now)
		if isUniqueViolation(err) {
			return ErrUserConflict
		}
		if err != nil {
			return err
		}
		return s.moveStaffNameTx(tx, org, u.ID, "", u.Username, false, now)
	})
	return err
}

// GetUpstreamUser returns the account only if this connector owns it.
func (s *Store) GetUpstreamUser(connectorID, userID string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=? AND source_connector_id=?`, userID, connectorID))
}

// ListUpstreamUsers pages through a connector's accounts, optionally narrowed by one
// exact-match attribute. Unknown attributes are refused before any SQL runs.
func (s *Store) ListUpstreamUsers(connectorID, attribute, value string, startIndex, count int) ([]User, int, error) {
	where := `source_connector_id=?`
	args := []any{connectorID}
	switch attribute {
	case "":
	case "userName":
		where += ` AND username=?`
		args = append(args, value)
	case "externalId":
		where += ` AND external_id=?`
		args = append(args, value)
	case "emails.value", "emails":
		where += ` AND email=?`
		args = append(args, value)
	case "id":
		where += ` AND id=?`
		args = append(args, value)
	default:
		return nil, 0, errors.New("unsupported filter attribute")
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if startIndex < 1 {
		startIndex = 1
	}
	if count < 0 {
		count = 0
	}
	if count > 200 {
		count = 200
	}
	rows, err := s.db.Query(`SELECT `+userColumns+` FROM users WHERE `+where+` ORDER BY created_at, id LIMIT ? OFFSET ?`, append(args, count, startIndex-1)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *u)
	}
	return out, total, rows.Err()
}

// UpdateUpstreamUser applies an upstream write to an owned account. edit changes a copy
// of the row read under the write lock, so it sees every concurrent write and may refuse
// a stale If-Match. Only the profile fields and the active flag are the upstream's: role,
// override, password and pending stay as the row has them, the external id never
// changes, and status is re-derived.
//
// Switching an account off always applies. When its new email, username or display name is
// refused, the update is made again with the stored one, and the audit entry says which was
// kept: only what has to be, the email last, because one that is kept is unsettled. Any other
// refused update changes nothing but this: when it names another email, for whatever reason it
// is refused, the stored one is unsettled (unsettleRefusedEmailTx).
//
// Of an account that waits for its erasure only the active flag changes: the names it was deleted
// with stay its own until then, and the audit entry says which were kept. It unsettles no email.
func (s *Store) UpdateUpstreamUser(connectorID, id string, audit *AuditEvent, edit func(u *User) error) (*User, error) {
	details := ""
	if audit != nil {
		details = audit.DetailsJSON
	}
	var stored *User
	var err error
	for kept := range 8 { // one bit for each field
		if audit != nil {
			audit.DetailsJSON = details
		}
		off := false
		stored, err = s.updateUpstreamUser(connectorID, id, audit, func(u *User) error {
			current := *u
			if err := edit(u); err != nil {
				return upstreamRefusal{err}
			}
			off = !u.SourceActive
			waits := current.EraseAfter != nil
			for _, f := range []struct {
				keep       bool
				value      *string
				was, audit string
			}{{kept&4 != 0, &u.Email, current.Email, "emailKept"}, {kept&2 != 0, &u.Username, current.Username, "usernameKept"}, {kept&1 != 0, &u.DisplayName, current.DisplayName, "displayNameKept"}} {
				if (f.keep || waits) && *f.value != f.was {
					if f.audit == "emailKept" && !waits {
						u.emailRefused = u.Email
					}
					*f.value = f.was
					if err := addAuditDetail(audit, f.audit); err != nil {
						return err
					}
				}
			}
			if waits {
				u.EmailUnsettled, u.EmailNamed = current.EmailUnsettled, current.EmailNamed
			}
			return nil
		})
		if !off || !isUpstreamRefusal(err) {
			break
		}
	}
	return stored, err
}

// updateUpstreamUser makes one attempt. A refused email is recorded in the same
// transaction (User.EmailUnsettled), and the refusal is returned after the commit.
func (s *Store) updateUpstreamUser(connectorID, id string, audit *AuditEvent, edit func(u *User) error) (*User, error) {
	org, err := connectorOrgTx(s.db, connectorID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// A refusal may show only at the write, which fails a PostgreSQL transaction as a whole.
	if _, err := tx.Exec(`SAVEPOINT upstream_update`); err != nil {
		return nil, err
	}
	// The email the update names, and whether a refusal is the last word: an update that switches
	// the account off is tried again without what was refused (UpdateUpstreamUser).
	named, final := "", false
	stored, err := s.updateUserTx(tx, org, id, audit, func(tx *sql.Tx, u *User) (bool, error) {
		if err := requireSCIMSourceTx(tx, connectorID); err != nil {
			return false, err
		}
		current := *u
		if current.SourceConnectorID == "" || current.SourceConnectorID != connectorID {
			return false, ErrNotFound
		}
		err := edit(u)
		named, final = u.Email, err != nil || u.SourceActive
		if u.emailRefused != "" {
			named = u.emailRefused
		}
		if current.EraseAfter != nil {
			named = "" // nothing it says about the email counts now
		}
		if err != nil {
			return false, err
		}
		if u.ExternalID != current.ExternalID {
			return false, errors.New("external id is immutable")
		}
		if !strings.EqualFold(current.Username, u.Username) || !strings.EqualFold(current.Email, u.Email) {
			privileged := current.Role == "admin"
			if !privileged {
				if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM admin_delegations WHERE user_id=?)`, u.ID).Scan(&privileged); err != nil {
					return false, err
				}
			}
			if privileged {
				return false, ErrPrivilegedIdentity
			}
		}
		// A clash from before this check never holds up a switch-off that keeps both names.
		if u.SourceActive || u.Username != current.Username || u.Email != current.Email {
			if err := rejectCrossIdentityTx(tx, u.ID, u.Username, u.Email); err != nil {
				return false, err
			}
		}
		u.SourceConnectorID, u.Role, u.LocallyDisabled, u.PasswordHash, u.Pending, u.EndsAt = current.SourceConnectorID, current.Role, current.LocallyDisabled, current.PasswordHash, current.Pending, current.EndsAt
		return false, nil
	})
	switch {
	case err == nil:
		return stored, tx.Commit()
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrNotFound
	case isUniqueViolation(err):
		err = ErrUserConflict
	}
	if final && isUpstreamRefusal(err) || errors.Is(err, ErrLastActiveAdmin) {
		if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT upstream_update`); err != nil {
			return nil, err
		}
		if unsettled, failed := s.unsettleRefusedEmailTx(tx, org, id, named, audit); failed != nil {
			return nil, failed
		} else if unsettled {
			if err := tx.Commit(); err != nil {
				return nil, err
			}
		}
	}
	if edited := (upstreamRefusal{}); errors.As(err, &edited) {
		err = edited.error
	}
	return nil, err
}

// upstreamRefusal is a refusal of the update by the caller's own rules.
type upstreamRefusal struct{ error }

// isUpstreamRefusal tells a refusal of what an update says from a fault.
func isUpstreamRefusal(err error) bool {
	var input InputError
	var edited upstreamRefusal
	return errors.Is(err, ErrUserConflict) || errors.Is(err, ErrPrivilegedIdentity) || errors.Is(err, ErrEmailInUse) || errors.Is(err, ErrReservedName) ||
		errors.Is(err, ErrNamePolicy) || errors.Is(err, ErrMailAddressInUse) || errors.As(err, &input) || errors.As(err, &edited)
}

// DeleteSCIMConnector removes the connector and its tokens. Its accounts become local:
// kept as they are, or disabled first when the operator chose deactivation. Either way
// the upstream can no longer touch them.
func (o *OrgStore) DeleteSCIMConnector(id string, disableUsers bool, audit *AuditEvent) (int, error) {
	now := rowTime()
	affected := 0
	err := o.auditedTx(audit, func(tx *sql.Tx) error {
		if err := requireOrgConnectorTx(tx, o.org, id); err != nil {
			return err
		}
		owned, err := scanUsers(tx.Query(`SELECT `+userColumns+` FROM users WHERE source_connector_id=? ORDER BY id`, id))
		if err != nil {
			return err
		}
		if disableUsers {
			var ownedAdmins bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE source_connector_id=? AND `+activeAdminSQL+`)`, id).Scan(&ownedAdmins); err != nil {
				return err
			}
			if ownedAdmins {
				if err := requirePermanentAdminTx(tx, `source_connector_id IS DISTINCT FROM ?`, id); err != nil {
					return err
				}
			}
		}
		var active []*User
		var shut []string
		for _, u := range owned {
			if disableUsers && u.Status == "active" {
				u.UpdatedAt = now // as recorded below, before the update is queued
				active = append(active, u)
			}
			// Once local, a pending account's link would activate it outright, so one
			// the upstream or an administrator had shut out loses its link here.
			if u.Pending && (disableUsers || !u.SourceActive || u.LocallyDisabled) {
				shut = append(shut, u.ID)
			}
		}
		if len(shut) > 0 {
			theirs, ids := inListSQL(`user_id`, shut)
			if err := expireAccountTokensTx(tx, now, theirs, ids); err != nil {
				return err
			}
		}
		// An account past its end date is recorded as disabled, as scanUser reads it.
		if _, err := tx.Exec(`UPDATE users SET source_connector_id=NULL, external_id=NULL, source_active=TRUE, locally_disabled=FALSE, updated_at=?,
 deleted_status=CASE WHEN erase_after IS NULL THEN NULL WHEN ? OR NOT source_active OR locally_disabled THEN 'disabled' ELSE 'active' END,
 status=CASE WHEN ? OR ends_at<=unixepoch() THEN 'disabled' ELSE status END WHERE source_connector_id=?`, now, disableUsers, disableUsers, id); err != nil {
			return err
		}
		affected = len(owned)
		// Once they are recorded as disabled, so that each update names its cause at once.
		if len(active) > 0 {
			if err := offboardUsersTx(tx, active, false, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE directory_groups SET source_connector_id=NULL, external_id=NULL, updated_at=? WHERE source_connector_id=?`, now, id); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM scim_connectors WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return reconcileProvisioningTx(tx, now)
	})
	return affected, err
}
