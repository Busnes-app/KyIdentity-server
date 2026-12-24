package store

import (
	"database/sql"
	"errors"
	"slices"
	"sort"
	"time"
)

// Delegated administration: a global administrator hands fixed, narrow permissions to
// ordinary users. Helpdesk recovers ordinary accounts, auditors read everything, and
// app owners manage grants and role mappings of the apps named here. The rows are
// read on every request, so removing one takes effect on the next call, and the
// global `admin` role stays the only thing the last-administrator invariant counts.
// Anyone holding a delegation falls under the `administrators` MFA enrollment scope:
// the powers are administrative even when the role is not.

var ErrUserMissing = errors.New("user not found")

type Delegations struct {
	Helpdesk bool     `json:"helpdesk"`
	Auditor  bool     `json:"auditor"`
	AppOwner []string `json:"appOwner"`
}

func (s *Store) migrateDelegations() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS admin_delegations (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK (kind IN ('helpdesk','auditor','app_owner')),
 app_id TEXT REFERENCES app_registry(id) ON DELETE CASCADE,
 created_at DATETIME NOT NULL,
 CHECK ((kind='app_owner') = (app_id IS NOT NULL)));
 CREATE UNIQUE INDEX IF NOT EXISTS admin_delegations_key ON admin_delegations(user_id, kind, COALESCE(app_id,''))`)
	return err
}

// Delegations reads one user's delegated permissions; another org's user has none.
func (o *OrgStore) Delegations(userID string) (Delegations, error) {
	d := Delegations{AppOwner: []string{}}
	rows, err := o.s.rdb.Query(`SELECT d.kind, COALESCE(d.app_id,'') FROM admin_delegations d JOIN users u ON u.id=d.user_id WHERE u.org_id=? AND d.user_id=? ORDER BY d.kind, d.app_id`, o.org, userID)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, appID string
		if err := rows.Scan(&kind, &appID); err != nil {
			return d, err
		}
		switch kind {
		case "helpdesk":
			d.Helpdesk = true
		case "auditor":
			d.Auditor = true
		case "app_owner":
			d.AppOwner = append(d.AppOwner, appID)
		}
	}
	return d, rows.Err()
}

// SetDelegations replaces a user's delegations with exactly the set given. Outside the
// staff org (or a single-tenant install's default org) any delegation is ErrStaffOnly.
func (o *OrgStore) SetDelegations(userID string, d Delegations, audit *AuditEvent) error {
	apps := append([]string(nil), d.AppOwner...)
	sort.Strings(apps)
	apps = slices.Compact(apps)
	want := delegationSet(d.Helpdesk, d.Auditor, apps)
	now := time.Now().UTC()
	err := o.s.auditedTx(audit, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=?)`, o.org, userID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrUserMissing
		}
		if err := requireUndeletedTx(tx, o.org, userID); err != nil {
			return err
		}
		// The same set, in any order or with repeats, changes nothing: no write, no
		// revocation and no audit row.
		before, err := delegationSetTx(tx, userID)
		if err != nil {
			return err
		}
		if slices.Equal(before, want) {
			return errDelegationsUnchanged
		}
		if _, err := tx.Exec(`DELETE FROM admin_delegations WHERE user_id=?`, userID); err != nil {
			return err
		}
		for kind, on := range map[string]bool{"helpdesk": d.Helpdesk, "auditor": d.Auditor} {
			if !on {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO admin_delegations(user_id,kind,created_at) VALUES(?,?,?)`, userID, kind, now); err != nil {
				return staffOrgError(enrollmentMutationError(err))
			}
		}
		for _, appID := range apps {
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_registry WHERE id=?)`, appID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrAppRecordMissing
			}
			if _, err := tx.Exec(`INSERT INTO admin_delegations(user_id,kind,app_id,created_at) VALUES(?,'app_owner',?,?)`, userID, appID, now); err != nil {
				return staffOrgError(enrollmentMutationError(err))
			}
		}
		if slices.ContainsFunc(want, func(d string) bool { return !slices.Contains(before, d) }) {
			if err := checkStaffNamesTx(tx, o.org, userID); err != nil {
				return err
			}
		}
		// A changed requirement set invalidates outstanding grants, as membership does.
		if err := invalidateUserEnrollmentTx(tx, userID); err != nil {
			return err
		}
		// Permissions are read live on every request, so a changed set ends the account's
		// sessions, tokens and links, as a role change does: a session opened before a
		// grant must not carry it.
		if err := revokeUserAccessTx(tx, userID, logoutRightsChanged, now); err != nil {
			return err
		}
		if _, err := endRaisedAuthorityTx(tx, now); err != nil {
			return err
		}
		// Delegates are out of other delegates' reach; a link issued before must not
		// hand one over.
		if d.Helpdesk || d.Auditor || len(apps) > 0 {
			if err := expireAccountTokensTx(tx, now, `user_id=?`, userID); err != nil {
				return err
			}
		}
		return appRegistryAudit(audit, map[string]any{"user": userID, "helpdesk": d.Helpdesk, "auditor": d.Auditor, "appOwner": apps})
	})
	if errors.Is(err, errDelegationsUnchanged) {
		return nil
	}
	return err
}

// errDelegationsUnchanged rolls back a SetDelegations that would write the set it found.
var errDelegationsUnchanged = errors.New("delegations unchanged")

// delegationSet is a delegation set as sorted "kind:app" entries; apps sorted and unique.
func delegationSet(helpdesk, auditor bool, apps []string) []string {
	var set []string
	if helpdesk {
		set = append(set, "helpdesk:")
	}
	if auditor {
		set = append(set, "auditor:")
	}
	for _, app := range apps {
		set = append(set, "app_owner:"+app)
	}
	sort.Strings(set)
	return set
}

// delegationSetTx is a user's delegations as sorted "kind:app" entries (sorted here, not
// by the database, whose collation may differ).
func delegationSetTx(tx *sql.Tx, userID string) ([]string, error) {
	set, err := scanStrings(tx.Query(`SELECT kind||':'||COALESCE(app_id,'') FROM admin_delegations WHERE user_id=?`, userID))
	sort.Strings(set)
	return set, err
}

// ListAppRecordsOwnedBy pages the app records the user owns through a delegation.
func (s *Store) ListAppRecordsOwnedBy(userID, query string, limit, offset int) ([]AppRecord, int, error) {
	return s.listAppRecords(` AND a.id IN (SELECT app_id FROM admin_delegations WHERE user_id=? AND kind='app_owner')`, []any{userID}, query, limit, offset)
}
