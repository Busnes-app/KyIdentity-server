package store

import (
	"database/sql"
	"errors"
	"slices"
	"time"
)

// ErrMemberApps: a new member's chosen apps name one the org does not have enabled.
var ErrMemberApps = errors.New("a chosen app is not enabled for the organisation")

// ErrPortalClient: the billing portal's client is not configured or not registered, so the
// org's apps cannot be told from the portal and no member is given any automatically.
var ErrPortalClient = errors.New("the billing portal client is not configured")

// MemberApp is one app a customer org's new members are given. Everyone marks an app that
// admits every active member whatever their grants, so withholding it has no effect.
type MemberApp struct {
	ID       string
	Client   OAuthClient // ID, ClientName and LauncherName only
	Everyone bool
}

// MemberApps says what a new member is granted. Portal is the billing portal's client:
// every org has it enabled, but it is the account holder's, so members are never given it.
// Chosen (app registry IDs) narrows the grant; nil is every app MemberApps offers.
type MemberApps struct {
	Portal string
	Chosen *[]string
}

// PortalClientKnown reports whether portal names a registered client. While it does not,
// new members get no apps (memberApps).
func (s *Store) PortalClientKnown(portal string) (bool, error) {
	return portalClientKnown(s.rdb, portal)
}

func portalClientKnown(q interface {
	QueryRow(string, ...any) *sql.Row
}, portal string) (bool, error) {
	var known bool
	err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE id=?)`, portal).Scan(&known)
	return known, err
}

// memberApps lists the apps a new member of org gets; ErrPortalClient when portal names no
// registered client, since the list would then offer the portal itself. It is empty for every org but a
// customer's, so staff, single-tenant and administrator accounts are never granted any.
func memberApps(q interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}, org, portal string) ([]MemberApp, error) {
	if known, err := portalClientKnown(q, portal); err != nil {
		return nil, err
	} else if !known {
		return nil, ErrPortalClient
	}
	rows, err := q.Query(`SELECT a.id,c.id,c.client_name,c.launcher_name,COALESCE(oa.access_mode,a.access_mode)='all_active_users'
 FROM orgs o JOIN org_apps oa ON oa.org_id=o.id JOIN app_registry a ON a.id=oa.app_id JOIN oauth_clients c ON c.id=a.client_id
 WHERE o.id=? AND o.kind='`+customerKind+`' AND oa.enabled AND a.enabled AND c.enabled AND c.id<>? ORDER BY a.id`, org, portal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemberApp
	for rows.Next() {
		var m MemberApp
		if err := rows.Scan(&m.ID, &m.Client.ID, &m.Client.ClientName, &m.Client.LauncherName, &m.Everyone); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MemberApps lists the apps a new member of the org gets unless an administrator
// withholds them; empty for any org but a customer's, ErrPortalClient while the billing
// portal's client is unknown.
func (o *OrgStore) MemberApps(portal string) ([]MemberApp, error) {
	return memberApps(o.s.rdb, o.org, portal)
}

// grantMemberAppsTx gives a member created in this transaction ordinary direct grants.
// Only creation calls it: nothing later adds a grant, so one an administrator removes stays
// removed. It runs under the org's writer lock and touches only the new user's rows, so
// unlike applyAppAssignmentTx it neither bumps the shared app revision nor looks for lost
// access; the caller reconciles provisioning after it, or the member is still pending.
func grantMemberAppsTx(tx *sql.Tx, org, user string, apps MemberApps, audit *AuditEvent, now time.Time) error {
	offered, err := memberApps(tx, org, apps.Portal)
	if err != nil && !errors.Is(err, ErrPortalClient) { // unknown portal: nothing is offered
		return err
	}
	granted := make([]string, 0, len(offered))
	for _, a := range offered {
		if apps.Chosen == nil || slices.Contains(*apps.Chosen, a.ID) {
			granted = append(granted, a.ID)
		}
	}
	if apps.Chosen != nil {
		for _, id := range *apps.Chosen {
			if !slices.Contains(granted, id) {
				return ErrMemberApps
			}
		}
	}
	if len(granted) == 0 {
		return nil
	}
	for _, id := range granted {
		if _, err := tx.Exec(`INSERT INTO app_user_assignments(app_id,user_id) VALUES(?,?)`, id, user); err != nil {
			return err
		}
	}
	return orgAuditTx(tx, org, audit, map[string]any{"userId": user, "appIds": granted}, now)
}
