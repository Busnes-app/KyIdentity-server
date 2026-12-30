package store

import (
	"database/sql"
	"errors"
)

// SuiteStanding is what holds now for one person of an organisation, for one app
// (GET /api/suite/standing, docs/SUITE-DIRECTORY.md). The caller refuses an answer with a
// field more or less, so a change here is a change of the contract.
type SuiteStanding struct {
	OrgActive    bool `json:"org_active"`
	OrgHeld      bool `json:"org_held"`
	PersonActive bool `json:"person_active"`
	MayOpen      bool `json:"may_open"`
	OrgAdmin     bool `json:"org_admin"`
}

// SuiteStanding answers for the client's app; false when the app isn't told about the
// organisation (as SuiteOrg). It is one statement, so all five values are from one moment.
// Everything about the person is asked of the organisation's own rows, so somebody unknown,
// erased or of another organisation gets the same three times false. A customer organisation
// has no account with the role admin (ErrStaffOnly): its administrator is the account holder.
func (s *Store) SuiteStanding(clientID, orgID, sub string) (SuiteStanding, bool, error) {
	var a SuiteStanding
	err := s.rdb.QueryRow(`SELECT o.status='active',o.restore_hold<>'',
 EXISTS(SELECT 1 FROM users u WHERE u.id=? AND u.org_id=o.id AND u.status='active' AND (u.ends_at IS NULL OR u.ends_at>unixepoch())),
 EXISTS(SELECT 1 FROM users u JOIN effective_app_access e ON e.user_id=u.id WHERE u.id=? AND u.org_id=o.id AND e.app_id=a.id),
 EXISTS(SELECT 1 FROM users u WHERE u.id=? AND u.org_id=o.id AND u.status='active' AND (u.ends_at IS NULL OR u.ends_at>unixepoch())
  AND (u.role='admin' OR u.id=o.account_holder_user_id))
 FROM orgs o JOIN app_registry a ON a.client_id=? WHERE o.id=? AND `+suiteOrgVisiblePrefixSQL+`a.id)))`,
		sub, sub, sub, clientID, orgID).Scan(&a.OrgActive, &a.OrgHeld, &a.PersonActive, &a.MayOpen, &a.OrgAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return SuiteStanding{}, false, nil
	}
	return a, err == nil, err
}
