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
// erased or of another organisation gets the same three times false. The app access view knows
// nothing of the organisation's status, of a password that must be changed first, or of a
// required two-step sign-in still missing after its deadline (mfaSessionAccessV2SQL, for a new
// session). Every sign-in to an app refuses these, so MayOpen asks for all three; a held
// organisation is never active (restoreHoldCheck).
func (s *Store) SuiteStanding(clientID, orgID, sub string) (SuiteStanding, bool, error) {
	var a SuiteStanding
	err := s.rdb.QueryRow(`SELECT o.status='active',o.restore_hold<>'',
 EXISTS(SELECT 1 FROM users u WHERE u.id=? AND u.org_id=o.id AND u.status='active' AND (u.ends_at IS NULL OR u.ends_at>unixepoch())),
 o.status='active' AND EXISTS(SELECT 1 FROM users u JOIN effective_app_access e ON e.user_id=u.id WHERE u.id=? AND u.org_id=o.id AND NOT u.password_change_required AND e.app_id=a.id
 AND NOT EXISTS(SELECT 1 FROM enrollment_requirements r WHERE r.user_id=u.id AND r.required AND r.due_at<=unixepoch()
 AND NOT EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=u.id AND (f.bit&r.allowed_mask)<>0))),
 EXISTS(SELECT 1 FROM users u WHERE u.id=? AND `+orgAdminSQL("u", "o")+`)
 FROM orgs o JOIN app_registry a ON a.client_id=? WHERE o.id=? AND `+suiteOrgVisiblePrefixSQL+`a.id)))`,
		sub, sub, sub, clientID, orgID).Scan(&a.OrgActive, &a.OrgHeld, &a.PersonActive, &a.MayOpen, &a.OrgAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return SuiteStanding{}, false, nil
	}
	return a, err == nil, err
}
