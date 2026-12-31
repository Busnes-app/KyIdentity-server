package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/google/uuid"
)

// App roles: fixed role names an app understands, mapped explicitly from groups or
// users. A token carries only the roles of the app it is for, under the fixed claim
// name `roles`; the global directory role reaches an app only while its legacy claim
// stays on. Any role or claim-shape change revokes the affected grants and bumps the
// app's role revision, so a code issued before the change cannot be exchanged after it.

var (
	ErrAppRoleExists  = errors.New("role name already exists for this app")
	ErrAppRoleInvalid = errors.New("role name must be 1-64 characters of letters, digits, '_', '.', ':' or '-'")
)

var roleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// MaxIdentityClaimBytes bounds the serialized identity claims of one token; a mapping
// set that does not fit is an actionable configuration error, never a truncation.
const MaxIdentityClaimBytes = 4096

type AppRolePrincipal struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type AppRole struct {
	ID          string             `json:"id"`
	AppID       string             `json:"appId"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	CreatedAt   time.Time          `json:"createdAt"`
	Users       []AppRolePrincipal `json:"users"`
	Groups      []AppRolePrincipal `json:"groups"`
}

func (s *Store) migrateAppRoles() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('app_registry') WHERE name='role_revision'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		// Existing apps keep the global role claim they were built against; new apps start
		// on app roles only.
		if _, err = tx.Exec(`ALTER TABLE app_registry ADD COLUMN role_revision INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE app_registry ADD COLUMN legacy_role_claim BOOLEAN NOT NULL DEFAULT 0;
 ALTER TABLE app_registry ADD COLUMN groups_claim BOOLEAN NOT NULL DEFAULT 0;
 UPDATE app_registry SET legacy_role_claim=1;`); err != nil {
			return err
		}
	}
	if err = tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('authorization_codes') WHERE name='role_revision'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err = tx.Exec(`ALTER TABLE authorization_codes ADD COLUMN role_revision INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS app_roles (
 id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES app_registry(id) ON DELETE CASCADE,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS app_roles_name ON app_roles(app_id, lower(name));
 CREATE TABLE IF NOT EXISTS app_role_user_assignments (
 role_id TEXT NOT NULL REFERENCES app_roles(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(role_id,user_id));
 CREATE TABLE IF NOT EXISTS app_role_group_assignments (
 role_id TEXT NOT NULL REFERENCES app_roles(id) ON DELETE CASCADE,
 group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE, PRIMARY KEY(role_id,group_id));
 CREATE INDEX IF NOT EXISTS app_role_assignments_user ON app_role_user_assignments(user_id);
 CREATE INDEX IF NOT EXISTS app_role_assignments_group ON app_role_group_assignments(group_id)`); err != nil {
		return err
	}
	// administrator marks the role that makes a user the app's administrator; only
	// launcher audience reads it.
	if err = tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('app_roles') WHERE name='administrator'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err = tx.Exec(`ALTER TABLE app_roles ADD COLUMN administrator BOOLEAN NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanAppRole(row interface{ Scan(...any) error }) (*AppRole, error) {
	r := &AppRole{Users: []AppRolePrincipal{}, Groups: []AppRolePrincipal{}}
	err := row.Scan(&r.ID, &r.AppID, &r.Name, &r.Description, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAppRecordMissing
	}
	return r, err
}

func principalsTx(tx *sql.Tx, query, roleID, org string) ([]AppRolePrincipal, error) {
	rows, err := tx.Query(query, roleID, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppRolePrincipal{}
	for rows.Next() {
		var p AppRolePrincipal
		if err := rows.Scan(&p.ID, &p.Name); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// A role is global; its mappings are listed for one org.
const roleUsersSQL = `SELECT u.id,u.username FROM app_role_user_assignments a JOIN users u ON u.id=a.user_id WHERE a.role_id=? AND u.org_id=? ORDER BY u.username`
const roleGroupsSQL = `SELECT g.id,g.name FROM app_role_group_assignments a JOIN directory_groups g ON g.id=a.group_id WHERE a.role_id=? AND g.org_id=? ORDER BY g.name`

// ListAppRoles returns an app's roles with their explicit mappings.
func (o *OrgStore) ListAppRoles(appID string) ([]AppRole, error) {
	tx, err := o.s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_registry WHERE id=?)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrAppRecordMissing
	}
	rows, err := tx.Query(`SELECT id,app_id,name,description,created_at FROM app_roles WHERE app_id=? ORDER BY lower(name)`, appID)
	if err != nil {
		return nil, err
	}
	var roles []AppRole
	for rows.Next() {
		r, err := scanAppRole(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		roles = append(roles, *r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]AppRole, 0, len(roles))
	for _, r := range roles {
		if r.Users, err = principalsTx(tx, roleUsersSQL, r.ID, o.org); err != nil {
			return nil, err
		}
		if r.Groups, err = principalsTx(tx, roleGroupsSQL, r.ID, o.org); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, tx.Commit()
}

// identityAppRole is an app role KyIdentity itself evaluates: holding it gives a right
// inside KyIdentity, not only in its app.
type identityAppRole struct{ client, name string }

// calendarAdminRole opens the browser keyring to hosted Calendar's dedicated
// administrators (calendarAdminSQL).
var calendarAdminRole = identityAppRole{client: "kycalendar", name: "kycalendar.admin"}

// identityAppRoles is every app role KyIdentity evaluates. For an administrator, a change
// in who holds one is a change of rights: the triggers built from this list
// (authorityTriggers) raise the authority version. No other query in this package compares
// an app role's name (TestOnlyListedAppRolesAreEvaluatedByName). Migration 59 installs those
// triggers, so once it has shipped a new entry needs a migration that replaces them.
var identityAppRoles = []identityAppRole{calendarAdminRole}

// sql is "this role of this client" over the given client ID and role name columns.
func (r identityAppRole) sql(client, name string) string {
	return client + `='` + r.client + `' AND ` + name + `='` + r.name + `'`
}

// roleChangeTx is the follow-up to any role or mapping change: bump the app's role
// revision (which blocks exchange of every code issued before it), revoke the affected
// users' live tokens and pending codes for the app's client, and push their new desired
// state to the app's provisioning connection. Where the change moved who holds an identity
// app role (identityAppRoles), the triggers have raised the administrators among them, and
// their sign-ins end here, as with a change of their KyIdentity role.
func roleChangeTx(tx *sql.Tx, app AppRecord, users []string, now time.Time) error {
	if _, err := tx.Exec(`UPDATE app_registry SET role_revision=role_revision+1,revision=revision+1 WHERE id=?`, app.ID); err != nil {
		return err
	}
	if _, err := endRaisedAuthorityTx(tx, now); err != nil {
		return err
	}
	// The app's sessions end with its tokens (back-channel logout included), whether the role
	// came directly, through a group or lapsed. The KyIdentity session stays, unless the role
	// is one KyIdentity evaluates itself (above).
	if app.ClientID != "" && len(users) > 0 {
		if err := endUserClientTx(tx, users, app.ClientID, logoutAppRole, now); err != nil {
			return err
		}
	}
	return resendRolesTx(tx, app, users, now)
}

// resendRolesTx sends the users' current roles to the app's provisioning connection.
func resendRolesTx(tx *sql.Tx, app AppRecord, users []string, now time.Time) error {
	if app.SystemID == "" || len(users) == 0 {
		return nil
	}
	theirs, ids := inListSQL(`st.resource_id`, users)
	desired, err := scanStrings(tx.Query(`SELECT st.resource_id FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.system_id=? AND st.kind='user' AND st.active AND s.status<>'disabled' AND `+theirs+`
 AND EXISTS(SELECT 1 FROM effective_app_access e WHERE e.app_id=? AND e.user_id=st.resource_id) ORDER BY st.resource_id`, app.SystemID, ids, app.ID))
	if err != nil {
		return err
	}
	return queueUserStatesTx(tx, app.SystemID, desired, true, now)
}

// GetAppRecord reads one app record with its connections and settings.
func (s *Store) GetAppRecord(id string) (AppRecord, error) {
	return scanAppRecord(s.db.QueryRow(appRecordSelect+appRecordFrom+` WHERE a.id=?`, id))
}

func lockAppForRoles(tx *sql.Tx, appID string) (AppRecord, error) {
	if _, err := tx.Exec(`UPDATE app_registry SET revision=revision WHERE id=?`, appID); err != nil {
		return AppRecord{}, err
	}
	return scanAppRecord(tx.QueryRow(appRecordSelect+appRecordFrom+` WHERE a.id=?`, appID))
}

func (s *Store) CreateAppRole(appID, name, description string, audit *AuditEvent) (*AppRole, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if !roleName.MatchString(name) || len(description) > 512 {
		return nil, ErrAppRoleInvalid
	}
	role := &AppRole{ID: uuid.NewString(), AppID: appID, Name: name, Description: description, CreatedAt: time.Now().UTC(), Users: []AppRolePrincipal{}, Groups: []AppRolePrincipal{}}
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		app, err := lockAppForRoles(tx, appID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO app_roles(id,app_id,name,description,created_at) VALUES(?,?,?,?,?)`, role.ID, appID, name, description, role.CreatedAt); err != nil {
			if isUniqueViolation(err) {
				return ErrAppRoleExists
			}
			return err
		}
		// Re-send every provisioned profile when the first role is defined;
		// app roles remain explicit even while no assignment exists.
		if err := appRoleShapeChangeTx(tx, app, 1, role.CreatedAt); err != nil {
			return err
		}
		return appRegistryAudit(audit, map[string]any{"app": app.ID, "roleId": role.ID, "name": name})
	})
	if err != nil {
		return nil, err
	}
	return role, nil
}

// appRoleShapeChangeTx sends the profile of every user with access to the app again when its
// role count has just become boundary. It signs nobody out and keeps the role revision: the
// role has no holders yet, or roleChangeTx has dealt with them, and everybody else's token
// says the same as before (an empty roles list).
func appRoleShapeChangeTx(tx *sql.Tx, app AppRecord, boundary int, now time.Time) error {
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM app_roles WHERE app_id=?`, app.ID).Scan(&count); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE app_registry SET revision=revision+1 WHERE id=?`, app.ID); err != nil || count != boundary {
		return err
	}
	users, err := scanStrings(tx.Query(`SELECT DISTINCT user_id FROM effective_app_access WHERE app_id=?`, app.ID))
	if err != nil {
		return err
	}
	return resendRolesTx(tx, app, users, now)
}

// roleHoldersTx lists every user who holds the role directly or through a group, also through a
// membership that has expired and is not cleaned up yet: what they were given under it is still
// there, and the clean-up finds it only through the role.
func roleHoldersTx(tx *sql.Tx, roleID string) ([]string, error) {
	return scanStrings(tx.Query(`SELECT user_id FROM app_role_user_assignments WHERE role_id=?
 UNION SELECT m.user_id FROM app_role_group_assignments a JOIN group_memberships m ON m.group_id=a.group_id WHERE a.role_id=?`, roleID, roleID))
}

func (s *Store) DeleteAppRole(appID, roleID string, audit *AuditEvent) error {
	now := time.Now().UTC()
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		app, err := lockAppForRoles(tx, appID)
		if err != nil {
			return err
		}
		holders, err := roleHoldersTx(tx, roleID)
		if err != nil {
			return err
		}
		var name string
		if err := tx.QueryRow(`DELETE FROM app_roles WHERE id=? AND app_id=? RETURNING name`, roleID, appID).Scan(&name); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrAppRecordMissing
			}
			return err
		}
		if err := roleChangeTx(tx, app, holders, now); err != nil {
			return err
		}
		// Re-send empty app roles when the final definition is removed.
		if err := appRoleShapeChangeTx(tx, app, 0, now); err != nil {
			return err
		}
		return appRegistryAudit(audit, map[string]any{"app": app.ID, "roleId": roleID, "name": name, "affectedUsers": len(holders)})
	})
}

// SetAppRoleAssignment maps a user or a group to a role, or unmaps it. The users whose
// effective roles change lose their live grants for the app.
// SetAppRoleAssignment maps a global role to one of the org's users or groups; another
// org's principal is ErrAppRecordMissing, like a missing one.
func (o *OrgStore) SetAppRoleAssignment(appID, roleID, kind, principal string, assigned bool, audit *AuditEvent) error {
	table, column, source, name := "", "", "", ""
	switch kind {
	case "users":
		table, column, source, name = "app_role_user_assignments", "user_id", "users", "''"
	case "groups":
		table, column, source, name = "app_role_group_assignments", "group_id", "directory_groups", "name"
	default:
		return ErrAppLinkConflict
	}
	now := time.Now().UTC()
	return o.auditedTx(audit, func(tx *sql.Tx) error {
		app, err := lockAppForRoles(tx, appID)
		if err != nil {
			return err
		}
		var roleLabel, groupName string
		if err := tx.QueryRow(`SELECT name FROM app_roles WHERE id=? AND app_id=?`, roleID, appID).Scan(&roleLabel); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrAppRecordMissing
			}
			return err
		}
		if err := tx.QueryRow(`SELECT `+name+` FROM `+source+` WHERE org_id=? AND id=?`, o.org, principal).Scan(&groupName); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrAppRecordMissing
			}
			return err
		}
		var res sql.Result
		if assigned {
			res, err = tx.Exec(`INSERT INTO `+table+`(role_id,`+column+`) VALUES(?,?) ON CONFLICT DO NOTHING`, roleID, principal)
		} else {
			res, err = tx.Exec(`DELETE FROM `+table+` WHERE role_id=? AND `+column+`=?`, roleID, principal)
		}
		if err != nil {
			return err
		}
		affected := []string{principal}
		if kind == "groups" { // expired members too: see roleHoldersTx
			if affected, err = scanStrings(tx.Query(`SELECT user_id FROM group_memberships WHERE org_id=? AND group_id=?`, o.org, principal)); err != nil {
				return err
			}
		}
		if changed, _ := res.RowsAffected(); changed > 0 {
			if assigned {
				if err := appRoleGivenTx(tx, o.org, roleID, affected...); err != nil {
					return err
				}
			}
			if err := roleChangeTx(tx, app, affected, now); err != nil {
				return err
			}
		}
		return appRegistryAudit(audit, withGroupName(map[string]any{"app": app.ID, "roleId": roleID, "role": roleLabel, "kind": kind, "principalId": principal, "assigned": assigned}, groupName))
	})
}

// SetAppClaimSettings decides which claims the app's tokens carry beyond its roles: the
// legacy global role, and the names of its assigned groups the user belongs to. A
// change alters the token shape, so every live grant for the app is revoked.
func (s *Store) SetAppClaimSettings(appID string, legacyRole, groupsClaim bool, revision int, audit *AuditEvent) error {
	now := time.Now().UTC()
	return s.auditedTx(audit, func(tx *sql.Tx) error {
		app, err := lockAppRecord(tx, appID, revision)
		if err != nil {
			return err
		}
		if app.LegacyRoleClaim == legacyRole && app.GroupsClaim == groupsClaim {
			return appRegistryAudit(audit, map[string]any{"app": app.ID, "unchanged": true})
		}
		if _, err := tx.Exec(`UPDATE app_registry SET legacy_role_claim=?,groups_claim=?,role_revision=role_revision+1,revision=revision+1 WHERE id=?`, legacyRole, groupsClaim, appID); err != nil {
			return err
		}
		if app.ClientID != "" {
			if _, err := tx.Exec(`DELETE FROM authorization_codes WHERE client_id=?`, app.ClientID); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE issued_tokens SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL`, now, app.ClientID); err != nil {
				return err
			}
		}
		return appRegistryAudit(audit, map[string]any{"app": app.ID, "legacyRoleClaim": legacyRole, "groupsClaim": groupsClaim})
	})
}

// AppClaims is what one app's token may say about a user beyond identity: the app's
// roles the user holds, and, when the app asks for it, the assigned groups they are in.
type AppClaims struct {
	// Username is what apps know the user by (appUsernameSQL).
	Username    string
	Roles       []string
	Groups      []string
	LegacyRole  bool
	GroupsClaim bool
}

// appRoleHeldBy tests the direct and live group assignments of role row r.
func appRoleHeldBy(user string) string {
	return `EXISTS(SELECT 1 FROM app_role_user_assignments a WHERE a.role_id=r.id AND a.user_id=` + user + `)
 OR EXISTS(SELECT 1 FROM app_role_group_assignments a JOIN live_group_memberships m ON m.group_id=a.group_id WHERE a.role_id=r.id AND m.user_id=` + user + `)`
}

// appRoleNamesTx returns the names of the app's roles that each of users holds, in order.
func appRoleNamesTx(tx *sql.Tx, appID string, users []string) (map[string][]string, error) {
	direct, ids := inListSQL(`a.user_id`, users)
	member, _ := inListSQL(`m.user_id`, users)
	held, err := scanPairs(tx.Query(`SELECT a.user_id,r.name FROM app_roles r JOIN app_role_user_assignments a ON a.role_id=r.id WHERE r.app_id=? AND `+direct+`
 UNION SELECT m.user_id,r.name FROM app_roles r JOIN app_role_group_assignments g ON g.role_id=r.id JOIN live_group_memberships m ON m.group_id=g.group_id WHERE r.app_id=? AND `+member, appID, ids, appID, ids))
	if err != nil {
		return nil, err
	}
	names := map[string][]string{}
	for _, h := range held {
		names[h.systemID] = append(names[h.systemID], h.resourceID)
	}
	for _, n := range names {
		sort.Strings(n)
	}
	return names, nil
}

func appClaimsTx(tx *sql.Tx, userID, appID string) (AppClaims, error) {
	var c AppClaims
	if err := tx.QueryRow(`SELECT legacy_role_claim, groups_claim FROM app_registry WHERE id=?`, appID).Scan(&c.LegacyRole, &c.GroupsClaim); err != nil {
		return c, err
	}
	roles, err := appRoleNamesTx(tx, appID, []string{userID})
	if err != nil {
		return c, err
	}
	c.Roles = roles[userID]
	if c.GroupsClaim {
		// The app's allowed groups are the ones assigned to it or mapped to one of its
		// roles; the user's other groups are none of the app's business.
		groups, err := scanStrings(tx.Query(`SELECT DISTINCT g.name FROM directory_groups g JOIN live_group_memberships m ON m.group_id=g.id WHERE m.user_id=? AND (
 EXISTS(SELECT 1 FROM app_group_assignments a WHERE a.app_id=? AND a.group_id=g.id)
 OR EXISTS(SELECT 1 FROM app_role_group_assignments ra JOIN app_roles r ON r.id=ra.role_id WHERE r.app_id=? AND ra.group_id=g.id))`, userID, appID, appID))
		if err != nil {
			return c, err
		}
		sort.Strings(groups)
		c.Groups = groups
	}
	return c, nil
}

// UserAppClaims resolves the claims a token for clientID may carry about userID. A
// client with no app record yields nothing but the legacy role.
func (s *Store) UserAppClaims(userID, clientID string) (AppClaims, error) {
	tx, err := s.rdb.Begin()
	if err != nil {
		return AppClaims{}, err
	}
	defer tx.Rollback()
	names, err := appUsernamesTx(tx, []string{userID})
	if err != nil {
		return AppClaims{}, err
	}
	var appID string
	err = tx.QueryRow(`SELECT id FROM app_registry WHERE client_id=?`, clientID).Scan(&appID)
	if errors.Is(err, sql.ErrNoRows) {
		return AppClaims{Username: names[userID], LegacyRole: true}, tx.Commit()
	}
	if err != nil {
		return AppClaims{}, err
	}
	c, err := appClaimsTx(tx, userID, appID)
	if err != nil {
		return AppClaims{}, err
	}
	c.Username = names[userID]
	return c, tx.Commit()
}

// scimUserPayloadTx builds the SCIM profile for one provisioning connection. When the
// connection has an app, only that app's explicit roles are sent, even when it has
// no role definitions. Unmapped legacy systems keep their global-role contract.
func scimUserPayloadTx(tx *sql.Tx, u *User, active bool, systemID string) ([]byte, error) {
	profiles, err := scimUserPayloadsTx(tx, []*User{u}, active, systemID)
	return profiles[u.ID], err
}

// scimUserPayloadsTx is scimUserPayloadTx for each of users, by ID.
func scimUserPayloadsTx(tx *sql.Tx, users []*User, active bool, systemID string) (map[string][]byte, error) {
	profiles := make(map[string][]byte, len(users))
	if len(users) == 0 {
		return profiles, nil
	}
	var appID string
	err := tx.QueryRow(`SELECT id FROM app_registry WHERE system_id=?`, systemID).Scan(&appID)
	unmapped := errors.Is(err, sql.ErrNoRows)
	if err != nil && !unmapped {
		return nil, err
	}
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	names, err := appUsernamesTx(tx, ids)
	if err != nil {
		return nil, err
	}
	var roles map[string][]string
	if !unmapped {
		if roles, err = appRoleNamesTx(tx, appID, ids); err != nil {
			return nil, err
		}
	}
	// An app's own name and address of somebody put back after a restore are newer than ours.
	putBack := map[string]bool{}
	if !active {
		if putBack, err = putBackTx(tx, ids); err != nil {
			return nil, err
		}
	}
	for _, u := range users {
		if putBack[u.ID] {
			profiles[u.ID], err = putBackPayload(u.ID)
		} else if unmapped {
			profiles[u.ID], err = scimUserPayload(u, names[u.ID], active)
		} else {
			profiles[u.ID], err = scimUserPayloadWithRoles(u, names[u.ID], active, scimRoles(roles[u.ID]))
		}
		if err != nil {
			return nil, err
		}
	}
	return profiles, nil
}

func scimRoles(names []string) []scim.MultiValue {
	roles := make([]scim.MultiValue, 0, len(names))
	for i, r := range names {
		roles = append(roles, scim.MultiValue{Value: r, Primary: i == 0})
	}
	return roles
}

// refreshSyncEventProfileTx runs only for unfenced events selected by ClaimDueSyncEvents.
// Old persisted profiles must not reintroduce a global role, or a username that apps are no
// longer told (appUsernameSQL), after an upgrade or a manual recovery. A profile without a
// username stays without one, and so does everything about somebody who is gone. Preserve event
// identity, revision and effects (especially MFA resets); a held uncertain attempt is never
// selected or rewritten here.
func refreshSyncEventProfileTx(tx *sql.Tx, ev *AccountSyncEvent) error {
	switch ev.EventType {
	case "user.created", "user.updated", "user.deleted", "user.mfa_reset":
	default:
		return nil
	}
	if marked, err := putBackTx(tx, []string{ev.UserID}); err != nil || marked[ev.UserID] {
		return err // putBackPayload has nothing to refresh
	}
	var profile map[string]json.RawMessage
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &profile); err != nil {
		return err
	}
	if profile == nil {
		return errors.New("sync user profile must be a JSON object")
	}
	changed := false
	set := func(key string, value any) error {
		encoded, err := json.Marshal(value)
		if err == nil && string(profile[key]) != string(encoded) {
			profile[key], changed = encoded, true
		}
		return err
	}
	if _, named := profile["userName"]; named {
		names, err := appUsernamesTx(tx, []string{ev.UserID})
		if err != nil {
			return err
		}
		if name := names[ev.UserID]; name != "" {
			if err := set("userName", name); err != nil {
				return err
			}
		}
	}
	// An unmapped system keeps its roles (scimUserPayloadTx).
	var appID string
	err := tx.QueryRow(`SELECT id FROM app_registry WHERE system_id=?`, ev.SystemID).Scan(&appID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		held, err := appRoleNamesTx(tx, appID, []string{ev.UserID})
		if err != nil {
			return err
		}
		if err := set("roles", scimRoles(held[ev.UserID])); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	payload, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE account_sync_events SET payload_json=? WHERE id=?`, string(payload), ev.ID); err != nil {
		return err
	}
	ev.PayloadJSON = string(payload)
	return nil
}
