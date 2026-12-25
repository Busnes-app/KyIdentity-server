package store

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

// Suite group revisions (docs/SUITE-DIRECTORY.md, "Groups across orgs"): one install-wide
// counter that orders every change to a suite group's entry, so an app reads the groups of
// every org it serves in one paged call (GET /api/suite/groups?since=).
//
// Writers never take the counter. A trigger on each table an entry is built from clears the
// revision (NULL) of every group whose entry it may change. The bulk reader then stamps the
// cleared rows with the next revisions in one short write transaction: stamps are
// serialised (one SQLite writer, one Postgres writer lock), so revisions rise in commit
// order and a reader holding a cursor never misses a later stamp. A change written while a
// reader pages is stamped by the next read. Expiries reach the feed when the expiry sweep
// deletes the row.

// SuiteGroupRevisionSetting holds the last revision stamped.
const SuiteGroupRevisionSetting = "suite_group_revision"

// Each mark clears the revision of the groups a row change may alter; ROW is the changed
// row (NEW, or OLD on delete).
const clearRevisionSQL = `UPDATE suite_groups SET revision=NULL WHERE revision IS NOT NULL`

func markGroup(col string) string { return clearRevisionSQL + ` AND group_id=ROW.` + col }

// markUser: a user's groups. Membership, role, status and app access all change their entries.
func markUser(col string) string {
	return clearRevisionSQL + ` AND group_id IN (SELECT group_id FROM group_memberships WHERE user_id=ROW.` + col + `)`
}

// markMembers: the groups of every member of a group, whose app access a group assignment changes.
func markMembers(col string) string {
	return clearRevisionSQL + ` AND group_id IN (SELECT b.group_id FROM group_memberships a JOIN group_memberships b ON b.user_id=a.user_id WHERE a.group_id=ROW.` + col + `)`
}

func markOrg(col string) string { return clearRevisionSQL + ` AND org_id=ROW.` + col }

type suiteMark struct {
	name, event, table string
	marks              []string
}

// suiteMarks are the row changes that can alter a suite group entry: its name, state and
// app switches (suite_groups itself, set by SetSuiteGroup and tombstoneSuiteGroupTx), its
// org's visibility and apps, and its members (membership, role, status, end, app access,
// erasure, which deletes the user and so its memberships).
var suiteMarks = []suiteMark{
	{"sgr_member_insert", "AFTER INSERT", "group_memberships", []string{markUser("user_id")}},
	{"sgr_member_update", "AFTER UPDATE", "group_memberships", []string{markUser("user_id")}},
	{"sgr_member_delete", "AFTER DELETE", "group_memberships", []string{markGroup("group_id"), markUser("user_id")}},
	{"sgr_user_update", "AFTER UPDATE OF role,status,pending,ends_at,org_id", "users", []string{markUser("id")}},
	{"sgr_group_rename", "AFTER UPDATE OF name", "directory_groups", []string{markGroup("id")}},
	{"sgr_direct_insert", "AFTER INSERT", "app_user_assignments", []string{markUser("user_id")}},
	{"sgr_direct_update", "AFTER UPDATE", "app_user_assignments", []string{markUser("user_id")}},
	{"sgr_direct_delete", "AFTER DELETE", "app_user_assignments", []string{markUser("user_id")}},
	{"sgr_assign_insert", "AFTER INSERT", "app_group_assignments", []string{markMembers("group_id")}},
	{"sgr_assign_delete", "AFTER DELETE", "app_group_assignments", []string{markMembers("group_id")}},
	{"sgr_org_apps_insert", "AFTER INSERT", "org_apps", []string{markOrg("org_id")}},
	{"sgr_org_apps_update", "AFTER UPDATE OF enabled,access_mode", "org_apps", []string{markOrg("org_id")}},
	{"sgr_org_apps_delete", "AFTER DELETE", "org_apps", []string{markOrg("org_id")}},
	{"sgr_org_update", "AFTER UPDATE OF status,all_apps,kind", "orgs", []string{markOrg("id")}},
	// Install-wide app settings change every org's entries; they are rare. A client
	// re-created under its old ID inserts its registry row again.
	{"sgr_registry_insert", "AFTER INSERT", "app_registry", []string{clearRevisionSQL}},
	{"sgr_registry_update", "AFTER UPDATE OF client_id,access_mode,enabled", "app_registry", []string{clearRevisionSQL}},
	{"sgr_client_update", "AFTER UPDATE OF enabled", "oauth_clients", []string{clearRevisionSQL}},
}

func (m suiteMark) statements() string {
	row := "NEW."
	if strings.HasSuffix(m.event, "DELETE") {
		row = "OLD."
	}
	return strings.ReplaceAll(strings.Join(m.marks, "; "), "ROW.", row) + "; "
}

const suiteRevisionColumnsSQL = `CREATE INDEX suite_groups_revision ON suite_groups(revision,group_id);
CREATE INDEX suite_groups_unstamped ON suite_groups(group_id) WHERE revision IS NULL;
`

func migrateSuiteGroupRevisions(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('suite_groups') WHERE name='revision'`).Scan(&n); err != nil || n == 1 {
		return err
	}
	var b strings.Builder
	b.WriteString(`ALTER TABLE suite_groups ADD COLUMN revision INTEGER;
` + suiteRevisionColumnsSQL)
	for _, m := range suiteMarks {
		fmt.Fprintf(&b, "CREATE TRIGGER %s %s ON %s FOR EACH ROW BEGIN %sEND;\n", m.name, m.event, m.table, m.statements())
	}
	_, err := tx.Exec(b.String())
	return err
}

func migrateSuiteGroupRevisionsPostgres(tx *sql.Tx) error {
	var b strings.Builder
	b.WriteString(`ALTER TABLE suite_groups ADD COLUMN revision BIGINT;
` + suiteRevisionColumnsSQL)
	for _, m := range suiteMarks {
		fmt.Fprintf(&b, "CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %[2]sRETURN NULL; END $$;\nCREATE TRIGGER %[1]s %[3]s ON %[4]s FOR EACH ROW EXECUTE FUNCTION %[1]s();\n", m.name, m.statements(), m.event, m.table)
	}
	_, err := tx.Exec(b.String())
	return err
}

// stampSuiteGroups gives every group whose revision was cleared the next revisions, in
// group_id order. It writes only when there is something to stamp.
func (s *Store) stampSuiteGroups() error {
	var pending bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM suite_groups WHERE revision IS NULL)`).Scan(&pending); err != nil || !pending {
		return err
	}
	return s.inTx(func(tx *sql.Tx) error {
		var last string
		if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'0')`, SuiteGroupRevisionSetting).Scan(&last); err != nil {
			return err
		}
		base, err := strconv.ParseInt(last, 10, 64)
		if err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE suite_groups SET revision=?+r.n FROM
 (SELECT group_id,ROW_NUMBER() OVER (ORDER BY group_id) n FROM suite_groups WHERE revision IS NULL) r
 WHERE suite_groups.group_id=r.group_id`, base)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		return setSetting(tx, SuiteGroupRevisionSetting, strconv.FormatInt(base+n, 10))
	})
}

// SuiteGroupChange is one entry of the bulk groups feed: a full snapshot of the group as
// GET /api/suite/groups?org_id= lists it, with its org and revision.
type SuiteGroupChange struct {
	OrgID string `json:"org_id"`
	SuiteGroup
	Revision int64 `json:"revision"`
}

// SuiteGroupChanges lists the calling client's suite groups across every org it is told
// about (as SuiteOrgs), ordered by (revision, group_id) after the cursor (afterRevision,
// afterID), or with afterID "" after revision afterRevision. At most limit entries.
func (p *PlatformStore) SuiteGroupChanges(clientID string, afterRevision int64, afterID string, limit int) ([]SuiteGroupChange, error) {
	out := []SuiteGroupChange{}
	def, ok := suiteGroupDefault(clientID)
	if !ok {
		return out, nil
	}
	app, err := p.s.suiteAppID(clientID)
	if err != nil || app == "" {
		return out, err
	}
	if err := p.s.stampSuiteGroups(); err != nil {
		return nil, err
	}
	tx, err := p.s.rdb.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT s.org_id,s.group_id,COALESCE(g.name,s.name),s.slug,`+suiteGroupActiveSQL+`,s.revision
 FROM suite_groups s JOIN orgs o ON o.id=s.org_id LEFT JOIN directory_groups g ON g.id=s.group_id
 LEFT JOIN suite_group_apps a ON a.group_id=s.group_id AND a.client_id=?
 WHERE `+suiteOrgVisibleSQL+` AND (s.revision,s.group_id)>(?,?) AND (?<>'' OR s.revision>?)
 ORDER BY s.revision,s.group_id LIMIT ?`, clientID, def, clientID, app, afterRevision, afterID, afterID, afterRevision, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c SuiteGroupChange
		var active bool
		if err = rows.Scan(&c.OrgID, &c.ID, &c.Name, &c.Slug, &active, &c.Revision); err != nil {
			rows.Close()
			return nil, err
		}
		c.State, c.Members = "archived", []string{}
		if active {
			c.State = "active"
		}
		out = append(out, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].State == "active" {
			if out[i].Members, err = suiteGroupMembersTx(tx, out[i].OrgID, out[i].ID, clientID); err != nil {
				return nil, err
			}
		}
	}
	return out, tx.Commit()
}
