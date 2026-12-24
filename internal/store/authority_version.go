package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrSignInAgain refuses a session or second-factor step whose sign-in read the account
// before a role, delegation or account-holder change: the person signs in again.
var ErrSignInAgain = errors.New("the account changed during sign-in")

// AuthorityStamp names an authority version, for ProvenAuthority.
func AuthorityStamp(version int64) string { return "a" + strconv.FormatInt(version, 10) }

// authorityVersionSQL is the account's authority version: its user_authority row, or 0.
const authorityVersionSQL = `COALESCE((SELECT a.version FROM user_authority a WHERE a.user_id=users.id), 0)`

// authorityMatchSQL compares the authority version of the users row in scope with a
// ProvenAuthority argument pair. An empty stamp checks nothing: no server path passes one
// (each stamps the version it has just compared, authorityMoved), only test fixtures.
const authorityMatchSQL = `(?='' OR ('a' || CAST(` + authorityVersionSQL + ` AS TEXT))=?)`

// signInAgainTx reports whether a refused sign-in write failed only because the account's
// authority moved since the stamp was read.
func signInAgainTx(tx *sql.Tx, userID, stamp string) (bool, error) {
	if stamp == "" {
		return false, nil
	}
	var v int64
	if err := tx.QueryRow(`SELECT COALESCE((SELECT version FROM user_authority WHERE user_id=?), 0)`, userID).Scan(&v); err != nil {
		return false, err
	}
	return AuthorityStamp(v) != stamp, nil
}

// user_authority holds each account's authority version (no row is 0) and ended, the
// version up to which the account's sign-ins have been ended. It is its own table, not a
// users column: adding a column takes an exclusive lock on users, which a long reader would
// hold up and every sign-in would then queue behind. The triggers (authorityTriggers) raise
// version in the transaction of every change of rights read live per request. They fire on
// every writer, an older replica's included, but only this version's code ends the sign-ins
// and sets ended in the same transaction (endRaisedAuthorityTx). Where the two differ an
// older replica made the change; EndRaisedAuthority (start and the minute tick) ends those
// sign-ins.
const userAuthorityTableSQL = `CREATE TABLE IF NOT EXISTS user_authority (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, version BIGINT NOT NULL, ended BIGINT NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS user_authority_unended ON user_authority(user_id) WHERE ended<>version;
CREATE TABLE IF NOT EXISTS session_authority (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, version BIGINT NOT NULL)`

// sessionAuthoritySQL: session s was opened under its user's current authority version.
// session_authority records the version with every session this version creates. A session
// without a row (opened before the upgrade, or by an older replica during one) counts as
// version 0, the version every account has when migration 59 adds user_authority: the
// upgrade ends no session, and once an account's rights change, by any replica, its older
// sessions are refused at once, before EndRaisedAuthority ends them.
func sessionAuthoritySQL(s string) string {
	return `COALESCE((SELECT sa.version FROM session_authority sa WHERE sa.session_id=` + s + `.id),0)=COALESCE((SELECT ua.version FROM user_authority ua WHERE ua.user_id=` + s + `.user_id),0)`
}

// forwardAuthoritySQL: forward session f was opened under its user's current authority
// version. That is its login session's version while the login exists. A forward session may
// outlive its login; then it holds unless a change is still to be ended (ended<>version),
// because ending one deletes the forward sessions whose login is gone (endRaisedAuthorityTx).
func forwardAuthoritySQL(f string) string {
	return `COALESCE((SELECT ` + sessionAuthoritySQL("fl") + ` FROM sessions fl WHERE fl.id=` + f + `.session_id),
 NOT EXISTS(SELECT 1 FROM user_authority fu WHERE fu.user_id=` + f + `.user_id AND fu.ended<>fu.version))`
}

// recordSessionAuthorityTx records the authority version session id was opened under: the
// account's current one (CreateSessionForInteraction has just checked it against the
// sign-in's stamp), or for a workstation session the version of the browser session that
// approved it (source), so a stale approval yields a session no check accepts.
func recordSessionAuthorityTx(tx *sql.Tx, id, userID, source string) error {
	version := `COALESCE((SELECT version FROM user_authority WHERE user_id=?),0)`
	arg := userID
	if source != "" {
		version, arg = `COALESCE((SELECT version FROM session_authority WHERE session_id=?),0)`, source
	}
	_, err := tx.Exec(`INSERT INTO session_authority(session_id, version) SELECT ?, `+version+`
 ON CONFLICT(session_id) DO UPDATE SET version=excluded.version`, id, arg)
	return err
}

// signInAuthorityPostgresSQL adds the authority stamp a multi-step sign-in reads with its
// first step to the handle each later step finds: the OPAQUE login state, the second-factor
// token and the hosted passkey challenge. An empty stamp (an older replica's handle) counts
// as version 0, like a session without a row. migrateAuthorityVersion adds the same columns
// on SQLite.
const signInAuthorityPostgresSQL = `ALTER TABLE opaque_logins ADD COLUMN IF NOT EXISTS authority TEXT NOT NULL DEFAULT '';
ALTER TABLE mfa_tokens ADD COLUMN IF NOT EXISTS proven_authority TEXT NOT NULL DEFAULT '';
ALTER TABLE webauthn_challenges ADD COLUMN IF NOT EXISTS authority TEXT NOT NULL DEFAULT ''`

// authorityTrigger raises the authority version of the accounts a row change names. who
// selects them from users; ROW is each of rows (NEW, OLD) in turn. The account must still
// exist, so a row that goes with its user's deletion writes nothing.
type authorityTrigger struct {
	name, event, table, when string
	rows                     []string
	who                      string
	// holder: an account holder change. Everyone else's pending proofs end with the change
	// (endProofsSQL); a holder's links, passkey grant and recovery steps stay, because a
	// pending member made holder finishes the hand-over with them.
	holder bool
}

// authorityTriggers is every change of rights read live per request: the KyIdentity role,
// an administrative delegation, the account holder of an org, and for an administrator who
// holds an app role KyIdentity evaluates (identityAppRoles), directly or through a group.
// Deletes run before the row goes: a cascade from a deleted role or group must still see
// the rows beside it. A membership's end date changes a right only when it moves across
// now, in either direction; when it is reached, the due-expiry sweep (RunDueExpiries)
// deletes the row, and the delete raises.
func authorityTriggers() []authorityTrigger {
	changed := func(cols ...string) string {
		for i, c := range cols {
			cols[i] = `OLD.` + c + ` IS DISTINCT FROM NEW.` + c
		}
		return strings.Join(cols, " OR ")
	}
	listed := func(client, name string) string {
		roles := make([]string, len(identityAppRoles))
		for i, r := range identityAppRoles {
			roles[i] = r.sql(client, name)
		}
		return `(` + strings.Join(roles, " OR ") + `)`
	}
	const admin = `role='admin' AND id`
	held := ` AND EXISTS(SELECT 1 FROM app_roles r JOIN app_registry app ON app.id=r.app_id WHERE r.id=ROW.role_id AND ` + listed("app.client_id", "r.name") + `)`
	mapped := ` AND EXISTS(SELECT 1 FROM app_role_group_assignments ga JOIN app_roles r ON r.id=ga.role_id JOIN app_registry app ON app.id=r.app_id WHERE ga.group_id=ROW.group_id AND ` + listed("app.client_id", "r.name") + `)`
	holders := admin + ` IN (SELECT ua.user_id FROM app_role_user_assignments ua WHERE ua.role_id=ROW.id
 UNION SELECT m.user_id FROM app_role_group_assignments ga JOIN group_memberships m ON m.group_id=ga.group_id WHERE ga.role_id=ROW.id)
 AND EXISTS(SELECT 1 FROM app_registry app WHERE app.id=ROW.app_id AND ` + listed("app.client_id", "ROW.name") + `)`

	triggers := []authorityTrigger{
		{name: "users_authority_role", event: "AFTER UPDATE OF role", table: "users", when: changed("role"), rows: []string{"NEW"}, who: `id=ROW.id`},
		{name: "orgs_authority_holder", event: "AFTER UPDATE OF account_holder_user_id", table: "orgs", when: changed("account_holder_user_id"), rows: []string{"OLD", "NEW"}, who: `id=ROW.account_holder_user_id`, holder: true},
		{name: "app_roles_authority_update", event: "AFTER UPDATE OF name, app_id", table: "app_roles", when: changed("name", "app_id"), rows: []string{"OLD", "NEW"}, who: holders},
		{name: "app_roles_authority_delete", event: "BEFORE DELETE", table: "app_roles", rows: []string{"OLD"}, who: holders},
	}
	live := func(row string) string {
		return `(` + row + `.expires_at IS NULL OR ` + row + `.expires_at>unixepoch())`
	}
	for _, t := range []struct {
		table, key, who, when string
	}{
		{"admin_delegations", "admin_delegations", `id=ROW.user_id`, changed("user_id", "kind", "app_id")},
		{"app_role_user_assignments", "role_users", admin + `=ROW.user_id` + held, changed("role_id", "user_id")},
		{"app_role_group_assignments", "role_groups", admin + ` IN (SELECT m.user_id FROM group_memberships m WHERE m.group_id=ROW.group_id)` + held, changed("role_id", "group_id")},
		{"group_memberships", "group_members", admin + `=ROW.user_id` + mapped, changed("group_id", "user_id") + ` OR ` + live("OLD") + `<>` + live("NEW")},
	} {
		triggers = append(triggers,
			authorityTrigger{name: t.key + "_authority_insert", event: "AFTER INSERT", table: t.table, rows: []string{"NEW"}, who: t.who},
			authorityTrigger{name: t.key + "_authority_update", event: "AFTER UPDATE", table: t.table, when: t.when, rows: []string{"OLD", "NEW"}, who: t.who},
			authorityTrigger{name: t.key + "_authority_delete", event: "BEFORE DELETE", table: t.table, rows: []string{"OLD"}, who: t.who})
	}
	return triggers
}

// comparedChallenges are the WebAuthn challenges of a sign-in, whose finish compares the
// version of its first proof and answers sign_in_again.
const comparedChallenges = `'authenticate','hosted_authenticate'`

// endProofsSQL ends what lets the accounts named by who set a credential or enrol a device
// without a session, and carries no version to compare: activation and reset links,
// recovery codes, links and tickets with their unsent messages, device pairing tokens, and
// passkey, onboarding and recovery challenges. It runs in the change's own transaction, so
// whichever release writes the change, none outlives it. Rows are ended at their own
// creation time: the database clock may run behind a replica's.
func endProofsSQL(who string) string {
	in := `user_id IN (SELECT id FROM users WHERE ` + who + `)`
	return `UPDATE account_tokens SET expires_at=created_at WHERE used_at IS NULL AND ` + in + `;
 UPDATE device_pairing_tokens SET expires_at=created_at WHERE used_at IS NULL AND ` + in + `;
 UPDATE webauthn_challenges SET used_at=created_at WHERE used_at IS NULL AND purpose NOT IN (` + comparedChallenges + `) AND ` + in + `;
 DELETE FROM recovery_proofs WHERE ` + in + `;
 DELETE FROM recovery_outbox WHERE NOT notice AND ` + in + `; `
}

func (t authorityTrigger) body() string {
	var b strings.Builder
	for _, row := range t.rows {
		sql := `INSERT INTO user_authority(user_id, version) SELECT id, 1 FROM users WHERE ` + t.who +
			` ON CONFLICT(user_id) DO UPDATE SET version=user_authority.version+1; `
		if !t.holder {
			sql += endProofsSQL(t.who)
		}
		b.WriteString(strings.ReplaceAll(sql, "ROW.", row+"."))
	}
	return b.String()
}

func (t authorityTrigger) whenSQL() string {
	if t.when == "" {
		return ""
	}
	return ` WHEN (` + t.when + `)`
}

func migrateAuthorityVersion(tx *sql.Tx) error {
	// SQLite has no ADD COLUMN IF NOT EXISTS, and tests re-run migrations on a database
	// that already has them.
	for _, c := range [][2]string{{"opaque_logins", "authority"}, {"mfa_tokens", "proven_authority"}, {"webauthn_challenges", "authority"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
	var b strings.Builder
	b.WriteString(userAuthorityTableSQL + ";\n")
	for _, t := range authorityTriggers() {
		fmt.Fprintf(&b, "CREATE TRIGGER IF NOT EXISTS %s %s ON %s FOR EACH ROW%s BEGIN %sEND;\n", t.name, t.event, t.table, t.whenSQL(), t.body())
	}
	_, err := tx.Exec(b.String())
	return err
}

// migrateAuthorityVersionPostgres waits at most pgMigration52LockTimeout for each lock: while
// it waits, everything that needs the table queues behind it. A lock not free by then rolls
// the migration back, and applyMigration tries again after a pause, a bounded number of
// times. The columns come last: they need the only locks that stop reads (ACCESS EXCLUSIVE),
// so those are held no longer than the commit.
func migrateAuthorityVersionPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(userAuthorityTableSQL + ";\n")
	for _, t := range authorityTriggers() {
		result := "NULL"
		if strings.HasPrefix(t.event, "BEFORE") {
			result = "OLD" // NULL would cancel the delete.
		}
		fmt.Fprintf(&b, "CREATE OR REPLACE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %[2]sRETURN %[3]s; END $$;\nCREATE TRIGGER %[1]s %[4]s ON %[5]s FOR EACH ROW%[6]s EXECUTE FUNCTION %[1]s();\n",
			t.name, t.body(), result, t.event, t.table, t.whenSQL())
	}
	b.WriteString(signInAuthorityPostgresSQL)
	_, err := tx.Exec(b.String())
	return err
}

// endRaisedAuthorityTx ends what every account whose authority version moved past ended
// was proven under an older version: sessions (back-channel logout, their tokens, codes and
// grants with them) recorded under another version or none (sessionAuthoritySQL), tokens
// and forward-auth logins whose session is gone, and pending second-factor steps stamped
// with another; then it sets ended. Links and other session-less proofs ended with the
// change itself (endProofsSQL). A sign-in completed
// since the change carries the current version and stays. The claim is one UPDATE, so two
// passes at once (replicas, or a pass beside a change) take each account once: the second
// waits on the row and then finds it ended. Every change of rights this version makes ends
// the account's access itself and calls this to mark it; EndRaisedAuthority runs it for the
// changes an older replica made. It reports the accounts it took.
func endRaisedAuthorityTx(tx *sql.Tx, now time.Time) ([]string, error) {
	rows, err := tx.Query(`UPDATE user_authority SET ended=version WHERE ended<>version RETURNING user_id, version`)
	if err != nil {
		return nil, err
	}
	raised := map[string]int64{}
	for rows.Next() {
		var id string
		var v int64
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return nil, err
		}
		raised[id] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(raised))
	for id := range raised {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		// An app may have kept a login for the organisation's sake whose session is gone.
		if err := settleLogoutReasonTx(tx, now, logoutRightsChanged, `user_id=? AND NOT EXISTS(SELECT 1 FROM sessions s WHERE s.id=logout_deliveries.session_id)`, id); err != nil {
			return nil, err
		}
		if _, err := revokeSessionsTx(tx, now, logoutRightsChanged, keptLinksOf(id), `user_id=? AND COALESCE((SELECT sa.version FROM session_authority sa WHERE sa.session_id=sessions.id),0)<>?`, id, raised[id]); err != nil {
			return nil, err
		}
		// No session names these: they were issued before sessions were recorded, or outlived
		// theirs.
		if _, err := tx.Exec(`UPDATE issued_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND session_id IS NULL`, now, id); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM forward_sessions WHERE user_id=? AND NOT EXISTS(SELECT 1 FROM sessions s WHERE s.id=forward_sessions.session_id)`, id); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE mfa_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL AND proven_authority<>?`, now, id, AuthorityStamp(raised[id])); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// EndRaisedAuthority ends the sign-ins of accounts whose rights an older replica changed
// without ending them (a rolling update): the triggers raised their version, and nothing
// set ended. It runs at start and on the minute tick, on every replica, with no lease
// (endRaisedAuthorityTx claims each account once). It reports how many it ended.
func (p *PlatformStore) EndRaisedAuthority(now time.Time) (int, error) {
	var ended []string
	err := p.s.auditedTx(nil, func(tx *sql.Tx) error {
		var err error
		ended, err = endRaisedAuthorityTx(tx, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	for _, id := range ended {
		log.Printf(`{"level":"INFO","component":"authority","event":"sign_ins_ended","userId":%q}`, id)
	}
	return len(ended), nil
}
