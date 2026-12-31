package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// Delete everything (tenancy design, amendment 2026-11-21). Multi-tenant only: the API
// refuses it in a single-tenant install, and the triggers refuse it for the default org.

// erasureGrace is the export window the other members of a holder's org get. A
// variable only so a test can make it pass.
var erasureGrace = 7 * 24 * time.Hour

var (
	// ErrOrgErased: the account holder asked for Delete everything; nothing takes it back.
	ErrOrgErased = errors.New("store: the account holder deleted this org")
	// ErrAccountHolder: the account holder cannot be deleted, disabled or ended.
	ErrAccountHolder = errors.New("store: the account holder cannot be removed")
	// ErrErasureStepUp: no live step-up grant with a second factor for this operation.
	ErrErasureStepUp = errors.New("store: erasure needs a step-up with a second factor")
	// ErrErasureRefused: the account cannot erase itself (staff, default org, pending, or
	// an org that is not active).
	ErrErasureRefused = errors.New("store: this account cannot be erased")
)

const (
	msgErased       = "the account holder deleted this org; it cannot be undone"
	msgErasureAsk   = "only the holder of an active person or household org asks, immediate exactly when no other member is live"
	msgErasureKept  = "erasure records are never changed or deleted"
	msgErasedReused = "an erased subject is never reused"
)

// otherMemberSQL: org has a member other than holder who is pending or may still sign in
// (SQL expressions or placeholders). One with an end date counts until then: they may export.
func otherMemberSQL(org, holder, now string) string {
	return `EXISTS(SELECT 1 FROM users u WHERE u.org_id=` + org + ` AND u.id<>` + holder + ` AND ` + otherMemberRow("u", now) + `)`
}

func otherMemberRow(u, now string) string {
	return `(` + u + `.pending OR ` + u + `.status='active') AND (` + u + `.ends_at IS NULL OR ` + u + `.ends_at>` + now + `)`
}

// otherLiveSQL is otherMemberSQL as the triggers before schema version 79 have it: a member
// with any end date doesn't count.
func otherLiveSQL(org, holder string) string {
	return `EXISTS(SELECT 1 FROM users u WHERE u.org_id=` + org + ` AND u.id<>` + holder + ` AND ` + liveHolder("u") + `)`
}

// holderErasedSQL is the named path holder_erased: the holder asked, with nobody else live.
var holderErasedSQL = `EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=OLD.id AND e.immediate AND NOT ` + otherLiveSQL("OLD.id", "e.holder_user_id") + `)`

func erasureTriggers(now string) []tenancyTrigger {
	return []tenancyTrigger{
		// T's status_bad_change and holder_bad_change, each with holder_erased beside its own path.
		{"orgs_account_holder_update", "BEFORE UPDATE OF account_holder_user_id", "orgs", `NEW.account_holder_user_id IS DISTINCT FROM OLD.account_holder_user_id AND CASE WHEN NEW.account_holder_user_id IS NULL
 THEN NOT (NEW.status='deleted' AND (OLD.status='deletion_scheduled' OR OLD.status='active' AND ` + holderErasedSQL + `))
 ELSE NOT EXISTS(SELECT 1 FROM users u WHERE u.id=NEW.account_holder_user_id AND u.org_id=NEW.id AND ` + liveHolder("u") + `) END`, msgHolderNotLive},
		{"orgs_status", "BEFORE UPDATE OF status", "orgs", `NEW.status IS DISTINCT FROM OLD.status AND (OLD.status='deleted' OR NEW.status='deleted'
 AND NOT (OLD.status='deletion_scheduled' AND OLD.delete_after IS NOT NULL AND OLD.delete_after<=` + now + `)
 AND NOT (OLD.status='active' AND ` + holderErasedSQL + `))`, msgDeleted},
		{"orgs_erasure_held", "BEFORE UPDATE", "orgs", `OLD.status='deletion_scheduled' AND EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=OLD.id)
 AND ((NEW.status IS DISTINCT FROM OLD.status AND NEW.status<>'deleted') OR NEW.delete_after IS DISTINCT FROM OLD.delete_after)`, msgErased},
		{"org_erasures_holder", "BEFORE INSERT", "org_erasures", `NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.account_holder_user_id=NEW.holder_user_id AND o.status='active' AND o.kind IN ('person','household'))
 OR (NEW.immediate) <> (NOT ` + otherLiveSQL("NEW.org_id", "NEW.holder_user_id") + `)`, msgErasureAsk},
		{"org_erasures_kept_update", "BEFORE UPDATE", "org_erasures", "TRUE", msgErasureKept},
		{"org_erasures_kept_delete", "BEFORE DELETE", "org_erasures", "TRUE", msgErasureKept},
		{"erased_subjects_kept_update", "BEFORE UPDATE", "erased_subjects", "TRUE", msgErasureKept},
		{"erased_subjects_kept_delete", "BEFORE DELETE", "erased_subjects", "TRUE", msgErasureKept},
		{"users_erased_subject", "BEFORE INSERT", "users", `EXISTS(SELECT 1 FROM erased_subjects WHERE subject=NEW.id)`, msgErasedReused},
		{"erase_notices_org_exists", "BEFORE INSERT", "erase_notices", tenancyRefusals(now)["org_missing"], msgOrgMissing},
		{"erase_notices_org_immutable", "BEFORE UPDATE OF org_id", "erase_notices", tenancyRefusals(now)["org_changed"], msgOrgChanged},
	}
}

func erasureTablesSQL(ts, num string) string {
	return `CREATE TABLE IF NOT EXISTS org_erasures (org_id TEXT PRIMARY KEY REFERENCES orgs(id), holder_user_id TEXT NOT NULL,
 immediate BOOLEAN NOT NULL, requested_at ` + ts + ` NOT NULL);
CREATE TABLE IF NOT EXISTS erased_subjects (subject TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id),
 revision ` + num + ` NOT NULL UNIQUE, erased_at ` + ts + ` NOT NULL);
CREATE TABLE IF NOT EXISTS erase_notices (org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 attempts ` + num + ` NOT NULL DEFAULT 0, next_attempt_at ` + ts + ` NOT NULL, PRIMARY KEY (org_id, user_id));
`
}

func migrateErasure(tx *sql.Tx) error {
	var b strings.Builder
	b.WriteString(erasureTablesSQL("DATETIME", "INTEGER") + "DROP TRIGGER IF EXISTS orgs_account_holder_update;\nDROP TRIGGER IF EXISTS orgs_status;\n")
	for _, t := range erasureTriggers("unixepoch()") {
		b.WriteString(sqliteTriggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

func migrateErasurePostgres(tx *sql.Tx) error {
	var b strings.Builder
	b.WriteString(erasureTablesSQL("TIMESTAMPTZ", "BIGINT"))
	for _, n := range []string{"orgs_account_holder_update", "orgs_status"} {
		fmt.Fprintf(&b, "DROP TRIGGER %[1]s ON orgs;\nDROP FUNCTION %[1]s();\n", n)
	}
	for _, t := range erasureTriggers(`extract(epoch from now())`) {
		b.WriteString(pgTriggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

// migrateDeletedAccounts adds the record of whose account an org deleted, for CheckPurge.
// A trigger writes it, so every path does, an older replica included; erased accounts are in
// erased_subjects instead. It is never taken back and outlives the org's rows, as
// erased_subjects does. The ID is random and names nobody.
const (
	deletedAccountsTableSQL = `CREATE TABLE IF NOT EXISTS deleted_accounts (user_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id));
CREATE INDEX IF NOT EXISTS idx_deleted_accounts_org ON deleted_accounts(org_id);
`
	deletedAccountSQL = `INSERT INTO deleted_accounts(user_id,org_id) SELECT OLD.id,OLD.org_id WHERE NOT EXISTS(SELECT 1 FROM erased_subjects WHERE subject=OLD.id) ON CONFLICT DO NOTHING;`
)

func migrateDeletedAccounts(tx *sql.Tx) error {
	_, err := tx.Exec(deletedAccountsTableSQL + `CREATE TRIGGER IF NOT EXISTS users_deleted_account AFTER DELETE ON users FOR EACH ROW
 BEGIN ` + deletedAccountSQL + ` END;`)
	return err
}

func migrateDeletedAccountsPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	_, err := tx.Exec(deletedAccountsTableSQL + `CREATE OR REPLACE FUNCTION users_deleted_account() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 ` + deletedAccountSQL + `
 RETURN NULL; END $$;
CREATE TRIGGER users_deleted_account AFTER DELETE ON users FOR EACH ROW EXECUTE FUNCTION users_deleted_account();`)
	return err
}

// migrateEarlierDeletedAccounts fills deleted_accounts once with the accounts deleted before
// version 69, from sync_resource_state, which outlives them. In a customer or staff org such a
// row proves an account: every writer takes the org from the users row, or copies it from a row
// that did (resourceOrgTx), and refuses an ID it knows nowhere. Only the default org takes unknown
// IDs, so it is left out; it never gets an erasure order (suiteOrgVisibleSQL). The revision says
// nothing: a deletion told an app that had no row for the person at revision 0, and a resync
// raises it. IDs are random and never reused, and a users row leaves by deletion alone, so a
// removal on record of somebody who has no account now is a deletion; disabling keeps the account.
// Whoever has no removal on record, or whose rows name more than one org, stays unknown, and
// CheckPurge goes on refusing them. A deleted org's rows count: they are kept (orgKeptTables).
// Rows are only added, and the version 69 trigger records a deletion that runs beside this.
func migrateEarlierDeletedAccounts(tx *sql.Tx) error {
	_, err := tx.Exec(`INSERT INTO deleted_accounts(user_id,org_id)
 SELECT st.resource_id,MIN(st.org_id) FROM sync_resource_state st
 WHERE st.kind='user' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=st.resource_id)
 GROUP BY st.resource_id
 HAVING COUNT(DISTINCT st.org_id)=1 AND SUM(CASE WHEN st.active THEN 0 ELSE 1 END)>0
 AND MIN(st.org_id) IN (SELECT id FROM orgs WHERE kind<>'default')
 ON CONFLICT DO NOTHING`)
	return err
}

// erasureError maps the triggers' refusals to the store's errors.
func erasureError(err error) error {
	switch {
	case err == nil:
		return nil
	case strings.Contains(err.Error(), msgErased), strings.Contains(err.Error(), msgErasureAskCustomer):
		return ErrOrgErased
	case strings.Contains(err.Error(), msgHolder):
		return ErrAccountHolder
	}
	return err
}

// Erasure is what Delete everything did.
type Erasure struct {
	Holder      bool // the account holder's request, for the whole org
	Deleted     bool // the org is deleted now (a holder alone), or the member is
	DeleteAfter time.Time
	// Notices: the other activated members owed a mail that the org will be deleted,
	// queued in erase_notices for SendEraseNotices.
	Notices int
}

// Erase is the Delete everything button for the signed-in user. It spends their step-up
// grant (hash, for this session and operation) only if it proved a second factor, all in
// the erasure's transaction. The account holder erases the org; any other member only
// themselves. audit is written in the org's log, or as a platform row when the org's rows
// go with it.
func (o *OrgStore) Erase(userID, sessionID, grantHash, operation string, audit *AuditEvent) (*Erasure, error) {
	tx, err := o.s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	res, err := tx.Exec(`UPDATE step_up_tokens SET used_at=? WHERE token_hash=? AND user_id=? AND session_id=? AND operation=? AND used_at IS NULL AND expires_at>?
 AND factor_method IN ('totp','push','webauthn')
 AND EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=step_up_tokens.session_id AND s.expires_at>? AND u.org_id=? AND u.status='active' AND `+sessionAuthoritySQL("s")+`)`,
		now, grantHash, userID, sessionID, operation, now, now, o.org)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err == nil {
			err = ErrErasureStepUp
		}
		return nil, err
	}
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, o.org, userID))
	if err != nil {
		return nil, err
	}
	var kind, status, holder string
	err = tx.QueryRow(`SELECT kind,status,COALESCE(account_holder_user_id,'') FROM orgs WHERE id=?`, o.org).Scan(&kind, &status, &holder)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Role != "user" || u.Pending || u.Status != "active" || status != "active" || kind != customerKind {
		return nil, ErrErasureRefused
	}
	out := &Erasure{Holder: holder == userID}
	if !out.Holder {
		setAuditDetails(audit, map[string]any{"scope": "self"})
		naming, err := auditNaming(context.Background(), tx, o.org, []*User{u}, time.Time{})
		if err != nil {
			return nil, err
		}
		if err := o.s.eraseUsersTx(tx, o.org, []*User{u}, naming, false, []*AuditEvent{audit}, now); err != nil {
			return nil, err
		}
		if err := queuePlatformEventTx(tx, o.org, "org.member_changed", u.ID, "removed", now); err != nil {
			return nil, err
		}
		out.Deleted = true
		return out, tx.Commit()
	}
	var others bool
	if err := tx.QueryRow(`SELECT `+otherMemberSQL("?", "?", "unixepoch()"), o.org, userID).Scan(&others); err != nil {
		return nil, err
	}
	if audit != nil {
		audit.TargetID, audit.TargetType = o.org, "org"
	}
	setAuditDetails(audit, map[string]any{"scope": "org", "orgId": o.org, "immediate": !others})
	if !others {
		if err := askErasureTx(tx, o.org, userID, true, now); err != nil {
			return nil, err
		}
		if err := o.s.deleteOrgTx(tx, o.org, audit, now); err != nil {
			return nil, err
		}
		out.Deleted = true
		return out, tx.Commit()
	}
	if out.Notices, out.DeleteAfter, err = scheduleErasureTx(tx, o.org, userID, now); err != nil {
		return nil, err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// askErasureTx records that holder asked for the erasure of org.
func askErasureTx(tx *sql.Tx, org, holder string, immediate bool, now time.Time) error {
	_, err := tx.Exec(`INSERT INTO org_erasures(org_id,holder_user_id,immediate,requested_at) VALUES(?,?,?,?)`, org, holder, immediate, now)
	return erasureError(err)
}

// scheduleErasureTx is holder's request while org has other members: they are owed a notice
// and may export for erasureGrace, and FinishDueErasures then deletes the org. The org stops
// as a suspension does: every grant of every member ends now.
func scheduleErasureTx(tx *sql.Tx, org, holder string, now time.Time) (notices int, after time.Time, err error) {
	if err := askErasureTx(tx, org, holder, false, now); err != nil {
		return 0, after, err
	}
	if notices, err = queueDeletionNoticesTx(tx, org, now); err != nil {
		return 0, after, err
	}
	if err := endOrgAccessTx(tx, org, now); err != nil {
		return 0, after, err
	}
	after = now.Add(erasureGrace).Truncate(time.Second)
	if _, err := tx.Exec(`UPDATE orgs SET status='deletion_scheduled',status_reason='',delete_after=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`,
		after.Unix(), now, org); err != nil {
		return 0, after, erasureError(err)
	}
	return notices, after, queuePlatformEventTx(tx, org, "org.deletion_scheduled", "", "", now)
}

func setAuditDetails(audit *AuditEvent, details map[string]any) {
	if audit != nil {
		b, _ := json.Marshal(details)
		audit.DetailsJSON = string(b)
	}
}

// ErasureScope is what the signed-in user's Delete everything would delete.
type ErasureScope struct {
	Holder bool `json:"holder"`
	// OtherMembers may sign in to export until the deletion; an invited person can't.
	OtherMembers int `json:"otherMembers"`
	// Waits: the deletion comes erasureGrace later, as Erase does it with anybody else in the
	// org, an open invitation included.
	Waits bool `json:"waits"`
}

// ErasureScope answers for the button; ErrErasureRefused when it does not apply.
func (o *OrgStore) ErasureScope(userID string) (*ErasureScope, error) {
	u, err := o.GetUserByID(userID)
	if err != nil {
		return nil, err
	}
	var kind, status, holder string
	var others int
	var waits bool
	err = o.s.db.QueryRow(`SELECT kind,status,COALESCE(account_holder_user_id,''),
 (SELECT COUNT(*) FROM users u WHERE u.org_id=orgs.id AND u.id<>? AND NOT u.pending AND `+otherMemberRow("u", "unixepoch()")+`),
 `+otherMemberSQL("orgs.id", "?", "unixepoch()")+` FROM orgs WHERE id=?`, userID, userID, o.org).Scan(&kind, &status, &holder, &others, &waits)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Role != "user" || u.Pending || u.Status != "active" || status != "active" || kind != customerKind {
		return nil, ErrErasureRefused
	}
	if holder != userID {
		return &ErasureScope{}, nil
	}
	return &ErasureScope{Holder: true, OtherMembers: others, Waits: waits}, nil
}

// eraseUsersTx deletes accounts of org and tells every app to delete their data: user.erased
// to every enabled suite webhook, held or not (as deletion's fan-out), and user.deleted to
// generic SCIM and AD, which only disable. Every payload is the bare inactive user.
//
// Audit rows and alerts that name them go too: as actor or target, or in an audit row's
// details (naming, from auditNaming), and alerts keyed by them, whose text names them.
// keepActs leaves what administrators did. audits are written while the users still name the org.
func (s *Store) eraseUsersTx(tx *sql.Tx, org string, users []*User, naming map[string][]string, keepActs bool, audits []*AuditEvent, now time.Time) error {
	var ids, names, rows []string
	for _, u := range users {
		ids, names, rows = append(ids, u.ID), append(names, personNames(u)...), append(rows, naming[u.ID]...)
	}
	if err := s.offboardErasedTx(tx, org, ids, now); err != nil {
		return err
	}
	acts := ``
	if keepActs {
		acts = ` AND NOT ` + administrativeAct
	}
	for _, column := range []string{"actor_id", "target_id"} {
		theirs, list := inListSQL(column, names)
		if _, err := tx.Exec(`DELETE FROM audit_events WHERE org_id=? AND `+theirs+acts, org, list); err != nil {
			return err
		}
	}
	for chunk := range slices.Chunk(rows, 500) {
		theirs, list := inListSQL(`id`, chunk)
		if _, err := tx.Exec(`DELETE FROM audit_events WHERE org_id=? AND `+theirs+acts, org, list); err != nil {
			return err
		}
	}
	theirs, list := inListSQL(`user_id`, ids)
	if _, err := tx.Exec(`DELETE FROM logouts_given_up WHERE org_id=? AND `+theirs, org, list); err != nil {
		return err
	}
	theirs, list = inListSQL(`key`, names)
	if _, err := tx.Exec(`DELETE FROM alerts WHERE org_id=? AND `+theirs, org, list); err != nil {
		return err
	}
	for _, audit := range audits {
		if err := recordAuditInOrgTx(tx, org, audit); err != nil {
			return err
		}
	}
	theirs, list = inListSQL(`target`, ids)
	if _, err := tx.Exec(`DELETE FROM reserved_name_exceptions WHERE org_id=? AND `+theirs, org, list); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.retireAccountAddressesTx(tx, org, id, now); err != nil {
			return err
		}
	}
	theirs, list = inListSQL(`id`, ids)
	if _, err := tx.Exec(`DELETE FROM users WHERE org_id=? AND `+theirs, org, list); err != nil {
		return erasureError(err)
	}
	return reconcileOrgProvisioningTx(tx, now, org)
}

// personKeys are the audit detail keys whose values name a person.
var personKeys = map[string]bool{"member": true, "members": true, "user": true, "users": true, "userId": true, "userIds": true, "user_id": true,
	"username": true, "usernames": true, "email": true, "emails": true, "recipients": true, "principalId": true}

// namedPeople returns the users details names, once each: who maps a name to its user, and
// only an exact value under a personKeys key counts, at any depth. So a username such as
// "user" never takes other people's rows.
func namedPeople(details string, who map[string]string) []string {
	var v any
	if json.Unmarshal([]byte(details), &v) != nil {
		return nil
	}
	var out []string
	var walk func(v any, person bool)
	walk = func(v any, person bool) {
		switch v := v.(type) {
		case string:
			if user, ok := who[v]; ok && person && !slices.Contains(out, user) {
				out = append(out, user)
			}
		case []any:
			for _, e := range v {
				walk(e, person)
			}
		case map[string]any:
			for k, e := range v {
				walk(e, personKeys[k])
			}
		}
	}
	walk(v, false)
	return out
}

// offboardErasedTx ends the access of each of users, queuing the back-channel logouts owed, and tells
// every connector, then tombstones the subjects. A self-hosted server's apps know no erasure
// (docs/PROVISIONING.md): they get user.deleted, and nobody is listed. The provisioning and logout rows stay, as
// for any deleted user, so delivery and its evidence outlive the account.
func (s *Store) offboardErasedTx(tx *sql.Tx, org string, users []string, now time.Time) error {
	if len(users) == 0 {
		return nil
	}
	if err := revokeUsersAccessTx(tx, users, logoutAccountDeleted, now); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT id,system_type IN ` + signedWebhookTypes + ` FROM paired_systems WHERE status<>'disabled' ORDER BY id`)
	if err != nil {
		return err
	}
	type system struct {
		id      string
		webhook bool
	}
	var systems []system
	for rows.Next() {
		var s system
		if err := rows.Scan(&s.id, &s.webhook); err != nil {
			rows.Close()
			return err
		}
		systems = append(systems, s)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var hosted bool
	if err := tx.QueryRow(`SELECT kind<>'default' FROM orgs WHERE id=?`, org).Scan(&hosted); err != nil {
		return err
	}
	for _, sys := range systems {
		states := make([]desiredState, len(users))
		for i, id := range users {
			states[i] = desiredState{systemID: sys.id, resourceID: id, kind: "user", payload: scimInactivePayload(id), deleted: true,
				erased: hosted && sys.webhook}
		}
		if err := queueDesiredStatesTx(tx, states, now); err != nil {
			return err
		}
	}
	if hosted {
		if err := s.tombstoneTx(tx, org, users, now); err != nil {
			return err
		}
	}
	// A disabled connector hears nothing now: what its app confirmed was an earlier removal, and
	// ReplayRemovals tells it of this one once it is enabled.
	theirs, ids := inListSQL(`resource_id`, users)
	if _, err := tx.Exec(`UPDATE sync_resource_state SET removed_at=?,offboarded_at=NULL WHERE org_id=? AND kind='user' AND NOT active
 AND system_id IN (SELECT id FROM paired_systems WHERE status='disabled') AND `+theirs, now, org, ids); err != nil {
		return err
	}
	theirs, ids = inListSQL(`user_id`, users)
	// Delivered profiles hold the name and email. An attempt in flight keeps its payload:
	// held evidence is never rewritten. forgetProfileTx takes them out once it ends.
	_, err = tx.Exec(`DELETE FROM account_sync_events WHERE org_id=? AND `+theirs+` AND status='delivered'`, org, ids)
	return err
}

// tombstoneTx lists each of subjects as erased, once, with a revision of its own. Two orgs may
// erase side by side on Postgres, so the list has a lock of its own: a reader that has seen a
// revision never misses a lower one.
func (s *Store) tombstoneTx(tx *sql.Tx, org string, subjects []string, now time.Time) error {
	if s.postgres {
		hi, lo := pgdialect.RequestLockKey(s.writerKey, "", "erased_subjects")
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(?, ?)`, hi, lo); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`INSERT INTO erased_subjects(subject,org_id,revision,erased_at)
 SELECT r.value,?,(SELECT COALESCE(MAX(revision),0) FROM erased_subjects)+ROW_NUMBER() OVER (ORDER BY r.value),?
 FROM (SELECT DISTINCT value FROM json_each(?)) r WHERE NOT EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=r.value)`, org, now, idList(subjects))
	return err
}

// orgRowTables are the org-owned tables in the order deleteOrgTx empties them; derived
// rows cascade. orgKeptTables outlive the users, as they do any deleted user: queued
// removals and back-channel logouts, held delivery evidence and remote mappings, with
// opaque IDs and bare payloads only. TestDeleteOrgEmptiesEveryOrgTable holds both lists to
// the classification.
var (
	orgRowTables = []string{"erase_notices", "earlier_deletions", "logouts_given_up", "termination_grants", "group_memberships", "suite_groups", "directory_groups", "scim_connectors",
		"alerts", "audit_events", "org_apps", "org_storage", "keyring_transfers", "keyring_transfer_ledger", "keyring_app_keys", "keyring_wrappers", "keyrings", "reserved_name_rules", "reserved_name_exceptions", "opaque_records", "org_domain_overrides", "org_domains", "org_office_networks", "users"}
	orgKeptTables = []string{"sync_delivery_attempts", "account_sync_events", "sync_resource_state", "scim_user_links", "logout_deliveries"}
)

// deleteOrgTx deletes every org row, leaving the orgs tombstone, and records it as a
// platform audit row (the org's own log goes with it). The org must be deletable: the
// orgs triggers refuse otherwise.
func (s *Store) deleteOrgTx(tx *sql.Tx, org string, audit *AuditEvent, now time.Time) error {
	ids, err := scanStrings(tx.Query(`SELECT id FROM users WHERE org_id=? UNION SELECT subject FROM earlier_deletions WHERE org_id=? ORDER BY id`, org, org))
	if err != nil {
		return err
	}
	if err := s.offboardErasedTx(tx, org, ids, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE orgs SET status='deleted',name='',block_category='',block_note='',blocked_at=NULL,account_holder_user_id=NULL,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, now, org); err != nil {
		return erasureError(err)
	}
	boundDomains, err := scanStrings(tx.Query(`SELECT domain FROM org_domains WHERE org_id=? AND state IN ('verified','lapsed','releasing') ORDER BY domain`, org))
	if err != nil {
		return err
	}
	if err := s.retireAccountAddressesTx(tx, org, "", now); err != nil {
		return err
	}
	counts := map[string]int64{}
	for _, t := range orgRowTables {
		res, err := tx.Exec(`DELETE FROM `+t+` WHERE org_id=?`, org)
		if err != nil {
			return err
		}
		if counts[t], err = res.RowsAffected(); err != nil {
			return err
		}
	}
	if err := revealPendingDomainsTx(tx, boundDomains...); err != nil {
		return err
	}
	if err := reconcileProvisioningTx(tx, now); err != nil {
		return err
	}
	if err := queuePlatformEventTx(tx, org, "org.deleted", "", "", now); err != nil {
		return err
	}
	if audit == nil {
		return nil
	}
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
	}
	details["rows"] = counts
	b, err := json.Marshal(details)
	if err != nil {
		return err
	}
	// The users are gone, so the row has no org: a platform row naming the org by ID.
	audit.DetailsJSON = string(b)
	return recordAuditTx(tx, audit)
}

// queuePlatformEventTx queues an event to billing (tenancy design, "Events back to
// billing"). The body holds IDs and counts only.
func queuePlatformEventTx(tx *sql.Tx, org, typ, userID, change string, now time.Time) error {
	var billingRef, status, region string
	var revision, seats int64
	if err := tx.QueryRow(`SELECT COALESCE(billing_ref,''),status,home_region,revision,
 (SELECT COUNT(*) FROM users u WHERE u.org_id=orgs.id AND u.role='user' AND (u.status='active' OR u.pending))
 FROM orgs WHERE id=?`, org).Scan(&billingRef, &status, &region, &revision, &seats); err != nil {
		return err
	}
	id := uuid.NewString()
	body := map[string]any{"event_id": id, "type": typ, "org_id": org, "home_region": region, "billing_ref": billingRef, "revision": revision,
		"status": status, "seats_used": seats, "at": now.Unix()}
	if typ == guidedCompleted {
		body["user_id"], body["onboarding_completed_at"] = userID, now.Unix()
	} else if userID != "" {
		body["user_id"], body["change"] = userID, change
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO platform_events(id,org_id,type,payload_json,status,next_attempt_at,created_at) VALUES(?,?,?,?,'queued',?,?)`, id, org, typ, string(payload), now, now)
	return err
}

// FinishDueErasures deletes the orgs whose holder asked and whose export window has
// passed, unless a restore holds them. Each org is its own transaction; one that fails is retried on the next pass.
func (p *PlatformStore) FinishDueErasures() (int, error) {
	orgs, err := scanStrings(p.s.db.Query(`SELECT o.id FROM orgs o JOIN org_erasures e ON e.org_id=o.id
 WHERE o.status='deletion_scheduled' AND o.restore_hold='' AND o.delete_after<unixepoch() ORDER BY o.id`))
	if err != nil {
		return 0, err
	}
	done := 0
	var errs []error
	for _, org := range orgs {
		err := p.s.auditedTx(nil, func(tx *sql.Tx) error {
			var holder string
			if err := tx.QueryRow(`SELECT e.holder_user_id FROM orgs o JOIN org_erasures e ON e.org_id=o.id WHERE o.id=? AND o.status='deletion_scheduled' AND o.restore_hold=''`, org).Scan(&holder); err != nil {
				return err
			}
			details, _ := json.Marshal(map[string]any{"orgId": org})
			return p.s.deleteOrgTx(tx, org, &AuditEvent{ID: uuid.NewString(), ActorID: holder, Action: "org.erased", TargetID: org, TargetType: "org",
				Outcome: "success", DetailsJSON: string(details), CreatedAt: time.Now().UTC()}, time.Now().UTC())
		})
		switch {
		case errors.Is(err, sql.ErrNoRows): // another pass finished it first
		case err != nil:
			errs = append(errs, fmt.Errorf("org %s: %w", org, err))
		default:
			done++
		}
	}
	return done, errors.Join(errs...)
}

// EraseNotice is one member to mail that their org will be deleted. Never logged.
type EraseNotice struct {
	Email, Name string
	DeleteAfter time.Time
	// Reason is why the org waits for its deletion (EndReasonHolder and the others), '' if unknown.
	Reason string
	// AccessEnds is when the member's own account ends, if that is before DeleteAfter.
	AccessEnds time.Time
	// Reminder: the second mail, exportReminder before the date.
	Reminder bool
	// RecoveryID and RecoverySealed are the verified recovery email to use instead of Email,
	// which is a mailbox here and gets no mail any more. A contact is stored only once its
	// proof was checked (VerifyGuidedRecoveryTx), at most one per member and kind.
	RecoveryID, RecoverySealed string
}

// exportReminder is how long before the deletion the members are told again.
const exportReminder = 7 * 24 * time.Hour

func migrateExportReminder(tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('erase_notices') WHERE name='reminder')`).Scan(&exists); err != nil || exists {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE erase_notices ADD COLUMN reminder BOOLEAN NOT NULL DEFAULT FALSE`)
	return err
}

func migrateExportReminderPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE erase_notices ADD COLUMN IF NOT EXISTS reminder BOOLEAN NOT NULL DEFAULT FALSE`)
	return err
}

// queueDeletionNoticesTx owes every activated member of org, but not a holder who asked for the
// deletion, a mail that it will be deleted, in the transaction that schedules it, so a restart
// or a mail outage cannot lose one. Notices left from an earlier date go.
func queueDeletionNoticesTx(tx *sql.Tx, org string, now time.Time) (int, error) {
	if _, err := tx.Exec(`DELETE FROM erase_notices WHERE org_id=?`, org); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO erase_notices(org_id,user_id,next_attempt_at) SELECT org_id,id,? FROM users
 WHERE org_id=? AND status='active' AND NOT pending AND (ends_at IS NULL OR ends_at>?) AND email<>''
 AND NOT EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=users.org_id AND e.holder_user_id=users.id)`, now, org, now.Unix())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// eraseNoticeLease is how long a claimed notice waits before another pass may retry it.
const eraseNoticeLease = 10 * time.Minute

// eraseNoticesOwedSQL picks the notices whose organisation still waits for its deletion and whose
// reader still has an account. Its arguments are the time in seconds and the time.
func eraseNoticesOwedSQL() string {
	return ` FROM erase_notices n JOIN users u ON u.id=n.user_id JOIN orgs o ON o.id=n.org_id
 LEFT JOIN recovery_contacts c ON c.org_id=u.org_id AND c.user_id=u.id AND c.kind='email'
 WHERE o.status='deletion_scheduled' AND o.restore_hold='' AND ` + orgExportSQL("o") + ` AND o.delete_after>? AND u.status='active' AND (u.ends_at IS NULL OR u.ends_at>?)`
}

// eraseNoticeBackoff is the wait after a failed attempt that followed attempts others.
func eraseNoticeBackoff(attempts int) time.Duration {
	return min(time.Minute<<min(attempts, 6), time.Hour)
}

// SendEraseNotices mails the owed notices of orgs open for exports, at least once each: one
// blocked for abuse gets none. A notice is claimed before send is called. After it succeeds
// it waits for the reminder, exportReminder before the date, or is deleted if that is less
// than a day away or was the reminder. A failure backs off (1 minute doubling, at most an
// hour) until the org is deleted. The first failure of each notice, and a dropped one, is
// audited in the org's log, with no address. A member whose sign-in email is a mailbox here is mailed at the
// recovery email; without one the notice is audited and dropped. Each is read again after its
// claim, right before the mail, so a member or org changed during the pass counts, and what
// follows a mail names the claim: a deletion scheduled anew meanwhile keeps its own notice.
// It stops claiming once ctx is done; the rest wait for the next pass.
func (p *PlatformStore) SendEraseNotices(ctx context.Context, now time.Time, send func(EraseNotice) error, each ...func(NoticeSource)) (int, error) {
	type due struct {
		org, user, holder string
		attempts          int
		n                 EraseNotice
	}
	owed := eraseNoticesOwedSQL()
	rows, err := p.s.db.Query(`SELECT n.org_id,n.user_id`+owed+` AND n.next_attempt_at<=? ORDER BY n.org_id,n.user_id LIMIT 50`, now.Unix(), now.Unix(), now)
	if err != nil {
		return 0, err
	}
	var batch []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.org, &d.user); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	sent := 0
	var errs []error
	claim := now.Add(eraseNoticeLease)
	for _, d := range batch {
		if ctx.Err() != nil {
			break
		}
		res, err := p.s.db.Exec(`UPDATE erase_notices SET next_attempt_at=? WHERE org_id=? AND user_id=? AND next_attempt_at<=?`, claim, d.org, d.user, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			continue // another pass claimed it
		}
		var at, ends int64
		err = p.s.db.QueryRow(`SELECT COALESCE(o.account_holder_user_id,''),n.attempts,n.reminder,u.email,u.display_name,o.delete_after,
 CASE WHEN u.ends_at<o.delete_after THEN u.ends_at ELSE 0 END,`+orgEndReasonSQL("o")+`,COALESCE(c.id,''),COALESCE(c.sealed,'')`+owed+` AND n.org_id=? AND n.user_id=? AND n.next_attempt_at=?`,
			now.Unix(), now.Unix(), d.org, d.user, claim).
			Scan(&d.holder, &d.attempts, &d.n.Reminder, &d.n.Email, &d.n.Name, &at, &ends, &d.n.Reason, &d.n.RecoveryID, &d.n.RecoverySealed)
		if errors.Is(err, sql.ErrNoRows) {
			continue // no longer owed
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		d.n.DeleteAfter = time.Unix(at, 0).UTC()
		if ends > 0 {
			d.n.AccessEnds = time.Unix(ends, 0).UTC()
		}
		hosted, err := recoveryEmailBlocked(p.s.db, d.n.Email)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !hosted {
			d.n.RecoveryID, d.n.RecoverySealed = "", ""
		}
		unreachable := hosted && d.n.RecoveryID == ""
		var sendErr error
		if !unreachable {
			for _, tell := range each {
				tell(NoticeSource{User: d.user, ID: fmt.Sprintf("erase:%s:%s:%d:%t", d.org, d.user, at, d.n.Reminder)})
			}
			sendErr = send(d.n)
		}
		if !unreachable && sendErr == nil {
			if again := d.n.DeleteAfter.Add(-exportReminder); !d.n.Reminder && again.After(now.Add(24*time.Hour)) {
				_, err = p.s.db.Exec(`UPDATE erase_notices SET reminder=TRUE,attempts=0,next_attempt_at=? WHERE org_id=? AND user_id=? AND next_attempt_at=?`, again, d.org, d.user, claim)
			} else {
				_, err = p.s.db.Exec(`DELETE FROM erase_notices WHERE org_id=? AND user_id=? AND next_attempt_at=?`, d.org, d.user, claim)
			}
			if err != nil {
				errs = append(errs, err)
			}
			sent++
			continue
		}
		ended := unreachable || errors.Is(sendErr, ErrMailRefused)
		err = p.s.auditedTx(nil, func(tx *sql.Tx) error {
			missed := map[string]any{"member": d.user}
			if ended {
				missed["reason"] = "no_address"
				if !unreachable {
					missed["reason"] = "refused"
				}
				if _, err := tx.Exec(`DELETE FROM erase_notices WHERE org_id=? AND user_id=? AND next_attempt_at=?`, d.org, d.user, claim); err != nil {
					return err
				}
			} else if _, err := tx.Exec(`UPDATE erase_notices SET attempts=attempts+1,next_attempt_at=? WHERE org_id=? AND user_id=? AND next_attempt_at=?`, now.Add(eraseNoticeBackoff(d.attempts)), d.org, d.user, claim); err != nil {
				return err
			}
			if d.holder == "" || d.attempts > 0 && !ended {
				return nil
			}
			details, _ := json.Marshal(missed)
			return recordAuditTx(tx, &AuditEvent{ID: uuid.NewString(), ActorID: d.holder, Action: "account.erase_notice", TargetID: d.org, TargetType: "org",
				Outcome: "failure", DetailsJSON: string(details), CreatedAt: now})
		})
		if err != nil {
			errs = append(errs, err)
		}
		if errors.Is(sendErr, ErrMailRouteDown) {
			break // the others wait for the next pass, as nothing gets through now
		}
	}
	return sent, errors.Join(errs...)
}

// ErasedSubject is one erased account, as GET /api/suite/erased lists it.
type ErasedSubject struct {
	Sub      string `json:"sub"`
	OrgID    string `json:"org_id"`
	Revision int64  `json:"revision"`
}

// SuiteErased lists the erased subjects of the orgs the client's app is told about, after
// revision since, at most limit.
func (p *PlatformStore) SuiteErased(clientID string, since int64, limit int) ([]ErasedSubject, error) {
	out := []ErasedSubject{}
	app, err := p.s.suiteAppID(clientID)
	if err != nil || app == "" {
		return out, err
	}
	rows, err := p.s.rdb.Query(`SELECT e.subject,e.org_id,e.revision+`+erasedFeedBaseSQL+` FROM erased_subjects e JOIN orgs o ON o.id=e.org_id
 WHERE `+suiteOrgVisibleSQL+` AND e.revision+`+erasedFeedBaseSQL+`>? ORDER BY e.revision LIMIT ?`, app, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e ErasedSubject
		if err := rows.Scan(&e.Sub, &e.OrgID, &e.Revision); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeRefusal is why KyIdentity signs no erasure order: a word for the caller and the audit.
type PurgeRefusal struct {
	Reason string
	// Subject is the listed account that the refusal is about, if it is about one.
	Subject string
}

func (e *PurgeRefusal) Error() string { return "purge order refused: " + e.Reason }

// PurgeFacts is what the directory adds to an erasure order.
type PurgeFacts struct {
	Cell string // the org's home region
	// Unlisted counts erased subjects of the scope that the caller does not list: it never had
	// them.
	Unlisted int
}

// CheckPurge decides whether the client's app may erase the org, or the member subject of it,
// with an erasure that covers these subjects. Only what this directory recorded as erased
// itself may be: the org is deleted, or the member is in erased_subjects. Nobody listed may
// have an account now, and every listed one must be known here as the org's: erased, or
// deleted before (deleted_accounts; for deletions before version 69, what
// migrateEarlierDeletedAccounts could prove). Neither record is ever taken back, so an order
// signed after this answer still holds.
func (p *PlatformStore) CheckPurge(ctx context.Context, clientID, org, subject string, listed []string) (*PurgeFacts, error) {
	app, err := p.s.suiteAppID(clientID)
	if err != nil {
		return nil, err
	}
	tx, err := p.s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var facts PurgeFacts
	var status string
	err = tx.QueryRowContext(ctx, `SELECT o.home_region,o.status FROM orgs o WHERE o.id=? AND `+suiteOrgVisibleSQL, org, app).Scan(&facts.Cell, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &PurgeRefusal{Reason: "unknown_org"}
	}
	if err != nil {
		return nil, err
	}
	// First: a list with a current account is the one refusal that shows something wrong in
	// the caller, whatever else is.
	for part := range slices.Chunk(listed, 500) {
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		live, err := scanStrings(tx.QueryContext(ctx, `SELECT id FROM users WHERE id IN (?`+strings.Repeat(",?", len(part)-1)+`) ORDER BY id`, args...))
		if err != nil {
			return nil, err
		}
		if len(live) > 0 {
			return nil, &PurgeRefusal{Reason: "current_account", Subject: live[0]}
		}
	}
	erased, err := scanStrings(tx.QueryContext(ctx, `SELECT subject FROM erased_subjects WHERE org_id=?`, org))
	if err != nil {
		return nil, err
	}
	slices.Sort(erased)
	if subject != "" {
		if _, ok := slices.BinarySearch(erased, subject); !ok {
			return nil, &PurgeRefusal{Reason: "not_erased", Subject: subject}
		}
		if len(listed) != 1 || listed[0] != subject {
			return nil, &PurgeRefusal{Reason: "other_members", Subject: subject}
		}
		return &facts, nil
	}
	if status != "deleted" {
		return nil, &PurgeRefusal{Reason: "not_erased"}
	}
	left, err := scanStrings(tx.QueryContext(ctx, `SELECT user_id FROM deleted_accounts WHERE org_id=?`, org))
	if err != nil {
		return nil, err
	}
	slices.Sort(left)
	found := 0
	for _, id := range listed {
		if _, ok := slices.BinarySearch(erased, id); ok {
			found++
		} else if _, ok := slices.BinarySearch(left, id); !ok {
			return nil, &PurgeRefusal{Reason: "unknown_member", Subject: id}
		}
	}
	facts.Unlisted = len(erased) - found
	return &facts, nil
}
