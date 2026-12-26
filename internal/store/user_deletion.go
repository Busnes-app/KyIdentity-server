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
)

// An administrator's deletion closes the account at once and erases it later (schema version
// 70). Until users.erase_after the row stays, disabled, with everything it holds, and can be
// given back; its username and addresses stay taken. The apps are told only that access ended.
// What they treat as final goes out when nobody can give the account back any more:
// EraseDueUsers, or an administrator's "Erase now". On a hosted server that is user.erased, and
// on a self-hosted one user.deleted, because there the apps know no user.erased.

const (
	userErasureDelay = 30 * 24 * time.Hour
	// userErasureFloor is what is left at least when the org comes back from a suspension or a
	// scheduled deletion, or the server from a backup.
	userErasureFloor = 7 * 24 * time.Hour
	// erasureBatch bounds the accounts one transaction erases, erasuresPerPass a whole pass.
	erasureBatch    = 50
	erasuresPerPass = 1000
	erasureEvery    = time.Hour

	erasureClockSetting = "user_erasure_clock"
)

var (
	// ErrUserDeleted refuses a change of an account that waits for its erasure.
	ErrUserDeleted = errors.New("the account is deleted and waits for its erasure")
	// ErrUserNotDeleted refuses to give back or erase an account nobody deleted.
	ErrUserNotDeleted = errors.New("the account is not deleted")
	// ErrEraseConfirm: the name typed to confirm the erasure isn't the account's.
	ErrEraseConfirm = errors.New("the typed name is not the account's")
)

const msgUserDeleted = "a deleted account stays disabled"

func migrateUserDeletion(tx *sql.Tx) error {
	for _, column := range []struct{ name, kind string }{{"deleted_at", "INTEGER"}, {"erase_after", "INTEGER"}, {"deleted_status", "TEXT"}, {"deleted_by", "TEXT"}} {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name=?`, column.name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN ` + column.name + ` ` + column.kind); err != nil {
				return err
			}
		}
	}
	var b strings.Builder
	b.WriteString(earlierDeletionsSQL("INTEGER"))
	for _, t := range userDeletionTriggers() {
		b.WriteString(sqliteTriggerSQL(t, t.refusal))
	}
	b.WriteString(`CREATE TRIGGER IF NOT EXISTS orgs_resumed_erasures AFTER UPDATE OF status ON orgs FOR EACH ROW WHEN ` + orgResumed + `
 BEGIN ` + eraseNoSooner("users", "unixepoch()") + ` AND org_id=NEW.id; ` + eraseNoSooner("earlier_deletions", "unixepoch()") + ` AND org_id=NEW.id; END;`)
	if _, err := tx.Exec(b.String()); err != nil {
		return err
	}
	return cleanAndFillTx(tx)
}

func migrateUserDeletionPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	const now = "floor(extract(epoch from now()))::bigint"
	var b strings.Builder
	b.WriteString(`ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at BIGINT, ADD COLUMN IF NOT EXISTS erase_after BIGINT,
 ADD COLUMN IF NOT EXISTS deleted_status TEXT, ADD COLUMN IF NOT EXISTS deleted_by TEXT;
` + earlierDeletionsSQL("BIGINT"))
	for _, t := range userDeletionTriggers() {
		b.WriteString(pgTriggerSQL(t, t.refusal))
	}
	b.WriteString(`CREATE FUNCTION orgs_resumed_erasures() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ` + orgResumed + ` THEN ` + eraseNoSooner("users", now) + ` AND org_id=NEW.id; ` + eraseNoSooner("earlier_deletions", now) + ` AND org_id=NEW.id; END IF;
 RETURN NULL; END $$;
CREATE TRIGGER orgs_resumed_erasures AFTER UPDATE OF status ON orgs FOR EACH ROW EXECUTE FUNCTION orgs_resumed_erasures();`)
	if _, err := tx.Exec(b.String()); err != nil {
		return err
	}
	return cleanAndFillTx(tx)
}

const orgResumed = `NEW.status='active' AND OLD.status<>'active'`

// eraseNoSooner leaves at least userErasureFloor to every erasure of table; the caller may add
// a condition.
func eraseNoSooner(table, now string) string {
	return fmt.Sprintf(`UPDATE %s SET erase_after=%s+%d WHERE erase_after<%s+%d`, table, now, int64(userErasureFloor/time.Second), now, int64(userErasureFloor/time.Second))
}

// earlier_deletions are the people earlier releases deleted on a hosted server: their accounts
// are gone, but the apps were only told to close them and still hold their data.
// The two last indexes serve the erasure of many people at once and the loss of an app.
func earlierDeletionsSQL(num string) string {
	return `CREATE TABLE IF NOT EXISTS earlier_deletions (subject TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id),
 erase_after ` + num + ` NOT NULL);
CREATE INDEX IF NOT EXISTS idx_users_erase_after ON users(org_id, erase_after) WHERE erase_after IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_sync_events_delivered ON account_sync_events(org_id, user_id) WHERE status='delivered';
CREATE INDEX IF NOT EXISTS idx_oidc_client_sessions_user ON oidc_client_sessions(client_id, user_id);
`
}

func userDeletionTriggers() []tenancyTrigger {
	return []tenancyTrigger{
		{"users_deleted_closed", "BEFORE UPDATE", "users", `NEW.erase_after IS NOT NULL AND (NEW.status<>'disabled' OR NEW.pending)`, msgUserDeleted},
		{"earlier_deletions_org_exists", "BEFORE INSERT", "earlier_deletions", tenancyRefusals("")["org_missing"], msgOrgMissing},
		{"earlier_deletions_org_immutable", "BEFORE UPDATE OF org_id", "earlier_deletions", tenancyRefusals("")["org_changed"], msgOrgChanged},
	}
}

// cleanAndFillTx is the part of the migration that changes rows.
func cleanAndFillTx(tx *sql.Tx) error {
	if err := cleanStaffText(tx); err != nil {
		return err
	}
	if err := cleanLoginAlertKeys(tx); err != nil {
		return err
	}
	// Earlier releases stored a relay's answer as it came, and it can repeat the address.
	if _, err := tx.Exec(`UPDATE alert_deliveries SET last_error='' WHERE last_error NOT IN ('',?,?)`, alertHeldBack, alertNoReader); err != nil {
		return err
	}
	return fillEarlierDeletions(tx)
}

func fillEarlierDeletions(tx *sql.Tx) error {
	_, err := tx.Exec(`INSERT INTO earlier_deletions(subject,org_id,erase_after)
 SELECT DISTINCT st.resource_id,st.org_id,unixepoch()+? FROM sync_resource_state st JOIN orgs o ON o.id=st.org_id
 WHERE st.kind='user' AND o.status<>'deleted' AND o.kind<>'default' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=st.resource_id) ON CONFLICT DO NOTHING`, int64(userErasureDelay/time.Second))
	return err
}

// requireUndeletedTx refuses a change of an account that waits for its erasure.
func requireUndeletedTx(tx *sql.Tx, org, userID string) error {
	var deleted bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND erase_after IS NOT NULL)`, org, userID).Scan(&deleted)
	if err == nil && deleted {
		err = ErrUserDeleted
	}
	return err
}

// DeleteUser is an administrator's deletion: access ends now, and the account is erased at the
// time returned. One that was never activated holds nothing to give back and is erased at once
// (nil). Deleting a deleted account again is ErrUserDeleted.
func (o *OrgStore) DeleteUser(userID string, audit *AuditEvent) (*time.Time, error) {
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, o.org, userID))
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, sql.ErrNoRows
	}
	by := ""
	if audit != nil {
		by = audit.ActorID
	}
	at, err := o.s.deleteUserTx(tx, o.org, u, by, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err := queueCustomerMemberEventTx(tx, u, "removed", time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := recordAuditInOrgTx(tx, o.org, audit); err != nil {
		return nil, err
	}
	return at, tx.Commit()
}

// deleteUserTx is DeleteUser's deletion of u, read in tx, by the administrator or token by.
func (s *Store) deleteUserTx(tx *sql.Tx, org string, u *User, by string, now time.Time) (*time.Time, error) {
	if u.EraseAfter != nil {
		return nil, ErrUserDeleted
	}
	if u.Role == "admin" && u.Status == "active" {
		if err := requirePermanentAdminTx(tx, `id<>?`, u.ID); err != nil {
			return nil, err
		}
	}
	if u.Pending {
		naming, err := auditNaming(context.Background(), tx, org, []*User{u}, time.Time{})
		if err != nil {
			return nil, err
		}
		return nil, s.eraseUsersTx(tx, org, []*User{u}, naming, true, nil, now)
	}
	// Closed first, so that the updates to the apps name the cause.
	var deletedAt, eraseAfter int64
	err := tx.QueryRow(`UPDATE users SET deleted_status=status,status='disabled',deleted_at=unixepoch(),erase_after=unixepoch()+?,deleted_by=?,updated_at=?
 WHERE org_id=? AND id=? RETURNING deleted_at,erase_after`, int64(userErasureDelay/time.Second), by, now, org, u.ID).Scan(&deletedAt, &eraseAfter)
	if err != nil {
		return nil, erasureError(err)
	}
	closed := *u
	closed.Status = "disabled"
	at, until := time.Unix(deletedAt, 0).UTC(), time.Unix(eraseAfter, 0).UTC()
	closed.DeletedAt, closed.EraseAfter = &at, &until
	if err := offboardUserTx(tx, &closed, false, now); err != nil {
		return nil, err
	}
	return &until, reconcileOrgProvisioningTx(tx, now, org)
}

// RestoreUser gives a deleted account back as it was, with its password, factors, keys, groups
// and apps; everything that was signed in stays ended. It needs a free seat (ErrSeatLimit) and
// an active org.
func (o *OrgStore) RestoreUser(userID string, audit *AuditEvent) (*User, error) {
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	u, err := o.s.restoreUserTx(tx, o.org, userID, audit)
	if err != nil {
		return nil, err
	}
	if err := queueCustomerMemberEventTx(tx, u, "restored", time.Now().UTC()); err != nil {
		return nil, err
	}
	return u, tx.Commit()
}

func (s *Store) restoreUserTx(tx *sql.Tx, org, userID string, audit *AuditEvent) (*User, error) {
	if _, err := deletedUserTx(tx, org, userID); err != nil {
		return nil, err
	}
	var status string
	if err := tx.QueryRow(`SELECT COALESCE(deleted_status,'disabled') FROM users WHERE org_id=? AND id=?`, org, userID).Scan(&status); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE users SET deleted_at=NULL,erase_after=NULL,deleted_status=NULL,deleted_by=NULL WHERE org_id=? AND id=?`, org, userID); err != nil {
		return nil, err
	}
	// An account an upstream owns follows what the upstream says by now (ApplySourceState).
	return s.updateUserTx(tx, org, userID, audit, func(_ *sql.Tx, u *User) (bool, error) {
		u.Status = status
		return false, nil
	})
}

// deletedUserTx reads an account that waits for its erasure in an active org.
func deletedUserTx(tx *sql.Tx, org, userID string) (*User, error) {
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, org, userID))
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, ErrNotFound
	}
	if u.EraseAfter == nil {
		return nil, ErrUserNotDeleted
	}
	var status string
	if err := tx.QueryRow(`SELECT status FROM orgs WHERE id=?`, org).Scan(&status); err != nil {
		return nil, err
	}
	if status != "active" {
		return nil, ErrOrgNotActive
	}
	return u, nil
}

// EraseDeletedUser is "Erase now": the erasure of a deleted account without the wait. confirm
// is its username or email as the administrator typed it.
func (o *OrgStore) EraseDeletedUser(userID, confirm string, audit *AuditEvent) error {
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := o.s.eraseDeletedUserTx(tx, o.org, userID, confirm, audit, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) eraseDeletedUserTx(tx *sql.Tx, org, userID, confirm string, audit *AuditEvent, now time.Time) error {
	u, err := deletedUserTx(tx, org, userID)
	if err != nil {
		return err
	}
	if confirm = strings.TrimSpace(confirm); confirm == "" || !strings.EqualFold(confirm, u.Username) && !strings.EqualFold(confirm, u.Email) {
		return ErrEraseConfirm
	}
	naming, err := auditNaming(context.Background(), tx, org, []*User{u}, time.Time{})
	if err != nil {
		return err
	}
	return s.eraseUsersTx(tx, org, []*User{u}, naming, true, []*AuditEvent{audit}, now)
}

// DeletedUser is an account that waits for its erasure.
type DeletedUser struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"displayName"`
	Email       string    `json:"email"`
	Role        string    `json:"role"`
	DeletedAt   time.Time `json:"deletedAt"`
	EraseAfter  time.Time `json:"eraseAfter"`
}

// DeletedUsers lists the org's accounts that wait for their erasure, the next one first.
func (o *OrgStore) DeletedUsers() ([]DeletedUser, error) {
	users, err := scanUsers(o.s.db.Query(`SELECT `+userColumns+` FROM users WHERE org_id=? AND erase_after IS NOT NULL ORDER BY erase_after,id`, o.org))
	if err != nil {
		return nil, err
	}
	out := make([]DeletedUser, len(users))
	for i, u := range users {
		out[i] = DeletedUser{u.ID, u.Username, u.DisplayName, u.Email, u.Role, *u.DeletedAt, *u.EraseAfter}
	}
	return out, nil
}

// DeletedAccountHolds reports whether one of the org's deleted accounts still has username or email.
func (o *OrgStore) DeletedAccountHolds(username, email string) (bool, error) {
	var held bool
	err := o.s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND erase_after IS NOT NULL AND (username IN (?,?) OR email<>'' AND email IN (?,?)))`,
		o.org, username, email, username, email).Scan(&held)
	return held, err
}

// EraseDueUsers erases the accounts whose wait is over, at most erasuresPerPass at a time. One
// replica runs it once an hour (a lease that is kept). A failed org is tried again. The people
// earlier releases deleted wait until the operator allows it (earlier).
func (p *PlatformStore) EraseDueUsers(ctx context.Context, earlier bool) (int, error) {
	release, ok, err := p.s.AcquireLease("user-erasures", erasureEvery)
	if err != nil || !ok {
		return 0, err
	}
	n, err := p.eraseDueUsers(ctx, earlier)
	if err != nil || n >= erasuresPerPass {
		release() // the next tick goes on
	}
	return n, err
}

// EarlierDeletions counts the people earlier releases deleted whose data the apps still hold.
func (p *PlatformStore) EarlierDeletions() (n int, err error) {
	err = p.s.rdb.QueryRow(`SELECT COUNT(*) FROM earlier_deletions`).Scan(&n)
	return n, err
}

func (p *PlatformStore) eraseDueUsers(ctx context.Context, earlier bool) (int, error) {
	if ok, err := p.erasureClock(); err != nil || !ok {
		return 0, err
	}
	due := `SELECT org_id FROM users WHERE erase_after<=unixepoch()`
	if earlier {
		due += ` UNION SELECT org_id FROM earlier_deletions WHERE erase_after<=unixepoch()`
	}
	orgs, err := scanStrings(p.s.rdb.QueryContext(ctx, `SELECT id FROM orgs WHERE status='active' AND id IN (`+due+`) ORDER BY id`))
	if err != nil {
		return 0, err
	}
	done := 0
	var errs []error
	for _, org := range orgs {
		n, err := p.eraseDueIn(ctx, org, erasuresPerPass-done, earlier)
		done += n
		if err != nil {
			errs = append(errs, err)
		}
		if done >= erasuresPerPass || ctx.Err() != nil {
			break
		}
	}
	return done, errors.Join(errs...)
}

// eraseDueIn erases up to limit people of org. The search for the audit rows that name them
// reads the whole log, so it runs once, before the transactions and their locks.
func (p *PlatformStore) eraseDueIn(ctx context.Context, org string, limit int, earlier bool) (int, error) {
	const due = `SELECT ` + userColumns + ` FROM users WHERE org_id=? AND erase_after<=unixepoch() `
	from := time.Now().UTC()
	users, err := scanUsers(p.s.rdb.QueryContext(ctx, due+`ORDER BY erase_after,id LIMIT ?`, org, limit))
	if err != nil {
		return 0, err
	}
	naming, err := auditNaming(ctx, p.s.rdb, org, users, time.Time{})
	if err != nil {
		return 0, err
	}
	o, done := p.s.Org(OrgID{org}), 0
	for found := range slices.Chunk(users, erasureBatch) {
		if ctx.Err() != nil {
			break
		}
		// Only who the search covered: somebody who became due since waits for the next pass.
		ids := make([]string, len(found))
		for i, u := range found {
			ids[i] = u.ID
		}
		var n int
		if err := o.dueErasure(func(tx *sql.Tx, now time.Time) error {
			theirs, list := inListSQL(`id`, ids)
			batch, err := scanUsers(tx.Query(due+`AND `+theirs+` ORDER BY erase_after,id`, org, list))
			if err != nil || len(batch) == 0 {
				return err
			}
			n = len(batch)
			since, err := auditNaming(ctx, tx, org, batch, from) // written since the search
			if err != nil {
				return err
			}
			audits := make([]*AuditEvent, n)
			for i, u := range batch {
				var by sql.NullString
				if err := tx.QueryRow(`SELECT deleted_by FROM users WHERE org_id=? AND id=?`, org, u.ID).Scan(&by); err != nil {
					return err
				}
				audits[i] = erasureAudit(u.ID, map[string]any{"deletedBy": by.String, "deletedAt": u.DeletedAt.Format(time.RFC3339)})
			}
			for id, rows := range since {
				naming[id] = append(naming[id], rows...)
			}
			return p.s.eraseUsersTx(tx, org, batch, naming, true, audits, now)
		}); err != nil {
			return done, err
		}
		done += n
	}
	for earlier && done < limit && ctx.Err() == nil {
		var n int
		if err := o.dueErasure(func(tx *sql.Tx, now time.Time) error {
			gone, err := scanStrings(tx.Query(`SELECT subject FROM earlier_deletions WHERE org_id=? AND erase_after<=unixepoch() ORDER BY subject LIMIT ?`, org, min(erasureBatch, limit-done)))
			if err != nil || len(gone) == 0 {
				return err
			}
			n = len(gone)
			if err := p.s.offboardErasedTx(tx, org, gone, now); err != nil {
				return err
			}
			for _, id := range gone {
				if err := recordAuditInOrgTx(tx, org, erasureAudit(id, map[string]any{"earlier": true})); err != nil {
					return err
				}
			}
			theirs, ids := inListSQL(`subject`, gone)
			if _, err := tx.Exec(`DELETE FROM earlier_deletions WHERE org_id=? AND `+theirs, org, ids); err != nil {
				return err
			}
			return reconcileOrgProvisioningTx(tx, now, org)
		}); err != nil || n == 0 {
			return done, err
		}
		done += n
	}
	return done, ctx.Err()
}

// dueErasure runs fn in the org's own write while the org is active: nobody could give an
// account of a suspended org back.
func (o *OrgStore) dueErasure(fn func(tx *sql.Tx, now time.Time) error) error {
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND status='active')`, o.org).Scan(&active); err != nil || !active {
		return err
	}
	if err := fn(tx, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func erasureAudit(userID string, details map[string]any) *AuditEvent {
	e := &AuditEvent{ID: uuid.NewString(), ActorID: "system", ActorUsername: "system", Action: "account.erased", TargetID: userID, TargetType: "user", Outcome: "success", CreatedAt: time.Now().UTC()}
	setAuditDetails(e, details)
	return e
}

// erasureClock reports whether the database's clock can be trusted with an erasure. A clock
// that moved by more than a day since the last pass, or back by more than an hour, holds every
// erasure for a day: a server that was only switched off loses nothing by that, and a wrong
// clock is noticed before it erases anything.
func (p *PlatformStore) erasureClock() (bool, error) {
	ok := false
	err := p.s.auditedTx(nil, func(tx *sql.Tx) error {
		var now, last, hold int64
		if err := tx.QueryRow(`SELECT unixepoch()`).Scan(&now); err != nil {
			return err
		}
		v, err := getSetting(tx, erasureClockSetting)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, err := fmt.Sscan(v, &last, &hold); err != nil {
			last, hold = 0, 0 // the first pass, or an unreadable value: hold
		}
		const day = int64(24 * time.Hour / time.Second)
		if now > last+day || now < last-int64(time.Hour/time.Second) {
			hold = now + day
		}
		ok = now >= hold
		return setSetting(tx, erasureClockSetting, fmt.Sprint(now, " ", hold))
	})
	return ok, err
}

// administrativeAct is what somebody did as an administrator. An administrator's deletion
// leaves these rows, which name everybody by ID only: otherwise a deletion would remove the
// record of what was done to the account, or by it.
const administrativeAct = `(action LIKE 'admin.%' OR action LIKE 'platform.%' OR action LIKE 'staff.%')`

// personKeyPrefixes narrow the audit rows namesPerson reads; TestPersonKeysAreSearched holds
// them to personKeys.
var personKeyPrefixes = []string{`"user`, `"member`, `"email`, `"recipients"`, `"principalId"`}

// auditNaming finds, for each of users, the org's audit rows since from whose details name them
// under a personKeys key. It searches the log once, however many users there are: for one, who is
// erased under the org's lock, by their names; for more, by the keys.
func auditNaming(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, org string, users []*User, from time.Time) (map[string][]string, error) {
	out := map[string][]string{}
	if len(users) == 0 {
		return out, nil
	}
	who := map[string]string{}
	for _, u := range users {
		for _, name := range personNames(u) {
			who[name] = u.ID
		}
	}
	likes, args := []string{}, []any{org, from}
	if len(users) == 1 {
		for name := range who {
			quoted, err := json.Marshal(name)
			if err != nil {
				return nil, err
			}
			likes, args = append(likes, `details_json LIKE ? ESCAPE '\'`), append(args, "%"+likePrefix(string(quoted)))
		}
	} else {
		for _, k := range personKeyPrefixes {
			likes = append(likes, `details_json LIKE '%`+k+`%'`)
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT id,details_json FROM audit_events WHERE org_id=? AND created_at>=? AND (`+strings.Join(likes, ` OR `)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, details string
		if err := rows.Scan(&id, &details); err != nil {
			return nil, err
		}
		for _, user := range namedPeople(details, who) {
			out[user] = append(out[user], id)
		}
	}
	return out, rows.Err()
}

func personNames(u *User) []string {
	return slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values([]string{u.ID, u.Username, u.Email}))), func(n string) bool { return n == "" })
}
