package store

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// A restored database has people and organisations again that were deleted after the restore
// point. The database from before the restore still knows them. CarryKeyrings compares the two:
// it carries the deletions that still wait for their date itself, and lists the ended ones for
// EraseRestored.

// cliActor is who a command's audit rows name.
const cliActor = "kyidentity-cli"

// What an EraseAgainLine asks for, in the order EraseRestored works. The last three ask for
// nothing: they are for the person who reads the list.
const (
	AgainEndOrg     = "end_org"     // OrgID was erased: end it here, with everybody in it
	AgainHolder     = "holder"      // UserID was OrgID's account holder at the end
	AgainErase      = "erase"       // UserID was erased
	AgainErasedOnly = "erased_only" // UserID never was here: only the note of the erasure, from At, is missing
	AgainOrgWaits   = "org_waits"   // OrgID had At as the date of its erasure, and here another or none
	AgainOrgMissing = "org_missing" // OrgID isn't here, so the notes of its erased people have no place
	AgainCancelled  = "cancelled"   // UserID waits for its erasure here, and in the old database no longer
)

var againOrder = []string{AgainEndOrg, AgainHolder, AgainErase, AgainErasedOnly, AgainOrgWaits, AgainOrgMissing, AgainCancelled}

// EraseAgainLine is one entry. UserID and At are empty where the kind has none.
type EraseAgainLine struct {
	Kind, OrgID, UserID string
	At                  time.Time
}

// EraseAgainList is what CarryKeyrings found, for this one restore.
type EraseAgainList struct {
	Restore string // the fence of the restored database, which no other restore has
	// The highest numbers the old database gave out in the feeds of organisations and of erased
	// people. An app that knows them hears only of higher ones.
	OrgRevision, ErasedRevision int64
	Lines                       []EraseAgainLine
}

// Why an entry doesn't fit the restored database.
const (
	RefusedOtherOrg    = "other_organisation" // the account belongs to another organisation here
	RefusedHolder      = "no_new_holder"      // the later account holder has no active account here
	RefusedNoAccount   = "no_account"         // neither the account nor a note of its erasure
	RefusedNoOrg       = "no_organisation"
	RefusedOpened      = "not_held"    // the restore's hold on the organisation has ended
	RefusedNotDue      = "not_due"     // the holder's own date hasn't come
	RefusedStillExists = "has_account" // erased_only, and there is an account
)

type RefusedRow struct{ Reason, OrgID, UserID string }

// RefusedRows is a refusal that is about people or organisations. Its text only counts them.
type RefusedRows struct{ Rows []RefusedRow }

func (e *RefusedRows) Error() string {
	return fmt.Sprintf("%d entries don't fit the restored database, so nothing was changed", len(e.Rows))
}

func refusalOf(rows []RefusedRow) error {
	if len(rows) == 0 {
		return nil
	}
	slices.SortFunc(rows, func(a, b RefusedRow) int {
		return cmp.Or(cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.UserID, b.UserID))
	})
	return &RefusedRows{rows}
}

// accountDeletion is what a deleted account that waits for its erasure holds (deleteUserTx).
type accountDeletion struct {
	at, until  sql.NullInt64
	status, by sql.NullString
}

type directoryOrg struct {
	kind, status, holder, hold string
	deleteAfter                sql.NullInt64
	holderErases               bool // the holder confirmed the erasure (org_erasures)
}

// accountTrace is what is left of an account. erasedAt is set if apps are told of the erasure,
// and until if they still hold the data and are told on that date (earlier_deletions).
type accountTrace struct {
	org      string
	erasedAt sql.NullTime
	until    sql.NullInt64
}

// earlierDeletion is the deletion an earlier release did at once. When and by whom wasn't kept:
// it counts from the latest day that fits the date, and the account comes back disabled.
func earlierDeletion(until sql.NullInt64) *accountDeletion {
	return &accountDeletion{at: sql.NullInt64{Int64: until.Int64 - int64(userErasureDelay/time.Second), Valid: true}, until: until}
}

type directorySnapshot struct {
	orgs                        map[string]directoryOrg
	orgOf                       map[string]string // of every account
	traces                      map[string]accountTrace
	restore                     string
	orgRevision, erasedRevision int64
}

func eachRow(tx *sql.Tx, query string, dest []any, fn func() error) error {
	return eachRowOf(tx, query, nil, dest, fn)
}

// eachRowOf is eachRow for a query with arguments.
func eachRowOf(tx *sql.Tx, query string, args, dest []any, fn func() error) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}

// readDirectory reads every account and organisation, and what is left of the erased ones.
func readDirectory(tx *sql.Tx) (map[keyringPerson]keyringAccount, directorySnapshot, error) {
	accounts := map[keyringPerson]keyringAccount{}
	d := directorySnapshot{orgs: map[string]directoryOrg{}, orgOf: map[string]string{}, traces: map[string]accountTrace{}}
	var p keyringPerson
	var a keyringAccount
	var del accountDeletion
	if err := eachRow(tx, `SELECT u.org_id,u.id,u.created_at,o.status='deleted',u.erase_after IS NOT NULL OR u.deleted_at IS NOT NULL
 OR EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=u.id) OR EXISTS(SELECT 1 FROM deleted_accounts d WHERE d.user_id=u.id)
 OR EXISTS(SELECT 1 FROM earlier_deletions b WHERE b.subject=u.id),u.deleted_at,u.erase_after,u.deleted_status,u.deleted_by
 FROM users u JOIN orgs o ON o.id=u.org_id`, []any{&p.org, &p.user, &a.createdAt, &a.orgGone, &a.gone, &del.at, &del.until, &del.status, &del.by}, func() error {
		a.deletion = nil
		if del.until.Valid {
			own := del
			a.deletion = &own
		}
		accounts[p], d.orgOf[p.user] = a, p.org
		return nil
	}); err != nil {
		return nil, d, err
	}
	var id string
	var o directoryOrg
	if err := eachRow(tx, `SELECT o.id,o.kind,o.status,COALESCE(o.account_holder_user_id,''),o.restore_hold,o.delete_after,EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=o.id) FROM orgs o`,
		[]any{&id, &o.kind, &o.status, &o.holder, &o.hold, &o.deleteAfter, &o.holderErases}, func() error {
			d.orgs[id] = o
			return nil
		}); err != nil {
		return nil, d, err
	}
	var t accountTrace
	// The later one wins: an erasure over a date for it, and that over the bare note of a deletion.
	for _, q := range []string{`SELECT user_id,org_id,NULL,NULL FROM deleted_accounts`, `SELECT subject,org_id,NULL,erase_after FROM earlier_deletions`, `SELECT subject,org_id,erased_at,NULL FROM erased_subjects`} {
		if err := eachRow(tx, q, []any{&id, &t.org, &t.erasedAt, &t.until}, func() error {
			d.traces[id] = t
			return nil
		}); err != nil {
			return nil, d, err
		}
	}
	_, fence, err := readMark(tx, RestoreFenceSetting)
	if err != nil {
		return nil, d, err
	}
	d.restore = fmt.Sprintf("%d:%d", fence.Timeline, fence.At)
	// Not in the return below: Go may read d before Scan has filled it.
	if err := tx.QueryRow(`SELECT (SELECT COALESCE(MAX(revision),0) FROM orgs),(SELECT COALESCE(MAX(revision),0) FROM erased_subjects)+`+erasedFeedBaseSQL).Scan(&d.orgRevision, &d.erasedRevision); err != nil {
		return nil, d, err
	}
	return accounts, d, nil
}

// restorePlan is what the old database says about deletions and the restored one doesn't.
type restorePlan struct {
	list      EraseAgainList
	atRisk    []KeyringAtRisk
	deletions map[keyringPerson]*accountDeletion // to carry
	holders   map[string]string                  // of organisations whose holder here is among deletions
}

func planRestore(from, to *keyringSnapshot) (restorePlan, error) {
	plan := restorePlan{list: EraseAgainList{Restore: to.restore, OrgRevision: from.orgRevision, ErasedRevision: from.erasedRevision},
		deletions: map[keyringPerson]*accountDeletion{}, holders: map[string]string{}}
	var refused []RefusedRow
	add := func(kind, org, user string, at time.Time) {
		plan.list.Lines = append(plan.list.Lines, EraseAgainLine{kind, org, user, at})
	}
	ended := func(org string) bool { return from.orgs[org].status == "deleted" && to.orgs[org].status != "deleted" }
	erased := map[keyringPerson]bool{}
	waits := func(p keyringPerson, here, was *accountDeletion) {
		// Its date can only have moved to a later one since (eraseNoSooner).
		if here == nil || here.at != was.at || here.until.Int64 < was.until.Int64 {
			plan.deletions[p] = was
		}
	}
	for p, here := range to.accounts {
		was, known := from.accounts[p]
		trace, traced := from.traces[p.user]
		elsewhere, moved := from.orgOf[p.user]
		switch {
		case here.orgGone:
		case ended(p.org):
			plan.atRisk = append(plan.atRisk, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: AtRiskEraseAgain})
		case moved && elsewhere != p.org, !known && traced && trace.org != p.org:
			refused = append(refused, RefusedRow{RefusedOtherOrg, p.org, p.user})
		case !known && trace.until.Valid:
			waits(p, here.deletion, earlierDeletion(trace.until))
		case !known && traced:
			erased[p] = true
			add(AgainErase, p.org, p.user, time.Time{})
			plan.atRisk = append(plan.atRisk, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: AtRiskEraseAgain})
		case known && was.deletion != nil && was.createdAt.Equal(here.createdAt):
			waits(p, here.deletion, was.deletion)
		case known && !was.gone && here.deletion != nil:
			add(AgainCancelled, p.org, p.user, time.Time{})
		case !here.gone && (!known || was.gone):
			plan.atRisk = append(plan.atRisk, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: AtRiskDeleteAgain})
		}
	}
	for id, was := range from.orgs {
		here, exists := to.orgs[id]
		if !exists || here.status == "deleted" {
			continue
		}
		if was.status == "deleted" {
			add(AgainEndOrg, id, "", time.Time{})
			continue
		}
		if was.status == "deletion_scheduled" && was.deleteAfter.Valid && (here.status != was.status || here.deleteAfter != was.deleteAfter) {
			add(AgainOrgWaits, id, "", time.Unix(was.deleteAfter.Int64, 0).UTC())
		}
		if here.holder == "" || here.holder == was.holder {
			continue
		}
		holder := keyringPerson{id, here.holder}
		_, waits := plan.deletions[holder]
		switch {
		case !waits && !erased[holder]:
		case was.holder == "":
			refused = append(refused, RefusedRow{RefusedHolder, id, ""})
		case waits:
			plan.holders[id] = was.holder
		default:
			add(AgainHolder, id, was.holder, time.Time{})
		}
	}
	missing := map[string]bool{}
	for user, trace := range from.traces {
		if !trace.erasedAt.Valid || to.orgOf[user] != "" || to.traces[user].erasedAt.Valid {
			continue
		}
		if _, exists := to.orgs[trace.org]; exists {
			add(AgainErasedOnly, trace.org, user, trace.erasedAt.Time.UTC())
		} else if !missing[trace.org] {
			missing[trace.org] = true
			add(AgainOrgMissing, trace.org, "", time.Time{})
		}
	}
	slices.SortFunc(plan.list.Lines, func(a, b EraseAgainLine) int {
		return cmp.Or(cmp.Compare(slices.Index(againOrder, a.Kind), slices.Index(againOrder, b.Kind)), a.At.Compare(b.At), cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.UserID, b.UserID))
	})
	return plan, refusalOf(refused)
}

func (plan *restorePlan) count(r *KeyringCarryReport) {
	r.Deletions = len(plan.deletions)
	for _, k := range plan.atRisk {
		if k.After == AtRiskDeleteAgain {
			r.DeleteAgain++
		}
	}
	n := map[string]int{}
	for _, l := range plan.list.Lines {
		n[l.Kind]++
	}
	r.EraseAgain, r.EndAgain, r.ErasedOnly = n[AgainErase], n[AgainEndOrg], n[AgainErasedOnly]
	r.OrgsWaiting, r.OrgsMissing, r.CancelledSince = n[AgainOrgWaits], n[AgainOrgMissing], n[AgainCancelled]
}

// checkDeletions refuses before anything is written, so that a trial run refuses too.
func (plan *restorePlan) checkDeletions(tx *sql.Tx) error {
	var refused []RefusedRow
	for org, user := range plan.holders {
		if ok, err := canHoldTx(tx, org, user); err != nil {
			return err
		} else if !ok {
			refused = append(refused, RefusedRow{RefusedHolder, org, user})
		}
	}
	if err := refusalOf(refused); err != nil {
		return err
	}
	var ids []string
	for p := range plan.deletions {
		ids = append(ids, p.user)
	}
	if left, err := adminLeftTx(tx, ids); err != nil {
		return err
	} else if !left {
		return refuseCarry("every administrator of the restored database was deleted later, so nobody could sign in as one")
	}
	return nil
}

// writeDeletions deletes accounts as deleteUserTx does, with the dates the old database has. A
// date that has passed stays: the servers erase the account once they run.
func (plan *restorePlan) writeDeletions(tx *sql.Tx, now time.Time) error {
	for _, org := range slices.Sorted(maps.Keys(plan.holders)) {
		if err := setHolderTx(tx, org, plan.holders[org], now); err != nil {
			return err
		}
	}
	orgs := map[string]bool{}
	for _, p := range slices.SortedFunc(maps.Keys(plan.deletions), comparePeople) {
		u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, p.org, p.user))
		if err != nil {
			return err
		}
		d := plan.deletions[p]
		// An invited person had accepted by then.
		if _, err := tx.Exec(`UPDATE users SET status='disabled',pending=FALSE,deleted_status=?,deleted_at=?,erase_after=?,deleted_by=?,updated_at=? WHERE org_id=? AND id=?`,
			d.status, d.at, d.until, d.by, now, p.org, p.user); err != nil {
			return erasureError(err)
		}
		if u.EraseAfter != nil {
			continue
		}
		u.Status, u.Pending, u.DeletedAt, u.EraseAfter = "disabled", false, timeFromUnix(d.at), timeFromUnix(d.until)
		if err := offboardUserTx(tx, u, false, now); err != nil {
			return err
		}
		orgs[p.org] = true
	}
	for _, org := range slices.Sorted(maps.Keys(orgs)) {
		if err := reconcileOrgProvisioningTx(tx, now, org); err != nil {
			return err
		}
	}
	return nil
}

// canHoldTx reports whether the account can be the organisation's holder.
func canHoldTx(tx *sql.Tx, org, user string) (ok bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u WHERE u.org_id=? AND u.id=? AND `+liveHolder("u")+`)`, org, user).Scan(&ok)
	return ok, err
}

// setHolderTx makes the later account holder the holder again. Nobody is signed in after a fence.
func setHolderTx(tx *sql.Tx, org, user string, now time.Time) error {
	if _, err := tx.Exec(`UPDATE orgs SET account_holder_user_id=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, user, now, org); err != nil {
		return erasureError(err)
	}
	_, err := endRaisedAuthorityTx(tx, now)
	return err
}

// adminLeftTx is false if the last lasting administrator is among ids.
func adminLeftTx(tx *sql.Tx, ids []string) (bool, error) {
	if len(ids) == 0 {
		return true, nil
	}
	theirs, list := inListSQL(`id`, ids)
	err := requirePermanentAdminTx(tx, theirs, list)
	if errors.Is(err, ErrLastActiveAdmin) {
		return true, nil // none of them is one
	} else if err != nil {
		return false, err
	}
	err = requirePermanentAdminTx(tx, `NOT (`+theirs+`)`, list)
	if errors.Is(err, ErrLastActiveAdmin) {
		return false, nil
	}
	return err == nil, err
}
