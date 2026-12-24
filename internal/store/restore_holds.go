package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// After a restore every customer organisation carries a hold: orgs.restore_hold is the restore
// it came from (RestoreGenerationSetting). It stands beside billing's own suspension or deletion
// date. While it is there no changing platform call reaches the organisation (RestoreHeld), no
// date in it is acted on, and the apps hear only that the organisation is closed.
// SettleRestore ends it with what billing's staff decided; ResumeOrgForStaff opens one that
// nothing else closes when billing can't be asked.

// restoreHoldGrace is what a date from the backup that has passed still leaves when a hold ends.
const restoreHoldGrace = 7 * 24 * time.Hour

// The database itself keeps a held organisation closed.
const restoreHoldCheck = `CHECK (restore_hold='' OR status<>'active')`

// notHeldSQL is an organisation (its ID in column org) whose dates count.
func notHeldSQL(org string) string {
	return `NOT EXISTS(SELECT 1 FROM orgs h WHERE h.id=` + org + ` AND h.restore_hold<>'')`
}

// restoreHoldErasureHeld is orgs_erasure_held (erasureTriggers), but the end of a hold may move
// the date back: it comes from the backup and may have passed.
var restoreHoldErasureHeld = tenancyTrigger{"orgs_erasure_held", "BEFORE UPDATE", "orgs", `OLD.status='deletion_scheduled' AND EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=OLD.id)
 AND ((NEW.status IS DISTINCT FROM OLD.status AND NEW.status<>'deleted') OR NEW.delete_after IS DISTINCT FROM OLD.delete_after
 AND NOT COALESCE(OLD.restore_hold<>'' AND NEW.restore_hold='' AND NEW.delete_after>OLD.delete_after,FALSE))`, msgErased}

// heldOwnAppAccessViewSQL is ownAppAccessViewSQL, but in a held organisation no date ends
// anybody's own access: the cause there is the organisation, so no app is told to delete.
func heldOwnAppAccessViewSQL() string {
	const clock = `CASE WHEN o.restore_hold='' THEN unixepoch() ELSE 0 END`
	facts := strings.Replace(appFactsSQL(clock), `live_group_memberships m ON m.group_id=g.group_id`,
		`group_memberships m ON m.group_id=g.group_id AND (m.expires_at IS NULL OR m.expires_at>`+clock+`)`, 1)
	return `CREATE VIEW own_app_access AS SELECT f.app_id,f.user_id FROM (` + facts + `) f WHERE f.active AND (f.access_mode='all_active_users' OR f.direct OR f.group_assigned)`
}

func migrateRestoreHolds(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('orgs') WHERE name='restore_hold'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN restore_hold TEXT NOT NULL DEFAULT '' ` + restoreHoldCheck); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DROP TRIGGER IF EXISTS orgs_erasure_held; DROP VIEW IF EXISTS own_app_access;` +
		sqliteTriggerSQL(restoreHoldErasureHeld, restoreHoldErasureHeld.refusal) + heldOwnAppAccessViewSQL()); err != nil {
		return err
	}
	return holdEarlierRestoreTx(tx)
}

func migrateRestoreHoldsPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN IF NOT EXISTS restore_hold TEXT NOT NULL DEFAULT '' CONSTRAINT orgs_restore_hold_check ` + restoreHoldCheck + `;
DROP TRIGGER orgs_erasure_held ON orgs; DROP FUNCTION orgs_erasure_held(); DROP VIEW IF EXISTS own_app_access;` +
		pgTriggerSQL(restoreHoldErasureHeld, restoreHoldErasureHeld.refusal) + heldOwnAppAccessViewSQL()); err != nil {
		return err
	}
	return holdEarlierRestoreTx(tx)
}

// holdEarlierRestoreTx marks what an earlier release suspended after a restore and nobody has
// confirmed since.
func holdEarlierRestoreTx(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE orgs SET restore_hold=(SELECT value FROM system_settings WHERE key=?)
 WHERE status<>'active' AND status_reason=? AND EXISTS(SELECT 1 FROM system_settings WHERE key=? AND value<>'')`,
		RestoreGenerationSetting, restoreOrgReason, RestoreGenerationSetting)
	return err
}

// RestoreHeld is ErrRestoreReconciliation while a restore holds the organisation.
func (p *PlatformStore) RestoreHeld(tx *sql.Tx, id string) error {
	var held bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND restore_hold<>'')`, id).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrRestoreReconciliation
	}
	return nil
}

// RestoreSettlement is POST /platform/v1/orgs/{id}/settle-restore: what one held organisation
// is from now on. StatusReason belongs to suspended alone. A nil plan or limit stays as it is.
type RestoreSettlement struct {
	RestoreGeneration   string  `json:"restore_generation"`
	Revision            int64   `json:"revision"`
	Status              string  `json:"status"`
	StatusReason        string  `json:"status_reason"`
	Plan                *string `json:"plan"`
	MaxSeats            *int64  `json:"max_seats"`
	StorageBytes        *int64  `json:"storage_bytes"`
	StoragePerSeatBytes *int64  `json:"storage_per_seat_bytes"`
	StorageOverPoolAck  bool    `json:"storage_over_pool_ack"`
}

func (r RestoreSettlement) valid() bool {
	switch r.Status {
	case "active", "deletion_scheduled":
		return r.StatusReason == ""
	case "suspended":
		return r.StatusReason == "payment" || r.StatusReason == "abuse" || r.StatusReason == "operator"
	}
	return false
}

// reasonFor is the reason o is suspended for. A payment suspension never replaces one for
// abuse, as in SuspendOrg.
func (r RestoreSettlement) reasonFor(o *PlatformOrg) string {
	if r.StatusReason == "payment" && o.StatusReason == "abuse" {
		return "abuse"
	}
	return r.StatusReason
}

// settled says that o already is what r asks for.
func (r RestoreSettlement) settled(o *PlatformOrg) bool {
	same := func(want *int64, have int64) bool { return want == nil || *want == have }
	return o.RestoreHold == "" && r.RestoreGeneration != "" && r.RestoreGeneration == o.RestoreGeneration && r.Revision == o.Revision &&
		r.Status == o.Status && (r.Status != "suspended" || r.reasonFor(o) == o.StatusReason) &&
		(r.Plan == nil || *r.Plan == o.Plan) && same(r.MaxSeats, o.MaxSeats) && same(r.StorageBytes, o.StorageBytes) && same(r.StoragePerSeatBytes, o.StoragePerSeatBytes)
}

// SettleRestore ends the restore's hold on one organisation and makes it what billing's staff
// decided, with a number above both sides', all in tx. An organisation is due for deletion only
// if the backup had it so, and keeps at least restoreHoldGrace. The same call again changes
// nothing and answers the same.
func (p *PlatformStore) SettleRestore(tx *sql.Tx, now time.Time, c PlatformCaller, id string, r RestoreSettlement) (*PlatformOrg, error) {
	if !r.valid() {
		return nil, InputError("status must be active, suspended with status_reason payment, abuse or operator, or deletion_scheduled")
	}
	o, err := platformOrgTx(tx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case r.settled(o):
		return o, nil
	case o.RestoreHold == "":
		return nil, ErrOrgState
	case r.RestoreGeneration != o.RestoreHold:
		return nil, ErrRestoreReconciliation
	case r.Revision <= o.Revision:
		return nil, &StaleRevisionError{Current: o.Revision}
	case r.Status == "deletion_scheduled" && o.Status != r.Status:
		return nil, ErrOrgState
	}
	if err := endRestoreHoldTx(tx, now, id); err != nil {
		return nil, err
	}
	if r.Plan != nil || r.MaxSeats != nil || r.StorageBytes != nil || r.StoragePerSeatBytes != nil {
		_, _, err = p.PatchOrg(tx, now, c, id, OrgPatch{Revision: r.Revision, Plan: r.Plan, MaxSeats: r.MaxSeats, StorageBytes: r.StorageBytes,
			StoragePerSeatBytes: r.StoragePerSeatBytes, StorageOverPoolAck: r.StorageOverPoolAck})
	} else {
		_, err = lifecycleOrgTx(tx, id, r.Revision)
	}
	if err != nil {
		return nil, err
	}
	switch r.Status {
	case "active":
		return p.setOrgStatusTx(tx, now, c, o, "active", "", nil, "org.resumed", r.Revision)
	case "suspended":
		return p.setOrgStatusTx(tx, now, c, o, "suspended", r.reasonFor(o), nil, "org.suspended", r.Revision)
	}
	// A trial's end (ResumeHostedOrg) stays tied to the date, which may be a new one.
	var after int64
	var hosted bool
	if err := tx.QueryRow(`SELECT delete_after,hosted_expiry_at IS NOT NULL FROM orgs WHERE id=?`, id).Scan(&after, &hosted); err != nil {
		return nil, err
	}
	out, err := p.setOrgStatusTx(tx, now, c, o, "deletion_scheduled", o.StatusReason, &after, "org.deletion_scheduled", r.Revision)
	if err == nil && hosted {
		_, err = tx.Exec(`UPDATE orgs SET hosted_expiry_at=delete_after WHERE id=?`, id)
	}
	return out, err
}

// endRestoreHoldTx takes the hold off. A date that passed meanwhile counts from now on, not at
// once: the organisation's deletion, the end of an account, an assignment or a membership. What
// is left for deleted members follows when the organisation opens (orgs_resumed_erasures).
func endRestoreHoldTx(tx *sql.Tx, now time.Time, id string) error {
	soon := now.Add(restoreHoldGrace).Unix()
	if _, err := tx.Exec(`UPDATE orgs SET restore_hold='',delete_after=CASE WHEN delete_after<? THEN ? ELSE delete_after END WHERE id=?`, soon, soon, id); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE users SET ends_at=? WHERE org_id=? AND ends_at<=? AND status='active'`,
		`UPDATE app_user_assignments SET expires_at=? WHERE user_id IN (SELECT id FROM users WHERE org_id=?) AND expires_at<=?`,
		`UPDATE group_memberships SET expires_at=? WHERE org_id=? AND expires_at<=?`,
	} {
		if _, err := tx.Exec(q, soon, id, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// ResumeOrgForStaff opens an organisation that only the restore's hold keeps closed, without
// asking billing: the way out while billing is down. It names the restore and uses the
// organisation's own revision, so billing_revision stays billing's alone.
func (p *PlatformStore) ResumeOrgForStaff(org OrgID, expectedRevision int64, audit *AuditEvent, generation string) (*PlatformOrg, error) {
	tx, err := p.s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	o, err := platformOrgTx(tx, org.id)
	if err != nil {
		return nil, err
	}
	if o.RestoreHold == "" || o.Status != "suspended" || o.StatusReason != restoreOrgReason {
		return nil, ErrOrgState
	}
	if generation != o.RestoreHold {
		return nil, ErrRestoreReconciliation
	}
	if expectedRevision != o.OrgRevision {
		return nil, &StaleRevisionError{Current: o.OrgRevision}
	}
	if err := endRestoreHoldTx(tx, now, o.ID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE orgs SET status='active',status_reason='',delete_after=NULL,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, now, o.ID); err != nil {
		return nil, erasureError(err)
	}
	if err := queuePlatformEventTx(tx, o.ID, "org.resumed", "", "", now); err != nil {
		return nil, err
	}
	c := PlatformCaller{TokenID: audit.ActorID, IP: audit.IPAddress, UserAgent: audit.UserAgent, ActorUsername: audit.ActorUsername}
	details := map[string]any{"from": o.Status, "to": "active", "reason": "", "org_revision": o.OrgRevision, "restore_generation": generation}
	if err := orgAuditTx(tx, o.ID, c.audit("platform.resumed", o.ID, "org", now), details, now); err != nil {
		return nil, err
	}
	out, err := platformOrgTx(tx, o.ID)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// maxHeldOrgs bounds the organisations RestoreHolds names.
const maxHeldOrgs = 200

// HeldOrg is one held organisation on the staff page.
type HeldOrg struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	StatusReason string `json:"status_reason"`
}

// RestoreHolds is how many organisations a restore still holds, and the first maxHeldOrgs; and
// the same for those that apps have data of and this directory doesn't have (unknown_orgs.go).
type RestoreHolds struct {
	RestoreGeneration string       `json:"restore_generation"`
	Held              int          `json:"held"`
	Orgs              []HeldOrg    `json:"orgs"`
	Unknown           int          `json:"unknown"`
	UnknownOrgs       []UnknownOrg `json:"unknown_orgs"`
}

func (p *PlatformStore) RestoreHolds() (*RestoreHolds, error) {
	tx, err := p.s.rdb.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out := &RestoreHolds{Orgs: []HeldOrg{}}
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),''),(SELECT COUNT(*) FROM orgs WHERE restore_hold<>'')`, RestoreGenerationSetting).Scan(&out.RestoreGeneration, &out.Held); err != nil {
		return nil, err
	}
	if out.Unknown, out.UnknownOrgs, err = unknownOrgsTx(tx, maxHeldOrgs); err != nil {
		return nil, err
	}
	rows, err := tx.Query(`SELECT id,name,status,status_reason FROM orgs WHERE restore_hold<>'' ORDER BY name,id LIMIT ?`, maxHeldOrgs)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h HeldOrg
		if err := rows.Scan(&h.ID, &h.Name, &h.Status, &h.StatusReason); err != nil {
			rows.Close()
			return nil, err
		}
		out.Orgs = append(out.Orgs, h)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}
