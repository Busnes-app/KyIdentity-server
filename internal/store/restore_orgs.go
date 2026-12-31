package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const restoreOrgReason = "restore_reconciliation"
const RestoreGenerationSetting = "org_restore_generation"

const restoreOrgAction = "org.restore_reconciliation_required"

// restoreGeneration names one restore by the time its marker holds.
func restoreGeneration(restoredAt time.Time) string {
	sum := sha256.Sum256([]byte(restoredAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:])
}

// The database itself keeps an organisation that a restore holds closed (restore_holds.go).
const restoreHoldCheck = `CHECK (restore_hold='' OR status<>'active')`

// holdEarlierRestoreTx holds what isn't open after a restore by an earlier release. Which of
// these billing has confirmed since isn't recorded, so staff decide on each.
func holdEarlierRestoreTx(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE orgs SET restore_hold=(SELECT value FROM system_settings WHERE key=?)
 WHERE kind='customer' AND status IN ('suspended','deletion_scheduled') AND EXISTS(SELECT 1 FROM system_settings WHERE key=? AND value<>'')`,
		RestoreGenerationSetting, RestoreGenerationSetting)
	return err
}

// A capsule cannot tell us about cancellations or erasures after it was taken. Billing
// must reconcile against its live ledger before any restored customer is admitted, so every
// organisation that isn't deleted gets this restore's hold (restore_holds.go).
func holdRestoredOrgsTx(tx *sql.Tx, now time.Time, audit *AuditEvent) (int, error) {
	var multi bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=? AND value='multi')`, TenancySetting).Scan(&multi); err != nil || !multi {
		return 0, err
	}

	// The marker's restoredAt survives a crash after commit but before marker removal.
	// Reapplying that operation must not discard fresh reconciliation events or reset
	// every app's cache again. A new restore writes a new marker time.
	source := now
	if audit != nil && audit.DetailsJSON != "" {
		var marker struct {
			RestoredAt time.Time `json:"restoredAt"`
		}
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &marker); err != nil {
			return 0, err
		}
		if !marker.RestoredAt.IsZero() {
			source = marker.RestoredAt
		}
	}
	generation := restoreGeneration(source)
	var applied bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=? AND value=?)`, RestoreGenerationSetting, generation).Scan(&applied); err != nil || applied {
		return 0, err
	}
	// Snapshot-era answers and outbound billing changes are no longer authoritative.
	for _, q := range []string{
		`DELETE FROM platform_requests`,
		`UPDATE platform_events SET status='failed',claim_token='',lease_until=NULL WHERE status='queued'`,
		`UPDATE org_storage SET ceiling_bytes=used_bytes WHERE org_id IN (SELECT id FROM orgs WHERE kind='customer')`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return 0, err
		}
	}
	// A restored office network must earn its verification again (office networks spec
	// §1.1): verified ranges go back to pending with a fresh window and no evidence.
	if _, err := tx.Exec(`UPDATE org_office_networks SET state='pending', verify_by=?, verified_at=NULL, verified_by=NULL WHERE state='verified' AND org_id IN (SELECT id FROM orgs WHERE kind='customer')`, now.Add(OfficePendingLife)); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM org_office_network_evidence`); err != nil {
		return 0, err
	}
	if _, err := nextOfficeRevisionTx(tx); err != nil {
		return 0, err
	}
	// What apps reported before the backup says nothing about what is missing now.
	if _, err := tx.Exec(`DELETE FROM unknown_orgs`); err != nil {
		return 0, err
	}
	ids, err := scanStrings(tx.Query(`SELECT id FROM orgs WHERE kind='customer' ORDER BY id`))
	if err != nil {
		return 0, err
	}
	held := 0
	for _, id := range ids {
		var status string
		if err := tx.QueryRow(`SELECT status FROM orgs WHERE id=?`, id).Scan(&status); err != nil {
			return 0, err
		}
		if status == "active" {
			if _, err := tx.Exec(`UPDATE orgs SET status='suspended',status_reason=?,restore_hold=?,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=?`, restoreOrgReason, generation, now, id); err != nil {
				return 0, err
			}
			held++
		} else if status != "deleted" {
			// raiseFeedRevisionsTx gives it a new revision below.
			if _, err := tx.Exec(`UPDATE orgs SET restore_hold=? WHERE id=?`, generation, id); err != nil {
				return 0, err
			}
		}
		if err := orgAuditTx(tx, id, &AuditEvent{ActorID: "system", ActorUsername: "system", Action: restoreOrgAction, TargetID: id, TargetType: "org"}, map[string]any{"previous_status": status, "reason": restoreOrgReason, "restore": generation}, now); err != nil {
			return 0, err
		}
	}
	if err := raiseFeedRevisionsTx(tx, now); err != nil {
		return 0, err
	}
	// Only now, because billing drops an event whose revision isn't above the one it holds.
	// Suspended, scheduled and deleted orgs are reconciled too.
	for _, id := range ids {
		if err := queuePlatformEventTx(tx, id, restoreOrgAction, "", "", now); err != nil {
			return 0, err
		}
	}
	if err := setSetting(tx, RestoreGenerationSetting, generation); err != nil {
		return 0, err
	}
	return held, nil
}

// ErasedFeedBaseSetting is added to every revision of the erased-subject feed: its rows can't
// be changed, so a restore renumbers them this way.
const ErasedFeedBaseSetting = "erased_feed_base"

const erasedFeedBaseSQL = `COALESCE((SELECT CAST(value AS BIGINT) FROM system_settings WHERE key='` + ErasedFeedBaseSetting + `'),0)`

// raiseFeedRevisionsTx numbers what the restored organisation, erased-subject and custom-domain
// feeds hold, in the same order, above every revision given out before: at least the time in
// Unix milliseconds, which JSON numbers hold exactly. An app reads all of it again with the
// cursor it has, and misses nothing new. An app also ignores an organisation's entry below the
// one it holds, so a cursor of 0 alone would not do.
func raiseFeedRevisionsTx(tx *sql.Tx, now time.Time) error {
	var base, erased int64
	if err := tx.QueryRow(`SELECT `+erasedFeedBaseSQL+`,(SELECT COALESCE(MAX(revision),0) FROM erased_subjects)`).Scan(&base, &erased); err != nil {
		return err
	}
	if err := setSetting(tx, ErasedFeedBaseSetting, strconv.FormatInt(max(now.UnixMilli(), base+erased), 10)); err != nil {
		return err
	}
	var last, first int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(revision),0),COALESCE(MIN(revision),0) FROM orgs`).Scan(&last, &first); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE orgs SET revision=revision+?`, max(now.UnixMilli(), last)+1-first); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT revision,(SELECT COALESCE(MIN(revision),0) FROM org_domains) FROM org_domain_feed WHERE id=1`).Scan(&last, &first); err != nil {
		return err
	}
	shift := max(now.UnixMilli(), last) + 1 - first
	for _, q := range []string{`UPDATE org_domains SET revision=revision+?`, `UPDATE org_domain_feed SET revision=revision+? WHERE id=1`} {
		if _, err := tx.Exec(q, shift); err != nil {
			return err
		}
	}
	return nil
}

// OrgRestoreGeneration is a reset boundary for suite org caches and incremental cursors.
func (p *PlatformStore) OrgRestoreGeneration() (string, error) {
	var value string
	err := p.s.db.QueryRow(`SELECT value FROM system_settings WHERE key=?`, RestoreGenerationSetting).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}
