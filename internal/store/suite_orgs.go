package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// nextOrgRevisionSQL is the revision every org write takes (tenancy build plan PR 4 and 6):
// one past the highest of any org, so revisions order every org change on the install and
// GET /api/suite/orgs?since= finds each one. Writes are serialised (one SQLite writer, one
// Postgres advisory lock), so two never take the same value.
const nextOrgRevisionSQL = `(SELECT COALESCE(MAX(revision),0)+1 FROM orgs)`

// Schema version 68: orgs.export_ended_for is the delete_after whose passing the apps were
// told about (EndDueExports). Every org that isn't active takes a new revision, so that apps
// which saw it before the feed carried export read it again, and so does every org KyDrive is
// told about, whose entries now carry the first payment (external_send).
//
// orgs.restore_hold is the restore whose data nobody has confirmed yet (restore_orgs.go).
func migrateOrgExportFeed(tx *sql.Tx) error {
	for _, c := range [][2]string{{"export_ended_for", `BIGINT`}, {"restore_hold", `TEXT NOT NULL DEFAULT '' ` + restoreHoldCheck}} {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pragma_table_info('orgs') WHERE name=?)`, c[0]).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN ` + c[0] + ` ` + c[1]); err != nil {
				return err
			}
		}
	}
	if err := holdEarlierRestoreTx(tx); err != nil {
		return err
	}
	return replayOrgExportFeedTx(tx)
}

func migrateOrgExportFeedPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN IF NOT EXISTS export_ended_for BIGINT,
 ADD COLUMN IF NOT EXISTS restore_hold TEXT NOT NULL DEFAULT '' CONSTRAINT orgs_restore_hold_check ` + restoreHoldCheck); err != nil {
		return err
	}
	if err := holdEarlierRestoreTx(tx); err != nil {
		return err
	}
	return replayOrgExportFeedTx(tx)
}

func replayOrgExportFeedTx(tx *sql.Tx) error {
	_, err := tx.Exec(`WITH replay AS (
 SELECT o.id, (SELECT COALESCE(MAX(revision),0) FROM orgs) + ROW_NUMBER() OVER (ORDER BY o.revision,o.id) AS revision
 FROM orgs o WHERE o.status IN ('suspended','deletion_scheduled') OR o.kind<>'default' AND o.status<>'deleted' AND (o.all_apps OR EXISTS (
  SELECT 1 FROM org_apps oa JOIN app_registry a ON a.id=oa.app_id WHERE oa.org_id=o.id AND a.client_id='kydrive')))
 UPDATE orgs SET revision=replay.revision FROM replay WHERE orgs.id=replay.id`)
	return err
}

// migrateOrgHolderFeed (schema 77) gives every org whose account holder KyPost is now told
// about (account_holder) one new revision, so that KyPost reads the ones it already has again.
func migrateOrgHolderFeed(tx *sql.Tx) error {
	_, err := tx.Exec(`WITH replay AS (
 SELECT o.id, (SELECT COALESCE(MAX(revision),0) FROM orgs) + ROW_NUMBER() OVER (ORDER BY o.revision,o.id) AS revision
 FROM orgs o WHERE o.kind='` + customerKind + `' AND o.status<>'deleted' AND o.account_holder_user_id IS NOT NULL AND (o.all_apps OR EXISTS (
  SELECT 1 FROM org_apps oa JOIN app_registry a ON a.id=oa.app_id WHERE oa.org_id=o.id AND a.client_id='kypost')))
 UPDATE orgs SET revision=replay.revision FROM replay WHERE orgs.id=replay.id`)
	return err
}

// exportEndDueSQL: the org's deletion date has passed and the apps haven't been told. A held
// org's export is closed already, and its date moves when the hold ends.
const exportEndDueSQL = `status='deletion_scheduled' AND restore_hold='' AND delete_after<=unixepoch() AND export_ended_for IS DISTINCT FROM delete_after`

// EndDueExports gives every org whose deletion date has passed a new revision, once per
// date. orgExportSQL closes the export by the clock alone, and the apps only read orgs whose
// revision rose. Safe on every replica at once: each org is checked again in its own write.
func (p *PlatformStore) EndDueExports() (int, error) {
	orgs, err := scanStrings(p.s.rdb.Query(`SELECT id FROM orgs WHERE ` + exportEndDueSQL + ` ORDER BY id`))
	if err != nil {
		return 0, err
	}
	told := 0
	for _, org := range orgs {
		if err := p.s.inTx(func(tx *sql.Tx) error {
			res, err := tx.Exec(`UPDATE orgs SET export_ended_for=delete_after,revision=`+nextOrgRevisionSQL+`,updated_at=? WHERE id=? AND `+exportEndDueSQL, time.Now().UTC(), org)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			told += int(n)
			return err
		}); err != nil {
			return told, err
		}
	}
	return told, nil
}

// suiteOrgVisibleSQL: the orgs a suite app (app_registry row ?) is told about: every org
// with all apps, every org with an org_apps row for the app, enabled or not, so the app
// learns it was turned off, and every deleted org, whose org_apps rows went with it, so
// the app learns to drop its data. Never the single-tenant default org, which a
// multi-tenant install does not have. Needs orgs o.
const suiteOrgVisibleSQL = suiteOrgVisiblePrefixSQL + `?)))`
const suiteOrgVisiblePrefixSQL = `(o.kind<>'default' AND (o.all_apps OR o.status='deleted' OR EXISTS(SELECT 1 FROM org_apps x WHERE x.org_id=o.id AND x.app_id=`

// SuiteOrg is one org as GET /api/suite/orgs lists it to an app. Enabled and Quotas are
// that app's only.
type SuiteOrg struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Revision int64  `json:"revision"`
	// HomeRegion is where every multi-region app keeps the org (tenancy design, "Home region").
	HomeRegion string `json:"home_region"`
	// Enabled is also false while the org waits for its deletion and is not open for exports;
	// the org_apps row stays, so a resume brings it back.
	Enabled bool `json:"enabled"`
	// Export: the org's members may sign in to export although it is not active.
	Export bool `json:"export,omitempty"`
	// DeleteAfter (Unix seconds) is when an export before a deletion ends, for the app to show.
	DeleteAfter *int64          `json:"delete_after,omitempty"`
	Quotas      json.RawMessage `json:"quotas"`
	// Storage is a customer org's pool (Org storage pool); absent for the staff org.
	Storage *SuiteStorage `json:"storage,omitempty"`
	// Only KyPost, KyDrive and KyNotes receive these. Billing, never editable Quotas, owns their authority.
	ExternalSend      string `json:"external_send,omitempty"`
	ExternalSendSince *int64 `json:"external_send_since,omitempty"`
	// Only KyPost receives this: when outside mail without a payment ends ("granted").
	ExternalSendUntil *int64 `json:"external_send_until,omitempty"`
	// Only KyPost receives these, with the same authority.
	MemberSendPerHour        int `json:"memberSendPerHour,omitempty"`
	MemberRecipientsPerDay   int `json:"memberRecipientsPerDay,omitempty"`
	ExternalSendPerHour      int `json:"externalSendPerHour,omitempty"`
	ExternalRecipientsPerDay int `json:"externalRecipientsPerDay,omitempty"`
	// AccountHolder is the sub of a customer org's account holder. Only KyPost receives it:
	// postmaster@ and abuse@ on the org's own domains reach this person.
	AccountHolder string `json:"account_holder,omitempty"`
}

// SuiteStorage is the org's pool and when its usage passed it (unix seconds, null while
// within it).
type SuiteStorage struct {
	PoolBytes int64  `json:"pool_bytes"`
	OverSince *int64 `json:"over_since"`
}

// suiteAppID is the app_registry row of an OAuth client, "" when it has none.
func (s *Store) suiteAppID(clientID string) (string, error) {
	var id string
	err := s.rdb.QueryRow(`SELECT id FROM app_registry WHERE client_id=?`, clientID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SuiteOrgs lists the orgs the client's app is told about, ordered by (revision, id) after
// the cursor (afterRevision, afterID), or with afterID "" after revision afterRevision (since). At most limit rows.
func (p *PlatformStore) SuiteOrgs(clientID string, afterRevision int64, afterID string, limit int) ([]SuiteOrg, error) {
	return p.suiteOrgsAt(clientID, afterRevision, afterID, limit, time.Now())
}

func (p *PlatformStore) suiteOrgsAt(clientID string, afterRevision int64, afterID string, limit int, now time.Time) ([]SuiteOrg, error) {
	app, err := p.s.suiteAppID(clientID)
	if err != nil || app == "" {
		return []SuiteOrg{}, err
	}
	rows, err := p.s.rdb.Query(`SELECT o.id,o.status,o.revision,o.home_region,
 (o.status<>'deleted' AND (o.status<>'deletion_scheduled' OR `+orgExportSQL("o")+`) AND (o.all_apps OR COALESCE(oa.enabled,FALSE))),COALESCE(oa.quotas_json,'{}'),`+orgExportSQL("o")+`,
 o.kind,o.storage_bytes,o.storage_per_seat_bytes,o.max_seats,o.storage_over_since,o.plan,o.first_payment_completed_at,o.external_send_until,o.delete_after,
 CASE WHEN o.kind='`+customerKind+`' AND o.status<>'deleted' THEN COALESCE(o.account_holder_user_id,'') ELSE '' END
 FROM orgs o LEFT JOIN org_apps oa ON oa.org_id=o.id AND oa.app_id=?
 WHERE o.kind<>'default' AND (o.all_apps OR o.status='deleted' OR oa.app_id IS NOT NULL)
 AND (o.revision,o.id)>(?,?) AND (?<>'' OR o.revision>?)
 ORDER BY o.revision,o.id LIMIT ?`, app, afterRevision, afterID, afterID, afterRevision, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SuiteOrg{}
	for rows.Next() {
		var o SuiteOrg
		var quotas, kind, plan, holder string
		var storage, perSeat, seats, until int64
		var over, paid, del sql.NullInt64
		if err := rows.Scan(&o.ID, &o.Status, &o.Revision, &o.HomeRegion, &o.Enabled, &quotas, &o.Export, &kind, &storage, &perSeat, &seats, &over, &plan, &paid, &until, &del, &holder); err != nil {
			return nil, err
		}
		o.Quotas = json.RawMessage(quotas)
		if o.Export && o.Status == "deletion_scheduled" && del.Valid {
			o.DeleteAfter = &del.Int64
		}
		if clientID == "kypost" || clientID == "kydrive" || clientID == "kynotes" {
			o.ExternalSend, o.ExternalSendSince = externalSendState(paid, now)
		}
		if clientID == "kypost" {
			o.AccountHolder = holder
			o.MemberSendPerHour, o.MemberRecipientsPerDay = 20, 100
			o.ExternalSendPerHour, o.ExternalRecipientsPerDay = 10, 50
			if plan == "business" {
				o.MemberSendPerHour, o.MemberRecipientsPerDay = 60, 1000
				o.ExternalSendPerHour, o.ExternalRecipientsPerDay = 30, 200
			}
			// A payment replaces the grant, also one whose time this server doesn't accept yet.
			if !paid.Valid && kind == customerKind && o.Status != "deleted" && until > now.Unix() {
				o.ExternalSend, o.ExternalSendUntil = "granted", &until
				o.ExternalSendPerHour, o.ExternalRecipientsPerDay = grantedSendPerHour, grantedRecipientsPerDay
			}
		}
		if kind == customerKind {
			o.Storage = &SuiteStorage{PoolBytes: PoolBytes(storage, perSeat, seats)}
			if over.Valid {
				o.Storage.OverSince = &over.Int64
			}
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SuiteOrg is the org named by a suite call's org_id, when the client's app is told about
// it (as SuiteOrgs). The org comes from the orgs row, never from the caller.
func (s *Store) SuiteOrg(clientID, orgID string) (OrgID, bool, error) {
	app, err := s.suiteAppID(clientID)
	if err != nil || app == "" {
		return OrgID{}, false, err
	}
	var id string
	err = s.rdb.QueryRow(`SELECT o.id FROM orgs o WHERE o.id=? AND `+suiteOrgVisibleSQL, orgID, app).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return OrgID{}, false, nil
	}
	return OrgID{id}, err == nil, err
}
