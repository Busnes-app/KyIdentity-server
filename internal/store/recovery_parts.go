package store

import (
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
)

// Version 2 of the recovery evidence: a set of up to 10,000 people, signed in parts under one
// challenge, and the statement that goes with the release. Contract:
// docs/KYPOST_RECOVERY_EVIDENCE.md.
const (
	MaxRecoveryParts      = 10
	MaxRecoveryPartPeople = 1000
	// MaxRecoveryPersonBytes keeps a full part below the 8 MiB the receiver takes.
	MaxRecoveryPersonBytes = 8 << 10
	// MaxRecoveryOpen is how many people with an open update a release statement names.
	MaxRecoveryOpen = 1000

	recoveryPartValidity = time.Hour
	recoveryPartBatch    = 250
)

// RecoveryPersonTooLargeError names the one person whose evidence passes the limit.
type RecoveryPersonTooLargeError struct{ ID string }

func (e *RecoveryPersonTooLargeError) Error() string {
	return "the evidence of " + e.ID + " exceeds the size limit"
}

// RecoveryPart says which part of which set is asked for. The set's hash is signed as given:
// only the receiver knows the whole set.
type RecoveryPart struct {
	Part      int    `json:"part"`
	Parts     int    `json:"parts"`
	SetCount  int    `json:"setCount"`
	SetSHA256 string `json:"setSha256"`
}

// RecoveryPartSubject is one person. Revision is a number reserved for this evidence, or nil
// when there is no record of the person at this connector. Deleted: the record is all that is
// left of the account.
type RecoveryPartSubject struct {
	ID       string          `json:"id"`
	Revision *int64          `json:"revision"`
	Deleted  bool            `json:"deleted"`
	Profile  json.RawMessage `json:"profile"`
}

type RecoveryPartEvidence struct {
	Version  int    `json:"version"`
	Issuer   string `json:"issuer"`
	SystemID string `json:"systemId"`
	Nonce    string `json:"nonce"`
	RecoveryPart
	IssuedAt  time.Time             `json:"issuedAt"`
	ExpiresAt time.Time             `json:"expiresAt"`
	Subjects  []RecoveryPartSubject `json:"subjects"`
}

// recoveryProfile is the part of an update that the receiver uses here. The display name has
// no fixed limit, so it is left out. OrgID is the update's too (UpdateOrgID).
type recoveryProfile struct {
	ID         string            `json:"id"`
	ExternalID string            `json:"externalId"`
	UserName   string            `json:"userName"`
	Active     bool              `json:"active"`
	Roles      []scim.MultiValue `json:"roles"`
	Emails     []scim.MultiValue `json:"emails,omitempty"`
	OrgID      string            `json:"org_id,omitempty"`
}

// kypostConnectorSQL holds while the connector p is KyPost's: of its own type, or a suite webhook
// linked to its app, which is how hosted installs and installers connect it. Recovery evidence
// is signed for these only.
const kypostConnectorSQL = `(p.system_type='kypost' OR p.system_type='suite_webhook' AND EXISTS(SELECT 1 FROM app_registry a WHERE a.system_id=p.id AND a.client_id='kypost'))`

// recoverySystemTx returns the KyPost connector a recovery is signed for, which must be neither
// disabled nor held. failing: it may be failing, as a restored receiver usually is.
func recoverySystemTx(tx *sql.Tx, systemID string, failing bool) (sys *PairedSystem, appID string, err error) {
	sys = &PairedSystem{ID: systemID}
	var kypost bool
	if err := tx.QueryRow(`SELECT p.system_type,p.status,p.provisioning_hold,p.hmac_secret_encrypted,`+kypostConnectorSQL+` FROM paired_systems p WHERE p.id=?`, systemID).Scan(&sys.SystemType, &sys.Status, &sys.ProvisioningHold, &sys.HMACSecretEncrypted, &kypost); err != nil {
		return nil, "", err
	}
	if !kypost || sys.Status != "active" && !(failing && sys.Status == "failing") || sys.ProvisioningHold || sys.HMACSecretEncrypted == "" {
		return nil, "", ErrRecoveryEvidenceUnavailable
	}
	err = tx.QueryRow(`SELECT id FROM app_registry WHERE system_id=?`, systemID).Scan(&appID)
	return sys, appID, err
}

// ExportRecoveryPart signs one part of version 2. In the same transaction it reserves a new
// number for everybody it has a record of, so that the evidence is newer than every update
// before it and older than every later one. The rules for sign and the output are those of
// ExportRecoveryEvidence.
func (s *Store) ExportRecoveryPart(systemID, issuer string, multiTenant bool, nonce string, part RecoveryPart, subjects []string, audit *AuditEvent, sign func(*PairedSystem, []byte, time.Time) error) ([]byte, error) {
	var payload []byte
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		sys, appID, err := recoverySystemTx(tx, systemID, true)
		if err != nil {
			return err
		}
		clock, err := s.databaseClock(tx)
		if err != nil {
			return err
		}
		now := clock.Truncate(time.Second)
		evidence := RecoveryPartEvidence{Version: 2, Issuer: issuer, SystemID: systemID, Nonce: nonce, RecoveryPart: part, IssuedAt: now, ExpiresAt: now.Add(recoveryPartValidity), Subjects: make([]RecoveryPartSubject, 0, len(subjects))}
		for ids := range slices.Chunk(subjects, recoveryPartBatch) {
			people, err := recoveryPeopleTx(tx, sys, appID, multiTenant, ids, clock)
			if err != nil {
				return err
			}
			evidence.Subjects = append(evidence.Subjects, people...)
		}
		if payload, err = json.Marshal(evidence); err != nil {
			return err
		}
		return sign(sys, payload, now)
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// recoveryPeopleTx reserves the numbers of ids and reads what an update would say about them
// now, in the order of ids.
func recoveryPeopleTx(tx *sql.Tx, sys *PairedSystem, appID string, multiTenant bool, ids []string, clock time.Time) ([]RecoveryPartSubject, error) {
	in, list := `IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, make([]any, len(ids))
	for i, id := range ids {
		list[i] = id
	}
	type record struct {
		number int64
		org    string
	}
	records := map[string]record{}
	// The rule of prepareSyncDeliveryTx, which numbers the updates.
	rows, err := tx.Query(`UPDATE sync_resource_state SET delivery_revision=CASE WHEN delivery_revision>=? THEN delivery_revision+1 ELSE ? END WHERE system_id=? AND kind='user' AND resource_id `+in+` RETURNING resource_id,delivery_revision,org_id`,
		append([]any{clock.UnixMilli(), clock.UnixMilli(), sys.ID}, list...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var r record
		if err := rows.Scan(&id, &r.number, &r.org); err != nil {
			return nil, err
		}
		records[id] = r
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(`SELECT `+userColumns+` FROM users WHERE id `+in, list...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := map[string]*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users[u.ID] = u
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	names, err := appUsernamesTx(tx, "kypost", ids)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	if err := eachPair(tx, `SELECT DISTINCT user_id,'' FROM effective_app_access WHERE app_id=? AND user_id `+in, append([]any{appID}, list...), func(id, _ string) { allowed[id] = true }); err != nil {
		return nil, err
	}
	own := map[string]bool{}
	if err := eachPair(tx, `SELECT DISTINCT user_id,'' FROM own_app_access WHERE app_id=? AND user_id `+in, append([]any{appID}, list...), func(id, _ string) { own[id] = true }); err != nil {
		return nil, err
	}
	roles := map[string][]scim.MultiValue{}
	if err := eachPair(tx, `SELECT u.id,r.name FROM users u JOIN app_roles r ON r.app_id=? WHERE u.id `+in+` AND (`+appRoleHeldBy("u.id")+`)`, append([]any{appID}, list...), func(id, role string) {
		roles[id] = append(roles[id], scim.MultiValue{Value: role})
	}); err != nil {
		return nil, err
	}
	out := make([]RecoveryPartSubject, 0, len(ids))
	for _, id := range ids {
		entry := RecoveryPartSubject{ID: id}
		r, known := records[id]
		if known {
			entry.Revision = &r.number
		}
		u := users[id]
		entry.Deleted = known && u == nil
		// Nothing but "inactive" is said about anybody without access, and whose org they are of
		// and why, as an update says it, only if there is a record.
		inactive := map[string]any{"id": id, "externalId": id, "active": false, "roles": []string{}}
		if known {
			inactive["ky_reason"] = inactiveReason(own[id])
		}
		org := UpdateOrgID(multiTenant, sys.SystemType, r.org)
		if org != "" {
			inactive["org_id"] = org
		}
		var profile any = inactive
		if known && allowed[id] && u != nil && u.Status == "active" {
			p := recoveryProfile{ID: id, ExternalID: id, UserName: names[id], Active: true, Roles: roles[id], Emails: scimEmails(u), OrgID: org}
			if org == "" {
				p.Emails = slices.DeleteFunc(p.Emails, func(m scim.MultiValue) bool { return m.Type == MailboxEmailType })
			}
			slices.SortFunc(p.Roles, func(a, b scim.MultiValue) int { return strings.Compare(a.Value, b.Value) })
			if len(p.Roles) == 0 {
				p.Roles = []scim.MultiValue{}
			} else {
				p.Roles[0].Primary = true
			}
			profile = p
		}
		if entry.Profile, err = json.Marshal(profile); err != nil {
			return nil, err
		}
		if whole, err := json.Marshal(entry); err != nil {
			return nil, err
		} else if len(whole) > MaxRecoveryPersonBytes {
			return nil, &RecoveryPersonTooLargeError{ID: id}
		}
		out = append(out, entry)
	}
	return out, nil
}

func eachPair[V any](tx *sql.Tx, query string, args []any, each func(string, V)) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var v V
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		each(k, v)
	}
	return rows.Err()
}

// RecoveryOpen is a person whose update the receiver has not confirmed, and why: waiting,
// failing, refused or unknown.
type RecoveryOpen struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// RecoveryRelease states whose updates are open. OpenCount counts everybody, also those that
// Open has no place for. ResyncQueued: a resync with this Nonce has queued all its updates.
type RecoveryRelease struct {
	Version      int            `json:"version"`
	Issuer       string         `json:"issuer"`
	SystemID     string         `json:"systemId"`
	Nonce        string         `json:"nonce"`
	IssuedAt     time.Time      `json:"issuedAt"`
	ResyncQueued bool           `json:"resyncQueued"`
	OpenCount    int            `json:"openCount"`
	Open         []RecoveryOpen `json:"open"`
}

// ExportRecoveryRelease signs whose updates are open right now. The order matters: first the
// time, then the updates that are due and not queued yet (an end date that passed, also that of
// a membership which gave a role; an app switched off), then the reading. So whoever isn't named
// has every change from before IssuedAt, and a change during the signing is at most as old as
// the statement.
func (s *Store) ExportRecoveryRelease(systemID, issuer, nonce string, audit *AuditEvent, sign func(*PairedSystem, []byte, time.Time) error) ([]byte, error) {
	if err := s.endDueRoles(systemID); err != nil {
		return nil, err
	}
	var payload []byte
	err := s.auditedTx(audit, func(tx *sql.Tx) error {
		// This transaction holds the writer lock of the primary, on both databases. So whatever
		// was committed before the clock is visible below, and nothing else commits until it ends.
		sys, appID, err := recoverySystemTx(tx, systemID, true)
		if err != nil {
			return err
		}
		clock, err := s.databaseClock(tx)
		if err != nil {
			return err
		}
		if err := queueDueUpdatesTx(tx, clock, systemID, appID); err != nil {
			return err
		}
		release := RecoveryRelease{Version: 2, Issuer: issuer, SystemID: systemID, Nonce: nonce, IssuedAt: clock.Truncate(time.Second), Open: []RecoveryOpen{}}
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=? AND value=?)`, recoveryResyncSetting+systemID, nonce).Scan(&release.ResyncQueued); err != nil {
			return err
		}
		if err := eachPair(tx, recoveryOpenSQL, []any{clock, systemID, systemID}, func(id, state string) {
			if release.OpenCount++; len(release.Open) < MaxRecoveryOpen {
				release.Open = append(release.Open, RecoveryOpen{ID: id, State: state})
			}
		}); err != nil {
			return err
		}
		setAuditDetails(audit, map[string]any{"openCount": release.OpenCount})
		if payload, err = json.Marshal(release); err != nil {
			return err
		}
		return sign(sys, payload, release.IssuedAt)
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// recoveryResyncSetting and a connector's ID are the system_settings key of the last nonce that
// a recovery's resync came with. The row's updated_at is when.
const recoveryResyncSetting = "recovery_resync:"

// ResyncForRecovery is ResyncSystem at the start of a recovery. The receiver doesn't know who
// was added after its backup, and their updates count as delivered here. The resync opens an
// update for everybody again, so the statement names whoever it hasn't reached. The nonce is
// recorded with the queued updates or not at all.
func (s *Store) ResyncForRecovery(systemID, nonce string, audit *AuditEvent) (ResyncCounts, error) {
	return s.resyncSystem(systemID, audit, func(tx *sql.Tx) error {
		if _, _, err := recoverySystemTx(tx, systemID, true); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, recoveryResyncSetting+systemID, nonce)
		return err
	})
}

// endDueRoles ends the memberships that are due and gave a role at one connector, each in its
// own transaction, as the worker does. It only shortens the statement's transaction, which
// must not wait for many of them: that one ends whatever is left or was missed here.
func (s *Store) endDueRoles(systemID string) error {
	tx, err := s.rdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, appID, err := recoverySystemTx(tx, systemID, true)
	if err != nil {
		return err
	}
	clock, err := s.databaseClock(tx)
	if err != nil {
		return err
	}
	due, err := scanIDPairs(tx.Query(recoveryDueRolesSQL, clock.Unix(), appID))
	if err != nil {
		return err
	}
	_ = tx.Rollback()
	for _, m := range due {
		if err := s.auditedTx(nil, func(tx *sql.Tx) error {
			_, err := expireMembershipTx(tx, clock, m.a, m.b)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// queueDueUpdatesTx queues what time has changed for the people of one connector. Memberships
// go first: whoever keeps access may still lose a role with them, which a comparison of access
// alone doesn't show.
func queueDueUpdatesTx(tx *sql.Tx, clock time.Time, systemID, appID string) error {
	due, err := scanIDPairs(tx.Query(recoveryDueRolesSQL, clock.Unix(), appID))
	if err != nil {
		return err
	}
	for _, m := range due {
		if _, err := expireMembershipTx(tx, clock, m.a, m.b); err != nil {
			return err
		}
	}
	return reconcileResourcesTx(tx, clock, "", systemID, nil)
}

const recoveryDueRolesSQL = `SELECT m.group_id,m.user_id FROM group_memberships m WHERE m.expires_at IS NOT NULL AND m.expires_at<=?
 AND EXISTS(SELECT 1 FROM app_role_group_assignments a JOIN app_roles r ON r.id=a.role_id WHERE r.app_id=? AND a.group_id=m.group_id) ORDER BY m.group_id,m.user_id`

// recoveryOpenSQL lists everybody with an undelivered update or an attempt without a known
// outcome at one connector. An attempt under way says nothing yet until it is marked uncertain
// or its time is over; one whose event is gone has no outcome any more. Two open updates of one
// person are unknown: no single state describes them.
const recoveryOpenSQL = `SELECT id,CASE WHEN COUNT(*)>1 THEN 'unknown' ELSE MIN(state) END FROM (
 SELECT e.user_id AS id,CASE WHEN a.token IS NOT NULL AND (a.recover_after<=? OR e.last_error IN ('` + uncertainOutcome + `','` + unansweredOutcome + `')) THEN 'unknown'
  WHEN e.refused_at IS NOT NULL THEN 'refused' WHEN e.status='failed' OR e.last_error<>'' THEN 'failing' ELSE 'waiting' END AS state
  FROM account_sync_events e LEFT JOIN sync_delivery_attempts a ON a.event_id=e.id
  WHERE e.system_id=? AND e.status<>'delivered' AND e.event_type LIKE 'user.%'
 UNION ALL SELECT a.user_id,'unknown' FROM sync_delivery_attempts a WHERE a.system_id=? AND a.event_type LIKE 'user.%'
  AND NOT EXISTS(SELECT 1 FROM account_sync_events e WHERE e.id=a.event_id AND e.status<>'delivered')) o GROUP BY id ORDER BY id`
