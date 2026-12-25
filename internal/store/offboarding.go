package store

import (
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// offboardUserTx is the one way a login stops: it revokes every local credential and
// records an inactive desired state for every connector that holds the account, whether
// through a tracked grant or only through a remote mapping. Disablement and deletion
// both run it, so a later account end date can too. deleted sends user.deleted instead
// of an inactive update.
func offboardUserTx(tx *sql.Tx, u *User, deleted bool, now time.Time) error {
	return offboardUsersTx(tx, []*User{u}, deleted, now)
}

// offboardUsersTx is offboardUserTx for each of users.
func offboardUsersTx(tx *sql.Tx, users []*User, deleted bool, now time.Time) error {
	if len(users) == 0 {
		return nil
	}
	// Revoking sessions cascades into pending keyring transfers. Durable envelopes
	// cascade only on deletion of the user, so re-enabling an account retains them.
	event := logoutAccountDisabled
	if deleted {
		event = logoutAccountDeleted
	}
	ids, by := make([]string, len(users)), make(map[string]*User, len(users))
	for i, u := range users {
		ids[i], by[u.ID] = u.ID, u
	}
	if err := revokeUsersAccessTx(tx, ids, event, now); err != nil {
		return err
	}
	held, err := scanPairs(tx.Query(`SELECT DISTINCT s.id,r.value FROM paired_systems s CROSS JOIN json_each(?) r WHERE s.status<>'disabled'
 AND (EXISTS(SELECT 1 FROM sync_resource_state st WHERE st.system_id=s.id AND st.resource_id=r.value AND st.kind='user')
   OR EXISTS(SELECT 1 FROM scim_user_links l WHERE l.system_id=s.id AND l.local_id=r.value AND l.kind='user' AND l.remote_id<>'')) ORDER BY s.id,r.value`, idList(ids)))
	if err != nil {
		return err
	}
	return eachSystem(held, func(system string, holders []string) error {
		theirs, list := inListSQL(`u.id`, holders)
		// A remote mapping proves the target holds the account even when no grant was ever
		// tracked, so it is deactivated rather than forgotten as an undelivered ghost.
		if _, err := tx.Exec(`INSERT OR IGNORE INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision)
 SELECT u.org_id,?,u.id,'user',TRUE,TRUE,0 FROM users u WHERE `+theirs+` ORDER BY u.id`, system, list); err != nil {
			return err
		}
		theirs, list = inListSQL(`resource_id`, holders)
		if _, err := tx.Exec(`UPDATE sync_resource_state SET provisioned=TRUE WHERE system_id=? AND `+theirs+` AND NOT provisioned
 AND EXISTS(SELECT 1 FROM scim_user_links l WHERE l.system_id=sync_resource_state.system_id AND l.local_id=sync_resource_state.resource_id AND l.kind='user' AND l.remote_id<>'')`, system, list); err != nil {
			return err
		}
		for chunk := range slices.Chunk(holders, desiredStateBatch) {
			them := make([]*User, len(chunk))
			for i, id := range chunk {
				them[i] = by[id]
			}
			profiles, err := scimUserPayloadsTx(tx, them, false, system)
			if err != nil {
				return err
			}
			states := make([]desiredState, len(chunk))
			for i, id := range chunk {
				states[i] = desiredState{systemID: system, resourceID: id, kind: "user", active: false, payload: profiles[id], deleted: deleted}
			}
			if err := queueDesiredStatesTx(tx, states, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// OffboardingTarget is one connector's progress toward no longer serving the user.
// Recorded means the inactive state was queued, Acknowledged that the connector accepted
// the last delivery, Verified that a later listing saw the account inactive or gone, and
// Contradicted that a later listing saw it still active: an acknowledgement a listing
// contradicts is not one.
type OffboardingTarget struct {
	SystemID     string             `json:"systemId"`
	SystemName   string             `json:"systemName"`
	SystemType   string             `json:"systemType"`
	SystemStatus string             `json:"systemStatus"`
	Revision     int                `json:"revision"`
	Recorded     bool               `json:"recorded"`
	Acknowledged bool               `json:"acknowledged"`
	Observed     string             `json:"observed"`
	ObservedAt   *time.Time         `json:"observedAt,omitempty"`
	Verified     bool               `json:"verified"`
	Contradicted bool               `json:"contradicted"`
	Blocked      bool               `json:"blocked"`
	LastEvent    *ProvisioningEvent `json:"lastEvent,omitempty"`
}

// Offboarding is the completion view for one user: every connector that holds or held
// the account and every app owed a sign-out. Acknowledged and Verified are true only
// when every target is; a pending or unsupported target keeps them false, and so does
// an account that is still active, because nothing has been removed.
type Offboarding struct {
	UserID       string              `json:"userId"`
	Active       bool                `json:"active"`
	Deleted      bool                `json:"deleted"`
	Targets      []OffboardingTarget `json:"targets"`
	Logouts      []LogoutDelivery    `json:"logouts"`
	GivenUp      []LogoutGivenUp     `json:"logoutsGivenUp"` // never taken by the app, and too old to be tried on
	Acknowledged bool                `json:"acknowledged"`
	Verified     bool                `json:"verified"`
}

// LogoutGivenUp is what GiveUpOldLogouts left of an app's deliveries for one person.
type LogoutGivenUp struct {
	App   string    `json:"app"`
	Count int       `json:"count"`
	At    time.Time `json:"at"`
}

// logoutsGivenUp reads them from the person's audit rows.
func (o *OrgStore) logoutsGivenUp(userID string) ([]LogoutGivenUp, error) {
	rows, err := o.s.db.Query(`SELECT details_json,created_at FROM audit_events WHERE org_id=? AND target_id=? AND action=? ORDER BY created_at DESC,id DESC LIMIT 50`, o.org, userID, logoutGivenUpAction)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogoutGivenUp{}
	for rows.Next() {
		var details string
		var d logoutGivenUpDetails
		var g LogoutGivenUp
		if err := rows.Scan(&details, &g.At); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(details), &d); err != nil {
			return nil, err
		}
		g.App, g.Count = d.App, d.Count
		out = append(out, g)
	}
	return out, rows.Err()
}

// UserOffboarding reads the completion view. It works after the directory row is gone
// and returns sql.ErrNoRows only when nothing was ever recorded for the ID.
// It sees only the org's rows: another org's user, live or deleted, is sql.ErrNoRows.
func (o *OrgStore) UserOffboarding(userID string) (*Offboarding, error) {
	s := o.s
	off := &Offboarding{UserID: userID, Targets: []OffboardingTarget{}, Acknowledged: true, Verified: true}
	var exists, active, elsewhere, logouts bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=?),EXISTS(SELECT 1 FROM users WHERE org_id=? AND id=? AND status='active' AND (ends_at IS NULL OR ends_at>unixepoch())),
 EXISTS(SELECT 1 FROM users WHERE org_id<>? AND id=?),EXISTS(SELECT 1 FROM logout_deliveries WHERE org_id=? AND user_id=?)`, o.org, userID, o.org, userID, o.org, userID, o.org, userID).Scan(&exists, &active, &elsewhere, &logouts); err != nil {
		return nil, err
	}
	if elsewhere {
		return nil, sql.ErrNoRows
	}
	off.Deleted, off.Active = !exists, active
	off.Acknowledged, off.Verified = !active, !active
	rows, err := s.db.Query(`SELECT s.id,s.name,s.system_type,s.status,st.revision,NOT st.active,st.offboarded_at,st.observed,st.observed_at,
 EXISTS(SELECT 1 FROM sync_delivery_attempts d WHERE d.system_id=s.id AND d.user_id=st.resource_id),
 ev.event_type,ev.status,ev.last_error,ev.attempts,ev.next_attempt_at,ev.updated_at
 FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 LEFT JOIN account_sync_events ev ON ev.id=(SELECT id FROM account_sync_events x WHERE x.system_id=st.system_id AND x.user_id=st.resource_id ORDER BY x.rowid DESC LIMIT 1)
 WHERE st.org_id=? AND st.resource_id=? AND st.kind='user' ORDER BY lower(s.name),s.id`, o.org, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t OffboardingTarget
		var offboardedAt, observedAt, evNext, evUpdated sql.NullTime
		var evType, evStatus, evError sql.NullString
		var evAttempts sql.NullInt64
		if err := rows.Scan(&t.SystemID, &t.SystemName, &t.SystemType, &t.SystemStatus, &t.Revision, &t.Recorded, &offboardedAt, &t.Observed, &observedAt, &t.Blocked,
			&evType, &evStatus, &evError, &evAttempts, &evNext, &evUpdated); err != nil {
			return nil, err
		}
		if observedAt.Valid {
			at := observedAt.Time
			t.ObservedAt = &at
		}
		if evType.Valid {
			t.LastEvent = &ProvisioningEvent{Type: evType.String, Status: evStatus.String, Error: evError.String, Attempts: int(evAttempts.Int64), UpdatedAt: evUpdated.Time}
			if evNext.Valid {
				at := evNext.Time
				t.LastEvent.NextAttempt = &at
			}
		}
		// The acknowledgement lives on the state row so it outlives outbox pruning; the
		// event is the fallback for rows delivered before the column existed.
		acknowledged, baseline := false, (*time.Time)(nil)
		switch {
		case offboardedAt.Valid:
			acknowledged, baseline = true, &offboardedAt.Time
		case t.LastEvent != nil:
			acknowledged, baseline = t.LastEvent.Status == "delivered", &t.LastEvent.UpdatedAt
		}
		listedAfter := t.ObservedAt != nil && baseline != nil && !t.ObservedAt.Before(*baseline)
		t.Contradicted = t.Recorded && listedAfter && t.Observed == "present_active"
		t.Acknowledged = t.Recorded && acknowledged && !t.Contradicted
		t.Verified = t.Recorded && listedAfter && (t.Observed == "present_inactive" || t.Observed == "absent")
		off.Acknowledged = off.Acknowledged && t.Acknowledged
		off.Verified = off.Verified && t.Verified
		off.Targets = append(off.Targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The list is a display page; completion is decided over every delivery.
	// A user's deliveries are all in the user's org.
	if logouts {
		if off.Logouts, err = o.ListLogoutDeliveries(userID, 50); err != nil {
			return nil, err
		}
	}
	var outstanding bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM logout_deliveries WHERE org_id=? AND user_id=? AND status<>'delivered')`, o.org, userID).Scan(&outstanding); err != nil {
		return nil, err
	}
	if off.GivenUp, err = o.logoutsGivenUp(userID); err != nil {
		return nil, err
	}
	off.Acknowledged = off.Acknowledged && !outstanding && len(off.GivenUp) == 0
	off.Verified = off.Verified && off.Acknowledged && !off.Active
	if off.Deleted && len(off.Targets) == 0 && len(off.Logouts) == 0 && len(off.GivenUp) == 0 {
		return nil, sql.ErrNoRows
	}
	return off, nil
}
