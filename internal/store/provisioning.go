package store

import (
	"cmp"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/google/uuid"
)

const scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"

// sync_resource_state holds the desired downstream state per connector/resource and the
// revision every event for that resource carries. provisioned records that the receiver
// acknowledged a create, so a regain after an unacknowledged one creates again. Existing
// pairs are backfilled as provisioned because delivery covered the whole directory before
// this table existed.
func (s *Store) migrateProvisioning() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range []struct{ probe, ddl string }{
		{`SELECT COUNT(*) FROM pragma_table_info('paired_systems') WHERE name='groups_enabled'`, `ALTER TABLE paired_systems ADD COLUMN groups_enabled BOOLEAN NOT NULL DEFAULT 0`},
		{`SELECT COUNT(*) FROM pragma_table_info('account_sync_events') WHERE name='revision'`, `ALTER TABLE account_sync_events ADD COLUMN revision INTEGER NOT NULL DEFAULT 0`},
		{`SELECT COUNT(*) FROM pragma_table_info('scim_user_links') WHERE name='kind'`, `ALTER TABLE scim_user_links ADD COLUMN kind TEXT NOT NULL DEFAULT 'user';
 CREATE UNIQUE INDEX IF NOT EXISTS scim_remote_resource ON scim_user_links(system_id,kind,remote_id) WHERE remote_id<>''`},
		{`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sync_resource_state'`, `CREATE TABLE sync_resource_state (
 system_id TEXT NOT NULL REFERENCES paired_systems(id) ON DELETE CASCADE,
 resource_id TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'user',
 active BOOLEAN NOT NULL, provisioned BOOLEAN NOT NULL DEFAULT 0,
 revision INTEGER NOT NULL DEFAULT 0, members TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(system_id,resource_id));
 INSERT INTO sync_resource_state(system_id,resource_id,active,provisioned,revision)
 SELECT a.system_id,e.user_id,1,1,1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id IS NOT NULL`},
		{`SELECT COUNT(*) FROM pragma_table_info('sync_resource_state') WHERE name='delivery_revision'`, `ALTER TABLE sync_resource_state ADD COLUMN delivery_revision INTEGER NOT NULL DEFAULT 0;
 UPDATE sync_resource_state SET delivery_revision=MAX(revision,COALESCE((SELECT MAX(e.revision) FROM account_sync_events e WHERE e.system_id=sync_resource_state.system_id AND e.user_id=sync_resource_state.resource_id),0))`},
		{`SELECT COUNT(*) FROM pragma_table_info('account_sync_events') WHERE name='delivery_revision'`, `ALTER TABLE account_sync_events ADD COLUMN delivery_revision INTEGER NOT NULL DEFAULT 0`},
		// offboarded_at is the durable acknowledgement of a deactivation or deletion; the
		// outbox row that carried it is pruned, this is not.
		{`SELECT COUNT(*) FROM pragma_table_info('sync_resource_state') WHERE name='offboarded_at'`, `ALTER TABLE sync_resource_state ADD COLUMN offboarded_at DATETIME`},
	} {
		var n int
		if err = tx.QueryRow(c.probe).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err = tx.Exec(c.ddl); err != nil {
				return err
			}
		}
	}
	// scim_remote_user predates group links and its uniqueness rule refuses a group and
	// a user that share a remote id. Dropping it unconditionally repairs a database
	// where an earlier start recreated it after the column probe had gone quiet.
	if _, err = tx.Exec(`DROP INDEX IF EXISTS scim_remote_user`); err != nil {
		return err
	}
	return tx.Commit()
}

func scimUserPayload(u *User, username string, active bool) ([]byte, error) {
	var roles []scim.MultiValue
	if u.Role != "" {
		roles = []scim.MultiValue{{Value: u.Role, Primary: true}}
	}
	return scimUserPayloadWithRoles(u, username, active, roles)
}

// scimUserPayloadWithRoles takes the username from appUsernamesTx. It always states the role
// list, empty included: a receiver that merges attributes must see "no roles" as an assertion,
// not as a missing field.
func scimUserPayloadWithRoles(u *User, username string, active bool, roles []scim.MultiValue) ([]byte, error) {
	res := scim.User{
		Schemas: []string{scim.UserSchema}, ID: u.ID, ExternalID: u.ID, UserName: username,
		DisplayName: u.DisplayName, Name: &scim.Name{Formatted: u.DisplayName}, Active: active,
		Meta: &scim.Meta{ResourceType: "User", Created: &u.CreatedAt, LastModified: &u.UpdatedAt},
	}
	res.Emails = scimEmails(u)
	if roles == nil {
		roles = []scim.MultiValue{}
	}
	return json.Marshal(struct {
		scim.User
		Roles []scim.MultiValue `json:"roles"`
	}{res, roles})
}

// scimEmails is the sign-in email, then the hosted mailbox.
func scimEmails(u *User) (emails []scim.MultiValue) {
	if u.Email != "" {
		emails = append(emails, scim.MultiValue{Value: u.Email, Type: "work", Primary: true})
	}
	if u.MailboxAddress != "" {
		emails = append(emails, scim.MultiValue{Value: u.MailboxAddress, Type: MailboxEmailType})
	}
	return emails
}

// A deleted or unknown user still needs a body the receiver can act on.
func scimInactivePayload(userID string) []byte {
	b, _ := json.Marshal(scim.User{Schemas: []string{scim.UserSchema}, ID: userID, ExternalID: userID, Active: false})
	return b
}

func scimGroupPayload(groupID string) []byte {
	b, _ := json.Marshal(map[string]any{"schemas": []string{scimGroupSchema}, "id": groupID, "externalId": groupID})
	return b
}

const userColumns = `id, username, display_name, email, password_hash, role, status, pending, password_change_required, email_verified_at, source_connector_id, external_id, source_active, locally_disabled, ends_at, created_at, updated_at, org_id, mailbox_address, email_unsettled, email_named, deleted_at, erase_after,
 credential_version, COALESCE((SELECT a.version FROM user_authority a WHERE a.user_id=users.id), 0), (password_hash<>'' OR EXISTS(SELECT 1 FROM opaque_records r WHERE r.org_id=users.org_id AND r.user_id=users.id))`

// scanUser reads a user row. An account past its end date reads as disabled, so every
// decision that checks status honours the end date without a worker.
func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	var verified sql.NullTime
	var source, external, mailbox sql.NullString
	var endsAt, deletedAt, eraseAfter sql.NullInt64
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash, &u.Role, &u.Status, &u.Pending, &u.PasswordChangeRequired, &verified, &source, &external, &u.SourceActive, &u.LocallyDisabled, &endsAt, &u.CreatedAt, &u.UpdatedAt, &u.orgID, &mailbox, &u.EmailUnsettled, &u.EmailNamed, &deletedAt, &eraseAfter, &u.CredentialVersion, &u.AuthorityVersion, &u.HasPassword)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if verified.Valid {
		at := verified.Time
		u.EmailVerifiedAt = &at
	}
	u.SourceConnectorID, u.ExternalID, u.MailboxAddress = source.String, external.String, mailbox.String
	u.DeletedAt, u.EraseAfter = timeFromUnix(deletedAt), timeFromUnix(eraseAfter)
	if u.EndsAt = timeFromUnix(endsAt); u.EndsAt != nil && !u.EndsAt.After(time.Now()) {
		u.Status = "disabled"
	}
	return u, err
}

type desiredState struct {
	systemID, resourceID, kind string
	active                     bool
	payload                    []byte
	members                    string
	// force sends even when the receiver already holds this state (resync of groups).
	// Users already provisioned stay user.updated: a 409 never proves an update applied.
	force bool
	// deleted announces removal from the directory instead of an inactive profile.
	deleted bool
	// erased, with deleted, announces Delete everything: the receiver deletes the
	// person's data (user.erased). Suite webhooks only.
	erased bool
	// replay repeats a removal the app was told of before (ReplayRemovals). One batch is all
	// replays or none.
	replay bool
}

// UpdateAccessEnded is the reason of an inactive account update when the person's own access
// ended: the account is disabled, or this person lost the app. It wins over
// LogoutOrgNotActive when both hold.
const UpdateAccessEnded = "access_ended"

// ownAccessTx returns who of users has access of their own to the connector's app (own_app_access).
func ownAccessTx(tx *sql.Tx, systemID string, users []string) (map[string]bool, error) {
	theirs, ids := inListSQL(`e.user_id`, users)
	return idSet(tx.Query(`SELECT DISTINCT e.user_id FROM own_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=? AND `+theirs, systemID, ids))
}

func idSet(rows *sql.Rows, err error) (map[string]bool, error) {
	ids, err := scanStrings(rows, err)
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set, err
}

// inactiveReason is the reason for somebody inactive; own is whether own_app_access has them.
func inactiveReason(own bool) string {
	if own {
		return LogoutOrgNotActive
	}
	return UpdateAccessEnded
}

func withReason(payload []byte, reason string) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(payload, &body); err != nil {
		return nil, err
	}
	body["ky_reason"], _ = json.Marshal(reason)
	return json.Marshal(body)
}

// unsentSQL holds for undelivered work that no attempt holds.
const unsentSQL = `status IN ('pending','failed') AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=account_sync_events.id)`

// desiredStateBatch is how many people or groups queueDesiredStatesTx takes at a time. It bounds
// what the server holds in memory; the statements are the same for any number.
const desiredStateBatch = 1000

func queueDesiredStateTx(tx *sql.Tx, d desiredState, now time.Time) error {
	return queueDesiredStatesTx(tx, []desiredState{d}, now)
}

// queueDesiredStatesTx records the new desired states and the outbox work that delivers them,
// each resource of a connector once: it refuses a list that names one twice. Unfenced desired-state work for a resource is
// superseded; a fenced attempt keeps its place and the new event queues behind it. The number
// of statements depends on the connectors, not on the people, but for their waiting MFA
// resets. Rows are written by connector and ID.
func queueDesiredStatesTx(tx *sql.Tx, states []desiredState, now time.Time) error {
	states = slices.Clone(states)
	slices.SortStableFunc(states, func(a, b desiredState) int {
		return cmp.Or(cmp.Compare(a.systemID, b.systemID), cmp.Compare(a.kind, b.kind), cmp.Compare(a.resourceID, b.resourceID))
	})
	for i, d := range states[min(1, len(states)):] {
		if before := states[i]; d.systemID == before.systemID && d.kind == before.kind && d.resourceID == before.resourceID {
			return errors.New("store: two states for resource " + d.resourceID)
		}
	}
	for len(states) > 0 {
		n := slices.IndexFunc(states, func(d desiredState) bool { return d.systemID != states[0].systemID || d.kind != states[0].kind })
		if n < 0 {
			n = len(states)
		}
		n = min(n, desiredStateBatch)
		if err := queueStateBatchTx(tx, states[0].systemID, states[0].kind, states[:n], now); err != nil {
			return err
		}
		states = states[n:]
	}
	return nil
}

// queuedState is one row of queueStateBatchTx's statements, read by json_each.
type queuedState struct {
	Resource string `json:"resource"`
	Org      string `json:"org"`
	Active   bool   `json:"active"`
	Members  string `json:"members"`
	Reason   string `json:"reason"`
	Event    string `json:"event"`
	Type     string `json:"type"`
	Payload  string `json:"payload"`
	Revision int    `json:"revision"`
	Replay   bool   `json:"replay"`
}

// lostOwnAccess: somebody inactive for a reason of their own, not only the organisation's or the app's.
func (r queuedState) lostOwnAccess(kind string) bool {
	return kind == "user" && !r.Active && r.Reason != LogoutOrgNotActive
}

// accountsGoneTx says which of the inactive users a signed webhook must hear are gone, and
// whether as an erasure, as it did the first time; waits are those of them whose event waits to
// be sent already. Accounts are looked up by ID alone, never by access or state: disabled, out
// of scope and not yet activated people are not gone. Every other type only ever disables, so it
// keeps getting the inactive update; so does an unknown one, which may become generic SCIM later.
func accountsGoneTx(tx *sql.Tx, systemID string, users []string) (gone map[string]bool, waits map[string]bool, err error) {
	rows, err := tx.Query(`SELECT r.value,EXISTS(SELECT 1 FROM erased_subjects WHERE subject=r.value),
 EXISTS(SELECT 1 FROM account_sync_events e WHERE e.system_id=? AND e.user_id=r.value AND e.status='pending' AND e.event_type IN ('user.deleted','user.erased')
  AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=e.id))
 FROM json_each(?) r WHERE NOT EXISTS(SELECT 1 FROM users WHERE id=r.value) AND EXISTS(SELECT 1 FROM paired_systems WHERE id=? AND system_type IN `+signedWebhookTypes+`)`,
		systemID, idList(users), systemID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	gone, waits = map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var id string
		var erased, waiting bool
		if err := rows.Scan(&id, &erased, &waiting); err != nil {
			return nil, nil, err
		}
		gone[id], waits[id] = erased, waiting
	}
	return gone, waits, rows.Err()
}

// announceGoneTx turns the inactive states of people who are gone into deletions, and leaves
// out those whose deletion waits already.
func announceGoneTx(tx *sql.Tx, system string, states []desiredState) ([]desiredState, error) {
	var inactive []string
	for _, d := range states {
		if !d.active && !d.deleted {
			inactive = append(inactive, d.resourceID)
		}
	}
	if inactive == nil {
		return states, nil
	}
	gone, waits, err := accountsGoneTx(tx, system, inactive)
	if err != nil || len(gone) == 0 {
		return states, err
	}
	out := make([]desiredState, 0, len(states))
	var now []string // wanted now, though their deletion waits as a replay
	for _, d := range states {
		if erased, ok := gone[d.resourceID]; ok && !d.active && !d.deleted {
			if waits[d.resourceID] {
				if !d.replay {
					now = append(now, d.resourceID)
				}
				continue
			}
			d.deleted, d.erased = true, erased
		}
		out = append(out, d)
	}
	if len(now) > 0 {
		theirs, list := inListSQL(`user_id`, now)
		if _, err := tx.Exec(`UPDATE account_sync_events SET replay=FALSE WHERE system_id=? AND replay AND status='pending' AND `+theirs, system, list); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// queueStateBatchTx is queueDesiredStatesTx for people, or groups, of one connector. To a signed
// webhook, somebody without an account any more is deleted, not only inactive, whoever asks: an
// app gives a username back only at a deletion.
func queueStateBatchTx(tx *sql.Tx, system, kind string, states []desiredState, now time.Time) error {
	if kind == "user" {
		var err error
		if states, err = announceGoneTx(tx, system, states); err != nil || len(states) == 0 {
			return err
		}
	}
	ids, removed, inactive := make([]string, len(states)), []string(nil), []string(nil)
	for i, d := range states {
		ids[i] = d.resourceID
		if kind == "user" && (!d.active || d.deleted) {
			removed = append(removed, d.resourceID)
		}
		if kind == "user" && !d.active && !d.deleted {
			inactive = append(inactive, d.resourceID)
		}
	}
	theirs, list := inListSQL(`resource_id`, ids)
	provisioned, err := idSet(tx.Query(`SELECT resource_id FROM sync_resource_state WHERE system_id=? AND provisioned AND `+theirs, system, list))
	if err != nil {
		return err
	}
	theirs, list = inListSQL(`user_id`, ids)
	busy, err := busySinceTx(tx, system, theirs, list)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM account_sync_events WHERE system_id=? AND `+theirs+` AND `+unsentSQL+`
 AND event_type IN ('user.created','user.updated','group.updated','group.deleted')`, system, list); err != nil {
		return err
	}
	// A removal goes ahead of an undelivered MFA reset, which would otherwise hold it in
	// order behind a retry. The reset still follows: a regain reactivates the same account.
	// Its inactive snapshot follows the removal; ClaimDueSyncEvents assigns a distinct
	// delivery version without advancing the desired-state counter.
	resets, err := takeResetsTx(tx, system, removed)
	if err != nil {
		return err
	}
	if kind == "group" {
		if states, err = forgetGroupsTx(tx, system, states, provisioned); err != nil || len(states) == 0 {
			return err
		}
	}
	orgs, err := resourceOrgsTx(tx, system, ids)
	if err != nil {
		return err
	}
	own := map[string]bool{}
	if len(inactive) > 0 {
		if own, err = ownAccessTx(tx, system, inactive); err != nil {
			return err
		}
	}
	rows := make([]queuedState, len(states))
	for i, d := range states {
		r := queuedState{Resource: d.resourceID, Org: orgs[d.resourceID], Active: d.active, Members: d.members, Event: uuid.NewString(), Type: "user.updated", Replay: d.replay}
		if r.Org == "" {
			return errors.New("store: no org for resource " + d.resourceID)
		}
		if kind == "user" && !d.active && !d.deleted {
			r.Reason = inactiveReason(own[d.resourceID])
			if d.payload, err = withReason(d.payload, r.Reason); err != nil {
				return err
			}
		}
		r.Payload = string(d.payload)
		switch {
		case d.erased:
			r.Type = "user.erased"
		case d.deleted:
			r.Type = "user.deleted"
		case kind == "group" && d.active:
			r.Type = "group.updated"
		case kind == "group":
			r.Type = "group.deleted"
		case d.active && (!provisioned[d.resourceID] || d.force):
			r.Type = "user.created"
		}
		rows[i] = r
	}
	revisions, err := recordStatesTx(tx, system, kind, rows, now)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Revision = revisions[rows[i].Resource]
	}
	batch, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO account_sync_events (org_id,id,user_id,system_id,event_type,payload_json,attempts,status,created_at,updated_at,revision,replay)
 SELECT r.value->>'org',r.value->>'event',r.value->>'resource',?,r.value->>'type',r.value->>'payload',0,'pending',?,?,CAST(r.value->>'revision' AS INTEGER),CAST(r.value->>'replay' AS BOOLEAN)
 FROM json_each(?, '$') r ORDER BY r.value->>'resource'`, system, now, now, string(batch)); err != nil {
		return err
	}
	if err := keepBusySinceTx(tx, busy, rows); err != nil {
		return err
	}
	return followResetsTx(tx, resets, rows, now)
}

// recordStatesTx writes the new desired states and returns their revisions by resource.
// removed_at is when a person lost access of their own, or was deleted or erased after that: a
// suspended organisation neither sets, moves nor clears it. A replay leaves the app's last
// confirmation in place.
func recordStatesTx(tx *sql.Tx, system, kind string, states []queuedState, now time.Time) (map[string]int, error) {
	batch, err := json.Marshal(states)
	if err != nil {
		return nil, err
	}
	confirmed := `NULL`
	if len(states) > 0 && states[0].Replay {
		confirmed = `sync_resource_state.offboarded_at`
	}
	rows, err := tx.Query(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,revision,members,reason)
 SELECT r.value->>'org',?,r.value->>'resource',?,CAST(r.value->>'active' AS BOOLEAN),1,r.value->>'members',r.value->>'reason'
 FROM json_each(?, '$') r WHERE TRUE ORDER BY r.value->>'resource'
 ON CONFLICT(system_id,resource_id) DO UPDATE SET active=excluded.active,revision=sync_resource_state.revision+1,members=excluded.members,reason=excluded.reason,
 offboarded_at=`+confirmed+`,
 removed_at=CASE WHEN excluded.active OR sync_resource_state.active
  OR (sync_resource_state.reason='`+LogoutOrgNotActive+`' AND excluded.reason<>'`+LogoutOrgNotActive+`')
  OR (sync_resource_state.reason<>'' AND excluded.reason='') THEN NULL ELSE sync_resource_state.removed_at END RETURNING resource_id,revision`,
		system, kind, string(batch))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	revisions := make(map[string]int, len(states))
	for rows.Next() {
		var id string
		var revision int
		if err := rows.Scan(&id, &revision); err != nil {
			return nil, err
		}
		revisions[id] = revision
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var lost, erased []string
	for _, r := range states {
		if r.lostOwnAccess(kind) {
			lost = append(lost, r.Resource)
		}
		if r.Type == "user.erased" {
			erased = append(erased, r.Resource)
		}
	}
	if len(erased) > 0 { // before the first time they are not in erased_subjects yet
		at := `COALESCE((SELECT e.erased_at FROM erased_subjects e WHERE e.subject=sync_resource_state.resource_id),?)`
		theirs, list := inListSQL(`resource_id`, erased)
		if _, err := tx.Exec(`UPDATE sync_resource_state SET removed_at=`+at+` WHERE system_id=? AND removed_at<`+at+` AND `+theirs, now, system, now, list); err != nil {
			return nil, err
		}
	}
	if len(lost) > 0 {
		theirs, list := inListSQL(`resource_id`, lost)
		if _, err := tx.Exec(`UPDATE sync_resource_state SET removed_at=? WHERE system_id=? AND removed_at IS NULL AND `+theirs, now, system, list); err != nil {
			return nil, err
		}
	}
	return revisions, nil
}

// forgetGroupsTx drops the inactive groups that were never created, nor may have been, and
// returns the other states: such a group is forgotten rather than deleted. A person may be
// known downstream another way (the app's own setup, a sign-in), so their removal is sent.
func forgetGroupsTx(tx *sql.Tx, system string, states []desiredState, provisioned map[string]bool) ([]desiredState, error) {
	var never []string
	for _, d := range states {
		if !d.active && !provisioned[d.resourceID] {
			never = append(never, d.resourceID)
		}
	}
	if never == nil {
		return states, nil
	}
	theirs, list := inListSQL(`user_id`, never)
	underWay, err := idSet(tx.Query(`SELECT DISTINCT user_id FROM sync_delivery_attempts WHERE system_id=? AND `+theirs, system, list))
	if err != nil {
		return nil, err
	}
	never = slices.DeleteFunc(never, func(id string) bool { return underWay[id] })
	theirs, list = inListSQL(`resource_id`, never)
	if _, err := tx.Exec(`DELETE FROM sync_resource_state WHERE system_id=? AND `+theirs, system, list); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(states), func(d desiredState) bool { return slices.Contains(never, d.resourceID) }), nil
}

// waitingReset is an MFA reset taken from the queue to follow a removal, and what the receiver
// last answered to it.
type waitingReset struct {
	AccountSyncEvent
	answer refusal
}

// refusal is what a receiver last answered to an event that is sent again; at is set only
// if it refused the event for good.
type refusal struct {
	body   string
	status sql.NullInt64
	at     sql.NullTime
}

// takeResetsTx takes the MFA resets of users that no attempt holds out of the queue, also the
// ones given up, in their order.
func takeResetsTx(tx *sql.Tx, system string, users []string) ([]waitingReset, error) {
	if len(users) == 0 {
		return nil, nil
	}
	theirs, ids := inListSQL(`user_id`, users)
	where := ` FROM account_sync_events WHERE system_id=? AND ` + theirs + ` AND event_type='user.mfa_reset' AND ` + unsentSQL
	rows, err := tx.Query(`SELECT `+syncEventColumns+where+` ORDER BY rowid`, system, ids)
	if err != nil {
		return nil, err
	}
	events, err := scanSyncEvents(rows)
	if err != nil || len(events) == 0 {
		return nil, err
	}
	answers, err := resetRefusalsTx(tx, where, system, ids)
	if err != nil {
		return nil, err
	}
	resets := make([]waitingReset, len(events))
	for i, ev := range events {
		resets[i] = waitingReset{ev, answers[ev.ID]}
	}
	if _, err := tx.Exec(`DELETE`+where, system, ids); err != nil {
		return nil, err
	}
	return renewSentResets(resets), nil
}

// followResetsTx queues resets again behind the removals just queued, one by one: only a
// connector that is down or refuses has any.
func followResetsTx(tx *sql.Tx, resets []waitingReset, removals []queuedState, now time.Time) error {
	if len(resets) == 0 {
		return nil
	}
	by := make(map[string]queuedState, len(removals))
	for _, r := range removals {
		by[r.Resource] = r
	}
	for _, r := range resets {
		removal := by[r.UserID]
		payload := removal.Payload
		if removal.Type != "user.updated" {
			payload = string(scimInactivePayload(r.UserID))
		}
		if _, err := tx.Exec(`INSERT INTO account_sync_events (`+syncEventColumns+`,last_http_status,last_error_body,refused_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.UserID, r.SystemID, r.EventType, payload, r.Attempts, r.Status, r.LastError, r.NextAttempt, r.CreatedAt, now, "", removal.Revision, 0, removal.Org,
			r.answer.status, r.answer.body, r.answer.at); err != nil {
			return err
		}
	}
	return nil
}

// renewSentResets gives each moved reset that was sent before a new ID: its content and version
// change, and a receiver that got the first one refuses the old ID with them. A renewed reset
// is its own repeat.
func renewSentResets(resets []waitingReset) []waitingReset {
	drop := map[string]bool{}
	for i, r := range resets {
		if r.DeliveryRevision != 0 {
			drop[repeatID(r.ID)] = true
			resets[i].ID = uuid.NewString()
		}
	}
	return slices.DeleteFunc(resets, func(r waitingReset) bool { return drop[r.ID] })
}

// resetRefusalsTx returns the answers on record for the MFA resets that where selects.
func resetRefusalsTx(tx *sql.Tx, where string, args ...any) (map[string]refusal, error) {
	rows, err := tx.Query(`SELECT id,last_error_body,last_http_status,refused_at`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]refusal{}
	for rows.Next() {
		var id string
		var r refusal
		if err := rows.Scan(&id, &r.body, &r.status, &r.at); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

func insertResourceEventTx(tx *sql.Tx, systemID, resourceID, eventType string, payload []byte, revision int, now time.Time) error {
	org, err := resourceOrgTx(tx, resourceID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO account_sync_events (org_id, id, user_id, system_id, event_type, payload_json, attempts, status, created_at, updated_at, revision) VALUES (?, ?, ?, ?, ?, ?, 0, 'pending', ?, ?, ?)`,
		org, uuid.New().String(), resourceID, systemID, eventType, string(payload), now, now, revision)
	return err
}

// queueUserNotificationTx sends an event that carries no desired state (MFA reset) to
// every connector that currently holds the account. It neither supersedes nor is superseded.
func queueUserNotificationTx(tx *sql.Tx, u *User, eventType string, now time.Time) error {
	rows, err := tx.Query(`SELECT st.system_id,st.revision FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.resource_id=? AND st.kind='user' AND st.active AND s.status<>'disabled'`, u.ID)
	if err != nil {
		return err
	}
	type target struct {
		id  string
		rev int
	}
	var targets []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.id, &t.rev); err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if eventType == "user.mfa_reset" {
		// What the reset waits behind doesn't wait any longer for a busy app.
		if _, err := tx.Exec(`UPDATE account_sync_events SET next_attempt_at=NULL WHERE user_id=? AND status='pending' AND busy_since IS NOT NULL`, u.ID); err != nil {
			return err
		}
	}
	for _, t := range targets {
		payload, err := scimUserPayloadTx(tx, u, u.Status == "active", t.id)
		if err != nil {
			return err
		}
		if err := insertResourceEventTx(tx, t.id, u.ID, eventType, payload, t.rev, now); err != nil {
			return err
		}
	}
	return nil
}

// queueUserUpdateTx delivers a profile change to every connector where the account is
// desired and stays desired. Scope transitions are reconcileProvisioningTx's job.
func queueUserUpdateTx(tx *sql.Tx, u *User, now time.Time) error {
	systems, err := scanStrings(tx.Query(`SELECT st.system_id FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.resource_id=? AND st.kind='user' AND st.active AND s.status<>'disabled'
 AND EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)`, u.ID))
	if err != nil {
		return err
	}
	for _, sys := range systems {
		payload, err := scimUserPayloadTx(tx, u, true, sys)
		if err != nil {
			return err
		}
		if err := queueDesiredStateTx(tx, desiredState{systemID: sys, resourceID: u.ID, kind: "user", active: true, payload: payload}, now); err != nil {
			return err
		}
	}
	return nil
}

func scanStrings(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type resourcePair struct{ systemID, resourceID string }

// queuePairsTx is queueUserStatesTx for people of any connectors.
func queuePairsTx(tx *sql.Tx, pairs []resourcePair, active bool, now time.Time) error {
	return eachSystem(pairs, func(system string, users []string) error {
		return queueUserStatesTx(tx, system, users, active, now)
	})
}

// eachSystem calls do with the resources of each connector in pairs.
func eachSystem(pairs []resourcePair, do func(system string, resources []string) error) error {
	var systems []string
	resources := map[string][]string{}
	for _, p := range pairs {
		if resources[p.systemID] == nil {
			systems = append(systems, p.systemID)
		}
		resources[p.systemID] = append(resources[p.systemID], p.resourceID)
	}
	for _, system := range systems {
		if err := do(system, resources[system]); err != nil {
			return err
		}
	}
	return nil
}

// queueUserStatesTx queues the current profile of each of users at one connector, with active
// as its state. Somebody no longer in the directory gets a bare one.
func queueUserStatesTx(tx *sql.Tx, system string, users []string, active bool, now time.Time) error {
	return userStatesTx(tx, system, users, active, false, now)
}

func userStatesTx(tx *sql.Tx, system string, users []string, active, replay bool, now time.Time) error {
	for ids := range slices.Chunk(users, desiredStateBatch) {
		theirs, list := inListSQL(`id`, ids)
		found, err := scanUsers(tx.Query(`SELECT `+userColumns+` FROM users WHERE `+theirs, list))
		if err != nil {
			return err
		}
		profiles, err := scimUserPayloadsTx(tx, found, active, system)
		if err != nil {
			return err
		}
		states := make([]desiredState, len(ids))
		for i, id := range ids {
			states[i] = desiredState{systemID: system, resourceID: id, kind: "user", active: active, payload: profiles[id], replay: replay}
			if states[i].payload == nil {
				states[i].payload = scimInactivePayload(id)
			}
		}
		if err := queueDesiredStatesTx(tx, states, now); err != nil {
			return err
		}
	}
	return nil
}

func scanPairs(rows *sql.Rows, err error) ([]resourcePair, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []resourcePair
	for rows.Next() {
		var p resourcePair
		if err := rows.Scan(&p.systemID, &p.resourceID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// reconcileProvisioningTx queues the work that moves every connector from its recorded
// desired state to the state effective access now implies. It runs inside each access
// mutation and periodically from the worker, so cascades that bypass a mutation path
// (client deletion, foreign-key cascades) still converge.
// reconcileRuns counts whole-directory reconciliations; tests use it to prove a batch
// write reconciles once rather than once per row.
var reconcileRuns atomic.Int64

func reconcileProvisioningTx(tx *sql.Tx, now time.Time) error {
	return reconcileOrgProvisioningTx(tx, now, "")
}

const provisioningGainsSQL = `FROM paired_systems s JOIN app_registry a ON a.system_id=s.id
 JOIN effective_app_access e ON e.app_id=a.id JOIN users u ON u.id=e.user_id
 LEFT JOIN sync_resource_state st ON st.system_id=s.id AND st.resource_id=u.id
 WHERE s.status<>'disabled' AND (st.resource_id IS NULL OR NOT st.active)`

const provisioningLossesSQL = `FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.kind='user' AND st.active AND s.status<>'disabled'
 AND NOT EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)`

// provisioningRecauseSQL finds inactive accounts whose last update named another cause than
// the one that holds now. One without a reason (from before version 62) stays as it was told.
// The person is looked up by ID: as a join, PostgreSQL read all users again for each account
// that had just become inactive.
const provisioningRecauseSQL = `FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.kind='user' AND (SELECT u.id FROM users u WHERE u.id=st.resource_id) IS NOT NULL AND NOT st.active AND st.reason<>'' AND s.status<>'disabled' AND s.system_type NOT IN ('scim','active_directory')
 AND (st.reason='` + LogoutOrgNotActive + `')<>EXISTS(SELECT 1 FROM own_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)
 AND NOT EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=st.system_id AND e.user_id=st.resource_id)`

const failedUnfencedSQL = `status='failed' AND NOT EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.org_id=account_sync_events.org_id AND a.event_id=account_sync_events.id)`

const retryableProvisioningSQL = failedUnfencedSQL + ` AND refused_at IS NULL`

func reconcileOrgProvisioningTx(tx *sql.Tx, now time.Time, org string) error {
	return reconcileResourcesTx(tx, now, org, "", nil)
}

// reconcileResourcesTx limits the work to one org, one connector or some resources; empty or
// nil is all of them.
func reconcileResourcesTx(tx *sql.Tx, now time.Time, org, system string, resources []string) error {
	reconcileRuns.Add(1)
	scope, args := repairScopeSQL("u.id", resources)
	gains, err := scanPairs(tx.Query(`SELECT s.id,u.id `+provisioningGainsSQL+` AND (?='' OR u.org_id=?) AND (?='' OR s.id=?)`+scope+` ORDER BY s.id,u.id`, append([]any{org, org, system, system}, args...)...))
	if err != nil {
		return err
	}
	scope, args = repairScopeSQL("st.resource_id", resources)
	losses, err := scanPairs(tx.Query(`SELECT st.system_id,st.resource_id `+provisioningLossesSQL+` AND (?='' OR st.org_id=?) AND (?='' OR s.id=?)`+scope+` ORDER BY st.system_id,st.resource_id`, append([]any{org, org, system, system}, args...)...))
	if err != nil {
		return err
	}
	recaused, err := scanPairs(tx.Query(`SELECT st.system_id,st.resource_id `+provisioningRecauseSQL+` AND (?='' OR st.org_id=?) AND (?='' OR s.id=?)`+scope+` ORDER BY st.system_id,st.resource_id`, append([]any{org, org, system, system}, args...)...))
	if err != nil {
		return err
	}
	losses = append(losses, recaused...)
	if err := queuePairsTx(tx, gains, true, now); err != nil {
		return err
	}
	if err := queuePairsTx(tx, losses, false, now); err != nil {
		return err
	}
	if err := reconcileGroupsTx(tx, now, org, system, resources); err != nil {
		return err
	}
	scope, args = repairScopeSQL("st.resource_id", resources)
	if _, err := tx.Exec(`UPDATE sync_resource_state AS st SET removed_at=? WHERE `+unrecordedRemovalSQL+` AND (?='' OR st.org_id=?) AND (?='' OR st.system_id=?)`+scope, append([]any{now, org, org, system, system}, args...)...); err != nil {
		return err
	}
	// Exhausted work that still describes current desired state re-enters backoff: desired
	// state does not lapse because a connector was down. Exhausted work a newer state has
	// overtaken (it survived supersession only because it was fenced) is discarded, exactly
	// as supersession would have done; reviving it would replay an old create after a
	// later disable. Deletion and MFA reset carry no desired state and always retry.
	current := `(SELECT st.revision FROM sync_resource_state st WHERE st.org_id=account_sync_events.org_id AND st.system_id=account_sync_events.system_id AND st.resource_id=account_sync_events.user_id)`
	scope, args = repairScopeSQL("user_id", resources)
	args = append([]any{org, org, system, system}, args...)
	if _, err = tx.Exec(`DELETE FROM account_sync_events WHERE (?='' OR org_id=?) AND (?='' OR system_id=?) AND `+failedUnfencedSQL+` AND NOT `+statelessEventSQL+` AND revision<>COALESCE(`+current+`,-1)`+scope, args...); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE account_sync_events SET status='pending',attempts=0,next_attempt_at=?,updated_at=? WHERE (?='' OR org_id=?) AND (?='' OR system_id=?) AND `+retryableProvisioningSQL+` AND (`+statelessEventSQL+` OR revision=`+current+`)
 AND EXISTS(SELECT 1 FROM paired_systems p WHERE p.id=account_sync_events.system_id)`+scope, append([]any{now.Add(30 * time.Minute), now}, args...)...)
	return err
}

type desiredGroup struct{ systemID, groupID, name string }

const provisioningGroupsSQL = `FROM paired_systems s JOIN app_registry a ON a.system_id=s.id
 JOIN app_group_assignments ga ON ga.app_id=a.id JOIN directory_groups g ON g.id=ga.group_id
 WHERE s.groups_enabled AND s.system_type IN ('scim','active_directory') AND s.status<>'disabled'`

const provisioningLostGroupsSQL = `FROM sync_resource_state st JOIN paired_systems s ON s.id=st.system_id
 WHERE st.kind='group' AND st.active AND s.groups_enabled AND s.status<>'disabled'
 AND NOT EXISTS(SELECT 1 FROM app_registry a JOIN app_group_assignments ga ON ga.app_id=a.id WHERE a.system_id=st.system_id AND ga.group_id=st.resource_id)`

func desiredGroupsTx(tx *sql.Tx, systemID, org string) ([]desiredGroup, error) {
	return desiredGroupsForResourcesTx(tx, systemID, org, nil)
}

func desiredGroupsForResourcesTx(tx *sql.Tx, systemID, org string, resources []string) ([]desiredGroup, error) {
	scope, args := repairScopeSQL("g.id", resources)
	rows, err := tx.Query(`SELECT s.id,g.id,g.name `+provisioningGroupsSQL+` AND (?='' OR s.id=?) AND (?='' OR g.org_id=?)`+scope+` ORDER BY s.id,g.id`, append([]any{systemID, systemID, org, org}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []desiredGroup
	for rows.Next() {
		var g desiredGroup
		if err := rows.Scan(&g.systemID, &g.groupID, &g.name); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func groupMemberAccessSQL(system string) string {
	return `EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=` + system + ` AND e.user_id=m.user_id)`
}

// The hash covers the name and the in-scope member set, so any change re-queues the
// group once. Delivery reads the live membership again, so a stale snapshot is harmless.
func groupMembersHashTx(tx *sql.Tx, g desiredGroup) (string, error) {
	ids, err := scanStrings(tx.Query(`SELECT m.user_id FROM live_group_memberships m WHERE m.group_id=? AND `+groupMemberAccessSQL("?")+` ORDER BY m.user_id`, g.groupID, g.systemID))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(g.name + "\n" + strings.Join(ids, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

// Group delivery is limited to generic SCIM connectors that opted in. Turning the flag
// off leaves remote groups alone; only unassignment or deletion removes one.
func reconcileGroupsTx(tx *sql.Tx, now time.Time, org, system string, resources []string) error {
	desired, err := desiredGroupsForResourcesTx(tx, system, org, resources)
	if err != nil {
		return err
	}
	for _, g := range desired {
		hash, err := groupMembersHashTx(tx, g)
		if err != nil {
			return err
		}
		var active bool
		var members string
		err = tx.QueryRow(`SELECT active,members FROM sync_resource_state WHERE system_id=? AND resource_id=?`, g.systemID, g.groupID).Scan(&active, &members)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || !active || members != hash {
			if err := queueDesiredStateTx(tx, desiredState{systemID: g.systemID, resourceID: g.groupID, kind: "group", active: true, payload: scimGroupPayload(g.groupID), members: hash}, now); err != nil {
				return err
			}
		}
	}
	scope, args := repairScopeSQL("st.resource_id", resources)
	lost, err := scanPairs(tx.Query(`SELECT st.system_id,st.resource_id `+provisioningLostGroupsSQL+` AND (?='' OR st.org_id=?) AND (?='' OR s.id=?)`+scope, append([]any{org, org, system, system}, args...)...))
	if err != nil {
		return err
	}
	for _, p := range lost {
		if err := queueDesiredStateTx(tx, desiredState{systemID: p.systemID, resourceID: p.resourceID, kind: "group", active: false, payload: scimGroupPayload(p.resourceID)}, now); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileProvisioning is the worker's safety net for changes that reached effective
// access without passing through a provisioning-aware mutation.
func (s *Store) ReconcileProvisioning() error {
	s.provisioningRepairs.Add(1)
	if s.postgres {
		return s.repairProvisioning(time.Now().UTC())
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := reconcileProvisioningTx(tx, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// ProvisioningRepairsForTest returns how many provisioning repair passes (RunDueExpiries'
// closing repair and ReconcileProvisioning) this store has started. Test binaries only.
func (s *Store) ProvisioningRepairsForTest() int64 {
	if !testing.Testing() {
		panic("store: ProvisioningRepairsForTest outside a test binary")
	}
	return s.provisioningRepairs.Load()
}

// statelessEventSQL matches the events that the desired state does not replace.
const statelessEventSQL = `event_type IN ('user.deleted','user.erased','user.mfa_reset')`

// stateless is statelessEventSQL for one event.
func (ev AccountSyncEvent) stateless() bool {
	return ev.EventType == "user.deleted" || ev.EventType == "user.erased" || ev.EventType == "user.mfa_reset"
}

// sameWaitingSQL: another event of the same kind for the same account waits to be sent.
const sameWaitingSQL = `EXISTS(SELECT 1 FROM account_sync_events w WHERE w.org_id=account_sync_events.org_id AND w.system_id=account_sync_events.system_id
 AND w.user_id=account_sync_events.user_id AND w.event_type=account_sync_events.event_type AND w.id<>account_sync_events.id AND w.status='pending')`

// repeatID links a repeat to its event: only the repeat of that event can have this ID. It
// looks like any other renewed ID, so nothing changes for a receiver that stores it.
func repeatID(eventID string) string {
	sum := sha256.Sum256([]byte("kyidentity:repeat-of:" + eventID))
	return hex.EncodeToString(sum[:16])
}

// undeliveredStatelessTx returns the IDs of the undelivered events the desired state does not
// replace, of one connector or of all (""), and whether each has an attempt under way.
func undeliveredStatelessTx(tx *sql.Tx, systemID string) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT id,EXISTS(SELECT 1 FROM sync_delivery_attempts a WHERE a.event_id=account_sync_events.id) FROM account_sync_events
 WHERE (?='' OR system_id=?) AND status IN ('pending','failed') AND `+statelessEventSQL, systemID, systemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fenced := map[string]bool{}
	for rows.Next() {
		var id string
		var held bool
		if err := rows.Scan(&id, &held); err != nil {
			return nil, err
		}
		fenced[id] = held
	}
	return fenced, rows.Err()
}

// renewEventTx makes a deletion, erasure or MFA reset that is sent again a new event: a new ID and,
// from its next claim, a new version. With its old version, a receiver that has applied something
// newer since takes it for old and drops it, and the event counts as delivered all the same. A
// reset says what is true of the person today, as nothing newer may follow it. The event is its
// own repeat. It returns the new ID.
func renewEventTx(tx *sql.Tx, id string) (string, error) {
	if err := dropRepeatTx(tx, id); err != nil {
		return "", err
	}
	var systemID, userID, eventType, payload string
	if err := tx.QueryRow(`SELECT system_id,user_id,event_type,payload_json FROM account_sync_events WHERE id=?`, id).Scan(&systemID, &userID, &eventType, &payload); err != nil {
		return "", err
	}
	var err error
	if eventType == "user.mfa_reset" {
		if payload, err = resetPayloadTx(tx, systemID, userID); err != nil {
			return "", err
		}
	}
	renewed := uuid.NewString()
	_, err = tx.Exec(`UPDATE account_sync_events SET id=?,payload_json=?,delivery_revision=0 WHERE id=?`, renewed, payload, id)
	return renewed, err
}

// resetPayloadTx is what an MFA reset says about the person now: of a deleted person, only the ID.
func resetPayloadTx(tx *sql.Tx, systemID, userID string) (string, error) {
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE id=?`, userID))
	if err != nil {
		return "", err
	}
	if u == nil {
		return string(scimInactivePayload(userID)), nil
	}
	var desired bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=? AND e.user_id=?)`, systemID, userID).Scan(&desired); err != nil {
		return "", err
	}
	payload, err := scimUserPayloadTx(tx, u, desired, systemID)
	return string(payload), err
}

// overtakenTx says whether a deletion, erasure or MFA reset has a lower version than the last one
// numbered for its person, by a later update or by recovery evidence.
func overtakenTx(tx *sql.Tx, eventID string) (overtaken bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_sync_events JOIN sync_resource_state st ON st.system_id=account_sync_events.system_id AND st.resource_id=account_sync_events.user_id
 WHERE account_sync_events.id=? AND st.delivery_revision>account_sync_events.delivery_revision AND `+statelessEventSQL+`)`, eventID).Scan(&overtaken)
	return overtaken, err
}

// renewOvertakenTx renews a claimed deletion, erasure or MFA reset if a higher version than its
// own was given out for the person since: an update that passed it once it was refused, or the
// number that ExportRecoveryPart reserves. A create or update needs none of this: whatever has a
// higher version says at least as much.
func renewOvertakenTx(tx *sql.Tx, ev *AccountSyncEvent) error {
	if ev.DeliveryRevision == 0 || !ev.stateless() {
		return nil
	}
	if overtaken, err := overtakenTx(tx, ev.ID); err != nil || !overtaken {
		return err
	}
	id, err := renewEventTx(tx, ev.ID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT `+syncEventColumns+` FROM account_sync_events WHERE id=?`, id)
	if err != nil {
		return err
	}
	renewed, err := scanSyncEvents(rows)
	if err != nil || len(renewed) != 1 {
		return errors.Join(err, errors.New("a renewed sync event is gone"))
	}
	*ev = renewed[0]
	return nil
}

// renewStatelessEventsTx sends the connector's undelivered deletions, erasures and MFA resets
// again as new events. A refusal stays on record until the new one is delivered. An event
// whose attempt is under way keeps its ID and claim, as its outcome may come yet: a repeat
// waits behind it (settleRepeatsTx), unless one that does the same is waiting already.
func renewStatelessEventsTx(tx *sql.Tx, systemID string, now time.Time) error {
	fenced, err := undeliveredStatelessTx(tx, systemID)
	if err != nil {
		return err
	}
	repeats := map[string]bool{}
	for id, held := range fenced {
		repeat := repeatID(id)
		if _, waits := fenced[repeat]; !waits {
			continue
		}
		repeats[repeat] = true
		if !held { // renewed below, which is all its repeat was for
			if err := dropRepeatTx(tx, id); err != nil {
				return err
			}
		}
	}
	for id, held := range fenced {
		if held || repeats[id] {
			continue
		}
		if _, err := tx.Exec(`UPDATE account_sync_events SET status='pending',attempts=0,next_attempt_at=NULL,lease_until=NULL,claim_token='',
 last_error=CASE WHEN refused_at IS NULL THEN '' ELSE last_error END,last_http_status=CASE WHEN refused_at IS NULL THEN NULL ELSE last_http_status END,
 last_error_body=CASE WHEN refused_at IS NULL THEN '' ELSE last_error_body END,updated_at=CASE WHEN refused_at IS NULL THEN ? ELSE updated_at END WHERE id=?`, now, id); err != nil {
			return err
		}
		if _, err := renewEventTx(tx, id); err != nil {
			return err
		}
	}
	for id, held := range fenced {
		if !held {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO account_sync_events(org_id,id,user_id,system_id,event_type,payload_json,attempts,status,created_at,updated_at,revision)
 SELECT org_id,?,user_id,system_id,event_type,payload_json,0,'pending',created_at,updated_at,revision FROM account_sync_events WHERE id=? AND NOT `+sameWaitingSQL, repeatID(id), id); err != nil {
			return err
		}
		if err := forgetProfileTx(tx, repeatID(id), false); err != nil {
			return err
		}
	}
	return nil
}

// ResyncSystem re-sends the desired state of every account the connector holds or held,
// removals included, and of every assigned group. It never provisions a user outside the
// connector's effective access. Undelivered deletions and MFA resets, which that state does
// not replace, go out again as new events with new versions, a refused one included; one
// whose attempt is under way gets a repeat behind it. The audit row commits with the queued
// work.
func (s *Store) ResyncSystem(systemID string, audit *AuditEvent) (ResyncCounts, error) {
	return s.resyncSystem(systemID, audit, nil)
}

// ResyncCounts is how many people a resync names to the app, by what it says of them.
type ResyncCounts struct {
	Active   int `json:"active"`
	Inactive int `json:"inactive"`
	Deleted  int `json:"deleted"`
	Erased   int `json:"erased"`
}

// resyncCountsTx follows accountsGoneTx.
func resyncCountsTx(tx *sql.Tx, systemID string) (c ResyncCounts, err error) {
	var gone int
	err = tx.QueryRow(`SELECT COALESCE(SUM(CASE WHEN g.active THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN NOT g.active AND NOT g.gone THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN NOT g.active AND g.gone THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN NOT g.active AND g.gone AND g.erased THEN 1 ELSE 0 END),0)
 FROM (SELECT st.active,p.system_type IN `+signedWebhookTypes+` AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=st.resource_id) AS gone,
  EXISTS(SELECT 1 FROM erased_subjects x WHERE x.subject=st.resource_id) AS erased
  FROM sync_resource_state st JOIN paired_systems p ON p.id=st.system_id WHERE st.system_id=? AND st.kind='user') g`, systemID).Scan(&c.Active, &c.Inactive, &gone, &c.Erased)
	c.Deleted = gone - c.Erased
	return c, err
}

// resyncSystem calls queued once all the work is queued, in the same transaction.
func (s *Store) resyncSystem(systemID string, audit *AuditEvent, queued func(*sql.Tx) error) (counts ResyncCounts, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return counts, err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM paired_systems WHERE id=?)`, systemID).Scan(&exists); err != nil {
		return counts, err
	}
	if !exists {
		return counts, ErrNotFound
	}
	now := time.Now().UTC()
	if err := reconcileResourcesTx(tx, now, "", systemID, nil); err != nil {
		return counts, err
	}
	if err := renewStatelessEventsTx(tx, systemID, now); err != nil {
		return counts, err
	}
	// Replay every removal too, or a target restored from an older backup readmits the
	// account: every out-of-scope account the connector was ever meant to hold, through a
	// state row or a remote mapping, delivered or not. The replay is an inactive update, or
	// a deletion for somebody whose account is gone (accountsGoneTx). Removals go before
	// everybody else: a name they free may already belong to somebody new.
	if _, err := tx.Exec(`INSERT OR IGNORE INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision)
 SELECT l.org_id,l.system_id,l.local_id,'user',FALSE,TRUE,0 FROM scim_user_links l WHERE l.system_id=? AND l.kind='user' AND l.remote_id<>''
 AND NOT EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=l.system_id AND e.user_id=l.local_id)`, systemID); err != nil {
		return counts, err
	}
	if _, err := tx.Exec(`UPDATE sync_resource_state SET provisioned=TRUE WHERE system_id=? AND kind='user' AND NOT active AND NOT provisioned
 AND EXISTS(SELECT 1 FROM scim_user_links l WHERE l.system_id=sync_resource_state.system_id AND l.local_id=sync_resource_state.resource_id AND l.kind='user' AND l.remote_id<>'')`, systemID); err != nil {
		return counts, err
	}
	removed, err := scanStrings(tx.Query(`SELECT resource_id FROM sync_resource_state WHERE system_id=? AND kind='user' AND NOT active ORDER BY resource_id`, systemID))
	if err != nil {
		return counts, err
	}
	if err := queueUserStatesTx(tx, systemID, removed, false, now); err != nil {
		return counts, err
	}
	users, err := scanStrings(tx.Query(`SELECT id FROM users WHERE id IN (SELECT resource_id FROM sync_resource_state WHERE system_id=? AND kind='user' AND active) ORDER BY id`, systemID))
	if err != nil {
		return counts, err
	}
	if err := queueUserStatesTx(tx, systemID, users, true, now); err != nil {
		return counts, err
	}
	groups, err := desiredGroupsTx(tx, systemID, "")
	if err != nil {
		return counts, err
	}
	for _, g := range groups {
		hash, err := groupMembersHashTx(tx, g)
		if err != nil {
			return counts, err
		}
		if err := queueDesiredStateTx(tx, desiredState{systemID: g.systemID, resourceID: g.groupID, kind: "group", active: true, payload: scimGroupPayload(g.groupID), members: hash, force: true}, now); err != nil {
			return counts, err
		}
	}
	if queued != nil {
		if err := queued(tx); err != nil {
			return counts, err
		}
	}
	if counts, err = resyncCountsTx(tx, systemID); err != nil {
		return counts, err
	}
	if err := recordAuditTx(tx, audit); err != nil {
		return counts, err
	}
	return counts, tx.Commit()
}

// SCIMMember is a group member that already exists at the target, by both IDs.
type SCIMMember struct{ LocalID, RemoteID string }

// SCIMGroupMembers returns what a remote group should hold right now: the group's name and
// the in-scope members that already exist at the target, ordered by remote ID. exists is
// false once the group has been deleted locally; the queued group.deleted follows.
func (s *Store) SCIMGroupMembers(systemID, groupID string) (name string, exists bool, members []SCIMMember, err error) {
	err = s.db.QueryRow(`SELECT name FROM directory_groups WHERE id=?`, groupID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil, nil
	}
	if err != nil {
		return "", false, nil, err
	}
	rows, err := s.db.Query(`SELECT m.user_id, l.remote_id FROM live_group_memberships m
 JOIN scim_user_links l ON l.system_id=? AND l.kind='user' AND l.local_id=m.user_id AND l.remote_id<>''
 WHERE m.group_id=? AND EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.system_id=? AND e.user_id=m.user_id)
 ORDER BY l.remote_id`, systemID, groupID, systemID)
	if err != nil {
		return "", false, nil, err
	}
	defer rows.Close()
	members = []SCIMMember{}
	for rows.Next() {
		var m SCIMMember
		if err := rows.Scan(&m.LocalID, &m.RemoteID); err != nil {
			return "", false, nil, err
		}
		members = append(members, m)
	}
	return name, true, members, rows.Err()
}

// A confirmed first delivery establishes the remote link, so groups holding this user
// are re-queued to pick the member up.
func provisionedTx(tx *sql.Tx, ev AccountSyncEvent, now time.Time) error {
	if ev.EventType == "user.deleted" || ev.EventType == "user.erased" || ev.EventType == "user.updated" {
		// A delivered inactive state for the current revision is the acknowledgement the
		// offboarding view reads; a newer desired state clears it.
		if _, err := tx.Exec(`UPDATE sync_resource_state SET offboarded_at=? WHERE system_id=? AND resource_id=? AND kind='user' AND NOT active AND revision=?`, now, ev.SystemID, ev.UserID, ev.Revision); err != nil {
			return err
		}
	}
	switch ev.EventType {
	// An update reaching an unprovisioned row is a removal, which creates nothing.
	case "user.created", "group.updated":
	case "group.deleted":
		_, err := tx.Exec(`DELETE FROM sync_resource_state WHERE system_id=? AND resource_id=? AND kind='group' AND NOT active`, ev.SystemID, ev.UserID)
		return err
	default:
		return nil
	}
	r, err := tx.Exec(`UPDATE sync_resource_state SET provisioned=TRUE WHERE system_id=? AND resource_id=? AND NOT provisioned`, ev.SystemID, ev.UserID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 || ev.EventType == "group.updated" {
		return nil
	}
	groups, err := desiredGroupsTx(tx, ev.SystemID, "")
	if err != nil {
		return err
	}
	for _, g := range groups {
		var member bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM live_group_memberships WHERE group_id=? AND user_id=?)`, g.groupID, ev.UserID).Scan(&member); err != nil {
			return err
		}
		if !member {
			continue
		}
		hash, err := groupMembersHashTx(tx, g)
		if err != nil {
			return err
		}
		if err := queueDesiredStateTx(tx, desiredState{systemID: g.systemID, resourceID: g.groupID, kind: "group", active: true, payload: scimGroupPayload(g.groupID), members: hash, force: true}, now); err != nil {
			return err
		}
	}
	return nil
}
