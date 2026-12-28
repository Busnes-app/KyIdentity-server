package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// deliverySystem is an active SCIM connector "target" with one pending update for userID,
// claimed and begun, so it holds a sync_delivery_attempts fence.
func deliverySystem(t *testing.T, s *Store, userID string) AccountSyncEvent {
	t.Helper()
	if err := s.CreatePairedSystem(&PairedSystem{ID: "target", Name: "Target", SystemType: "scim", CallbackURL: "https://example.com/scim", Status: "active"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "ev", SystemID: "target", UserID: userID, EventType: "user.updated", PayloadJSON: `{"active":true}`, Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	events, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	return events[0]
}

// Guards the uncertain-outcome path: only the current claim marks the event, and the
// connector is flagged failing (never re-enabled if an operator disabled it) so an
// operator must recover it.
func TestMarkSyncDeliveryUncertain(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	ev := deliverySystem(t, s, u.ID)
	stale := ev
	stale.ClaimToken = "stale"
	if err := s.MarkSyncDeliveryUncertain(stale); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.GetPairedSystemByID("target"); ps.Status != "active" || count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE last_error<>''`) != 0 {
		t.Fatal("stale claim marked the delivery uncertain")
	}
	if err := s.MarkSyncDeliveryUncertain(ev); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.GetPairedSystemByID("target"); ps.Status != "failing" {
		t.Fatalf("connector status = %s, want failing", ps.Status)
	}
	if count(t, s, `SELECT COUNT(*) FROM account_sync_events WHERE id='ev' AND last_error LIKE '%operator recovery required%'`) != 1 {
		t.Fatal("event not marked uncertain")
	}
	// The fence stays: the outcome is unknown, so the event must not be resent.
	if got, _ := s.ClaimDueSyncEvents(10, time.Minute); len(got) != 0 {
		t.Fatal("uncertain delivery reclaimed", got)
	}
	mustExec(t, s, `UPDATE paired_systems SET status='disabled' WHERE id='target'`)
	if err := s.MarkSyncDeliveryUncertain(ev); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.GetPairedSystemByID("target"); ps.Status != "disabled" {
		t.Fatal("uncertain delivery re-enabled a disabled connector")
	}
}

// Guards FinishSyncDelivery: an update out of budget becomes failed (and is listed as
// failing with its error and next attempt), and a second finish of the same attempt is
// refused instead of overwriting a newer outcome.
func TestFinishSyncDeliveryBudgetAndFailingList(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	ev := deliverySystem(t, s, u.ID)
	if got, err := s.ListFailingSyncEvents("target"); err != nil || len(got) != 0 {
		t.Fatal("healthy queue listed as failing", got, err)
	}
	next := time.Now().UTC().Add(time.Hour)
	if err := s.FinishSyncDelivery(ev, "pending", "HTTP 500", SyncAttemptBudget, &next); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishSyncDelivery(ev, "delivered", "", SyncAttemptBudget+1, nil); err == nil {
		t.Fatal("finished attempt finished twice")
	}
	got, err := s.ListFailingSyncEvents("target")
	if err != nil || len(got) != 1 || got[0].Status != "failed" || got[0].LastError != "HTTP 500" || got[0].Attempts != SyncAttemptBudget || got[0].NextAttempt == nil || got[0].UserID != u.ID {
		t.Fatalf("failing list = %+v, %v", got, err)
	}
	if other, _ := s.ListFailingSyncEvents("other"); len(other) != 0 {
		t.Fatal("failing list leaked across connectors")
	}
}

// Guards PermanentRefusal and ExtractErrorCode: explicit permanent statuses (400, 404,
// 410, 422) and permanent machine-readable codes (including 409 last_admin and SCIM
// uniqueness) stop retries, and so does any 409, whose prose bodies (as KyMessage-Server and
// KyMessages-Native send them) carry no code. Transient statuses (408, 423, 425, 429, 5xx),
// bare 401/403, generic unlisted 4xx, and transient machine-readable codes keep retrying.
func TestPermanentRefusalClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		status    int
		errorCode string
		body      string
		want      bool
	}{
		{"400 bare", 400, "", "invalid SCIM User", true},
		{"404 bare", 404, "", "not found", true},
		{"410 bare", 410, "", "gone", true},
		{"422 bare", 422, "", "cannot deactivate the last active admin", true},
		{"401 bare retries", 401, "", "Invalid directory signature", false},
		{"401 permanent code", 401, "", `{"code":"revoked_token"}`, true},
		{"403 bare retries", 403, "", "forbidden by proxy", false},
		{"403 permanent code", 403, "", `{"code":"insufficient_scope"}`, true},
		{"409 bare is permanent", 409, "", "conflict", true},
		{"409 KyMessage-Server username prose", 409, "", `{"error":"directory username is held by another KyMessages account"}`, true},
		{"409 KyMessages-Native org prose", 409, "", `{"error":"directory user org_id does not match existing KyMessages account"}`, true},
		{"409 last_admin code", 409, "", `{"code":"last_admin","error":"cannot remove last admin"}`, true},
		{"409 last_admin error field", 409, "", `{"error":"LAST_ADMIN"}`, true},
		{"409 scim uniqueness via errorCode", 409, "uniqueness", "", true},
		{"409 transient code retries", 409, "", `{"code":"concurrent_modification"}`, false},
		{"422 transient code overrides bare status", 422, "", `{"code":"temporarily_unavailable"}`, false},
		{"408 timeout retries", 408, "", "", false},
		{"423 locked retries", 423, "", `{"code":"last_admin"}`, false},
		{"425 too early retries", 425, "", "", false},
		{"429 rate limited retries", 429, "", "", false},
		{"418 generic 4xx retries", 418, "", "teapot", false},
		{"421 generic 4xx retries", 421, "", "", false},
		{"451 generic 4xx retries", 451, "", "", false},
		{"500 server error retries", 500, "", `{"code":"last_admin"}`, false},
		{"503 server error retries", 503, "", "", false},
		{"0 transport failure retries", 0, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PermanentRefusal(tc.status, tc.errorCode, tc.body); got != tc.want {
				t.Fatalf("PermanentRefusal(%d, %q, %q) = %v, want %v", tc.status, tc.errorCode, tc.body, got, tc.want)
			}
		})
	}
	// Arbitrary or credential-like JSON values are never returned by ExtractErrorCode.
	if got := ExtractErrorCode([]byte(`{"code":"secret-bearer-token","error":"secret-bearer-token"}`)); got != "" {
		t.Fatalf("ExtractErrorCode leaked unknown value: %q", got)
	}
}

// Guards the store-level terminal refusal rule and startup upgrade reconciliation:
// a permanent refusal forces status='failed' with next_attempt_at=NULL even if the caller
// asked for pending, and reconcileSyncEvents(true) stops legacy permanent pending rows
// while clearing stale refused_at markers left on transient rows (e.g. 423, 425).
func TestRefusedDeliveryTerminalAndStartupReconcile(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	app := provisioningFixture(t, s, "target")
	u := createTestUser(t, s)
	if err := s.DefaultOrg().SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	events, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if ok, err := s.BeginSyncDelivery(events[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	next := time.Now().UTC().Add(time.Hour)
	if err := s.FinishSyncDeliveryAnswer(events[0], "pending", "receiver answered HTTP 422", 1, &next, DeliveryAnswer{HTTPStatus: 422, Body: "last active admin"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListFailingSyncEvents("target")
	if err != nil || len(got) != 1 || got[0].Status != "failed" || got[0].NextAttempt != nil || got[0].HTTPStatus != 422 || got[0].RefusedAt == nil {
		t.Fatalf("refused answer not terminal: %+v %v", got, err)
	}
	// Reconciliation must neither revive nor drop a refused row at the current revision.
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	got, err = s.ListFailingSyncEvents("target")
	if err != nil || len(got) != 1 || got[0].Status != "failed" || got[0].NextAttempt != nil {
		t.Fatalf("reconcile changed refused row: %+v %v", got, err)
	}
	if claimed, err := s.ClaimDueSyncEvents(10, time.Minute); err != nil || len(claimed) != 0 {
		t.Fatalf("refused row reclaimed after reconcile: %+v %v", claimed, err)
	}

	// Simulate an upgraded pre-PR database (lacking RefusedDeliveryReconciledSetting) with
	// legacy permanent pending rows (422, 409 last_admin), a legacy pending row stamped
	// refused_at on transient 423, a transient 503 pending row, and legacy failed active
	// updates that hit SyncAttemptBudget on transient statuses (423, or 422 with
	// a transient code) vs permanent 422.
	mustExec(t, s, `DELETE FROM system_settings WHERE key=?`, RefusedDeliveryReconciledSetting)
	now := time.Now().UTC()
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "legacy-refused", SystemID: "target", UserID: "legacy-u", EventType: "user.updated", PayloadJSON: `{"active":false}`, Status: "pending", Attempts: 224}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET last_http_status=422, refused_at=?, next_attempt_at=? WHERE id='legacy-refused'`, now, now.Add(time.Hour))
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "legacy-409-last-admin", SystemID: "target", UserID: "legacy-409-u", EventType: "user.updated", PayloadJSON: `{"active":false}`, Status: "pending", Attempts: 5}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET last_http_status=409, last_error_body='{"code":"last_admin"}', refused_at=?, next_attempt_at=? WHERE id='legacy-409-last-admin'`, now, now.Add(time.Hour))
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "legacy-423-locked", SystemID: "target", UserID: "legacy-423-u", EventType: "user.updated", PayloadJSON: `{"active":false}`, Status: "pending", Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET last_http_status=423, refused_at=?, next_attempt_at=? WHERE id='legacy-423-locked'`, now, now.Add(-time.Second))
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "transient-pending", SystemID: "target", UserID: "transient-u", EventType: "user.updated", PayloadJSON: `{"active":false}`, Status: "pending", Attempts: 10}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, `UPDATE account_sync_events SET last_http_status=503, next_attempt_at=? WHERE id='transient-pending'`, now.Add(-time.Second))

	for _, seed := range []struct {
		id         string
		userID     string
		attempts   int
		httpStatus int
		body       string
	}{
		{"legacy-failed-423", "uf423", SyncAttemptBudget, 423, "locked"},
		{"legacy-failed-409-prose", "uf409", SyncAttemptBudget, 409, `{"error":"directory username is held by another KyMessages account"}`},
		{"legacy-failed-422-transient", "uf422t", SyncAttemptBudget, 422, `{"code":"temporarily_unavailable"}`},
		{"legacy-failed-422-perm", "uf422p", SyncAttemptBudget, 422, "invalid user"},
	} {
		su := createTestUserNamed(t, s, seed.userID)
		if err := s.DefaultOrg().SetAppAssignment(app, "users", su.ID, true, nil); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `DELETE FROM account_sync_events WHERE system_id='target' AND user_id=?`, su.ID)
		mustExec(t, s, `UPDATE sync_resource_state SET provisioned=TRUE, revision=1 WHERE system_id='target' AND resource_id=?`, su.ID)
		if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: seed.id, SystemID: "target", UserID: su.ID, EventType: "user.updated", PayloadJSON: `{"active":true}`, Status: "failed", Attempts: seed.attempts, Revision: 1}); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `UPDATE account_sync_events SET last_http_status=?, last_error_body=?, refused_at=? WHERE id=?`, seed.httpStatus, seed.body, now, seed.id)
	}

	if err := s.reconcileSyncEvents(true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"legacy-refused", "legacy-409-last-admin"} {
		var status string
		var nextAt *time.Time
		if err := s.db.QueryRow(`SELECT status, next_attempt_at FROM account_sync_events WHERE id=?`, id).Scan(&status, &nextAt); err != nil || status != "failed" || nextAt != nil {
			t.Fatalf("%s = %q %v err=%v, want failed nil", id, status, nextAt, err)
		}
	}
	var lockedStatus string
	var lockedRefused sql.NullTime
	if err := s.db.QueryRow(`SELECT status, refused_at FROM account_sync_events WHERE id='legacy-423-locked'`).Scan(&lockedStatus, &lockedRefused); err != nil || lockedStatus != "pending" || lockedRefused.Valid {
		t.Fatalf("legacy 423 row = %q refused=%v err=%v, want pending with cleared refused_at", lockedStatus, lockedRefused, err)
	}
	var status string
	if err := s.db.QueryRow(`SELECT status FROM account_sync_events WHERE id='transient-pending'`).Scan(&status); err != nil || status != "pending" {
		t.Fatalf("transient removal changed to %q (err=%v)", status, err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id         string
		wantStatus string
		wantRefuse bool
	}{
		{"legacy-failed-423", "pending", false},
		{"legacy-failed-409-prose", "failed", true},
		{"legacy-failed-422-transient", "pending", false},
		{"legacy-failed-422-perm", "failed", true},
	} {
		var st string
		var ref sql.NullTime
		if err := s.db.QueryRow(`SELECT status, refused_at FROM account_sync_events WHERE id=?`, want.id).Scan(&st, &ref); err != nil {
			t.Fatalf("query %s: %v", want.id, err)
		}
		if st != want.wantStatus || ref.Valid != want.wantRefuse {
			t.Fatalf("%s = status %q refused=%v, want %q refused=%v", want.id, st, ref.Valid, want.wantStatus, want.wantRefuse)
		}
	}

	// After the one-time upgrade reclassification, a permanent SCIM refusal received on
	// attempt SyncAttemptBudget (5) or later (e.g. 4 transient failures followed by 409
	// scimType: uniqueness with an empty persisted body) must survive restart and never
	// be revived by ReconcileProvisioning.
	scimUser := createTestUserNamed(t, s, "scimlate409")
	if err := s.DefaultOrg().SetAppAssignment(app, "users", scimUser.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	// The removals above are left alone, so nothing new waits for them.
	mustExec(t, s, `UPDATE account_sync_events SET next_attempt_at=? WHERE status='pending' AND user_id<>?`, time.Now().UTC().Add(time.Hour), scimUser.ID)
	for attempt := 1; attempt < SyncAttemptBudget; attempt++ {
		due, err := s.ClaimDueSyncEvents(10, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		var ev *AccountSyncEvent
		for i := range due {
			if due[i].UserID == scimUser.ID {
				ev = &due[i]
				break
			}
		}
		if ev == nil {
			t.Fatalf("attempt %d: scimUser event not claimed", attempt)
		}
		if ok, err := s.BeginSyncDelivery(*ev, time.Minute); err != nil || !ok {
			t.Fatalf("attempt %d begin: %v %v", attempt, ok, err)
		}
		past := time.Now().UTC().Add(-time.Second)
		if err := s.FinishSyncDeliveryAnswer(*ev, "pending", "SCIM HTTP 429", attempt, &past, DeliveryAnswer{HTTPStatus: 429}); err != nil {
			t.Fatalf("attempt %d finish: %v", attempt, err)
		}
	}
	due, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var fifth *AccountSyncEvent
	for i := range due {
		if due[i].UserID == scimUser.ID {
			fifth = &due[i]
			break
		}
	}
	if fifth == nil {
		t.Fatal("attempt 5: scimUser event not claimed")
	}
	if ok, err := s.BeginSyncDelivery(*fifth, time.Minute); err != nil || !ok {
		t.Fatalf("attempt 5 begin: %v %v", ok, err)
	}
	if err := s.FinishSyncDeliveryAnswer(*fifth, "failed", "SCIM HTTP 409", SyncAttemptBudget, nil, DeliveryAnswer{HTTPStatus: 409, ErrorCode: "uniqueness"}); err != nil {
		t.Fatalf("attempt 5 finish: %v", err)
	}
	if err := s.reconcileSyncEvents(true); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	var lateStatus string
	var lateRefused sql.NullTime
	if err := s.db.QueryRow(`SELECT status, refused_at FROM account_sync_events WHERE id=?`, fifth.ID).Scan(&lateStatus, &lateRefused); err != nil {
		t.Fatalf("query late SCIM 409: %v", err)
	}
	if lateStatus != "failed" || !lateRefused.Valid {
		t.Fatalf("attempt-5 SCIM 409 uniqueness after restart = status %q refused=%v, want failed refused=true", lateStatus, lateRefused.Valid)
	}
}

// Guards RetryProvisioning for failed stateless removals (user.deleted, user.erased,
// group.deleted) and MFA resets: they re-enter pending in place so their event kind
// is preserved, and stale failed user.updated rows for the deleted user are dropped.
func TestRetryProvisioningRequeuesFailedStatelessEvents(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	_ = provisioningFixture(t, s, "target")
	now := time.Now().UTC()
	for _, tc := range []struct {
		id, userID, eventType string
	}{
		{"del-ev", "gone-del", "user.deleted"},
		{"erase-ev", "gone-erase", "user.erased"},
		{"grp-ev", "gone-grp", "group.deleted"},
		{"mfa-ev", "mfa-u", "user.mfa_reset"},
	} {
		if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: tc.id, SystemID: "target", UserID: tc.userID, EventType: tc.eventType, PayloadJSON: `{"active":false}`, Status: "failed", Attempts: 1}); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `UPDATE account_sync_events SET last_http_status=422, refused_at=? WHERE id=?`, now, tc.id)
	}
	// Also plant a stale failed user.updated beside gone-del to confirm it is superseded.
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "stale-upd", SystemID: "target", UserID: "gone-del", EventType: "user.updated", PayloadJSON: `{"active":false}`, Status: "failed", Attempts: 1}); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"gone-del", "gone-erase", "gone-grp", "mfa-u"} {
		if err := s.RetryProvisioning("target", uid, nil); err != nil {
			t.Fatalf("RetryProvisioning(%s): %v", uid, err)
		}
	}
	var stale int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM account_sync_events WHERE id='stale-upd'`).Scan(&stale); err != nil || stale != 0 {
		t.Fatalf("stale user.updated survived deletion retry: %d %v", stale, err)
	}
	// A server restart between RetryProvisioning and dispatch must not lose the queued retries.
	if err := s.reconcileSyncEvents(true); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(claimed) != 4 {
		t.Fatalf("claimed after restart reconcile = %+v, err=%v", claimed, err)
	}
	got := map[string]string{}
	for _, ev := range claimed {
		got[ev.UserID] = ev.EventType
	}
	for uid, want := range map[string]string{"gone-del": "user.deleted", "gone-erase": "user.erased", "gone-grp": "group.deleted", "mfa-u": "user.mfa_reset"} {
		if got[uid] != want {
			t.Fatalf("user %s eventType = %q, want %q", uid, got[uid], want)
		}
	}
}

// Guards the operator-retry → transport failure → restart boundary: re-queuing a
// refused removal clears stale refusal metadata so a subsequent transport failure
// (HTTP status 0) followed by startup reconciliation does not misclassify the
// retried removal as a legacy refusal and stop offboarding.
func TestRetryProvisioningTransportFailureSurvivesRestart(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"user.deleted", "user.erased", "group.deleted", "user.mfa_reset"} {
		t.Run(eventType, func(t *testing.T) {
			s, cleanup := setupTestStore(t)
			defer cleanup()
			_ = provisioningFixture(t, s, "target")
			if err := s.CreateAccountSyncEvent(&AccountSyncEvent{
				ID: "ev", SystemID: "target", UserID: "gone-u", EventType: eventType,
				PayloadJSON: `{"active":false}`, Status: "pending",
			}); err != nil {
				t.Fatal(err)
			}
			// 1. Initial attempt receives a definitive 422 refusal.
			claimed, err := s.ClaimDueSyncEvents(10, time.Minute)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim 1: %+v %v", claimed, err)
			}
			if ok, err := s.BeginSyncDelivery(claimed[0], time.Minute); err != nil || !ok {
				t.Fatalf("begin 1: %v %v", ok, err)
			}
			if err := s.FinishSyncDeliveryAnswer(claimed[0], "failed", "receiver answered HTTP 422", 1, nil, DeliveryAnswer{HTTPStatus: 422, Body: "last active admin"}); err != nil {
				t.Fatal(err)
			}
			// 2. Operator resolves the cause and clicks Retry.
			if err := s.RetryProvisioning("target", "gone-u", nil); err != nil {
				t.Fatal(err)
			}
			// 3. The retried attempt hits a transient transport failure (HTTP status 0).
			claimed, err = s.ClaimDueSyncEvents(10, time.Minute)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim 2: %+v %v", claimed, err)
			}
			if ok, err := s.BeginSyncDelivery(claimed[0], time.Minute); err != nil || !ok {
				t.Fatalf("begin 2: %v %v", ok, err)
			}
			next := time.Now().UTC().Add(-time.Second)
			if err := s.FinishSyncDeliveryAnswer(claimed[0], "pending", "connection refused", 1, &next, DeliveryAnswer{}); err != nil {
				t.Fatal(err)
			}
			// 4. Server restarts and runs startup reconciliation.
			if err := s.reconcileSyncEvents(true); err != nil {
				t.Fatal(err)
			}
			// The removal must still be pending and claimable, with no stale refusal metadata.
			claimed, err = s.ClaimDueSyncEvents(10, time.Minute)
			if err != nil || len(claimed) != 1 || claimed[0].EventType != eventType || claimed[0].Status != "pending" {
				t.Fatalf("retried %s lost across restart after transport error: %+v %v", eventType, claimed, err)
			}
		})
	}
}

// Guards operator retry for desired groups (group.updated): a definitively refused
// group.updated can be retried once the receiver is fixed, survives a subsequent
// transport error across restart, and an unassigned or groups-disabled connector
// returns ErrNoRows rather than fabricating an event.
func TestRetryProvisioningGroupUpdated(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	appID := provisioningFixture(t, s, "target")
	if err := s.ConfigureSystem("target", "scim", "scim", "secret", true, 0, nil); err != nil {
		t.Fatal(err)
	}
	grp := &Group{ID: "grp-eng", Name: "Engineering"}
	if err := s.DefaultOrg().CreateGroup(grp, nil); err != nil {
		t.Fatal(err)
	}
	// Before assignment, RetryProvisioning refuses to fabricate a group event.
	if err := s.RetryProvisioning("target", grp.ID, nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unassigned group RetryProvisioning = %v, want sql.ErrNoRows", err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appID, "groups", grp.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	// Initial group.updated receives a definitive 422 refusal and stops permanently.
	claimed, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].EventType != "group.updated" {
		t.Fatalf("claim 1: %+v %v", claimed, err)
	}
	if ok, err := s.BeginSyncDelivery(claimed[0], time.Minute); err != nil || !ok {
		t.Fatalf("begin 1: %v %v", ok, err)
	}
	if err := s.FinishSyncDeliveryAnswer(claimed[0], "failed", "receiver answered HTTP 422", 1, nil, DeliveryAnswer{HTTPStatus: 422, Body: "invalid group"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if due, err := s.ClaimDueSyncEvents(10, time.Minute); err != nil || len(due) != 0 {
		t.Fatalf("refused group.updated revived by reconcile: %+v %v", due, err)
	}
	// Operator clicks Retry: supersedes the refused row with a fresh pending group.updated.
	if err := s.RetryProvisioning("target", grp.ID, nil); err != nil {
		t.Fatalf("RetryProvisioning(group): %v", err)
	}
	claimed, err = s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].EventType != "group.updated" || claimed[0].UserID != grp.ID {
		t.Fatalf("claim 2 after RetryProvisioning: %+v %v", claimed, err)
	}
	// A transient transport error on the retried group.updated survives restart reconciliation.
	if ok, err := s.BeginSyncDelivery(claimed[0], time.Minute); err != nil || !ok {
		t.Fatalf("begin 2: %v %v", ok, err)
	}
	next := time.Now().UTC().Add(-time.Second)
	if err := s.FinishSyncDeliveryAnswer(claimed[0], "pending", "connection refused", 1, &next, DeliveryAnswer{}); err != nil {
		t.Fatal(err)
	}
	if err := s.reconcileSyncEvents(true); err != nil {
		t.Fatal(err)
	}
	claimed, err = s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].EventType != "group.updated" || claimed[0].Status != "pending" {
		t.Fatalf("retried group.updated lost across restart: %+v %v", claimed, err)
	}
	// Turning groups_enabled off prevents RetryProvisioning from queueing new group work.
	mustExec(t, s, `UPDATE paired_systems SET groups_enabled=FALSE WHERE id='target'`)
	if err := s.RetryProvisioning("target", grp.ID, nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("groups_enabled=false RetryProvisioning = %v, want sql.ErrNoRows", err)
	}
}

func logoutRow(t *testing.T, s *Store, id, userID, status string) {
	t.Helper()
	now := time.Now().UTC()
	mustExec(t, s, `INSERT INTO logout_deliveries(org_id, id,client_id,user_id,sid,status,attempts,claim_token,next_attempt_at,created_at,updated_at) VALUES('00000000-0000-0000-0000-000000000001', ?,?,?,?,?,5,'old-claim',?,?,?)`,
		id, "app", userID, "sid-"+id, status, now.Add(time.Hour), now, now)
}

// Guards the operator retry of a back-channel logout: only the owner's undelivered rows
// are retried, with a fresh budget and no stale claim, and the retry commits with its
// audit row or not at all.
func TestRetryLogoutDeliveryNow(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	other := createTestUser(t, s)
	seedLogoutClient(t, s, "app", "https://app.example/bc")
	logoutRow(t, s, "failed", u.ID, "failed")
	logoutRow(t, s, "done", u.ID, "delivered")
	if ok, err := s.DefaultOrg().RetryLogoutDeliveryNow(other.ID, "failed", nil); err != nil || ok {
		t.Fatal("another user's delivery retried", ok, err)
	}
	if ok, err := s.DefaultOrg().RetryLogoutDeliveryNow(u.ID, "done", nil); err != nil || ok {
		t.Fatal("delivered logout retried", ok, err)
	}
	if ok, err := s.DefaultOrg().RetryLogoutDeliveryNow(u.ID, "failed", poisonedAudit(t, s, "user.logout_retry", "failed")); err == nil || ok {
		t.Fatal("retry ignored audit failure", ok, err)
	}
	if countDeliveries(t, s, `id='failed' AND status='failed' AND attempts=5`) != 1 {
		t.Fatal("failed audit left the retry applied")
	}
	audit := &AuditEvent{ID: "retry", Action: "user.logout_retry", Outcome: "success", CreatedAt: time.Now().UTC()}
	if ok, err := s.DefaultOrg().RetryLogoutDeliveryNow(u.ID, "failed", audit); err != nil || !ok {
		t.Fatal("retry", ok, err)
	}
	now, err := s.logoutClock() // the queue's own: a millisecond ahead of this test's
	if err != nil {
		t.Fatal(err)
	}
	if countDeliveries(t, s, `id='failed' AND status='queued' AND attempts=0 AND claim_token='' AND next_attempt_at<=?`, now) != 1 || auditActions(t, s, "user.logout_retry") != 1 {
		t.Fatal("retry not due now with fresh budget and audit")
	}
	d, err := s.Platform().ClaimLogoutDelivery(time.Minute)
	if err != nil || d == nil || d.ID != "failed" {
		t.Fatalf("retried delivery not claimable: %+v %v", d, err)
	}
	// A finish with a forged claim token is refused.
	forged := *d
	forged.ClaimToken = "forged"
	if err := s.Platform().FinishLogoutDelivery(&forged, nil); !errors.Is(err, ErrNotFound) {
		t.Fatal("forged claim finished delivery", err)
	}
}

// Guards the SCIM connector list: every connector is listed, sorted by name ignoring case.
func TestListSCIMConnectorsOrdering(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if got, err := s.DefaultOrg().ListSCIMConnectors(); err != nil || len(got) != 0 {
		t.Fatal("empty list", got, err)
	}
	for _, n := range []string{"zeta", "Alpha", "beta"} {
		if _, err := s.DefaultOrg().CreateSCIMConnector(n, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.DefaultOrg().ListSCIMConnectors()
	if err != nil || len(got) != 3 || got[0].Name != "Alpha" || got[1].Name != "beta" || got[2].Name != "zeta" {
		t.Fatalf("connectors = %+v, %v", got, err)
	}
}

// Guards the logout-outage alert: a back-channel logout that was given up opens one
// critical alert for its client (sessions there may outlive the sign-out), and it
// resolves once the delivery succeeds.
func TestLogoutOutageAlertOpensAndResolves(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	seedLogoutClient(t, s, "app", "https://app.example/bc")
	logoutRow(t, s, "lost", u.ID, "failed")
	logoutRow(t, s, "lost-too", u.ID, "failed")
	evaluate(t, s)
	evaluate(t, s)
	got := openAlerts(t, s)
	a, ok := got["logout_outage/app"]
	if !ok || len(got) != 1 || a.Severity != "critical" || a.Status != "open" {
		t.Fatalf("logout outage alerts = %+v", got)
	}
	mustExec(t, s, `UPDATE logout_deliveries SET status='delivered'`)
	evaluate(t, s)
	if len(openAlerts(t, s)) != 0 {
		t.Fatal("delivered logouts did not resolve the outage")
	}
}

// Guards the connector backlog summary the admin UI shows: an uncertain in-flight write
// counts as failed (operator work), and the blocked reason names disabled, held or
// unsupported connectors. Unknown connectors are ErrNotFound.
func TestSyncBacklogStates(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	if _, err := s.SyncBacklog("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing connector", err)
	}
	if _, err := s.SystemForClient("no-client"); !errors.Is(err, ErrNotFound) {
		t.Fatal("client without connector", err)
	}
	ev := deliverySystem(t, s, u.ID)
	if b, err := s.SyncBacklog("target"); err != nil || b != (SyncBacklog{Pending: 1}) {
		t.Fatalf("in-flight backlog = %+v, %v", b, err)
	}
	if err := s.MarkSyncDeliveryUncertain(ev); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.SyncBacklog("target"); b.Failed != 1 {
		t.Fatalf("uncertain write not counted as failed: %+v", b)
	}
	for blocked, q := range map[string]string{
		"held":        `UPDATE paired_systems SET status='active', provisioning_hold=TRUE WHERE id='target'`,
		"unsupported": `UPDATE paired_systems SET provisioning_hold=FALSE, system_type='ldap' WHERE id='target'`,
		"disabled":    `UPDATE paired_systems SET status='disabled' WHERE id='target'`,
	} {
		mustExec(t, s, q)
		if b, _ := s.SyncBacklog("target"); b.Blocked != blocked {
			t.Fatalf("blocked = %q, want %q", b.Blocked, blocked)
		}
	}
}

// Guards operator resume: an attempt still inside its delivery window cannot be resumed
// (one by one or in bulk), so a write that may still land is never duplicated.
func TestResumeSyncDeliveryRefusesLiveAttempt(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	ev := deliverySystem(t, s, u.ID)
	audit := &AuditEvent{ID: "resume", Action: "admin.sync_delivery_resumed", Outcome: "success"}
	if err := s.ResumeSyncDelivery("target", ev.ClaimToken, false, audit); err == nil {
		t.Fatal("live attempt resumed")
	}
	if n, err := s.ResumeSyncDeliveries("target", audit); err == nil || n != 0 {
		t.Fatal("bulk resume released a live attempt", n, err)
	}
	if attempts, _ := s.ListSyncDeliveryAttempts("target"); len(attempts) != 1 || attempts[0].Token != ev.ClaimToken || attempts[0].UserID != u.ID {
		t.Fatalf("live fence lost: %+v", attempts)
	}
	if auditActions(t, s, "admin.sync_delivery_resumed") != 0 {
		t.Fatal("refused resume audited")
	}
}

// A process that stopped between BeginSyncDelivery and the outcome leaves a fence with
// nothing recorded. Past its recovery time, it and the work held behind it count as
// failed, so resync-system reports operator work instead of timing out on "pending".
// A removal's own expired fence is released by the next claim, so it never counts.
func TestSyncBacklogFailsWorkBehindAbandonedAttempt(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	ev := deliverySystem(t, s, u.ID)
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "held", SystemID: "target", UserID: u.ID, EventType: "user.updated", PayloadJSON: `{"active":true}`, Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: "removal", SystemID: "target", UserID: "other", EventType: "user.deleted", PayloadJSON: `{}`, Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	removals, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(removals) != 1 || removals[0].ID != "removal" {
		t.Fatal(removals, err)
	}
	if ok, err := s.BeginSyncDelivery(removals[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if b, _ := s.SyncBacklog("target"); b != (SyncBacklog{Pending: 3}) {
		t.Fatalf("attempts inside their window = %+v, want plain pending", b)
	}
	mustExec(t, s, `UPDATE sync_delivery_attempts SET recover_after=?`, time.Now().UTC().Add(-time.Second))
	if b, _ := s.SyncBacklog("target"); b != (SyncBacklog{Pending: 3, Failed: 2}) {
		t.Fatalf("abandoned attempt backlog = %+v, want the write and the event behind it failed", b)
	}
	// The operator recovery path clears it.
	audit := &AuditEvent{ID: "resume", Action: "admin.sync_delivery_resumed", Outcome: "success"}
	if err := s.ResumeSyncDelivery("target", ev.ClaimToken, false, audit); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.SyncBacklog("target"); b.Failed != 0 {
		t.Fatalf("resumed backlog = %+v", b)
	}
}

// Suite sync's read-only counts: delivered work counts nowhere, refused work never as waiting.
func TestSystemBacklogs(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUser(t, s)
	for _, id := range []string{"busy", "idle"} {
		if err := s.CreatePairedSystem(&PairedSystem{ID: id, Name: id, SystemType: "scim", CallbackURL: "https://example.com/scim", Status: "active"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []struct {
		id, system, status string
		refused            any
	}{
		{"a", "busy", "pending", nil},
		{"b", "busy", "failed", nil},
		{"c", "busy", "failed", time.Now().UTC()},
		{"d", "busy", "delivered", nil},
		{"e", "idle", "delivered", nil},
	} {
		if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: e.id, SystemID: e.system, UserID: u.ID, EventType: "user.updated", PayloadJSON: `{}`, Status: "pending"}); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `UPDATE account_sync_events SET status=?, refused_at=? WHERE id=?`, e.status, e.refused, e.id)
	}
	got, err := s.SystemBacklogs()
	if err != nil || len(got) != 1 || got["busy"] != (SystemBacklog{Waiting: 2, Refused: 1}) {
		t.Fatalf("SystemBacklogs = %+v, %v", got, err)
	}
}
