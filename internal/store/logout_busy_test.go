package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var errBusy = errors.New("receiver answered 503 Service Unavailable")

// next claims the due delivery the worker would take, or nil.
func (f *reasonFixture) next() *LogoutDelivery {
	f.t.Helper()
	d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
	f.ok(err)
	return d
}

func (f *reasonFixture) finish(d *LogoutDelivery, err error) {
	f.t.Helper()
	if d == nil {
		f.t.Fatal("nothing was due")
	}
	f.ok(f.s.Platform().FinishLogoutDelivery(d, err))
}

func (f *reasonFixture) row(id string) (d LogoutDelivery, paused time.Duration) {
	f.t.Helper()
	var lease *time.Time
	f.ok(f.s.db.QueryRow(`SELECT status,attempts,next_attempt_at,created_at,updated_at,lease_until FROM logout_deliveries WHERE id=?`, id).Scan(&d.Status, &d.Attempts, &d.NextAttemptAt, &d.CreatedAt, &d.UpdatedAt, &lease))
	if lease != nil {
		paused = time.Until(*lease)
	}
	return d, paused
}

// refused makes a delivery due now and says it was first refused that long ago.
func (f *reasonFixture) refused(id string, old time.Duration) {
	f.t.Helper()
	now := time.Now().UTC()
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET updated_at=?, next_attempt_at=?, lease_until=NULL WHERE id=?`, now.Add(-old), now.Add(-time.Second), id)
	f.ok(err)
}

// outages counts the client's open logout alerts.
func (f *reasonFixture) outages(client string) (n int) {
	f.t.Helper()
	return f.outagesAt(client, time.Now().UTC())
}

// outagesAt evaluates them on a server whose clock shows now.
func (f *reasonFixture) outagesAt(client string, now time.Time) (n int) {
	f.t.Helper()
	f.ok(f.s.EvaluateAlerts(now))
	f.ok(f.s.db.QueryRow(`SELECT count(*) FROM alerts WHERE rule='logout_outage' AND key=? AND status<>'resolved'`, client).Scan(&n))
	return n
}

func near(got, want time.Duration) bool { return got > want-5*time.Second && got <= want+time.Second }

// A busy answer to a delivery that lost its reason meanwhile leaves it due, as if never tried.
func TestBusyAppWhileTheReasonGoes(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.setApps(map[string]bool{"app": false})
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	f.refused(f.appLogout().ID, time.Hour)
	d := f.next()
	f.disable()
	tenancyExec(t, f.s, `DELETE FROM logout_deliveries WHERE client_id='other'`) // due at the same moment
	f.finish(d, &LogoutBusy{Err: errBusy})
	got, _ := f.row(d.ID)
	if got.Status != "queued" || got.Attempts != 0 || time.Until(got.NextAttemptAt) > 0 || time.Since(got.UpdatedAt) > time.Minute {
		t.Fatalf("%+v", got)
	}
	// The time it is refused starts again.
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=NULL`)
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	if got, _ := f.row(d.ID); got.Status != "queued" || !near(time.Until(got.NextAttemptAt), time.Minute) {
		t.Fatalf("sent again: %+v", got)
	}
}

// Whatever an app answers, a delivery is tried until the app takes it, ever more slowly. Only a
// busy app pauses its queue.
func TestLogoutIsTriedUntilTheAppTakesIt(t *testing.T) {
	t.Parallel()
	refusal := errors.New("receiver answered 403 Forbidden")
	for i, tc := range []struct {
		old         time.Duration
		err         error
		wait, pause time.Duration
	}{
		{0, refusal, time.Minute, 0},
		{4 * time.Minute, refusal, 4 * time.Minute, 0},
		{60 * 24 * time.Hour, refusal, logoutRetryMax, 0},
		{0, &LogoutBusy{Err: errBusy}, time.Minute, logoutPause},
		{16 * time.Minute, &LogoutBusy{Err: errBusy}, 16 * time.Minute, logoutPause},
		{60 * 24 * time.Hour, &LogoutBusy{Err: errBusy}, logoutRetryMax, logoutPause},
		{0, &LogoutBusy{Err: errBusy, RetryAfter: 10 * time.Second}, time.Minute, 10 * time.Second},
		{0, &LogoutBusy{Err: errBusy, RetryAfter: 3 * time.Minute}, 3 * time.Minute, 3 * time.Minute},
		{0, &LogoutBusy{Err: errBusy, RetryAfter: 20 * time.Minute}, 20 * time.Minute, logoutPauseMax},
		{0, &LogoutBusy{Err: errBusy, RetryAfter: time.Hour}, logoutRetryMax, logoutPauseMax},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
			f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
			f.finish(f.next(), tc.err)
			var d *LogoutDelivery
			for attempt := 2; attempt < 9; attempt++ {
				f.refused(f.appLogout().ID, tc.old)
				d = f.next()
				f.finish(d, tc.err)
				got, paused := f.row(d.ID)
				if got.Status != "queued" || got.Attempts != attempt || !near(time.Until(got.NextAttemptAt), tc.wait) || (tc.pause == 0) != (paused == 0) || paused > 0 && !near(paused, tc.pause) {
					t.Fatalf("attempt %d: %+v, next in %s, queue paused %s", attempt, got, time.Until(got.NextAttemptAt), paused)
				}
			}
			// Its pause over, it still waits for its own time and keeps the app's answer.
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=created_at WHERE lease_until IS NOT NULL`)
			if early, got := f.next(), f.appLogout(); early != nil || got.LastError != tc.err.Error() || !near(time.Until(got.NextAttemptAt), tc.wait) {
				t.Fatalf("after the pause: claimed %+v, now %+v", early, got)
			}
			f.refused(d.ID, tc.old)
			f.finish(f.next(), nil)
			if got, _ := f.row(d.ID); got.Status != "delivered" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// A delivery the app always refuses lets that app's other logouts go first, but a steady flow of
// new ones doesn't keep it waiting for ever, nor one with a reason.
func TestRefusedLogoutsTakeTheirTurn(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	refused := f.next()
	f.finish(refused, errors.New("receiver answered 400"))
	f.refused(refused.ID, time.Hour)
	fresh := func() {
		session := f.signIn(f.member.ID)
		tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
		f.ok(f.o.RevokeSession(f.member.ID, session, nil))
	}
	fresh()
	if d := f.next(); d == nil || d.ID == refused.ID {
		t.Fatalf("the new one goes first: %+v", d)
	} else {
		f.finish(d, nil)
	}
	f.s.logoutTurn = nil // as in a running server
	for n := 1; ; n++ {
		fresh()
		fresh() // the queue never empties
		d := f.next()
		f.finish(d, nil)
		if d.ID == refused.ID {
			break
		}
		if n == 200 {
			t.Fatal("the refused logout never had its turn")
		}
	}
}

// A busy answer pauses that app's queue only, and then another delivery goes first.
func TestBusyAppPausesItsQueue(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	second := f.signIn(f.member.ID)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	f.ok(f.o.RevokeSession(f.member.ID, second, nil))
	var busy *LogoutDelivery
	others := 0
	for d := f.next(); d != nil; d = f.next() {
		if d.ClientID == "app" {
			if busy != nil {
				t.Fatal("the paused queue was tried again")
			}
			busy = d
			f.finish(d, &LogoutBusy{Err: errBusy})
		} else {
			others++
			f.finish(d, nil)
		}
	}
	if busy == nil || others != 2 {
		t.Fatalf("busy %+v, other app's deliveries %d", busy, others)
	}
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=created_at WHERE lease_until IS NOT NULL`)
	d := f.next()
	if d == nil || d.ClientID != "app" || d.ID == busy.ID {
		t.Fatalf("after the pause: %+v", d)
	}
	f.finish(d, &LogoutBusy{Err: errBusy})
	// An administrator's retry doesn't wait for the row's own delay.
	if ok, err := f.o.RetryLogoutDeliveryNow(f.member.ID, busy.ID, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=NULL`)
	if d := f.next(); d == nil || d.ID != busy.ID {
		t.Fatalf("after the retry: %+v", d)
	}
}

// A sign-out goes before everything a suspended organisation has queued.
func TestSignOutGoesBeforeAnOrganisationsLogouts(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	for range 3 {
		f.signIn(f.member.ID)
	}
	f.suspend()
	_, holder := platformOrg(t, f.s, "other-org")
	tenancyExec(t, f.s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT '`+holder.orgID+`',id,TRUE FROM app_registry WHERE client_id='app' ON CONFLICT DO NOTHING`)
	person := testOrgUser(t, f.s.Org(holder.Org()), "user")
	now := time.Now().UTC()
	session := seedSession(t, f.s, person.ID, now.Add(time.Hour), now)
	_, err := f.s.EnsureClientSession("app", session, person.ID)
	f.ok(err)
	f.ok(f.s.Org(holder.Org()).RevokeSession(person.ID, session, nil))
	if d := f.next(); d == nil || d.UserID != person.ID {
		t.Fatalf("first: %+v", d)
	}
}

// Sending a logout again starts anew the time it is refused, and all its 90 days, except that
// an administrator's retry prolongs nothing.
func TestLogoutSentAgainStartsAnew(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		again func(f *reasonFixture, id string)
		whole bool
	}{
		"its reason was withdrawn": {func(f *reasonFixture, _ string) { f.disable() }, true},
		"an administrator retries": {func(f *reasonFixture, id string) {
			if ok, err := f.o.RetryLogoutDeliveryNow(f.member.ID, id, nil); err != nil || !ok {
				f.t.Fatal(ok, err)
			}
		}, false},
		"restored": {func(f *reasonFixture, _ string) {
			_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
			f.suspend()
			tenancyExec(t, f.s, `DELETE FROM logout_deliveries WHERE client_id='other'`) // the link outlived the mapping
			d := f.next()
			f.finish(d, &LogoutBusy{Err: errBusy})
			f.refused(d.ID, 48*time.Hour)
			queued := time.Now().UTC().Add(-80 * 24 * time.Hour)
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?`, queued)
			f.ok(err)
			tc.again(f, d.ID)
			f.finish(f.next(), &LogoutBusy{Err: errBusy})
			got, _ := f.row(d.ID)
			if got.Status != "queued" || !near(time.Until(got.NextAttemptAt), time.Minute) || (time.Since(got.CreatedAt) < time.Minute) != tc.whole {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// How long an app has refused is measured by the database's clock, which wrote the times, not
// by the clock of the server that looks.
func TestOutageAlertIgnoresTheServersClock(t *testing.T) {
	t.Parallel()
	const off = 20 * time.Minute
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	d := f.next()
	f.finish(d, &LogoutBusy{Err: errBusy})
	f.refused(d.ID, time.Minute)
	if f.outagesAt(d.ClientID, time.Now().UTC().Add(off)) != 0 {
		t.Fatal("alert for a short refusal on a server whose clock is fast")
	}
	f.refused(d.ID, logoutOutageAfter+time.Minute)
	if f.outagesAt(d.ClientID, time.Now().UTC().Add(-off)) != 1 {
		t.Fatal("no alert on a server whose clock is slow")
	}
	// Due for almost logoutUntried: from then on it counts as never tried, and no longer refused.
	due := time.Now().UTC().Add(-logoutUntried + off/2)
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET next_attempt_at=?,updated_at=? WHERE id=?`, due, due, d.ID)
	f.ok(err)
	if f.outagesAt(d.ClientID, time.Now().UTC().Add(off)) != 1 {
		t.Fatal("the alert went too early on a server whose clock is fast")
	}
}

// An app that refuses logouts shows in the alerts after a quarter of an hour.
func TestRefusedLogoutRaisesTheOutageAlert(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	d := f.next()
	f.finish(d, &LogoutBusy{Err: errBusy})
	open := func() int { return f.outages(d.ClientID) }
	f.refused(d.ID, logoutOutageAfter-time.Minute)
	if open() != 0 {
		t.Fatal("alert for a short refusal")
	}
	f.refused(d.ID, logoutOutageAfter+time.Minute)
	if open() != 1 {
		t.Fatal("no alert")
	}
	f.finish(f.next(), nil)
	if open() != 0 {
		t.Fatal("alert stays after the delivery")
	}
}

// A logout that waited for its app is no outage, neither while it waits nor before the first
// attempt once the app is on again, whether it was tried before or not. After a shorter time
// off, the time it was refused before counts.
func TestWaitingLogoutIsNoOutage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		off   time.Duration
		tried bool
		wait  time.Duration
	}{
		"never tried":              {3 * logoutUntried, false, time.Minute},
		"refused before":           {3 * logoutUntried, true, time.Minute},
		"refused, off for an hour": {time.Hour, true, logoutRetryMax},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
			f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
			if tc.tried {
				f.finish(f.next(), &LogoutBusy{Err: errBusy})
			}
			now := time.Now().UTC()
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET updated_at=?, next_attempt_at=?, lease_until=NULL`, now.Add(-tc.off-time.Hour), now.Add(-tc.off))
			f.ok(err)
			tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=FALSE WHERE id='app'`)
			if d := f.next(); d != nil || f.outages("app") != 0 {
				t.Fatalf("while the app is off: claimed %+v, or an alert", d)
			}
			tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=TRUE WHERE id='app'`)
			if tc.wait == time.Minute && f.outages("app") != 0 {
				t.Fatal("an alert before the first attempt")
			}
			d := f.next()
			f.finish(d, &LogoutBusy{Err: errBusy})
			if got, _ := f.row(d.ID); got.Status != "queued" || !near(time.Until(got.NextAttemptAt), tc.wait) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// A delivery an earlier release gave up is due again without anybody's doing, spread out app by
// app, and its alert stays open until the app takes it.
func TestFailedLogoutsAreDueAgain(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	for range 3 {
		f.signIn(f.member.ID)
	}
	f.disable()
	now := time.Now().UTC()
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET status='failed', attempts=5, last_error='receiver down', updated_at=?, next_attempt_at=?, created_at=?`, now.Add(-time.Hour), now.Add(-time.Hour), now.Add(-2*time.Hour))
	f.ok(err)
	if f.outages("app") != 1 {
		t.Fatal("no alert for what was given up")
	}
	asked := time.Now().UTC()
	f.ok(f.s.Platform().RequeueFailedLogouts())
	if f.outages("app") != 1 {
		t.Fatal("the alert went with the state")
	}
	rows, err := f.s.db.Query(`SELECT client_id,next_attempt_at FROM logout_deliveries WHERE status='queued' ORDER BY client_id,next_attempt_at`)
	f.ok(err)
	defer rows.Close()
	due := map[string][]time.Duration{}
	for rows.Next() {
		var client string
		var at time.Time
		f.ok(rows.Scan(&client, &at))
		due[client] = append(due[client], at.Sub(asked).Round(10*time.Second))
	}
	f.ok(rows.Err())
	want := []time.Duration{logoutRequeueStep, 2 * logoutRequeueStep, 3 * logoutRequeueStep, 4 * logoutRequeueStep}
	for _, app := range []string{"app", "other"} {
		if !slices.Equal(due[app], want) {
			t.Fatalf("%s: due after %v, want %v", app, due[app], want)
		}
	}
	if d := f.next(); d != nil {
		t.Fatalf("at once: %+v", d)
	}
	_, err = f.s.db.Exec(`UPDATE logout_deliveries SET next_attempt_at=?`, now.Add(-time.Second))
	f.ok(err)
	for range 8 {
		f.finish(f.next(), nil)
	}
	if f.outages("app") != 0 || f.next() != nil {
		t.Fatal("not all told")
	}
}

// After 90 days a logout is given up. An audit row in the person's organisation says that the app
// was never told, and the completion view never reads the missing row as a success.
func TestOldLogoutsAreGivenUp(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"queued", "failed"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.signIn(f.member.ID)
			f.disable()
			for d := f.next(); d != nil; d = f.next() {
				if d.ClientID == "other" {
					f.finish(d, nil)
				}
				if d.ClientID == "app" {
					f.finish(d, errors.New("receiver answered 400"))
				}
			}
			now := time.Now().UTC()
			age := func(d time.Duration) {
				_, err := f.s.db.Exec(`UPDATE logout_deliveries SET status=CASE client_id WHEN 'app' THEN ? ELSE status END, created_at=?`, status, now.Add(-d))
				f.ok(err)
				f.ok(f.s.Platform().GiveUpOldLogouts(now))
			}
			age(logoutWaitLimit - time.Hour)
			if n := countDeliveries(t, f.s, `client_id='app'`); n != 2 {
				t.Fatalf("%d left before the limit, want 2", n)
			}
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET lease_until=?, claim_token='sending' WHERE client_id='app'`, now.Add(time.Minute))
			f.ok(err)
			age(logoutWaitLimit + time.Hour)
			if n := countDeliveries(t, f.s, `client_id='app'`); n != 2 {
				t.Fatalf("%d left while they are sent, want 2", n)
			}
			_, err = f.s.db.Exec(`UPDATE logout_deliveries SET lease_until=NULL, claim_token='' WHERE client_id='app'`)
			f.ok(err)
			sids, err := scanStrings(f.s.db.Query(`SELECT sid FROM logout_deliveries`))
			f.ok(err)
			age(logoutWaitLimit + time.Hour)
			age(logoutWaitLimit + time.Hour)
			if n := countDeliveries(t, f.s, `client_id='app'`); n != 0 {
				t.Fatalf("%d left past the limit", n)
			}
			if n := countDeliveries(t, f.s, `client_id='other' AND status='delivered'`); n != 2 {
				t.Fatalf("%d delivered ones left, want 2", n)
			}
			var n int
			var org, target, details string
			f.ok(f.s.db.QueryRow(`SELECT COUNT(*),MAX(org_id),MAX(target_id),MAX(details_json) FROM audit_events WHERE action=?`, logoutGivenUpAction).Scan(&n, &org, &target, &details))
			if n != 1 || org != f.holder.orgID || target != f.member.ID || !strings.Contains(details, `"clientId":"app"`) || !strings.Contains(details, `"count":2`) {
				t.Fatalf("%d audit rows in %s for %s: %s", n, org, target, details)
			}
			for _, sid := range sids {
				if strings.Contains(details, sid) {
					t.Fatal("the audit row names a session")
				}
			}
			off, err := f.o.UserOffboarding(f.member.ID)
			f.ok(err)
			if off.Acknowledged || off.Verified || len(off.GivenUp) != 1 || off.GivenUp[0].App == "" || off.GivenUp[0].Count != 2 {
				t.Fatalf("the completion view: %+v", off)
			}
		})
	}
}

// The audit row stays with the organisation of a deleted person, and goes to the platform once
// the organisation is deleted too.
func TestGivenUpLogoutOfADeletedPerson(t *testing.T) {
	t.Parallel()
	for name, whole := range map[string]bool{"person": false, "organisation": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.disable()
			want := f.holder.orgID
			if whole {
				f.scheduleDeletion()
				f.deleteOrg()
				want = ""
			} else {
				f.ok(f.o.DeleteUserAtOnceForTest(f.member.ID, nil))
			}
			now := time.Now().UTC()
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?`, now.Add(-logoutWaitLimit-time.Hour))
			f.ok(err)
			f.ok(f.s.Platform().GiveUpOldLogouts(now))
			var n int
			var org string
			f.ok(f.s.db.QueryRow(`SELECT COUNT(*),COALESCE(MAX(org_id),'') FROM audit_events WHERE action=? AND target_id=?`, logoutGivenUpAction, f.member.ID).Scan(&n, &org))
			if n != 2 || org != want {
				t.Fatalf("%d audit rows in %q, want 2 in %q", n, org, want)
			}
			if whole {
				return
			}
			// Nothing else is left of the person, and the completion view still says so.
			off, err := f.o.UserOffboarding(f.member.ID)
			f.ok(err)
			if !off.Deleted || len(off.Logouts) != 0 || len(off.GivenUp) != 2 || off.Acknowledged || off.Verified {
				t.Fatalf("the completion view: %+v", off)
			}
		})
	}
}

// While all that is due belongs to an app with a paused queue, a poll doesn't touch the write
// lock, as with a delivery under way (TestNothingClaimableTakesNoWriteLock).
func TestPausedQueueTakesNoWriteLock(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	second := f.signIn(f.member.ID)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	f.ok(f.o.RevokeSession(f.member.ID, second, nil))
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	tx, err := f.s.db.BeginTx(logoutScope, nil)
	f.ok(err)
	defer tx.Rollback()
	done := make(chan error, 1)
	go func() {
		d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
		if err == nil && d != nil {
			err = errors.New("claimed a second delivery of the app")
		}
		done <- err
	}()
	select {
	case err := <-done:
		f.ok(err)
	case <-time.After(3 * time.Second):
		t.Fatal("the poll waits for the write lock")
	}
}
