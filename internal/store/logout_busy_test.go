package store

import (
	"errors"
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
	f.ok(f.s.db.QueryRow(`SELECT status,attempts,next_attempt_at,created_at,lease_until FROM logout_deliveries WHERE id=?`, id).Scan(&d.Status, &d.Attempts, &d.NextAttemptAt, &d.CreatedAt, &lease))
	if lease != nil {
		paused = time.Until(*lease)
	}
	return d, paused
}

// refused makes a delivery due now and says it was first refused that long ago.
func (f *reasonFixture) refused(id string, old time.Duration) {
	f.t.Helper()
	now := time.Now().UTC()
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?, next_attempt_at=?, lease_until=NULL WHERE id=?`, now.Add(-old), now.Add(-time.Second), id)
	f.ok(err)
}

func near(got, want time.Duration) bool { return got > want-5*time.Second && got <= want+time.Second }

// A busy answer to a delivery that lost its reason meanwhile leaves it due with every attempt.
func TestBusyAppWhileTheReasonGoes(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.setApps(map[string]bool{"app": false})
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	f.refused(f.appLogout().ID, logoutBusyLimit)
	d := f.next()
	f.disable()
	f.finish(d, &LogoutBusy{Err: errBusy})
	got, _ := f.row(d.ID)
	if got.Status != "queued" || got.Attempts != 0 || time.Until(got.NextAttemptAt) > 0 {
		t.Fatalf("%+v", got)
	}
	// Its day starts again.
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=NULL`)
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	if got, _ := f.row(d.ID); got.Status != "queued" {
		t.Fatalf("sent again: %+v", got)
	}
}

// A delivery to a busy app is tried until it is a day old, ever more slowly.
func TestBusyAppIsRetriedForADay(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	for _, tc := range []struct {
		old, retryAfter, wait, pause time.Duration
	}{
		{0, 0, time.Minute, logoutPause},
		{4 * time.Minute, 0, 4 * time.Minute, logoutPause},
		{16 * time.Minute, 0, 16 * time.Minute, logoutPause},
		{5 * time.Hour, 0, logoutRetryMax, logoutPause},
		{0, 10 * time.Second, time.Minute, 10 * time.Second},
		{0, 3 * time.Minute, 3 * time.Minute, 3 * time.Minute},
		{0, 20 * time.Minute, 20 * time.Minute, logoutPauseMax},
		{0, time.Hour, logoutRetryMax, logoutPauseMax},
		{logoutBusyLimit - time.Minute, 0, logoutRetryMax, logoutPause},
	} {
		d := f.next()
		f.finish(d, &LogoutBusy{Err: errBusy, RetryAfter: tc.retryAfter})
		f.refused(d.ID, tc.old)
		d = f.next()
		f.finish(d, &LogoutBusy{Err: errBusy, RetryAfter: tc.retryAfter})
		got, paused := f.row(d.ID)
		if got.Status != "queued" || got.Attempts != 0 || !near(time.Until(got.NextAttemptAt), tc.wait) || !near(paused, tc.pause) {
			t.Fatalf("%s old, asked for %s: %+v, next in %s, queue paused %s", tc.old, tc.retryAfter, got, time.Until(got.NextAttemptAt), paused)
		}
		f.refused(d.ID, 0)
	}
	d := f.next()
	f.finish(d, &LogoutBusy{Err: errBusy})
	f.refused(d.ID, logoutBusyLimit)
	f.finish(f.next(), &LogoutBusy{Err: errBusy})
	if got, _ := f.row(d.ID); got.Status != "failed" {
		t.Fatalf("a day old: %+v", got)
	}
}

// Busy answers leave the five attempts for the other failures.
func TestBusyAppKeepsTheAttemptsForOtherFailures(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	var id string
	for i := 1; i <= logoutDeliveryAttempts; i++ {
		d := f.next()
		id = d.ID
		f.finish(d, &LogoutBusy{Err: errBusy})
		f.refused(id, 0)
		if got, _ := f.row(id); got.Status != "queued" || got.Attempts != i-1 {
			t.Fatalf("busy, after %d failures: %+v", i-1, got)
		}
		f.finish(f.next(), errors.New("receiver answered 400"))
		if i < logoutDeliveryAttempts {
			f.refused(id, 0)
		}
	}
	if got, _ := f.row(id); got.Status != "failed" || got.Attempts != logoutDeliveryAttempts {
		t.Fatalf("after the last failure: %+v", got)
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

// Sending a logout again starts its day again.
func TestLogoutSentAgainStartsItsDayAgain(t *testing.T) {
	t.Parallel()
	for name, again := range map[string]func(f *reasonFixture, id string){
		"its reason was withdrawn": func(f *reasonFixture, _ string) { f.disable() },
		"an administrator retries": func(f *reasonFixture, id string) {
			if ok, err := f.o.RetryLogoutDeliveryNow(f.member.ID, id, nil); err != nil || !ok {
				f.t.Fatal(ok, err)
			}
		},
		"restored": func(f *reasonFixture, _ string) {
			_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
			f.suspend()
			d := f.next()
			f.finish(d, &LogoutBusy{Err: errBusy})
			f.refused(d.ID, 2*logoutBusyLimit)
			again(f, d.ID)
			f.finish(f.next(), &LogoutBusy{Err: errBusy})
			if got, _ := f.row(d.ID); got.Status != "queued" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// An app that refuses logouts shows in the alerts long before they are given up.
func TestBusyAppRaisesTheOutageAlert(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	d := f.next()
	f.finish(d, &LogoutBusy{Err: errBusy})
	open := func() (n int) {
		f.t.Helper()
		f.ok(f.s.EvaluateAlerts(time.Now().UTC()))
		f.ok(f.s.db.QueryRow(`SELECT count(*) FROM alerts WHERE rule='logout_outage' AND key=? AND status<>'resolved'`, d.ClientID).Scan(&n))
		return n
	}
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

// A logout that waited for its app starts its day when the app is on again, whether it was
// tried before or not, and is no outage while it waits. After a shorter time off, its day goes on.
func TestWaitingLogoutStartsItsDayWhenTheAppIsBack(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		off    time.Duration
		tried  bool
		status string
	}{
		"never tried":              {3 * logoutBusyLimit, false, "queued"},
		"refused before":           {3 * logoutBusyLimit, true, "queued"},
		"refused, off for an hour": {time.Hour, true, "failed"},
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
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?, next_attempt_at=?, lease_until=NULL`, now.Add(-tc.off-logoutBusyLimit), now.Add(-tc.off))
			f.ok(err)
			outages := func() (n int) {
				f.ok(f.s.EvaluateAlerts(time.Now().UTC()))
				f.ok(f.s.db.QueryRow(`SELECT count(*) FROM alerts WHERE rule='logout_outage' AND status<>'resolved'`).Scan(&n))
				return n
			}
			tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=FALSE WHERE id='app'`)
			if d := f.next(); d != nil || outages() != 0 {
				t.Fatalf("while the app is off: claimed %+v, or an alert", d)
			}
			tenancyExec(t, f.s, `UPDATE oauth_clients SET enabled=TRUE WHERE id='app'`)
			if tc.status == "queued" && outages() != 0 {
				t.Fatal("an alert before the first attempt")
			}
			d := f.next()
			f.finish(d, &LogoutBusy{Err: errBusy})
			if got, _ := f.row(d.ID); got.Status != tc.status {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// While all that is due belongs to an app with a delivery under way or a paused queue, a poll
// doesn't touch the write lock: idle workers would keep the one that records an outcome waiting.
func TestNothingClaimableTakesNoWriteLock(t *testing.T) {
	t.Parallel()
	for name, hold := range map[string]func(f *reasonFixture, d *LogoutDelivery){
		"under way": func(*reasonFixture, *LogoutDelivery) {},
		"paused":    func(f *reasonFixture, d *LogoutDelivery) { f.finish(d, &LogoutBusy{Err: errBusy}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			second := f.signIn(f.member.ID)
			tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
			f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
			f.ok(f.o.RevokeSession(f.member.ID, second, nil))
			hold(f, f.next())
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
		})
	}
}
