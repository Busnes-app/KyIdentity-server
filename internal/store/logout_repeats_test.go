package store

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func (f *reasonFixture) nextRepeat() *LogoutDelivery {
	f.t.Helper()
	d, _, err := f.s.Platform().ClaimLogoutRepeat("app", time.Minute)
	f.ok(err)
	return d
}

func (f *reasonFixture) finishRepeat(d *LogoutDelivery, confirmed bool) {
	f.t.Helper()
	if d == nil {
		f.t.Fatal("no repeat was due")
	}
	f.ok(f.s.Platform().FinishLogoutRepeat(d, confirmed))
}

// signedOut ends the member's login, tells both apps, and returns the logout "app" confirmed.
func (f *reasonFixture) signedOut() LogoutDelivery {
	f.t.Helper()
	f.ok(f.o.SignOut(f.member.ID, f.session, nil))
	f.deliver()
	d := f.appLogout()
	if d.Status != "delivered" || d.Reason != LogoutSignInAgain {
		f.t.Fatalf("%+v", d)
	}
	return d
}

// aged says the logout was queued and confirmed that long ago, and last repeated an hour before now.
func (f *reasonFixture) aged(id string, old time.Duration) {
	f.t.Helper()
	at := time.Now().UTC().Add(-old)
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?,updated_at=?,next_attempt_at=? WHERE id=?`, at, at, at, id)
	f.ok(err)
	_, err = f.s.db.Exec(`UPDATE logout_deliveries SET repeat_tried_at=? WHERE id=? AND repeat_tried_at IS NOT NULL`, time.Now().UTC().Add(-time.Hour), id)
	f.ok(err)
}

// tellAgain adds a second confirmed logout of d's login, that old.
func (f *reasonFixture) tellAgain(d LogoutDelivery, reason string, old time.Duration) {
	f.t.Helper()
	at := time.Now().UTC().Add(-old)
	_, err := f.s.db.Exec(`INSERT INTO logout_deliveries(id,client_id,user_id,sid,status,next_attempt_at,created_at,updated_at,org_id,reason)
 SELECT 'second',client_id,user_id,sid,'delivered',?,?,?,org_id,? FROM logout_deliveries WHERE id=?`, at, at, at, reason, d.ID)
	f.ok(err)
}

// A confirmed logout is sent twice more within two days, as it was; nothing that reads the queue
// sees it.
func TestLogoutIsRepeatedTwice(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	d := f.signedOut()
	for _, tc := range []struct {
		old       time.Duration
		due       bool
		confirmed bool
	}{
		{11 * time.Hour, false, false},
		{13 * time.Hour, true, false}, // the app refused it, or its answer was lost
		{14 * time.Hour, true, true},
		{35 * time.Hour, false, false},
		{37 * time.Hour, true, true},
		{47 * time.Hour, false, false},
	} {
		f.aged(d.ID, tc.old)
		before, _ := f.row(d.ID)
		got := f.nextRepeat()
		if (got != nil) != tc.due {
			t.Fatalf("after %v: %+v, want due=%v", tc.old, got, tc.due)
		}
		if got == nil {
			continue
		}
		if got.ID != d.ID || got.SID != d.SID || got.Reason != LogoutSignInAgain || got.Restored != d.Restored || got.BackchannelLogoutURI == "" {
			t.Fatalf("not the same logout: %+v, first %+v", got, d)
		}
		if n := f.outages("app"); n != 0 {
			t.Error("a repeat raised the alert")
		}
		f.finishRepeat(got, tc.confirmed)
		if again := f.nextRepeat(); again != nil {
			t.Fatalf("after %v: sent twice in a row", tc.old)
		}
		if after, pause := f.row(d.ID); after != before || pause != 0 {
			t.Fatalf("a repeat changed the row: %+v, was %+v, paused %v", after, before, pause)
		}
	}
}

// A lost answer costs at most one extra request, and no repeat goes out after two days: not
// for a row from before the upgrade either.
func TestLogoutRepeatsEnd(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	d := f.signedOut()
	if n := count(t, f.s, `SELECT COUNT(*) FROM logout_deliveries WHERE repeats IS NOT NULL OR repeat_tried_at IS NOT NULL`); n != 0 {
		t.Fatal("not as before the upgrade")
	}
	f.aged(d.ID, 49*time.Hour)
	if got := f.nextRepeat(); got != nil {
		t.Fatalf("an old logout went out again: %+v", got)
	}
	f.aged(d.ID, 13*time.Hour)
	if f.nextRepeat() == nil { // the server stops before the outcome
		t.Fatal("not due")
	}
	expire := func() { tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=NULL`) }
	expire()
	if f.nextRepeat() != nil {
		t.Fatal("sent again at once")
	}
	f.aged(d.ID, 14*time.Hour)
	f.finishRepeat(f.nextRepeat(), true)
	f.aged(d.ID, 40*time.Hour)
	f.finishRepeat(f.nextRepeat(), false)
	f.aged(d.ID, 49*time.Hour)
	if f.nextRepeat() != nil {
		t.Fatal("still sent after two days")
	}
}

func TestLogoutRepeatOnTwoServers(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.aged(f.signedOut().ID, 13*time.Hour)
	var wg sync.WaitGroup
	got, errs := make([]*LogoutDelivery, 6), make([]error, 6)
	for i := range got {
		wg.Go(func() { got[i], _, errs[i] = f.s.Platform().ClaimLogoutRepeat("app", time.Minute) })
	}
	wg.Wait()
	f.ok(errors.Join(errs...))
	n := 0
	for _, d := range got {
		if d != nil {
			n++
			f.finishRepeat(d, true)
		}
	}
	if n != 1 || f.nextRepeat() != nil {
		t.Fatalf("%d servers sent it", n)
	}
}

// The end of the person's access wins over a repeat under way, and ends the repeats.
func TestLogoutRepeatGivesWayToTheEndOfAccess(t *testing.T) {
	t.Parallel()
	for _, confirmed := range []bool{true, false} {
		f := newReasonFixture(t)
		d := f.signedOut()
		f.aged(d.ID, 13*time.Hour)
		repeat := f.nextRepeat()
		holds := func() bool {
			t.Helper()
			ok, err := f.s.Platform().LogoutRepeatHolds(repeat)
			f.ok(err)
			return ok
		}
		if !holds() {
			t.Fatal("may not go out")
		}
		f.disable()
		if holds() {
			t.Fatal("may still go out after the end of access")
		}
		f.want("app", "queued:"+LogoutAccessRevoked)
		f.finishRepeat(repeat, confirmed)
		if got := f.deliver()["app"]; got != LogoutAccessRevoked {
			t.Fatalf("the app was told %q", got)
		}
		f.aged(d.ID, 13*time.Hour)
		if f.nextRepeat() != nil {
			t.Fatal("repeated though access is over")
		}
	}
}

// A server whose own clock runs ahead of the database's still sends its repeats.
func TestLogoutRepeatGoesByTheDatabaseClock(t *testing.T) {
	requirePostgres(t)
	f := newReasonFixture(t)
	f.aged(f.signedOut().ID, 14*time.Hour)
	p := shiftedClock(t, f.s.path, "-1 hour").Platform()
	d, _, err := p.ClaimLogoutRepeat("app", time.Minute)
	f.ok(err)
	if d == nil {
		t.Fatal("no repeat was due")
	}
	if ok, err := p.LogoutRepeatHolds(d); err != nil || !ok {
		t.Fatal("may not go out", err)
	}
}

// Only a logout that names one login, which is over, is repeated, and only while its reason holds.
func TestWhichLogoutsAreRepeated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		do   func(f *reasonFixture, d LogoutDelivery)
	}{
		{"live login", func(f *reasonFixture, d LogoutDelivery) {
			second := f.signIn(f.member.ID)
			_, err := f.s.db.Exec(`UPDATE oidc_client_sessions SET sid=? WHERE session_id=? AND client_id='app'`, d.SID, second)
			f.ok(err)
		}},
		{"login kept by the app", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`INSERT INTO app_session_links(sid,client_id,user_id,ended_at) VALUES(?,'app',?,?)`, d.SID, f.member.ID, time.Now().Unix())
			f.ok(err)
		}},
		{"marker for every device", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET sid=? WHERE id=?`, "devices."+d.SID, d.ID)
			f.ok(err)
		}},
		{"every login", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET sid='' WHERE id=?`, d.ID)
			f.ok(err)
		}},
		{"another reason", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET reason=? WHERE id=?`, LogoutOrgNotActive, d.ID)
			f.ok(err)
		}},
		{"the same login told of the end of access", func(f *reasonFixture, d LogoutDelivery) { f.tellAgain(d, LogoutAccessRevoked, 14*time.Hour) }},
		{"the same login told later", func(f *reasonFixture, d LogoutDelivery) { f.tellAgain(d, LogoutSignInAgain, time.Hour) }},
		{"no access any more", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`UPDATE users SET status='disabled' WHERE id=?`, f.member.ID)
			f.ok(err)
		}},
		{"never confirmed", func(f *reasonFixture, d LogoutDelivery) {
			_, err := f.s.db.Exec(`UPDATE logout_deliveries SET status='queued',next_attempt_at=? WHERE id=?`, time.Now().UTC().Add(time.Hour), d.ID)
			f.ok(err)
		}},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "-"), func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			d := f.signedOut()
			f.aged(d.ID, 13*time.Hour)
			f.finishRepeat(f.nextRepeat(), false)
			f.aged(d.ID, 13*time.Hour)
			tc.do(f, d)
			if got := f.nextRepeat(); got != nil {
				t.Fatalf("repeated: %+v", got)
			}
		})
	}
}

// Somebody who lost a role signs in again under a new login ID; the repeat names only the old one.
func TestLogoutRepeatSparesTheNewLogin(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	d := f.signedOut()
	session := f.signIn(f.member.ID)
	var sid string
	f.ok(f.s.db.QueryRow(`SELECT sid FROM oidc_client_sessions WHERE client_id='app' AND session_id=?`, session).Scan(&sid))
	f.aged(d.ID, 13*time.Hour)
	if got := f.nextRepeat(); got == nil || got.SID != d.SID || got.SID == sid {
		t.Fatalf("repeat %+v, new login %s", got, sid)
	}
}

// A repeat waits for the app's ordinary logouts and its pause, and takes the app's one place.
func TestLogoutRepeatWaitsItsTurn(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	second := f.signIn(f.member.ID)
	old := f.signedOut()
	f.aged(old.ID, 13*time.Hour)
	f.ok(f.o.SignOut(f.member.ID, second, nil))
	waits := func(why string) {
		t.Helper()
		d, busy, err := f.s.Platform().ClaimLogoutRepeat("app", time.Minute)
		f.ok(err)
		if d != nil || !busy {
			t.Fatalf("%s: %+v, busy=%v", why, d, busy)
		}
	}
	waits("an ordinary logout is due")
	var mine *LogoutDelivery
	for {
		d := f.next()
		if d == nil {
			break
		}
		if d.ClientID == "app" {
			mine = d
		} else {
			f.finish(d, nil)
		}
	}
	waits("one is under way")
	f.finish(mine, &LogoutBusy{Err: errBusy})
	waits("the app is paused")
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=NULL`)
	repeat := f.nextRepeat() // the refused one is not due yet
	if repeat == nil || repeat.ID != old.ID {
		t.Fatalf("%+v", repeat)
	}
	f.refused(mine.ID, time.Hour)
	if d := f.next(); d != nil {
		t.Fatalf("a second request to the app: %+v", d)
	}
	f.finishRepeat(repeat, true)
	if d := f.next(); d == nil || d.ID != mine.ID {
		t.Fatalf("the ordinary one is not next: %+v", d)
	}
}

// A logout that is sent again for another cause counts its repeats from the start.
func TestLogoutRepeatsStartAnew(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	d := f.signedOut()
	_, err := f.s.db.Exec(`UPDATE logout_deliveries SET repeats=2,repeat_tried_at=? WHERE id=?`, time.Now().UTC().Add(-20*time.Hour), d.ID)
	f.ok(err)
	at := time.Now().UTC().Add(-13 * time.Hour)
	_, err = f.s.db.Exec(`UPDATE logout_deliveries SET created_at=?,updated_at=?,next_attempt_at=? WHERE id=?`, at, at, at, d.ID)
	f.ok(err)
	f.finishRepeat(f.nextRepeat(), true)
	if n := count(t, f.s, `SELECT repeats FROM logout_deliveries WHERE id=?`, d.ID); n != 1 {
		t.Fatalf("%d repeats", n)
	}
}
