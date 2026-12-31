package store

import (
	"slices"
	"testing"
	"time"
)

// personLogouts are the logouts of whole persons, each "client user status:reason".
func (f *reasonFixture) personLogouts() []string {
	f.t.Helper()
	all, err := scanStrings(f.s.db.Query(`SELECT client_id||' '||user_id||' '||status||':'||reason||' '||session_id FROM logout_deliveries WHERE sid='' ORDER BY 1`))
	f.ok(err)
	return all
}

// everybody is one logout in that state for each person at each app that takes logouts.
func (f *reasonFixture) everybody(state, mark string) []string {
	var all []string
	for _, app := range []string{"app", "other"} {
		for _, u := range []string{f.holder.ID, f.member.ID} {
			all = append(all, app+" "+u+" "+state+":"+LogoutSignInAgain+" "+mark)
		}
	}
	slices.Sort(all)
	return all
}

// A restored server doesn't know the sign-ins made after the backup, so a restore signs everybody
// out of every app: also somebody without a sign-in here, or whose own access is over. Run
// again, it starts afresh and leaves one logout for each.
func TestARestoreSignsEverybodyOut(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f *reasonFixture){
		"signed in":           func(*reasonFixture) {},
		"no sign-in here":     func(f *reasonFixture) { tenancyExec(f.t, f.s, `DELETE FROM sessions`) },
		"disabled":            (*reasonFixture).disable,
		"organisation is off": (*reasonFixture).suspend,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			seedLogoutClient(t, f.s, "silent", "") // it never took logouts
			change(f)
			for range 2 {
				report, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
				f.ok(err)
				if got, want := f.personLogouts(), f.everybody("queued", restoredLogout); !slices.Equal(got, want) || report.PeopleLoggedOut != len(want) {
					t.Fatalf("%d reported: %q, want %q", report.PeopleLoggedOut, got, want)
				}
				f.deliver()
				if got, want := f.personLogouts(), f.everybody("delivered", restoredLogout); !slices.Equal(got, want) {
					t.Fatalf("%q, want %q", got, want)
				}
			}
			_, err := f.s.ApplyRestoredStateUnmarked(time.Now().UTC(), nil)
			f.ok(err)
			if got, want := f.personLogouts(), f.everybody("queued", ""); !slices.Equal(got, want) {
				t.Fatalf("beside other servers: %q, want %q", got, want)
			}
		})
	}
}

// A backup can have a logout that an app still waits for, of somebody erased meanwhile. Nothing else
// would end what they have open there, so a restore of that backup keeps it.
func TestARestoreKeepsWhatIsOwedForAnErasedPerson(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	gone := testOrgUser(t, f.o, "user")
	_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
	f.ok(err)
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET status='delivered' WHERE sid='' AND client_id='other' AND user_id='`+gone.ID+`'`)
	_, err = f.o.DeleteUser(gone.ID, nil)
	f.ok(err)
	f.ok(f.o.EraseDeletedUser(gone.ID, gone.Username, nil))
	report, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
	f.ok(err)
	want := append(f.everybody("queued", restoredLogout), "app "+gone.ID+" queued:"+LogoutSignInAgain+" ")
	slices.Sort(want)
	if got := f.personLogouts(); !slices.Equal(got, want) || report.PeopleLoggedOut != len(want)-1 {
		t.Fatalf("%d reported: %q, want %q", report.PeopleLoggedOut, got, want)
	}
}

// An app that is disabled or has no logout address hears of nobody.
func TestARestoreTellsNoAppThatIsOff(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]string{"disabled": `enabled=FALSE`, "no receiver": `backchannel_logout_uri=''`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			tenancyExec(t, f.s, `UPDATE oauth_clients SET `+off+` WHERE id='app'`)
			_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
			f.ok(err)
			told := f.deliver()
			if _, ok := told["app"]; ok || len(told) != 1 {
				t.Fatalf("told %q", told)
			}
		})
	}
}

// Whatever happens to the person later, the logout is neither sent again nor made a stronger one:
// it would end the sign-ins made since, and phones would delete what they hold.
func TestALaterCauseLeavesALogoutOfTheWholePerson(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(f *reasonFixture){
		"disabled":         (*reasonFixture).disable,
		"sessions revoked": func(f *reasonFixture) { f.ok(f.o.RevokeUserAccess(f.member.ID, nil)) },
		"app revoked":      func(f *reasonFixture) { f.ok(f.o.RevokeUserClientAccess(f.member.ID, "app", nil)) },
		"signed out of one session": func(f *reasonFixture) {
			f.ok(f.o.SignOut(f.member.ID, f.signIn(f.member.ID), nil))
		},
		"password changed": func(f *reasonFixture) { f.ok(f.changePassword()) },
		"factors reset":    func(f *reasonFixture) { f.ok(f.o.ResetUserMFA(f.member.ID, nil)) },
		"suspended":        (*reasonFixture).suspend,
		"found over by the repair": func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id IN ('app','other')`)
			f.runExpiries()
		},
	} {
		for _, state := range []string{"queued", "delivered"} {
			t.Run(name+", "+state, func(t *testing.T) {
				t.Parallel()
				f := newRightsFixture(t)
				if name == "suspended" { // needs an organisation that can be
					f = newReasonFixture(t)
				}
				_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
				f.ok(err)
				if state == "delivered" {
					f.deliver()
				}
				end(f)
				if got, want := f.personLogouts(), f.everybody(state, restoredLogout); !slices.Equal(got, want) {
					t.Fatalf("%q, want %q", got, want)
				}
			})
		}
	}
}

// It isn't among those that are told twice more, and it goes after a week: nothing needs it later.
func TestALogoutOfTheWholePersonIsSentOnce(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM sessions`)
	_, err := f.s.ApplyRestoredState(time.Now().UTC(), nil)
	f.ok(err)
	f.deliver()
	if n := count(t, f.s, `SELECT COUNT(*) FROM logout_deliveries WHERE `+logoutRepeatTrueSQL); n != 0 {
		t.Fatalf("%d would be repeated", n)
	}
	f.ok(f.s.Platform().DeleteLogoutDeliveriesOlderThan(time.Now().UTC().Add(time.Hour)))
	if got := f.personLogouts(); len(got) != 0 {
		t.Fatalf("still there: %q", got)
	}
}

// The people a restore brings back closed are signed out like everybody else, and what agents and
// linked computers hold for them ends too. Nothing says that they lost their access. Who was here
// keeps those, and isn't signed out a second time.
func TestPutBackRecordsSignsTheAddedPeopleOut(t *testing.T) {
	t.Parallel()
	f := newPutBackFixture(t, nil)
	carryExec(t, f.restored, `UPDATE oauth_clients SET backchannel_logout_uri='https://x.test/bc',had_logout_receiver=TRUE`)
	carryExec(t, f.restored, `DELETE FROM logout_deliveries`)
	if _, _, err := f.putBack(f.old, false); err != nil {
		t.Fatal(err)
	}
	apps := count(t, f.restored, `SELECT COUNT(*) FROM oauth_clients`)
	added := []string{f.id("delta holder"), f.id("delta second"), f.id("delta third"), f.id("alpha late")}
	where, ids := inListSQL("user_id", added)
	n := func(what string) (n int) {
		t.Helper()
		if err := f.restored.db.QueryRow(`SELECT COUNT(*) FROM logout_deliveries WHERE status='queued' AND `+what+` AND `+where, ids).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := n(personLogoutSQL + ` AND ` + restoredLogoutSQL); got != len(added)*apps || apps < 2 {
		t.Errorf("%d logouts of the %d people at %d apps", got, len(added), apps)
	}
	if got := n(`client_id='` + putBackMail + `' AND sid LIKE '` + AgentsSIDPrefix + `%' AND reason='` + LogoutSignInAgain + `'`); got != len(added) {
		t.Errorf("%d markers for agents", got)
	}
	if got := n(`reason<>'` + LogoutSignInAgain + `'`); got != 0 {
		t.Errorf("%d say something else", got)
	}
	if all := count(t, f.restored, `SELECT COUNT(*) FROM logout_deliveries`); all != len(added)*(apps+1) {
		t.Errorf("%d logouts in all, want only those of the added people", all)
	}
	if _, _, err := f.putBack(f.old, false); err != nil {
		t.Fatal(err)
	}
	if all := count(t, f.restored, `SELECT COUNT(*) FROM logout_deliveries`); all != len(added)*(apps+1) {
		t.Errorf("%d after a second run", all)
	}
}
