package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pair gives each app a connector of the given type that holds the member.
func (f *reasonFixture) pair(systemType string) {
	f.t.Helper()
	for _, c := range []string{"app", "other"} {
		tenancyExec(f.t, f.s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('sys-`+c+`','`+c+`','`+systemType+`','https://x.test/cb','x','active')`)
		tenancyExec(f.t, f.s, `DELETE FROM app_registry WHERE system_id='sys-`+c+`'`)
		tenancyExec(f.t, f.s, `UPDATE app_registry SET system_id='sys-`+c+`' WHERE client_id='`+c+`'`)
	}
	f.ok(f.s.ReconcileProvisioning())
	f.sent()
	tenancyExec(f.t, f.s, `UPDATE sync_resource_state SET provisioned=TRUE`)
}

// sent marks every queued update delivered and returns the member's, per app and in order,
// as "type active reason".
func (f *reasonFixture) sent() map[string][]string {
	f.t.Helper()
	out := map[string][]string{}
	for _, app := range []string{"app", "other"} {
		rows, err := f.s.db.Query(`SELECT event_type||'|'||payload_json FROM account_sync_events WHERE status='pending' AND user_id=? AND system_id=? ORDER BY revision,rowid`, f.member.ID, "sys-"+app)
		got, err := scanStrings(rows, err)
		f.ok(err)
		for _, g := range got {
			kind, body, _ := strings.Cut(g, "|")
			var p struct {
				Active bool    `json:"active"`
				Reason *string `json:"ky_reason"`
			}
			f.ok(json.Unmarshal([]byte(body), &p))
			line := kind
			if p.Active {
				line += " active"
			}
			if p.Reason != nil {
				line += " " + *p.Reason
			}
			out[app] = append(out[app], line)
		}
	}
	tenancyExec(f.t, f.s, `UPDATE account_sync_events SET status='delivered'`)
	return out
}

func (f *reasonFixture) wantSent(what string, app, other []string) {
	f.t.Helper()
	got := f.sent()
	for name, want := range map[string][]string{"app": app, "other": other} {
		if len(got[name]) != len(want) {
			f.t.Fatalf("%s: %s was sent %q, want %q", what, name, got[name], want)
		}
		for i := range want {
			if got[name][i] != want[i] {
				f.t.Fatalf("%s: %s was sent %q, want %q", what, name, got[name], want)
			}
		}
	}
}

func (f *reasonFixture) enable() {
	f.t.Helper()
	_, err := f.o.EditUser(f.member.ID, nil, func(u *User) (bool, error) { u.Status = "active"; return true, nil })
	f.ok(err)
}

func (f *reasonFixture) appPolicy(mode string, on bool) {
	f.t.Helper()
	var id string
	var revision int
	f.ok(f.s.db.QueryRow(`SELECT id,revision FROM app_registry WHERE client_id='app'`).Scan(&id, &revision))
	f.ok(f.s.SetAppPolicy(id, mode, on, revision, nil))
}

const (
	appOff      = "user.updated " + LogoutOrgNotActive
	accessEnded = "user.updated " + UpdateAccessEnded
	activeAgain = "user.updated active"
)

// Every inactive update says why; a suspension sends none.
func TestUpdateReasonByCause(t *testing.T) {
	t.Parallel()
	off, ended := []string{appOff}, []string{accessEnded}
	for _, tc := range []struct {
		name       string
		end        func(f *reasonFixture)
		app, other []string
	}{
		{"app off for the organisation", func(f *reasonFixture) { f.setApps(map[string]bool{"app": false}) }, off, nil},
		{"app off for everyone", func(f *reasonFixture) { f.appPolicy("all_active_users", false) }, off, nil},
		{"app now for assigned people only", func(f *reasonFixture) { f.appPolicy("assigned_only", true) }, ended, nil},
		{"app off and for assigned people only", func(f *reasonFixture) { f.appPolicy("assigned_only", false) }, ended, nil},
		{"disabled", func(f *reasonFixture) { f.disable() }, ended, ended},
		{"account ends", func(f *reasonFixture) {
			tenancyExec(f.t, f.s, `UPDATE users SET ends_at=1 WHERE id='`+f.member.ID+`'`)
			f.runExpiries()
		}, ended, ended},
		{"removed", func(f *reasonFixture) { f.ok(f.o.DeleteUserWithSyncEvents(f.member.ID, nil)) }, []string{"user.deleted"}, []string{"user.deleted"}},
		{"suspended", func(f *reasonFixture) { f.suspend() }, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newReasonFixture(t)
			f.pair("suite_webhook")
			tc.end(f)
			f.ok(f.s.ReconcileProvisioning())
			f.wantSent(tc.name, tc.app, tc.other)
		})
	}
}

// A cause that changes is sent, once, with a higher version; the person's own end wins.
func TestUpdateReasonChanges(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	version := func() (n int) {
		f.ok(f.s.db.QueryRow(`SELECT revision FROM sync_resource_state WHERE system_id='sys-app' AND resource_id=?`, f.member.ID).Scan(&n))
		return n
	}
	last := version()
	for _, step := range []struct {
		name       string
		do         func()
		app, other []string
	}{
		{"app off", func() { f.setApps(map[string]bool{"app": false}) }, []string{appOff}, nil},
		{"disabled too", f.disable, []string{accessEnded}, []string{accessEnded}},
		{"enabled, app still off", f.enable, []string{appOff}, []string{activeAgain}},
		{"loses the app too", func() { f.appPolicy("assigned_only", true) }, []string{accessEnded}, nil},
		{"gets it back, still off", func() { f.appPolicy("all_active_users", true) }, []string{appOff}, nil},
		{"app on", func() { f.setApps(map[string]bool{"app": true}) }, []string{activeAgain}, nil},
	} {
		step.do()
		f.ok(f.s.ReconcileProvisioning()) // an organisation's app switch is picked up by the worker
		f.wantSent(step.name, step.app, step.other)
		if v := version(); v <= last {
			t.Fatalf("%s: version %d after %d", step.name, v, last)
		} else {
			last = v
		}
		f.ok(f.s.ReconcileProvisioning())
		f.runExpiries()
		f.wantSent(step.name+", again", nil, nil)
	}
}

// The repair pass finds a cause that changed with no mutation to queue it.
func TestUpdateReasonChangesByTime(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	f.setApps(map[string]bool{"app": false})
	f.ok(f.s.ReconcileProvisioning())
	f.sent()
	tenancyExec(t, f.s, `UPDATE app_registry SET access_mode='assigned_only' WHERE client_id='app'`)
	f.runExpiries()
	f.wantSent("lost", []string{accessEnded}, nil)
}

// An account told without a reason, before version 62, is not told again.
func TestUpdateWithoutAReasonIsNotRepeated(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	f.setApps(map[string]bool{"app": false})
	f.ok(f.s.ReconcileProvisioning())
	f.sent()
	tenancyExec(t, f.s, `UPDATE sync_resource_state SET reason=''`)
	f.ok(f.s.ReconcileProvisioning())
	f.runExpiries()
	f.wantSent("before the upgrade", nil, nil)
}

// A generic target knows no reason, so a changed cause sends it nothing.
func TestUpdateReasonChangeSkipsGenericTargets(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("scim")
	f.setApps(map[string]bool{"app": false})
	f.ok(f.s.ReconcileProvisioning())
	f.sent()
	f.appPolicy("assigned_only", true)
	f.ok(f.s.ReconcileProvisioning())
	f.wantSent("scim", nil, nil)
}

// An MFA reset that finds the account inactive says why, too.
func TestUpdateReasonOfAnInactiveReset(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	f.pair("suite_webhook")
	f.ok(f.o.ResetUserMFA(f.member.ID, nil))
	tenancyExec(t, f.s, `UPDATE app_registry SET enabled=FALSE WHERE client_id='app'`)
	want := map[string]string{"sys-app": LogoutOrgNotActive, "sys-other": ""}
	evs, err := f.s.ClaimDueSyncEvents(10, time.Minute)
	f.ok(err)
	for _, ev := range evs {
		var p struct {
			Reason string `json:"ky_reason"`
		}
		f.ok(json.Unmarshal([]byte(ev.PayloadJSON), &p))
		if reason, ok := want[ev.SystemID]; ev.EventType == "user.mfa_reset" && ok {
			if p.Reason != reason {
				t.Errorf("%s: %q, want %q", ev.SystemID, p.Reason, reason)
			}
			delete(want, ev.SystemID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("no reset for %v among %d events", want, len(evs))
	}
}

// Single-tenant: turning the app off is the only switch, whether or not the default
// organisation has every app.
func TestUpdateReasonSingleTenant(t *testing.T) {
	t.Parallel()
	for name, allApps := range map[string]string{"every app": "TRUE", "listed apps": "FALSE"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := NewTest(filepath.Join(t.TempDir(), "single.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			f := &reasonFixture{t: t, s: s, o: s.DefaultOrg()}
			for _, app := range []string{"app", "other"} {
				seedLogoutClient(t, s, app, "https://"+app+".example/bc")
			}
			tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id IN ('app','other')`)
			tenancyExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT o.id,a.id,TRUE FROM orgs o CROSS JOIN app_registry a WHERE a.client_id IN ('app','other')`)
			tenancyExec(t, s, `UPDATE orgs SET all_apps=`+allApps)
			f.member = testOrgUser(t, f.o, "user")
			f.session = f.signIn(f.member.ID)
			f.pair("suite_webhook")
			f.appPolicy("all_active_users", false)
			f.wantSent("off", []string{appOff}, nil)
			f.want("app", "queued:"+LogoutOrgNotActive)
			f.disable()
			f.wantSent("disabled too", []string{accessEnded}, []string{accessEnded})
			f.want("app", "queued:")
			f.enable()
			f.appPolicy("all_active_users", true)
			f.wantSent("on", []string{activeAgain}, []string{activeAgain})
		})
	}
}
