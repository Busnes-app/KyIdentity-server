package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// D14 / H5: staff reset a customer's MFA only with two staff administrators. The first
// request changes nothing; the same administrator again changes nothing; a second one
// resets it, with no factor from the customer, who may have lost them all. Staff MFA
// resets stay one-person.
func TestStaffCustomerMFAResetNeedsTwoStaff(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	first := newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	second := newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	victim := newOrgUser(t, db, customer, "user")
	factor := func(u *store.User) {
		if err := db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: u.ID, MethodType: "totp", EncryptedSecret: "x", IsPrimary: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	factors := func(u *store.User) int {
		m, err := db.ListUserMFAMethods(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return len(m)
	}
	factor(victim)
	path := "/api/admin/users/" + victim.ID + "/reset-mfa"
	newClient(t, db, "kynotes", []string{"https://notes.example.com/callback"}, []string{"openid"})
	c, _ := db.GetOAuthClientByID("kynotes")
	c.BackchannelLogoutURI = "https://notes.example.com/backchannel"
	if err := db.UpdateOAuthClient(c); err != nil {
		t.Fatal(err)
	}
	signIn := func(u *store.User) {
		t.Helper()
		if _, err := db.EnsureClientSession("kynotes", sessionIDFor(t, db, newSession(t, db, u, exp)), u.ID); err != nil {
			t.Fatal(err)
		}
	}
	// Either reset signs the person out of the app, which keeps what their phones hold.
	signedOut := func(u *store.User) {
		t.Helper()
		d, err := db.Platform().ClaimLogoutDelivery(time.Minute)
		if err != nil || d == nil || d.UserID != u.ID || d.Reason != store.LogoutSignInAgain {
			t.Fatalf("logout %+v, %v", d, err)
		}
		if err := db.Platform().FinishLogoutDelivery(d, nil); err != nil {
			t.Fatal(err)
		}
	}
	signIn(victim)

	for _, who := range []string{first, first} {
		if rr := staffCall(t, srv, http.MethodPost, path, who, customer.String(), ""); rr.Code != http.StatusAccepted {
			t.Fatalf("request: %d %s", rr.Code, rr.Body.String())
		}
		if factors(victim) != 1 {
			t.Fatal("one staff administrator reset a customer's MFA")
		}
	}
	if rr := staffCall(t, srv, http.MethodPost, path, second, customer.String(), ""); rr.Code != http.StatusOK {
		t.Fatalf("approval: %d %s", rr.Code, rr.Body.String())
	}
	if factors(victim) != 0 {
		t.Fatal("the approved reset left a factor")
	}
	signedOut(victim)
	done := staffAudit(t, db, customer, "admin.user_mfa_reset")
	if len(done) != 1 || !strings.Contains(done[0].DetailsJSON, `"requested_by"`) {
		t.Fatalf("reset audit: %+v", done)
	}
	if n := len(staffAudit(t, db, customer, "admin.user_mfa_reset_requested")); n != 2 {
		t.Fatalf("request audits: %d", n)
	}
	// The request was spent: the next reset starts over.
	factor(victim)
	if rr := staffCall(t, srv, http.MethodPost, path, first, customer.String(), ""); rr.Code != http.StatusAccepted || factors(victim) != 1 {
		t.Fatalf("a spent request was reused: %d", rr.Code)
	}

	// A staff member's own MFA reset stays one-person.
	colleague := newOrgUser(t, db, staff, "user")
	factor(colleague)
	signIn(colleague)
	if rr := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+colleague.ID+"/reset-mfa", first, staff.String(), ""); rr.Code != http.StatusOK || factors(colleague) != 0 {
		t.Fatalf("staff reset: %d", rr.Code)
	}
	signedOut(colleague)
}

// The reset would delete the only thing a hosted account without a password signs in with:
// neither a request nor the approval of an earlier one is taken, and nothing changes.
func TestStaffMFAResetKeepsTheOnlyPasskey(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	first := newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	second := newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	call := func(u *store.User, who string, org store.OrgID, want int, code string) {
		t.Helper()
		rr := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+u.ID+"/reset-mfa", who, org.String(), "")
		if rr.Code != want || !strings.Contains(rr.Body.String(), code) {
			t.Fatalf("reset: %d %s, want %d %s", rr.Code, rr.Body, want, code)
		}
		if keys, err := db.ListUserWebAuthnCredentials(u.ID); err != nil || (len(keys) == 1) != (want != http.StatusOK) {
			t.Fatalf("%d passkeys, %v", len(keys), err)
		}
	}
	for _, org := range []store.OrgID{customer, staff} {
		u := newOrgUser(t, db, org, "user")
		ownPasskey(t, db, u, true)
		if org == customer {
			call(u, first, org, http.StatusAccepted, "approval_required")
		}
		exec(`DELETE FROM opaque_records WHERE user_id=?`, u.ID)
		exec(`UPDATE users SET password_hash='',hosted_passkey=TRUE WHERE id=?`, u.ID)
		call(u, second, org, http.StatusConflict, "only_passkey") // the approval
		exec(`DELETE FROM mfa_reset_requests WHERE user_id=?`, u.ID)
		call(u, second, org, http.StatusConflict, "only_passkey") // a request
		var denied int
		for _, action := range []string{"admin.user_mfa_reset", "admin.user_mfa_reset_requested"} {
			for _, e := range staffAudit(t, db, org, action) {
				if e.Outcome == "denied" && e.TargetID == u.ID && strings.Contains(e.DetailsJSON, "only_passkey") {
					denied++
				}
			}
		}
		if denied != 2 {
			t.Fatalf("%d denials in the audit", denied)
		}
		// With a password the passkey is a second factor like any other.
		exec(`UPDATE users SET hosted_passkey=FALSE WHERE id=?`, u.ID)
		if org == staff {
			call(u, first, org, http.StatusOK, "success")
		}
	}
}

func TestStaffMFAResetRequesterEligibility(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	requester := eligibleApprover(t, srv, db, staff)
	first := newSession(t, db, requester, exp)
	second := newSession(t, db, eligibleApprover(t, srv, db, staff), exp)
	member := newOrgUser(t, db, customer, "user")
	memberSession := newSession(t, db, member, exp)
	if err := db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: member.ID, MethodType: "totp", EncryptedSecret: "x", IsPrimary: true}, nil); err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/users/" + member.ID + "/reset-mfa"
	org := db.Org(customer)
	assertDenied := func(cookie, action string) {
		t.Helper()
		if rr := staffCall(t, srv, http.MethodPost, path, cookie, customer.String(), ""); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), `"requester_not_eligible"`) {
			t.Fatalf("ineligible requester: %d %s", rr.Code, rr.Body.String())
		}
		events := staffAudit(t, db, customer, action)
		if len(events) == 0 || events[0].Outcome != "denied" || !strings.Contains(events[0].DetailsJSON, `"reason":"requester_not_eligible"`) {
			t.Fatalf("requester refusal was not audited: %+v", events)
		}
		if methods, err := db.ListUserMFAMethods(member.ID); err != nil || len(methods) != 1 {
			t.Fatalf("refused reset changed factors: %d, %v", len(methods), err)
		}
		if sess, err := db.GetSessionByTokenHash(crypto.HashSHA256(memberSession), time.Hour); err != nil || sess == nil {
			t.Fatalf("refused reset revoked the session: %v", err)
		}
	}

	ageApprover(t, srv, requester, time.Hour, pastApproverAge)
	assertDenied(first, "admin.user_mfa_reset_requested")
	if holder, err := org.PendingMFAReset(member.ID); err != nil || holder != "" {
		t.Fatalf("ineligible requester left a pending reset: %q, %v", holder, err)
	}

	ageApprover(t, srv, requester, pastApproverAge, pastApproverAge)
	if rr := staffCall(t, srv, http.MethodPost, path, first, customer.String(), ""); rr.Code != http.StatusAccepted {
		t.Fatalf("eligible request: %d %s", rr.Code, rr.Body.String())
	}
	ageApprover(t, srv, requester, time.Hour, pastApproverAge)
	assertDenied(second, "admin.user_mfa_reset")
	if holder, err := org.PendingMFAReset(member.ID); err != nil || holder != requester.ID {
		t.Fatalf("refused approval consumed the request: %q, %v", holder, err)
	}
}

// A request cannot be approved by its requester, nor once it has expired.
func TestStaffMFAResetRequestExpires(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	a, b := eligibleApprover(t, srv, db, staff), eligibleApprover(t, srv, db, staff)
	victim := newOrgUser(t, db, customer, "user")
	org := db.Org(customer)
	if _, err := org.RequestMFAReset(victim.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := org.ApproveMFAReset(victim.ID, a.ID, a.ID, nil); err != store.ErrSecondApprover {
		t.Fatalf("self-approval of a live request: %v", err)
	}
	if holder, _ := org.PendingMFAReset(victim.ID); holder != a.ID {
		t.Fatalf("self-approval spent the request: %q", holder)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE mfa_reset_requests SET created_at=?`, time.Now().UTC().Add(-store.MFAResetApprovalTTL-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if holder, _ := org.PendingMFAReset(victim.ID); holder != "" {
		t.Fatalf("expired request still pending: %q", holder)
	}
	if err := org.ApproveMFAReset(victim.ID, a.ID, b.ID, nil); err != store.ErrSecondApprover {
		t.Fatalf("approved an expired request: %v", err)
	}
}

// ownPasskey enrols a passkey for u as u's own session does (CreateWebAuthnCredential)
// and, with signIn, signs in with it once.
func ownPasskey(t *testing.T, db *store.Store, u *store.User, signIn bool) {
	t.Helper()
	c := &store.WebAuthnCredential{ID: uuid.NewString(), UserID: u.ID, CredentialID: uuid.NewString(), PublicKeySPKI: "x", Name: "key"}
	if err := db.CreateWebAuthnCredential(c, nil); err != nil {
		t.Fatal(err)
	}
	if signIn {
		if err := db.RecordWebAuthnUse(c.ID, 1, false, true, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
}

// ageApprover moves u's promotion to administrator and its passkeys into the past.
func ageApprover(t *testing.T, srv *Server, u *store.User, admin, key time.Duration) {
	t.Helper()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	now := time.Now().UTC()
	if _, err := raw.Exec(`UPDATE users SET admin_since=? WHERE id=?`, now.Add(-admin), u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE webauthn_credentials SET created_at=? WHERE user_id=?`, now.Add(-key), u.ID); err != nil {
		t.Fatal(err)
	}
}

const pastApproverAge = store.ApproverMinAge + time.Hour

// eligibleApprover is a staff administrator who may approve: a passkey of its own, signed
// in with, and both it and the role older than store.ApproverMinAge.
func eligibleApprover(t *testing.T, srv *Server, db *store.Store, staff store.OrgID) *store.User {
	t.Helper()
	u := newOrgUser(t, db, staff, "admin")
	ownPasskey(t, db, u, true)
	ageApprover(t, srv, u, pastApproverAge, pastApproverAge)
	return u
}

// Owner rule (29 Nov 2026): an approver needs a passkey it enrolled itself (not in a session
// signed in with the password an administrator set) and signed in with once, and both the
// passkey and its administrator role at least 72 hours old. Who created the account does
// not matter: at launch one administrator creates every other.
func TestStaffMFAResetApproverEligibility(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	requester := eligibleApprover(t, srv, db, staff)
	first := newSession(t, db, requester, exp)
	victim := newOrgUser(t, db, customer, "user")
	if err := db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: victim.ID, MethodType: "totp", EncryptedSecret: "x", IsPrimary: true}, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	n := 0
	// created makes an administrator as the requester does, then puts it in the state an
	// account activated by an administrator-set password is in (which data from before
	// OPAQUE still holds): active, and the password must change at first sign-in.
	created := func() *store.User {
		n++
		email := fmt.Sprintf("made%d@x.test", n)
		if rr := staffCall(t, srv, http.MethodPost, "/api/admin/users", first, staff.String(), fmt.Sprintf(`{"username":"adm_made%d","email":%q,"role":"admin"}`, n, email)); rr.Code != http.StatusOK {
			t.Fatalf("create staff admin: %d %s", rr.Code, rr.Body.String())
		}
		u, err := db.GetUserByEmail(email)
		if err != nil || u == nil {
			t.Fatalf("created admin: %+v %v", u, err)
		}
		if _, err := raw.Exec(`UPDATE users SET pending=FALSE, status='active', password_change_required=TRUE WHERE id=?`, u.ID); err != nil {
			t.Fatal(err)
		}
		u, _ = db.GetUserByEmail(email)
		return u
	}
	ownPassword := func(u *store.User) {
		if _, err := raw.Exec(`UPDATE users SET password_change_required=FALSE WHERE id=?`, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/admin/users/" + victim.ID + "/reset-mfa"
	approve := func(u *store.User) *httptest.ResponseRecorder {
		t.Helper()
		if _, err := raw.Exec(`DELETE FROM mfa_reset_requests`); err != nil {
			t.Fatal(err)
		}
		if rr := staffCall(t, srv, http.MethodPost, path, first, customer.String(), ""); rr.Code != http.StatusAccepted {
			t.Fatalf("request: %d %s", rr.Code, rr.Body.String())
		}
		return staffCall(t, srv, http.MethodPost, path, newSession(t, db, u, exp), customer.String(), "")
	}
	refused := func(name string, u *store.User) {
		t.Helper()
		if rr := approve(u); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "approver_not_eligible") {
			t.Fatalf("%s: %d %s", name, rr.Code, rr.Body.String())
		}
		if holder, _ := db.Org(customer).PendingMFAReset(victim.ID); holder != requester.ID {
			t.Fatalf("%s: a refused approval spent the request: %q", name, holder)
		}
		if m, _ := db.ListUserMFAMethods(victim.ID); len(m) != 1 {
			t.Fatalf("%s: approved the reset", name)
		}
	}

	// Enrolled while the creator's password was the one in use: the creator's passkey.
	puppet := created()
	ownPasskey(t, db, puppet, true)
	ownPassword(puppet)
	ageApprover(t, srv, puppet, pastApproverAge, pastApproverAge)
	refused("passkey enrolled with the creator's password", puppet)

	young := created()
	ownPassword(young)
	ownPasskey(t, db, young, true)
	ageApprover(t, srv, young, store.ApproverMinAge-time.Hour, store.ApproverMinAge-time.Hour)
	refused("younger than 72 hours", young)
	// The later of the role and the passkey counts.
	ageApprover(t, srv, young, pastApproverAge, store.ApproverMinAge-time.Hour)
	refused("passkey younger than 72 hours", young)
	ageApprover(t, srv, young, store.ApproverMinAge-time.Hour, pastApproverAge)
	refused("administrator for under 72 hours", young)

	unused := created()
	ownPassword(unused)
	ownPasskey(t, db, unused, false)
	ageApprover(t, srv, unused, pastApproverAge, pastApproverAge)
	refused("passkey never signed in with", unused)

	// An old account and passkey count from the promotion, not the account's creation.
	promoted := newOrgUser(t, db, staff, "user")
	ownPasskey(t, db, promoted, true)
	ageApprover(t, srv, promoted, pastApproverAge, pastApproverAge)
	if _, err := db.Org(staff).EditUser(promoted.ID, nil, func(u *store.User) (bool, error) { u.Role = "admin"; return false, nil }); err != nil {
		t.Fatal(err)
	}
	refused("promoted under 72 hours ago", promoted)

	// The requester's own creation, with its own passkey, old enough, approves.
	ageApprover(t, srv, young, pastApproverAge, pastApproverAge)
	if rr := approve(young); rr.Code != http.StatusOK {
		t.Fatalf("creator-made admin with its own passkey: %d %s", rr.Code, rr.Body.String())
	}
	if m, _ := db.ListUserMFAMethods(victim.ID); len(m) != 0 {
		t.Fatal("the approved reset left a factor")
	}
}

// Every approval is mailed to every staff administrator, configured alert recipient or
// not, naming the requester, the approver and the customer org; the audit row names them too.
func TestStaffMFAResetApprovalNotifiesAllAdmins(t *testing.T) {
	t.Parallel()
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	requester := eligibleApprover(t, srv, db, staff)
	approver := eligibleApprover(t, srv, db, staff)
	bystander := newOrgUser(t, db, staff, "admin")
	newOrgUser(t, db, staff, "user")
	customerMember := newOrgUser(t, db, customer, "user")
	victim := newOrgUser(t, db, customer, "user")
	path := "/api/admin/users/" + victim.ID + "/reset-mfa"
	if rr := staffCall(t, srv, http.MethodPost, path, newSession(t, db, requester, exp), customer.String(), ""); rr.Code != http.StatusAccepted {
		t.Fatalf("request: %d %s", rr.Code, rr.Body.String())
	}
	if rr := staffCall(t, srv, http.MethodPost, path, newSession(t, db, approver, exp), customer.String(), ""); rr.Code != http.StatusOK {
		t.Fatalf("approval: %d %s", rr.Code, rr.Body.String())
	}
	done := staffAudit(t, db, customer, "admin.user_mfa_reset")
	if len(done) != 1 || done[0].ActorID != approver.ID || !strings.Contains(done[0].DetailsJSON, requester.ID) {
		t.Fatalf("approval audit: %+v", done)
	}
	if err := db.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	mailed := map[string]string{}
	if _, err := db.DeliverAlerts(context.Background(), time.Now().UTC().Add(time.Second), func(to, subject, body string) error {
		if strings.Contains(subject, "MFA reset approved") {
			mailed[to] = body
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*store.User{requester, approver, bystander} {
		body, ok := mailed[u.Email]
		if !ok {
			t.Fatalf("%s was not mailed: %v", u.Username, mailed)
		}
		for _, id := range []string{requester.ID, approver.ID, victim.ID, customer.String()} {
			if !strings.Contains(body, id) {
				t.Fatalf("mail to %s does not include opaque id %q: %s", u.Username, id, body)
			}
		}
		for _, pii := range []string{requester.Username, approver.Username, victim.Username} {
			if strings.Contains(body, pii) {
				t.Fatalf("mail to %s leaked username %q: %s", u.Username, pii, body)
			}
		}
	}
	if len(mailed) != 3 {
		t.Fatalf("mailed beyond staff administrators: %v (customer member %s)", mailed, customerMember.Email)
	}
}
