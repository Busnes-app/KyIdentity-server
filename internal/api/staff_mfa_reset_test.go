package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// D14 / H5: staff reset a customer's MFA only with two staff administrators. The first
// request changes nothing; the same administrator again changes nothing; a second one
// resets it, with no factor from the customer, who may have lost them all. Staff MFA
// resets stay one-person.
func TestStaffCustomerMFAResetNeedsTwoStaff(t *testing.T) {
	srv, db, customer, staff := staffCredentialOrgs(t)
	exp := time.Now().Add(time.Hour)
	first := newSession(t, db, newOrgUser(t, db, staff, "admin"), exp)
	second := newSession(t, db, newOrgUser(t, db, staff, "admin"), exp)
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
	if rr := staffCall(t, srv, http.MethodPost, "/api/admin/users/"+colleague.ID+"/reset-mfa", first, staff.String(), ""); rr.Code != http.StatusOK || factors(colleague) != 0 {
		t.Fatalf("staff reset: %d", rr.Code)
	}
}

// A request cannot be approved by its requester, nor once it has expired.
func TestStaffMFAResetRequestExpires(t *testing.T) {
	srv, db, customer, staff := staffCredentialOrgs(t)
	a, b := newOrgUser(t, db, staff, "admin"), newOrgUser(t, db, staff, "admin")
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
