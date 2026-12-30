package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// giveMail pairs Mail under the given connector type and tells it of the person.
func giveMail(t *testing.T, s *Store, u *User, systemType string) {
	t.Helper()
	tenancyExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','`+systemType+`','https://mail.test/cb','x','active')`,
		`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES('`+u.Org().String()+`','mail','`+u.ID+`','user',TRUE,TRUE,1)`)
}

// linkMailConnector makes giveMail's connector the one of the app client.
func linkMailConnector(t *testing.T, s *Store, client string) {
	t.Helper()
	seedLogoutClient(t, s, client, "https://app.example/bc")
	tenancyExec(t, s, `DELETE FROM app_registry WHERE system_id='mail'`, `UPDATE app_registry SET system_id='mail' WHERE client_id='`+client+`'`)
}

func moveAudit(u *User) *AuditEvent {
	return &AuditEvent{ID: uuid.NewString(), Action: "admin.user_mailbox_address_changed", Outcome: "success", TargetID: u.ID, TargetType: "user"}
}

// The address of a hosted member stays once Mail was told of them, whatever became of their
// access since. Before that staff can still correct it.
func TestMailboxAddressStaysWhileMailHasIt(t *testing.T) {
	t.Parallel()
	for name, later := range map[string]string{
		"using it":      ``,
		"access lost":   `UPDATE sync_resource_state SET active=FALSE,offboarded_at=CURRENT_TIMESTAMP`,
		"not delivered": `UPDATE sync_resource_state SET provisioned=FALSE`,
		"connector off": `UPDATE paired_systems SET status='disabled'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, org, u := mailboxFixture(t, "example.com")
			set := func(address string) error {
				_, _, err := org.SetMailboxAddress(u.ID, address, true, moveAudit(u))
				return err
			}
			for _, address := range []string{"frist@example.com", "first@example.com"} {
				if err := set(address); err != nil {
					t.Fatalf("%s: %v", address, err)
				}
			}
			giveMail(t, s, u, "kypost")
			if later != "" {
				tenancyExec(t, s, later)
			}
			// The one they left before Mail knew them is no better: Mail never had it.
			for _, address := range []string{"second@example.com", "frist@example.com"} {
				if err := set(address); !errors.Is(err, ErrMailAddressInUse) {
					t.Fatalf("change to %s: %v", address, err)
				}
			}
			if v := mailboxOf(t, s, u.ID); v != "first@example.com" {
				t.Fatalf("stored %q after the refusal", v)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM audit_events`); n != 2 {
				t.Fatalf("%d audit rows, want the two before Mail had it", n)
			}
			if err := set("first@example.com"); err != nil {
				t.Fatalf("the same address again: %v", err)
			}
		})
	}
}

func TestFirstMailboxAddressIsNeverHeldUp(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	giveMail(t, s, u, "kypost")
	if _, changed, err := org.SetMailboxAddress(u.ID, "first@example.com", true, moveAudit(u)); err != nil || !changed {
		t.Fatalf("first address of somebody Mail knows: %v %v", changed, err)
	}
}

// Another app never holds the address. A Mail connector of the general type does, and so does
// Calendar's and Vault's.
func TestMailIsFoundByItsConnector(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		client string
		want   error
	}{"another app": {"kydrive", nil}, "mail": {"kypost", ErrMailAddressInUse}, "calendar": {"kycalendar", ErrCalendarAddressInUse}, "vault": {"kyvault", ErrVaultAddressInUse}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, org, u := mailboxFixture(t, "example.com")
			if _, _, err := org.SetMailboxAddress(u.ID, "first@example.com", true, moveAudit(u)); err != nil {
				t.Fatal(err)
			}
			giveMail(t, s, u, "suite_webhook")
			linkMailConnector(t, s, tc.client)
			_, _, err := org.SetMailboxAddress(u.ID, "second@example.com", true, moveAudit(u))
			if !errors.Is(err, tc.want) {
				t.Fatalf("change: %v, want %v", err, tc.want)
			}
		})
	}
}

// Calendar's keys are signed for the address and Vault keeps it for good, so it stays whatever
// became of the access. A first address, another person of either organisation, and a deletion are not held up.
func TestMailboxAddressStaysWhileAnAppKeepsIt(t *testing.T) {
	t.Parallel()
	for name, later := range map[string]string{
		"using it":      ``,
		"access lost":   `UPDATE sync_resource_state SET active=FALSE,offboarded_at=CURRENT_TIMESTAMP`,
		"not delivered": `UPDATE sync_resource_state SET provisioned=FALSE`,
		"connector off": `UPDATE paired_systems SET status='disabled'`,
	} {
		for client, want := range map[string]error{"kycalendar": ErrCalendarAddressInUse, "kyvault": ErrVaultAddressInUse} {
			t.Run(client+" "+name, func(t *testing.T) {
				t.Parallel()
				s, org, u := mailboxFixture(t, "example.com")
				other := testOrg(t, s, "customer")
				colleague, stranger := testOrgUser(t, org, "user"), testOrgUser(t, other, "user")
				set := func(o *OrgStore, u *User, address string) error {
					_, _, err := o.SetMailboxAddress(u.ID, address+"@example.com", true, moveAudit(u))
					return err
				}
				giveMail(t, s, u, "suite_webhook")
				linkMailConnector(t, s, client)
				if later != "" {
					tenancyExec(t, s, later)
				}
				if err := set(org, u, "first"); err != nil {
					t.Fatalf("first address of somebody the app knows: %v", err)
				}
				if err := set(org, u, "second"); !errors.Is(err, want) {
					t.Fatalf("change: %v", err)
				}
				if v := mailboxOf(t, s, u.ID); v != "first@example.com" {
					t.Fatalf("stored %q after the refusal", v)
				}
				if err := set(org, u, "first"); err != nil {
					t.Fatalf("the same address again: %v", err)
				}
				for o, them := range map[*OrgStore]*User{org: colleague, other: stranger} {
					for _, address := range []string{"a" + them.ID[:8], "b" + them.ID[:8]} {
						if err := set(o, them, address); err != nil {
							t.Fatalf("%s, whom no app knows: %v", address, err)
						}
					}
				}
				if _, err := org.DeleteUser(u.ID, moveAudit(u)); err != nil {
					t.Fatalf("deletion: %v", err)
				}
				if err := org.EraseDeletedUser(u.ID, u.Username, moveAudit(u)); err != nil {
					t.Fatalf("erasure: %v", err)
				}
			})
		}
	}
}

// A sign-in tells the app the address as well, also where no connector is paired: while the
// login lives, once its browser session is gone, and once it was revoked.
func TestMailboxAddressStaysAfterASignInToAnApp(t *testing.T) {
	t.Parallel()
	for client, want := range map[string]error{"kycalendar": ErrCalendarAddressInUse, "kyvault": ErrVaultAddressInUse, "kynotes": nil} {
		for name, end := range map[string]func(*Store, *OrgStore, *User) error{
			"signed in":    func(*Store, *OrgStore, *User) error { return nil },
			"session over": func(s *Store, _ *OrgStore, _ *User) error { _, err := s.db.Exec(`DELETE FROM sessions`); return err },
			"signed out":   func(_ *Store, o *OrgStore, u *User) error { return o.SignOut(u.ID, "login", moveAudit(u)) },
		} {
			t.Run(client+" "+name, func(t *testing.T) {
				t.Parallel()
				s, org, u := mailboxFixture(t, "example.com")
				colleague := testOrgUser(t, org, "user")
				seedLogoutClient(t, s, client, "https://app.example/bc")
				now := time.Now().UTC()
				if err := s.CreateSession(&Session{ID: "login", UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
				if _, err := s.EnsureClientSession(client, "login", u.ID); err != nil {
					t.Fatal(err)
				}
				if err := end(s, org, u); err != nil {
					t.Fatal(err)
				}
				for i, address := range []string{"first@example.com", "second@example.com"} {
					_, _, err := org.SetMailboxAddress(u.ID, address, true, moveAudit(u))
					if i == 0 && err != nil || i == 1 && !errors.Is(err, want) {
						t.Errorf("%s: %v", address, err)
					}
				}
				for _, address := range []string{"third@example.com", "fourth@example.com"} {
					if _, _, err := org.SetMailboxAddress(colleague.ID, address, true, moveAudit(colleague)); err != nil {
						t.Errorf("a colleague who never signed in, %s: %v", address, err)
					}
				}
			})
		}
	}
}

// An app can read the address of whoever may open it without a record of that here, so the
// grant alone keeps the address, also while the account, the app or its client is off.
func TestMailboxAddressStaysForWhoeverMayOpenAnApp(t *testing.T) {
	t.Parallel()
	direct := `INSERT INTO app_user_assignments(app_id,user_id) SELECT a.id,u.id FROM app_registry a, users u WHERE a.client_id='kycalendar' AND u.id='%s'`
	for name, tc := range map[string]struct {
		grant []string
		free  bool
	}{
		"direct":    {grant: []string{direct}},
		"everybody": {grant: []string{`UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='kycalendar'`}},
		"by a group": {grant: []string{`INSERT INTO directory_groups(id,org_id,name,created_at,updated_at) SELECT 'team',org_id,'team',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP FROM users WHERE id='%s'`,
			`INSERT INTO group_memberships(org_id,group_id,user_id) SELECT org_id,'team',id FROM users WHERE id='%s'`,
			`INSERT INTO app_group_assignments(app_id,group_id) SELECT id,'team' FROM app_registry WHERE client_id='kycalendar'`}},
		"account disabled": {grant: []string{direct, `UPDATE users SET status='disabled' WHERE id='%s'`}},
		"app off":          {grant: []string{direct, `UPDATE app_registry SET enabled=FALSE`}},
		"organisation off": {grant: []string{direct, `UPDATE org_apps SET enabled=FALSE`}},
		"run out":          {grant: []string{direct, `UPDATE app_user_assignments SET expires_at=1`}},
		"not for them":     {grant: []string{`UPDATE app_registry SET access_mode='all_active_users'`, `DELETE FROM org_apps`}, free: true},
		"client off":       {grant: []string{direct, `UPDATE oauth_clients SET enabled=FALSE`}},
		"another app":      {grant: []string{strings.Replace(direct, "kycalendar", "kynotes", 1)}, free: true},
		"no grant":         {free: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, org, u := mailboxFixture(t, "example.com")
			for _, client := range []string{"kycalendar", "kynotes"} {
				seedLogoutClient(t, s, client, "")
				tenancyExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT '`+org.ID().String()+`',id,TRUE FROM app_registry WHERE client_id='`+client+`' ON CONFLICT DO NOTHING`)
			}
			for _, q := range tc.grant {
				tenancyExec(t, s, strings.ReplaceAll(q, "%s", u.ID))
			}
			var want error
			if !tc.free {
				want = ErrCalendarAddressInUse
			}
			for i, address := range []string{"first@example.com", "second@example.com"} {
				_, _, err := org.SetMailboxAddress(u.ID, address, true, moveAudit(u))
				if i == 0 && err != nil || i == 1 && !errors.Is(err, want) {
					t.Errorf("%s: %v", address, err)
				}
			}
		})
	}
}

// In a single-tenant install Mail makes the mailbox at the sign-in email. Its change needs an
// administrator's word. An offboarding always goes through and leaves the email as it is.
func TestSignInEmailStaysWhileMailHasIt(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	o := s.DefaultOrg()
	edit := func(u *User, change func(u *User)) error {
		_, err := o.EditUser(u.ID, nil, func(u *User) (bool, error) { change(u); return false, nil })
		return err
	}
	email := func(v string) func(u *User) { return func(u *User) { u.Email = v } }
	early, u := createTestUser(t, s), createTestUser(t, s)
	if err := edit(early, email("early@new.test")); err != nil {
		t.Fatalf("before Mail is there: %v", err)
	}
	tenancyExec(t, s, `INSERT INTO paired_systems(id,name,system_type,callback_url,hmac_secret_encrypted,status) VALUES('mail','Mail','kypost','https://mail.test/cb','x','active')`,
		`UPDATE app_registry SET access_mode='all_active_users' WHERE system_id='mail'`)
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"another address": "new@new.test", "no address": "", "a letter that only folds to the same": strings.Replace(u.Email, "s", "ſ", 1)} {
		if err := edit(u, email(v)); !errors.Is(err, ErrMailAddressInUse) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(u *User){
		"another name":          func(u *User) { u.DisplayName = "New" },
		"the same, uppercase":   func(u *User) { u.Email = strings.ToUpper(u.Email) },
		"confirmed":             func(u *User) { u.Email, u.MailAddressConfirmed = "new@new.test", true },
		"offboarding":           func(u *User) { u.Email, u.Status = "gone@new.test", "disabled" },
		"offboarding, no email": func(u *User) { u.Email, u.Status = "", "disabled" },
		"offboarding, confirmed": func(u *User) {
			u.Email, u.Status, u.MailAddressConfirmed = "off@new.test", "disabled", true
		},
	} {
		p := createTestUser(t, s)
		if err := s.ReconcileProvisioning(); err != nil {
			t.Fatal(err)
		}
		want := *p
		change(&want)
		detail := ""
		switch {
		case want.MailAddressConfirmed:
			detail = `{"mailAddressConfirmed":true}`
		case want.Status == "disabled":
			want.Email, detail = p.Email, `{"emailKept":true}`
		}
		audit := moveAudit(p)
		got, err := o.EditUser(p.ID, audit, func(u *User) (bool, error) { change(u); return false, nil })
		if err != nil || got.Email != want.Email || got.Status != want.Status || audit.DetailsJSON != detail {
			t.Errorf("%s: %+v %v, audit %s", name, got, err, audit.DetailsJSON)
		}
	}
	if got, err := o.GetUserByID(u.ID); err != nil || got.Email != u.Email {
		t.Fatalf("email %q %v after the refusals", got.Email, err)
	}
	// An account without an email has no mailbox to lose.
	none := createTestUser(t, s)
	tenancyExec(t, s, `UPDATE users SET email='' WHERE id='`+none.ID+`'`)
	if err := s.ReconcileProvisioning(); err != nil {
		t.Fatal(err)
	}
	if err := edit(none, email("first@new.test")); err != nil {
		t.Fatalf("the first email: %v", err)
	}
	// An administrator who edits the email of a disabled account is told, and asked.
	if err := edit(u, func(u *User) { u.Status = "disabled" }); err != nil {
		t.Fatal(err)
	}
	if err := edit(u, email("later@new.test")); !errors.Is(err, ErrMailAddressInUse) {
		t.Fatalf("a disabled account: %v", err)
	}
}

// Mail reads only the mailbox address of a hosted member, so their sign-in email is free.
func TestHostedSignInEmailIsFree(t *testing.T) {
	t.Parallel()
	s, org, u := mailboxFixture(t, "example.com")
	if _, _, err := org.SetMailboxAddress(u.ID, "first@example.com", true, moveAudit(u)); err != nil {
		t.Fatal(err)
	}
	giveMail(t, s, u, "kypost")
	if _, err := org.EditUser(u.ID, nil, func(u *User) (bool, error) { u.Email = "private@elsewhere.test"; return false, nil }); err != nil {
		t.Fatal(err)
	}
}

// Mail keeps its mailboxes when its connector here is deleted or no longer belongs to it, and
// one paired later knows nobody at first. The address stays all the same, until the account goes.
func TestMailAddressStaysWithoutTheConnector(t *testing.T) {
	t.Parallel()
	deleted := func(t *testing.T, s *Store) {
		if ok, err := s.DeletePairedSystem("mail", nil); err != nil || !ok {
			t.Fatalf("delete the connector: %v %v", ok, err)
		}
	}
	linked := func(t *testing.T, s *Store, client string) {
		seedLogoutClient(t, s, client, "https://app.example/bc")
		tenancyExec(t, s, `DELETE FROM app_registry WHERE system_id='mail'`, `UPDATE app_registry SET system_id='mail' WHERE client_id='`+client+`'`)
	}
	for name, c := range map[string]struct {
		systemType string
		end        func(t *testing.T, s *Store)
		stays      bool
	}{
		"connector deleted": {"kypost", deleted, true},
		"connector of another type": {"kypost", func(t *testing.T, s *Store) {
			if err := s.ConfigureSystem("mail", "kypost", "scim", "y", false, 0, nil); err != nil {
				t.Fatal(err)
			}
		}, true},
		"another app's connector of another type": {"suite_webhook", func(t *testing.T, s *Store) {
			if err := s.ConfigureSystem("mail", "suite_webhook", "scim", "y", false, 0, nil); err != nil {
				t.Fatal(err)
			}
		}, false},
		"general connector deleted": {"suite_webhook", func(t *testing.T, s *Store) {
			linked(t, s, "kypost")
			deleted(t, s)
		}, true},
		"unlinked": {"suite_webhook", func(t *testing.T, s *Store) {
			linked(t, s, "kypost")
			var id string
			var revision int
			if err := s.db.QueryRow(`SELECT id,revision FROM app_registry WHERE client_id='kypost'`).Scan(&id, &revision); err != nil {
				t.Fatal(err)
			}
			if _, err := s.UnlinkAppRecord(id, "system", revision, nil); err != nil {
				t.Fatal(err)
			}
		}, true},
		"client deleted": {"suite_webhook", func(t *testing.T, s *Store) {
			linked(t, s, "kypost")
			tenancyExec(t, s, `DELETE FROM oauth_clients WHERE id='kypost'`)
		}, true},
		"another app's connector deleted": {"suite_webhook", func(t *testing.T, s *Store) {
			linked(t, s, "kydrive")
			deleted(t, s)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, org, u := mailboxFixture(t, "example.com")
			unknown := testOrgUser(t, org, "user")
			for id, address := range map[string]string{u.ID: "first@example.com", unknown.ID: "other@example.com"} {
				if _, _, err := org.SetMailboxAddress(id, address, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			giveMail(t, s, u, c.systemType)
			c.end(t, s)
			_, _, err := org.SetMailboxAddress(u.ID, "second@example.com", true, moveAudit(u))
			if errors.Is(err, ErrMailAddressInUse) != c.stays || !c.stays && err != nil {
				t.Fatalf("change: %v, want refused %v", err, c.stays)
			}
			if _, _, err := org.SetMailboxAddress(unknown.ID, "free@example.com", true, moveAudit(unknown)); err != nil {
				t.Fatalf("somebody Mail does not know: %v", err)
			}
			if err := org.DeleteUserAtOnceForTest(u.ID, nil); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM mail_users`); n != 0 {
				t.Fatalf("%d entries after the account was deleted", n)
			}
		})
	}
	t.Run("single-tenant", func(t *testing.T) {
		t.Parallel()
		s, cleanup := setupTestStore(t)
		defer cleanup()
		u := createTestUser(t, s)
		giveMail(t, s, u, "kypost")
		deleted(t, s)
		edit := func(confirmed bool) error {
			_, err := s.DefaultOrg().EditUser(u.ID, nil, func(u *User) (bool, error) {
				u.Email, u.MailAddressConfirmed = "new@new.test", confirmed
				return false, nil
			})
			return err
		}
		if err := edit(false); !errors.Is(err, ErrMailAddressInUse) {
			t.Fatalf("change: %v", err)
		}
		if err := edit(true); err != nil {
			t.Fatalf("confirmed: %v", err)
		}
	})
}

// Whatever keeps an email that somebody else may have by now also takes its proof away.
func TestKeptEmailIsUnsettled(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	o, u := s.DefaultOrg(), createTestUser(t, s)
	giveMail(t, s, u, "kypost")
	tenancyExec(t, s, `UPDATE users SET email_verified_at=CURRENT_TIMESTAMP`)
	edit := func(what, detail string, unsettled, verified bool, change func(u *User)) {
		t.Helper()
		audit := moveAudit(u)
		got, err := o.EditUser(u.ID, audit, func(u *User) (bool, error) { change(u); return false, nil })
		if err != nil || got.EmailUnsettled != unsettled || (got.EmailVerifiedAt != nil) != verified || audit.DetailsJSON != detail {
			t.Fatalf("%s: %+v %v, audit %s", what, got, err, audit.DetailsJSON)
		}
	}
	name := func(u *User) { u.DisplayName += "x" }
	edit("disabled, same email", "", false, true, func(u *User) { u.Status = "disabled" })
	edit("enabled", "", false, true, func(u *User) { u.Status = "active" })
	edit("disabled, another email", `{"emailKept":true}`, true, false, func(u *User) { u.Status, u.Email = "disabled", "gone@new.test" })
	edit("enabled again", "", true, false, func(u *User) { u.Status = "active" })
	edit("disabled, another email again", `{"emailKept":true}`, true, false, func(u *User) { u.Status, u.Email = "disabled", "gone@new.test" })
	manual, err := func() (string, error) {
		if _, err := o.EditUser(u.ID, nil, func(u *User) (bool, error) { u.Status = "active"; return false, nil }); err != nil {
			return "", err
		}
		return o.IssueAccountToken(u.ID, "reset", "manual", time.Hour, nil)
	}()
	if err != nil {
		t.Fatalf("a link to hand over: %v", err)
	}
	if _, _, err := o.IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil); !errors.Is(err, ErrEmailUnsettled) {
		t.Fatalf("mailed link: %v", err)
	}
	edit("another name", "", true, false, name)
	if live, err := s.AccountTokenLive(manual, "reset"); err != nil || !live {
		t.Fatalf("the link handed over ended with another edit: %v", err)
	}
	edit("confirmed", `{"emailSettled":true}`, false, false, func(u *User) { u.MailAddressConfirmed = true })
	if _, _, err := o.IssueAccountTokenToEmail(u.ID, "reset", time.Hour, nil); err != nil {
		t.Fatalf("mailed link, confirmed: %v", err)
	}
	edit("disabled, another email, a third time", `{"emailKept":true}`, true, false, func(u *User) { u.Status, u.Email = "disabled", "gone@new.test" })
	edit("the right one, confirmed", `{"emailSettled":true,"mailAddressConfirmed":true}`, false, false, func(u *User) { u.Email, u.MailAddressConfirmed = "right@new.test", true })
}

// The database holds it too: a server from before the mark can't make an unsettled email count.
func TestUnsettledEmailIsNeverVerified(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u, other := createTestUser(t, s), createTestUser(t, s)
	verified := func(id string) int {
		return count(t, s, `SELECT COUNT(*) FROM users WHERE id='`+id+`' AND email_verified_at IS NOT NULL AND email_verified_source='email'`)
	}
	tenancyExec(t, s, `UPDATE users SET email_verified_at=CURRENT_TIMESTAMP`, `UPDATE users SET email_unsettled=TRUE WHERE id='`+u.ID+`'`)
	if verified(u.ID) != 0 || verified(other.ID) != 1 {
		t.Fatal("marked: verification stays, or another account lost it")
	}
	tenancyExec(t, s, `UPDATE users SET email_verified_at=CURRENT_TIMESTAMP,email_verified_source='installer' WHERE id='`+u.ID+`'`)
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE id='`+u.ID+`' AND email_verified_at IS NULL AND email_verified_source=''`); n != 1 {
		t.Fatal("verified while unsettled")
	}
	tenancyExec(t, s, `UPDATE users SET email_unsettled=FALSE WHERE id='`+u.ID+`'`, `UPDATE users SET email_verified_at=CURRENT_TIMESTAMP WHERE id='`+u.ID+`'`)
	if verified(u.ID) != 1 {
		t.Fatal("a settled email can't be verified")
	}
}

func TestInstallerRerunLeavesAnUnsettledEmail(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	p := installerFixture()
	if _, err := s.ApplyInstallerSetup(p, false); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE users SET email_verified_at=NULL`, `UPDATE users SET email_unsettled=TRUE WHERE username='`+p.Everyday.Username+`'`)
	if _, err := s.ApplyInstallerSetup(p, false); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE email_verified_at IS NOT NULL AND username<>'`+p.Everyday.Username+`'`); n != 1 {
		t.Fatalf("%d verified, want the administrator only", n)
	}
	if n := auditActions(t, s, "installer.email_verified"); n != 1 {
		t.Fatalf("%d audit entries, want 1", n)
	}
}

// A password reset goes to the email kept, whatever Mail does with it. So a refused one leaves it
// unsettled everywhere, and repeating it says nothing new.
func TestRefusedEmailIsUnsettledWithoutMail(t *testing.T) {
	t.Parallel()
	for name, hosted := range map[string]bool{"hosted, with Mail": true, "single-tenant, without Mail": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			o := s.DefaultOrg()
			if hosted {
				o = testOrg(t, s, "customer")
			}
			c, err := o.CreateSCIMConnector("upstream", nil)
			if err != nil {
				t.Fatal(err)
			}
			u := &User{ID: uuid.NewString(), Username: "upstream", DisplayName: "Alex", Email: "old@old.test", SourceConnectorID: c.ID, ExternalID: "ext-1", SourceActive: true}
			if err := s.CreateUpstreamUser(u, nil); err != nil {
				t.Fatal(err)
			}
			taken := testOrgUser(t, o, "user").Email
			tenancyExec(t, s, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP WHERE id='`+u.ID+`'`)
			if hosted {
				stored, err := o.GetUserByID(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				giveMail(t, s, stored, "kypost")
			}
			for _, active := range []bool{true, false} {
				_, err := s.UpdateUpstreamUser(c.ID, u.ID, moveAudit(u), func(u *User) error {
					u.NameEmail(taken)
					u.SourceActive = active
					return nil
				})
				if active != (err != nil) || active && !isUpstreamRefusal(err) {
					t.Fatalf("active %v: %v", active, err)
				}
				if got, err := o.GetUserByID(u.ID); err != nil || (got.Status == "active") != active || got.Email != "old@old.test" || !got.EmailUnsettled || got.EmailNamed != taken || got.EmailVerifiedAt != nil {
					t.Fatalf("active %v: %+v %v", active, got, err)
				}
			}
			if got, err := s.UpdateUpstreamUser(c.ID, u.ID, moveAudit(u), func(u *User) error { u.SourceActive = true; return nil }); err != nil || got.Status != "active" {
				t.Fatalf("enabled again: %+v %v", got, err)
			}
			if _, _, err := o.IssueVerifiedResetTokenToEmail(u.ID, "old@old.test", time.Hour, nil); err == nil {
				t.Fatal("a reset goes to the email kept")
			}
		})
	}
}

// The refusal and what it says about the kept email are one transaction: without its audit
// entry nothing is recorded, and the caller hears of the fault and not of a refusal.
func TestRefusedEmailIsRecordedWithItsAudit(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	c, err := s.DefaultOrg().CreateSCIMConnector("upstream", nil)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{ID: uuid.NewString(), Username: "upstream", DisplayName: "Alex", Email: "old@old.test", SourceConnectorID: c.ID, ExternalID: "ext-1", SourceActive: true}
	if err := s.CreateUpstreamUser(u, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE users SET pending=FALSE,status='active',email_verified_at=CURRENT_TIMESTAMP`, `INSERT INTO mail_users(user_id) SELECT id FROM users`)
	update := func(audit *AuditEvent) error {
		_, err := s.UpdateUpstreamUser(c.ID, u.ID, audit, func(u *User) error {
			u.NameEmail("new@new.test")
			u.DisplayName, u.Username = "Sam", "renamed"
			return nil
		})
		return err
	}
	state := func(where string) int {
		return count(t, s, `SELECT COUNT(*) FROM users WHERE username='upstream' AND display_name='Alex' AND email='old@old.test' AND `+where)
	}
	if err := update(poisonedAudit(t, s, "scim.user_updated", u.ID)); err == nil || errors.Is(err, ErrMailAddressInUse) || state(`NOT email_unsettled AND email_verified_at IS NOT NULL`) != 1 {
		t.Fatalf("without the audit entry: %v", err)
	}
	if err := update(moveAudit(u)); !errors.Is(err, ErrMailAddressInUse) || state(`email_unsettled AND email_named='new@new.test' AND email_verified_at IS NULL`) != 1 {
		t.Fatalf("refused: %v", err)
	}
	// An upstream repeats a refused update for good. That is refused too and records nothing.
	written := count(t, s, `SELECT COUNT(*) FROM audit_events`)
	if err := update(moveAudit(u)); !errors.Is(err, ErrMailAddressInUse) || count(t, s, `SELECT COUNT(*) FROM audit_events`) != written {
		t.Fatalf("repeated: %v, %d audit entries more", err, count(t, s, `SELECT COUNT(*) FROM audit_events`)-written)
	}
}

// An alert to somebody whose email is unsettled waits and goes out once it is settled; one to
// somebody who may no longer read alerts is dropped, unsettled or not.
func TestAlertsWaitForASettledEmail(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	settled, unsettled, disabled := alertAdmin(t, s, "settled"), alertAdmin(t, s, "unsettled"), alertAdmin(t, s, "disabled")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{settled.ID, unsettled.ID, disabled.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	audited(t, s, "admin.scim_token_issued", "settled", "c1", "scim_connector", "success", "")
	evaluate(t, s)
	tenancyExec(t, s, `UPDATE users SET email_unsettled=TRUE WHERE username IN ('unsettled','disabled')`, `UPDATE users SET status='disabled' WHERE username='disabled'`)
	now := time.Now().UTC()
	pass := func(after time.Duration, want ...string) {
		t.Helper()
		var to []string
		if _, err := s.DeliverAlerts(t.Context(), now.Add(after), func(address, _, _ string) error { to = append(to, address); return nil }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(to, want) {
			t.Fatalf("after %v: mailed %v, want %v", after, to, want)
		}
	}
	state := func(u *User, want string) {
		t.Helper()
		if n := count(t, s, `SELECT COUNT(*) FROM alert_deliveries WHERE user_id='`+u.ID+`' AND `+want); n != 1 {
			t.Fatalf("%s is not %s", u.Username, want)
		}
	}
	const held = `status='pending' AND attempts=0 AND lease_until_ms=0 AND last_error LIKE '%not settled%'`
	pass(0, settled.Email)
	state(unsettled, held)
	state(disabled, `status='skipped'`)
	pass(59 * time.Minute)
	pass(2 * time.Hour) // looked at again, still unsettled
	state(unsettled, held)
	tenancyExec(t, s, `UPDATE users SET email_unsettled=FALSE`)
	pass(2*time.Hour + 59*time.Minute)
	pass(3*time.Hour+time.Minute, unsettled.Email)
	state(unsettled, `status='delivered' AND last_error=''`)
	pass(9 * time.Hour)
}

// An unsettled email refuses only a new recipient, not a change beside one already listed.
func TestUnsettledEmailRefusesOnlyANewAlertRecipient(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	listed, added, demoted := alertAdmin(t, s, "listed"), alertAdmin(t, s, "added"), alertAdmin(t, s, "demoted")
	set := func(threshold int, want error, recipients ...*User) {
		t.Helper()
		a := AlertSettings{LoginFailureThreshold: threshold, LoginFailureWindowSeconds: 600}
		for _, u := range recipients {
			a.Recipients = append(a.Recipients, u.ID)
		}
		if err := s.SetAlertSettings(a, nil); !errors.Is(err, want) {
			t.Fatalf("threshold %d: %v, want %v", threshold, err, want)
		}
		if got, err := s.AlertSettings(); err != nil || want == nil && got.LoginFailureThreshold != threshold || want != nil && got.LoginFailureThreshold == threshold {
			t.Fatalf("threshold %d stored as %+v: %v", threshold, got, err)
		}
	}
	set(10, nil, listed, demoted)
	tenancyExec(t, s, `UPDATE users SET email_unsettled=TRUE`, `UPDATE users SET role='user' WHERE username='demoted'`)
	set(11, ErrAlertRecipient, listed, demoted) // who may no longer read alerts, listed or not
	set(12, nil, listed)
	set(13, ErrEmailUnsettled, listed, added)
	set(14, ErrAlertRecipient, listed, demoted)
	set(15, nil)
	set(16, ErrEmailUnsettled, listed) // taken off the list, it is new again
}

func TestHeldNoticesAreDeletedByAge(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u, now := alertAdmin(t, s, "person"), time.Now().UTC()
	for subject, at := range map[string]time.Time{"old": now.Add(-time.Hour - time.Second), "new": now.Add(-time.Hour + time.Minute)} {
		if err := s.HoldNotice(u.ID, subject, "Body.", at); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteHeldNoticesOlderThan(now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT COUNT(*) FROM held_notices`) != 1 || count(t, s, `SELECT COUNT(*) FROM held_notices WHERE subject='new'`) != 1 {
		t.Fatal("want only the new notice left")
	}
}

// A notice held back for an unsettled email goes out once, to the email settled on.
func TestHeldNoticesWaitForASettledEmail(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u, gone := alertAdmin(t, s, "person"), alertAdmin(t, s, "gone")
	alertAdmin(t, s, "other")
	tenancyExec(t, s, `UPDATE users SET email_unsettled=TRUE`)
	start := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{u.ID, u.ID, gone.ID} {
		if err := s.HoldNotice(id, "Subject", "Body.\r\n", start); err != nil {
			t.Fatal(err)
		}
	}
	pass := func(after time.Duration, answer error, want int) {
		t.Helper()
		n := 0
		if err := s.DeliverHeldNotices(t.Context(), start.Add(after), func(to, subject, body string) error {
			if n++; to != "new@test.invalid" || subject != "Subject" || body != "Body.\r\n\r\nThis message is from 23 December 2026. It was held back until your email address was confirmed.\r\n" {
				t.Errorf("%s: %q %q", to, subject, body)
			}
			return answer
		}); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("after %v: %d sent, want %d", after, n, want)
		}
	}
	pass(24*time.Hour, nil, 0)
	tenancyExec(t, s, `UPDATE users SET email_unsettled=FALSE, email='new@test.invalid' WHERE username='person'`,
		`UPDATE users SET email_unsettled=FALSE, email='' WHERE username='gone'`) // nowhere to send it: it stays
	refused := errors.New("the relay is away")
	pass(48*time.Hour, refused, 2)
	pass(48*time.Hour+59*time.Minute, nil, 0)
	pass(49*time.Hour, nil, 2)
	pass(99*time.Hour, nil, 0)

	// A relay that never takes it is given up like an alert's.
	if err := s.HoldNotice(u.ID, "Subject", "Body.\r\n", start); err != nil {
		t.Fatal(err)
	}
	for i := range alertDeliveryAttempts {
		pass(time.Duration(100+i)*time.Hour, refused, 1)
	}
	pass(200*time.Hour, nil, 0)
	if n := count(t, s, `SELECT COUNT(*) FROM held_notices`); n != 1 {
		t.Fatalf("%d notices left, want the one still held", n)
	}
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(gone.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM held_notices`); n != 0 {
		t.Fatalf("%d notices outlived their account", n)
	}
}
