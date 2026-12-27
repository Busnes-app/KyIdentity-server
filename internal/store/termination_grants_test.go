package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func requestTestTerminationGrant(t *testing.T, s *Store, email string) *Invite {
	t.Helper()
	g, err := s.Platform().IssueTerminationGrant(email, "", "", func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestTerminationGrantRequiresCurrentSuspendedHolder(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "test-org", map[string]string{"kid": "active"})
	const email = "test-org-holder@test.invalid"
	if requestTestTerminationGrant(t, s, email) != nil {
		t.Fatal("an active org was issued a grant")
	}
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='test-org'`)
	if requestTestTerminationGrant(t, s, "test-org-kid@test.invalid") != nil || requestTestTerminationGrant(t, s, "unknown@test.invalid") != nil {
		t.Fatal("a nonholder was issued a grant")
	}
	old := requestTestTerminationGrant(t, s, email)
	current := requestTestTerminationGrant(t, s, email)
	if old == nil || current == nil || old.Raw == current.Raw || current.Email != email {
		t.Fatal("holder did not get two distinct grants at the sign-in address")
	}
	now := rowTime()
	try := func(grant string, at time.Time) error {
		return s.inTx(func(tx *sql.Tx) error {
			_, err := s.Platform().TerminateOrg(tx, at, PlatformCaller{}, "test-org", grant, nil)
			return err
		})
	}
	deny := func(label string, raw string, at time.Time) {
		t.Helper()
		if err := try(raw, at); !errors.Is(err, ErrHolderToken) {
			t.Fatalf("%s: %v, want invalid holder token", label, err)
		}
	}
	deny("replaced grant", old.Raw, now)
	deny("expired grant", current.Raw, now.Add(terminationGrantTTL))
	// Keep the same revision to test the state gate independently of invalidation by revision.
	tenancyExec(t, s, `UPDATE orgs SET status='active' WHERE id='test-org'`)
	deny("active org", current.Raw, now)
	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled' WHERE id='test-org'`)
	deny("scheduled deletion", current.Raw, now)
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='test-org'`)
	tenancyExec(t, s, `UPDATE users SET email='new-address@test.invalid' WHERE id='test-org-holder'`)
	deny("changed sign-in address", current.Raw, now)
	tenancyExec(t, s, `UPDATE users SET email='test-org-holder@test.invalid' WHERE id='test-org-holder'`)
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='test-org-kid' WHERE id='test-org'`)
	deny("changed holder", current.Raw, now)
	tenancyExec(t, s, `UPDATE orgs SET account_holder_user_id='test-org-holder',revision=revision+1 WHERE id='test-org'`)
	deny("changed org revision", current.Raw, now)
	if n := count(t, s, `SELECT COUNT(*) FROM users WHERE org_id='test-org'`); n != 2 {
		t.Fatalf("refusal deleted members: %d left", n)
	}
}

func TestTerminationGrantSingleUseAndRollback(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "proof-org", nil)
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='proof-org'`)
	g := requestTestTerminationGrant(t, s, "proof-org-holder@test.invalid")
	if g == nil {
		t.Fatal("no grant")
	}
	refused(t, s, msgErasureAskCustomer, `INSERT INTO org_erasures(org_id,holder_user_id,immediate,requested_at) VALUES('proof-org','proof-org-holder',TRUE,CURRENT_TIMESTAMP)`)
	newTestOrg(t, s, "other-proof-org", "suspended")
	refused(t, s, msgOrgChanged, `UPDATE termination_grants SET org_id='other-proof-org' WHERE org_id='proof-org'`)
	rollback := errors.New("rollback test transaction")
	now := rowTime()
	err := s.inTx(func(tx *sql.Tx) error {
		if err := consumeTerminationGrantTx(tx, now, "proof-org", g.Raw); err != nil {
			return err
		}
		if err := consumeTerminationGrantTx(tx, now, "proof-org", g.Raw); !errors.Is(err, ErrHolderToken) {
			t.Errorf("second consumption inside the transaction: %v", err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("consume: %v", err)
	}
	err = s.inTx(func(tx *sql.Tx) error {
		if _, err := s.Platform().TerminateOrg(tx, now, PlatformCaller{}, "proof-org", g.Raw, nil); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("terminate and roll back: %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM termination_grants WHERE org_id='proof-org' AND NOT consumed`); n != 1 {
		t.Fatal("rolled-back deletion consumed the grant")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM platform_events WHERE org_id='proof-org' AND type='org.deleted'`); n != 0 {
		t.Fatal("rolled-back deletion queued an event")
	}
	if _, err := s.ApplyRestoredState(now, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM termination_grants WHERE org_id='proof-org'`); n != 0 {
		t.Fatal("restore retained a grant")
	}
}

func TestTerminateOrgStoreEnforcesHolderStepUp(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "active-org", nil)
	now := rowTime()
	if err := s.CreateOAuthClient(&OAuthClient{
		ID: "portal", ClientName: "Portal", ClientType: "confidential",
		RedirectURIsJSON: `["https://billing.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE app_registry SET access_mode='all_active_users' WHERE client_id='portal'`)
	tenancyExec(t, s, `INSERT INTO org_apps(org_id,app_id,enabled) SELECT 'active-org',id,TRUE FROM app_registry WHERE client_id='portal'`)
	if err := s.CreateSession(&Session{
		ID: "s-holder", UserID: "active-org-holder", SessionTokenHash: "h-s",
		IPAddress: "127.0.0.1", UserAgent: "test", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuedToken(&IssuedToken{
		JTI: "jti-holder", UserID: "active-org-holder", ClientID: "portal",
		SessionID: "s-holder", ExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Nil holder proof on active org is refused as ErrHolderToken.
	err := s.inTx(func(tx *sql.Tx) error {
		_, err := s.Platform().TerminateOrg(tx, now, PlatformCaller{}, "active-org", "", nil)
		return err
	})
	if !errors.Is(err, ErrHolderToken) {
		t.Fatalf("nil holder proof: got %v, want ErrHolderToken", err)
	}

	// Plain session without fresh real-factor proof is refused as ErrStepUpRequired.
	proof := &HolderTokenProof{UserID: "active-org-holder", ClientID: "portal", JTI: "jti-holder"}
	err = s.inTx(func(tx *sql.Tx) error {
		_, err := s.Platform().TerminateOrg(tx, now, PlatformCaller{}, "active-org", "", proof)
		return err
	})
	if !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("plain holder session: got %v, want ErrStepUpRequired", err)
	}

	// Enrolled fresh real-factor session: a token issued before renewal stays refused,
	// a rotated token from a stale refresh family stays refused, and a token issued after
	// fresh MFA succeeds.
	if err := s.SetMFAMethod(&MFAMethod{
		ID: "m-1", UserID: "active-org-holder", MethodType: "totp", EncryptedSecret: "enc",
	}, nil); err != nil {
		t.Fatal(err)
	}
	freshAt := rowTime().Add(time.Second)
	if _, err := s.db.Exec(`UPDATE sessions SET created_at=?, primary_authenticated_at=?, factor_authenticated_at=?, factor_method='totp' WHERE id='s-holder'`,
		freshAt, freshAt, freshAt); err != nil {
		t.Fatal(err)
	}
	// Earlier token jti-holder predates the renewal timestamps and must stay refused.
	checkNow := freshAt.Add(2 * time.Second)
	err = s.inTx(func(tx *sql.Tx) error {
		_, err := s.Platform().TerminateOrg(tx, checkNow, PlatformCaller{}, "active-org", "", proof)
		return err
	})
	if !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("pre-renewal holder token: got %v, want ErrStepUpRequired", err)
	}

	// A token belonging to a stale refresh family stays refused even when its own
	// issued_tokens.created_at is fresh (e.g. rotated after session renewal).
	staleAt := checkNow.Add(-6 * time.Minute)
	if err := s.CreateRefreshFamily(&RefreshFamily{
		JTI: "fam-stale", UserID: "active-org-holder", ClientID: "portal", SessionID: "s-holder",
		Scope: "openid", ExpiresAt: checkNow.Add(time.Hour), Idle: time.Hour,
		AuthenticationEvidence: AuthenticationEvidence{
			PrimaryAuthenticatedAt: &staleAt, FactorAuthenticatedAt: &staleAt, FactorMethod: "totp",
		},
	}, "", "rt-stale-hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuedToken(&IssuedToken{
		JTI: "jti-stale-refresh", UserID: "active-org-holder", ClientID: "portal",
		SessionID: "s-holder", FamilyJTI: "fam-stale", ExpiresAt: checkNow.Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	staleRefreshProof := &HolderTokenProof{UserID: "active-org-holder", ClientID: "portal", JTI: "jti-stale-refresh"}
	err = s.inTx(func(tx *sql.Tx) error {
		_, err := s.Platform().TerminateOrg(tx, checkNow, PlatformCaller{}, "active-org", "", staleRefreshProof)
		return err
	})
	if !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("stale refresh-family token: got %v, want ErrStepUpRequired", err)
	}

	// Fresh session + token issued after auth succeeds.
	authAt := rowTime()
	if err := s.CreateSession(&Session{
		ID: "s-holder-mfa", UserID: "active-org-holder", SessionTokenHash: "h-s-mfa",
		IPAddress: "127.0.0.1", UserAgent: "test", ExpiresAt: authAt.Add(time.Hour),
		AuthenticationEvidence: AuthenticationEvidence{
			PrimaryAuthenticatedAt: &authAt, FactorAuthenticatedAt: &authAt, FactorMethod: "totp",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuedToken(&IssuedToken{
		JTI: "jti-holder-mfa", UserID: "active-org-holder", ClientID: "portal",
		SessionID: "s-holder-mfa", ExpiresAt: authAt.Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	freshProof := &HolderTokenProof{UserID: "active-org-holder", ClientID: "portal", JTI: "jti-holder-mfa"}
	err = s.inTx(func(tx *sql.Tx) error {
		o, err := s.Platform().TerminateOrg(tx, rowTime(), PlatformCaller{}, "active-org", "", freshProof)
		if err != nil {
			return err
		}
		if o.Status != "deleted" {
			t.Fatalf("status=%s, want deleted", o.Status)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("fresh step-up terminate: %v", err)
	}
}

// A suspended org's termination waits for the members who may export, and for nobody else.
func TestSuspendedTerminationWaitsForWhoMayExport(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		reason, kid string
		waits       bool
		ends        time.Duration
	}{
		"open payment":                  {"payment", "active", true, 0},
		"open payment, invited only":    {"payment", "pending", false, 0},
		"open payment, disabled only":   {"payment", "disabled", false, 0},
		"open payment, end date coming": {"payment", "active", true, time.Hour},
		"open payment, end date passed": {"payment", "active", false, -time.Hour},
		"abuse":                         {"abuse", "active", false, 0},
		"no reason":                     {"", "active", false, 0},
		"a reason nobody listed":        {"operator", "active", false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, cleanup := setupTestStore(t)
			defer cleanup()
			erasureOrg(t, s, "home", map[string]string{"kid": c.kid})
			endsAt(t, s, "home-kid", c.ends)
			tenancyExec(t, s, `UPDATE orgs SET status='suspended',status_reason='`+c.reason+`' WHERE id='home'`)
			grant := requestTestTerminationGrant(t, s, "home-holder@test.invalid")
			var o *PlatformOrg
			if err := s.inTx(func(tx *sql.Tx) (err error) {
				o, err = s.Platform().TerminateOrg(tx, rowTime(), PlatformCaller{}, "home", grant.Raw, nil)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if want := map[bool]string{true: "deletion_scheduled", false: "deleted"}[c.waits]; o.Status != want {
				t.Fatalf("%s, want %s", o.Status, want)
			}
			if !c.waits {
				return
			}
			if _, err := newSessionFor(s, "home-kid"); err != nil {
				t.Errorf("the member can't export: %v", err)
			}
			if _, err := newSessionFor(s, "home-holder"); !errors.Is(err, ErrOrgSuspended) {
				t.Errorf("the holder signs in again: %v", err)
			}
			tenancyExec(t, s, `DROP TRIGGER orgs_erasure_held`+map[bool]string{true: ` ON orgs`}[OnPostgresTest()], `UPDATE orgs SET delete_after=1 WHERE id='home'`)
			if n, err := s.Platform().FinishDueErasures(); err != nil || n != 1 || rowCount(t, s, `SELECT COUNT(*) FROM users WHERE org_id='home'`) != 0 {
				t.Errorf("after the date: %d finished, %v", n, err)
			}
		})
	}
}
