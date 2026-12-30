package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func keyringTestSession(t *testing.T, s *Store, user string) KeyringSession {
	t.Helper()
	p := KeyringSession{UserID: user, SessionID: uuid.NewString()}
	err := s.CreateSession(&Session{ID: p.SessionID, UserID: user, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func keyringTestGrant(t *testing.T, s *Store, p KeyringSession, op string) KeyringGrant {
	t.Helper()
	g := KeyringGrant{Hash: uuid.NewString(), Operation: op}
	err := s.CreateStepUpToken(&StepUpToken{ID: uuid.NewString(), UserID: p.UserID, SessionID: p.SessionID,
		TokenHash: g.Hash, Operation: g.Operation, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func keyringTestWrapper(kind string) KeyringWrapper {
	w := KeyringWrapper{KeyringWrapperInfo: KeyringWrapperInfo{ID: uuid.NewString(), Kind: kind}, Sealed: strings.Repeat("X", 80)}
	if kind == "device" {
		w.DeviceHash = strings.Repeat("a", 64)
	}
	return w
}

func TestKeyringAtomicWritesAndIsolation(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	o := s.DefaultOrg()
	up := migrateKeyring
	if s.postgres {
		up = migrateKeyringPostgres
	}
	if err := s.inTx(up); err != nil {
		t.Fatal("keyring migration rerun:", err)
	}
	p := keyringTestSession(t, s, u.ID)
	version, device, recovery := uuid.NewString(), keyringTestWrapper("device"), keyringTestWrapper("recovery")
	initialize := func(g KeyringGrant, audit *AuditEvent) error {
		return o.InitializeKeyring(p, version, device, recovery, g, audit)
	}
	if err := initialize(KeyringGrant{}, nil); !errors.Is(err, ErrKeyringStepUp) {
		t.Fatalf("initialization accepted without grant: %v", err)
	}
	g := keyringTestGrant(t, s, p, "POST /api/user/keyring")
	if err := initialize(g, poisonedAudit(t, s, "keyring.initialized", u.ID)); err == nil {
		t.Fatal("initialization accepted without durable audit")
	}
	if out, err := o.KeyringStatus(p); err != nil || out.Version != "" || len(out.Wrappers) != 0 {
		t.Fatalf("failed write changed keyring: %+v, %v", out, err)
	}
	if err := initialize(g, &AuditEvent{ID: uuid.NewString(), ActorID: u.ID, Action: "keyring.initialized", Outcome: "success"}); err != nil {
		t.Fatal("grant did not survive audit rollback:", err)
	}
	if countRows(t, s, `SELECT count(*) FROM audit_events WHERE action='keyring.initialized'`) != 1 {
		t.Fatal("keyring initialized with no audit")
	}
	if err := initialize(g, nil); !errors.Is(err, ErrKeyringStepUp) {
		t.Fatalf("spent grant accepted: %v", err)
	}
	if _, err := o.KeyringWrapper(p, device.ID, "wrong"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("device wrapper disclosed without capability: %v", err)
	}
	if got, err := o.KeyringWrapper(p, device.ID, device.DeviceHash); err != nil || got.Sealed != device.Sealed {
		t.Fatalf("device fetch: %+v, %v", got, err)
	}

	tenant, err := CreateOrgForTest(s, "customer")
	if err != nil {
		t.Fatal(err)
	}
	neighbor := s.Org(tenant)
	other := &User{ID: "neighbor", Username: "neighbor", Email: "neighbor@example.test", Role: "user", Status: "active", PasswordHash: "hash"}
	if err := neighbor.CreateUser(other); err != nil {
		t.Fatal(err)
	}
	if _, err := neighbor.KeyringStatus(p); !errors.Is(err, ErrKeyringDenied) {
		t.Fatalf("valid session crossed tenant: %v", err)
	}
	if _, err := neighbor.KeyringWrapper(keyringTestSession(t, s, other.ID), device.ID, device.DeviceHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("neighbor fetched wrapper: %v", err)
	}
	replacement := keyringTestWrapper("recovery")
	rotate := keyringTestGrant(t, s, p, "PUT /api/user/keyring/recovery")
	if err := o.RotateKeyringRecovery(p, version, "stale", replacement, rotate, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("stale recovery rotation: %v", err)
	}
	if err := o.RotateKeyringRecovery(p, version, recovery.ID, replacement, rotate, nil); err != nil {
		t.Fatal("rotate recovery:", err)
	}
	if _, err := o.KeyringWrapper(p, recovery.ID, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("prior kit wrapper still served: %v", err)
	}

	if _, err := o.RequestKeyringTransfer(p, version, uuid.NewString(), testTransferRequest, nil); err != nil {
		t.Fatal(err)
	}
	u.Status = "disabled"
	if err := s.UpdateUserWithSyncEvents(u, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := o.KeyringStatus(p); !errors.Is(err, ErrKeyringDenied) {
		t.Fatalf("offboarded account kept access: %v", err)
	}
	if countRows(t, s, `SELECT count(*) FROM keyring_transfers`) != 0 || countRows(t, s, `SELECT count(*) FROM keyring_wrappers`) != 2 {
		t.Fatal("disablement must clear the transfer and preserve the durable wrappers")
	}
}

// In a hosted org every keyring write spends only a step-up grant that proved a real second
// factor: a password-only grant is refused and left unspent, whatever the enrollment policy.
func TestHostedKeyringWritesNeedARealFactor(t *testing.T) {
	t.Parallel()
	s, _ := newStoreWithUser(t, "user")
	tenant, err := CreateOrgForTest(s, customerKind)
	if err != nil {
		t.Fatal(err)
	}
	o := s.Org(tenant)
	u := &User{ID: "hosted", Username: "hosted", Email: "hosted@example.test", Role: "user", Status: "active", PasswordHash: "hash"}
	if err := o.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	p := keyringTestSession(t, s, u.ID)
	grant := func(op, factor string) KeyringGrant {
		t.Helper()
		g := keyringTestGrant(t, s, p, op)
		if _, err := s.db.Exec(`UPDATE step_up_tokens SET factor_method=? WHERE token_hash=?`, factor, g.Hash); err != nil {
			t.Fatal(err)
		}
		return g
	}
	version, device, recovery := uuid.NewString(), keyringTestWrapper("device"), keyringTestWrapper("recovery")
	writes := []struct {
		op  string
		run func(KeyringGrant) error
	}{
		{"POST /api/user/keyring", func(g KeyringGrant) error { return o.InitializeKeyring(p, version, device, recovery, g, nil) }},
		{"POST /api/user/keyring/wrappers", func(g KeyringGrant) error {
			prf := keyringTestWrapper("prf")
			prf.CredentialID = "credential"
			return o.AddKeyringWrapper(p, version, prf, g, nil)
		}},
		{"PUT /api/user/keyring/recovery", func(g KeyringGrant) error {
			return o.RotateKeyringRecovery(p, version, recovery.ID, keyringTestWrapper("recovery"), g, nil)
		}},
		{"DELETE /api/user/keyring/wrappers/" + device.ID, func(g KeyringGrant) error { return o.RevokeKeyringWrapper(p, device.ID, false, g, nil) }},
		{"PUT /api/user/keyring/apps/notes", func(g KeyringGrant) error {
			return o.PutKeyringAppKey(p, version, "notes", KeyringAppKey{Version: 1}, g, nil)
		}},
		{"POST /api/user/keyring/handoff/h/provision-app", func(g KeyringGrant) error {
			return o.ProvisionKeyringAppKey(p, version, "notes", "sealed", KeyringEvidence{}, &g, nil)
		}},
		{"PUT /api/user/keyring/transfers/t/approve", func(g KeyringGrant) error {
			return o.ApproveKeyringTransfer(p, "t", device.DeviceHash, testTransferPacket, g, nil)
		}},
		{"POST /api/user/keyring/handoff/h/complete", func(g KeyringGrant) error {
			if proof, err := o.KeyringDeliveryEvidence(p, KeyringEvidence{}, &g); err != nil || proof != KeyringStepUpProof {
				return ErrKeyringStepUp
			}
			return nil
		}},
	}
	for i, w := range writes {
		for _, factor := range []string{"", "recovery"} {
			g := grant(w.op, factor)
			if err := w.run(g); !errors.Is(err, ErrKeyringStepUp) {
				t.Fatalf("%s: a %q grant was accepted: %v", w.op, factor, err)
			}
			if n := countRows(t, s, `SELECT count(*) FROM step_up_tokens WHERE token_hash='`+g.Hash+`' AND used_at IS NULL`); n != 1 {
				t.Fatalf("%s: the refused grant was spent", w.op)
			}
		}
		// The first four, and the delivery evidence, then succeed with a real factor.
		if i < 4 || i == len(writes)-1 {
			if err := w.run(grant(w.op, []string{"totp", "push", "webauthn"}[i%3])); err != nil {
				t.Fatalf("%s with a real factor: %v", w.op, err)
			}
		}
	}
}
