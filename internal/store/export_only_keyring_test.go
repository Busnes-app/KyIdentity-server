package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Vault keyring design §5.4 change 4, test 16(f): the read-only keyring scope, direct on
// the store. An eligible export-only session reads the keyring metadata, its wrappers, the
// app key's ciphertext and the handoff claim. Every mutation is still refused, spends no
// grant and changes no row, and the reads stay refused for every session the export-only
// exception does not cover.
func TestExportOnlyKeyringReadScope(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	erasureOrg(t, s, "billed", map[string]string{"kid": "active"})
	erasureOrg(t, s, "open", nil)
	org := OrgID{"billed"}
	o := s.Org(org)
	const holder = "billed-holder"

	// A real factor: hosted keyring writes refuse a password-only grant.
	grant := func(p KeyringSession, op string) KeyringGrant {
		t.Helper()
		g := keyringTestGrant(t, s, p, op)
		tenancyExec(t, s, `UPDATE step_up_tokens SET factor_method='totp' WHERE token_hash='`+g.Hash+`'`)
		return g
	}
	// The keyring, a PRF wrapper and a live app key, written by an ordinary session.
	active := keyringTestSession(t, s, holder)
	version, device, recovery := uuid.NewString(), keyringTestWrapper("device"), keyringTestWrapper("recovery")
	if err := o.InitializeKeyring(active, version, device, recovery, grant(active, "init"), nil); err != nil {
		t.Fatal(err)
	}
	prf := keyringTestWrapper("prf")
	prf.CredentialID, prf.Sealed = "credential", strings.Repeat("P", 80)
	if err := o.AddKeyringWrapper(active, version, prf, grant(active, "add"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOAuthClient(&OAuthClient{ID: "vault", ClientName: "Vault", ClientType: "public", RedirectURIsJSON: `["https://vault.test/cb"]`,
		AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	tenancyExec(t, s, `UPDATE orgs SET all_apps=TRUE WHERE id='billed'`)
	var appID string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='vault'`).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppAssignment(appID, "users", holder, true, nil); err != nil {
		t.Fatal(err)
	}
	app := KeyringAppKey{Version: 1, Sealed: strings.Repeat("K", 80)}
	if err := o.PutKeyringAppKey(active, version, "vault", app, grant(active, "app"), nil); err != nil {
		t.Fatal(err)
	}
	if proof, err := o.KeyringDeliveryEvidence(active, KeyringEvidence{Device: device.DeviceHash}, nil); err != nil || proof != KeyringDeviceProof {
		t.Fatalf("active trusted device: proof=%q, err=%v", proof, err)
	}
	// A member's full session from before the org stopped being active.
	member := keyringTestSession(t, s, "billed-kid")

	tenancyExec(t, s, `UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='billed'`)
	sess, err := newSessionFor(s, holder)
	if err != nil || !exportOnly(t, s, sess) {
		t.Fatalf("holder session: export-only %v, %v", err == nil && exportOnly(t, s, sess), err)
	}
	p := KeyringSession{UserID: holder, SessionID: sess.ID}

	reads := func(p KeyringSession) map[string]error {
		out := map[string]error{}
		st, err := o.KeyringStatus(p)
		if err == nil && (st.Version != version || len(st.Wrappers) != 3) {
			err = fmt.Errorf("status %+v", st)
		}
		out["KeyringStatus"] = err
		for _, w := range []KeyringWrapper{recovery, prf, device} {
			got, err := o.KeyringWrapper(p, w.ID, w.DeviceHash)
			if err == nil && got.Sealed != w.Sealed {
				err = fmt.Errorf("sealed %q", got.Sealed)
			}
			out["KeyringWrapper "+w.Kind] = err
		}
		key, err := o.KeyringAppKey(p, "vault")
		if err == nil && key != app {
			err = fmt.Errorf("app key %+v", key)
		}
		out["KeyringAppKey"] = err
		proof, err := o.KeyringDeliveryEvidence(p, KeyringEvidence{Device: device.DeviceHash}, nil)
		if err == nil && proof != KeyringDeviceProof {
			err = errors.New("trusted device not recognized")
		}
		out["KeyringDeliveryEvidence"] = err
		claim, err := o.KeyringHandoffClaim(p, "vault", proof != KeyringNoProof)
		if err == nil && (claim.Version != version || claim.KeyVersion != 1 || !claim.Delivered) {
			err = fmt.Errorf("claim %+v", claim)
		}
		out["KeyringHandoffClaim"] = err
		return out
	}
	for name, err := range reads(p) {
		if err != nil {
			t.Errorf("export-only %s: %v", name, err)
		}
	}

	// Every mutation, each with a live real-factor grant for this session: refused before
	// the grant is looked at, so the grant stays unspent and no row changes.
	snapshot := func() string {
		return fmt.Sprint(rowCount(t, s, `SELECT count(*) FROM keyrings`), rowCount(t, s, `SELECT count(*) FROM keyring_wrappers`),
			rowCount(t, s, `SELECT count(*) FROM keyring_app_keys`), rowCount(t, s, `SELECT count(*) FROM keyring_transfers`),
			rowCount(t, s, `SELECT count(*) FROM keyring_app_keys WHERE key_version=1`))
	}
	before := snapshot()
	transfer := KeyringTransferRequest{RecipientKey: strings.Repeat("A", 1622), Commit: strings.Repeat("B", 43)}
	extra := keyringTestWrapper("prf")
	extra.CredentialID = "other"
	for name, run := range map[string]func(KeyringGrant) error{
		"InitializeKeyring": func(g KeyringGrant) error {
			return o.InitializeKeyring(p, uuid.NewString(), keyringTestWrapper("device"), keyringTestWrapper("recovery"), g, nil)
		},
		"AddKeyringWrapper":    func(g KeyringGrant) error { return o.AddKeyringWrapper(p, version, extra, g, nil) },
		"RevokeKeyringWrapper": func(g KeyringGrant) error { return o.RevokeKeyringWrapper(p, prf.ID, false, g, nil) },
		"RotateKeyringRecovery": func(g KeyringGrant) error {
			return o.RotateKeyringRecovery(p, version, recovery.ID, keyringTestWrapper("recovery"), g, nil)
		},
		"PutKeyringAppKey": func(g KeyringGrant) error {
			return o.PutKeyringAppKey(p, version, "vault", KeyringAppKey{Version: 2, Sealed: app.Sealed}, g, nil)
		},
		"ProvisionKeyringAppKey": func(g KeyringGrant) error {
			return o.ProvisionKeyringAppKey(p, version, "vault", app.Sealed, KeyringEvidence{}, &g, nil)
		},
		"RequestKeyringTransfer": func(KeyringGrant) error {
			_, err := o.RequestKeyringTransfer(p, version, uuid.NewString(), transfer, nil)
			return err
		},
		"KeyringTransfers":      func(KeyringGrant) error { _, err := o.KeyringTransfers(p, device.DeviceHash); return err },
		"KeyringTransferStatus": func(KeyringGrant) error { _, err := o.KeyringTransferStatus(p, uuid.NewString()); return err },
		"SetKeyringTransferNonce": func(KeyringGrant) error {
			return o.SetKeyringTransferNonce(p, uuid.NewString(), device.DeviceHash, strings.Repeat("N", 43), testApproverKey, nil)
		},
		"RevealKeyringTransfer": func(KeyringGrant) error {
			return o.RevealKeyringTransfer(p, uuid.NewString(), strings.Repeat("N", 43), nil)
		},
		"KeyringTransferReveal": func(KeyringGrant) error {
			_, err := o.KeyringTransferReveal(p, uuid.NewString(), device.DeviceHash)
			return err
		},
		"ApproveKeyringTransfer": func(g KeyringGrant) error {
			return o.ApproveKeyringTransfer(p, uuid.NewString(), device.DeviceHash, testTransferPacket, g, nil)
		},
		"ClaimKeyringTransfer": func(KeyringGrant) error {
			_, err := o.ClaimKeyringTransfer(p, uuid.NewString(), nil)
			return err
		},
		"EndKeyringTransfer": func(KeyringGrant) error {
			_, err := o.EndKeyringTransfer(p, uuid.NewString(), device.DeviceHash, nil)
			return err
		},
		// Without a trusted device, the fallback must not spend an export-only grant.
		"KeyringDeliveryEvidence": func(g KeyringGrant) error {
			proof, err := o.KeyringDeliveryEvidence(p, KeyringEvidence{}, &g)
			if err == nil && proof != KeyringNoProof {
				return errors.New("delivered")
			}
			return err
		},
	} {
		g := grant(p, name)
		if err := run(g); !errors.Is(err, ErrKeyringDenied) {
			t.Errorf("export-only %s: %v, want ErrKeyringDenied", name, err)
		}
		if n := rowCount(t, s, `SELECT count(*) FROM step_up_tokens WHERE token_hash='`+g.Hash+`' AND used_at IS NULL`); n != 1 {
			t.Errorf("export-only %s spent its grant", name)
		}
	}
	if after := snapshot(); after != before {
		t.Fatalf("keyring rows changed: %s -> %s", before, after)
	}

	// The sessions the exception does not cover read nothing.
	expired := KeyringSession{UserID: holder, SessionID: mustSession(t, s, holder).ID}
	dbExec(t, s, `UPDATE sessions SET expires_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute), expired.SessionID)
	idle := KeyringSession{UserID: holder, SessionID: mustSession(t, s, holder).ID}
	dbExec(t, s, `UPDATE sessions SET last_active_at=? WHERE id=?`, time.Now().UTC().Add(-30*24*time.Hour), idle.SessionID)
	paid := keyringTestSession(t, s, "open-holder") // began as an export; its org is active again
	dbExec(t, s, `UPDATE sessions SET export_only=TRUE WHERE id=?`, paid.SessionID)
	for name, q := range map[string]KeyringSession{
		"a member's full session of a scheduled org": member,
		"an expired export-only session":             expired,
		"an idle export-only session":                idle,
		"another org's user":                         {UserID: "open-holder", SessionID: keyringTestSession(t, s, "open-holder").SessionID},
	} {
		for read, err := range reads(q) {
			if !errors.Is(err, ErrKeyringDenied) {
				t.Errorf("%s, %s: %v, want ErrKeyringDenied", name, read, err)
			}
		}
	}
	if _, err := s.Org(OrgID{"open"}).KeyringStatus(paid); err != nil {
		t.Errorf("an export session of an org that is active again: %v", err)
	}
	// Last, since an erasure record is permanent: the holder who asked for erasure is never
	// export-only eligible.
	tenancyExec(t, s, `UPDATE orgs SET status='active', delete_after=NULL WHERE id='billed'`,
		`INSERT INTO org_erasures(org_id,holder_user_id,immediate,requested_at) VALUES('billed','`+holder+`',FALSE,CURRENT_TIMESTAMP)`,
		`UPDATE orgs SET status='deletion_scheduled', delete_after=4102444800 WHERE id='billed'`)
	for read, err := range reads(p) {
		if !errors.Is(err, ErrKeyringDenied) {
			t.Errorf("the holder who asked for erasure, %s: %v, want ErrKeyringDenied", read, err)
		}
	}
}

func mustSession(t *testing.T, s *Store, user string) *Session {
	t.Helper()
	sess, err := newSessionFor(s, user)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func dbExec(t *testing.T, s *Store, q string, args ...any) {
	t.Helper()
	if _, err := s.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}
