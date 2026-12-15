package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// The shipped upgrades 18 -> 19 (KYT2) -> 50 (KYT3) drop only pending transfers.
func TestKeyringTransferUpgradesPreserveDurableEnvelopes(t *testing.T) {
	t.Parallel()
	s, u := newStoreWithUser(t, "user")
	o := s.DefaultOrg()
	login := keyringTestSession(t, s, u.ID)
	ring, device, recovery := uuid.NewString(), keyringTestWrapper("device"), keyringTestWrapper("recovery")
	if err := o.InitializeKeyring(login, ring, device, recovery, keyringTestGrant(t, s, login, "initialize"), nil); err != nil {
		t.Fatal(err)
	}
	// Recreate the exact shipped v18 table and a pending classical approval.
	legacy, xwing, kyt3 := migrateKeyring, migrateKeyringXwing, migrateKeyringKYT3
	if s.postgres {
		legacy, xwing, kyt3 = migrateKeyringPostgres, migrateKeyringXwingPostgres, migrateKeyringKYT3Postgres
	}
	if err := s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DROP TABLE keyring_transfer_ledger; DROP TABLE keyring_transfers"); err != nil {
			return err
		}
		if err := legacy(tx); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO keyring_transfers(org_id,user_id,id,request_session,expires_at,recipient_key,request_mac,approved_device,sender_key,sealed) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			o.org, u.ID, uuid.NewString(), login.SessionID, 4000000000, strings.Repeat("A", 87), strings.Repeat("B", 43), device.ID, strings.Repeat("C", 87), device.Sealed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.inTx(xwing); err != nil {
		t.Fatal(err)
	}
	if countRows(t, s, "SELECT count(*) FROM keyring_transfers") != 0 {
		t.Fatal("classical approval survived upgrade")
	}
	// A pending KYT2 request does not survive into KYT3.
	mustExec(t, s, `INSERT INTO keyring_transfers(org_id,user_id,id,request_session,expires_at,recipient_key,request_mac) VALUES(?,?,?,?,?,?,?)`,
		o.org, u.ID, uuid.NewString(), login.SessionID, 4000000000, strings.Repeat("A", 1622), strings.Repeat("B", 43))
	if err := s.inTx(kyt3); err != nil {
		t.Fatal(err)
	}
	if countRows(t, s, "SELECT count(*) FROM keyring_transfers") != 0 {
		t.Fatal("KYT2 request survived the KYT3 upgrade")
	}
	status, err := o.KeyringStatus(login)
	if err != nil || status.Version != ring || len(status.Wrappers) != 2 {
		t.Fatalf("durable state lost: %+v %v", status, err)
	}
	if got, err := o.KeyringWrapper(login, device.ID, device.DeviceHash); err != nil || got.Sealed != device.Sealed {
		t.Fatalf("device changed: %+v %v", got, err)
	}
	if _, err := o.RequestKeyringTransfer(login, ring, uuid.NewString(), testTransferRequest, nil); err != nil {
		t.Fatal("new KYT3 request refused:", err)
	}
	// Schema still refuses tenant mutation, including after the table replacement.
	for _, table := range []string{"keyring_transfers", "keyring_transfer_ledger"} {
		if _, err := s.db.Exec("UPDATE "+table+" SET org_id=?", uuid.NewString()); err == nil {
			t.Fatalf("%s org mutation accepted", table)
		}
	}
}
