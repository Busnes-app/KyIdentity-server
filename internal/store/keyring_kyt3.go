package store

import (
	"database/sql"
	"strings"
)

// KYT3 (docs/KEYRING.md "Approve a new device") replaces the KYT2 table. Pending
// transfers live five minutes, so the upgrade drops them; durable keyring rows stay.
// Ended transfers keep a tombstone (state and ownership, nothing secret) until expiry.
// The ledger counts every creation for the hourly limit, shared by all replicas. Both
// tables are recreated, so the migration reruns cleanly on an unversioned file.
const keyringKYT3Schema = `
DROP TABLE IF EXISTS keyring_transfer_ledger;
DROP TABLE keyring_transfers;
CREATE TABLE keyring_transfers (
 org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL, id TEXT NOT NULL,
 request_session TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
 expires_at BIGINT NOT NULL,
 state TEXT NOT NULL CHECK (state IN ('pending','nonce_set','revealed','approved','denied','cancelled','expired')),
 recipient_key TEXT NOT NULL, request_commit TEXT NOT NULL,
 approver_session TEXT REFERENCES sessions(id) ON DELETE CASCADE, approver_device TEXT,
 approver_nonce TEXT NOT NULL DEFAULT '', approver_key TEXT NOT NULL DEFAULT '',
 requester_nonce TEXT NOT NULL DEFAULT '', sealed TEXT NOT NULL DEFAULT '', packet_signature TEXT NOT NULL DEFAULT '',
 CHECK ((approver_session IS NULL) = (approver_device IS NULL)),
 CHECK (CASE
  WHEN state IN ('denied','cancelled','expired') THEN recipient_key='' AND request_commit='' AND approver_nonce='' AND approver_key=''
   AND requester_nonce='' AND sealed='' AND packet_signature=''
  ELSE length(recipient_key)=1622 AND length(request_commit)=43
   AND (approver_session IS NULL) = (state='pending')
   AND length(approver_nonce) = CASE WHEN state='pending' THEN 0 ELSE 43 END
   AND length(approver_key) = CASE WHEN state='pending' THEN 0 ELSE 43 END
   AND length(requester_nonce) = CASE WHEN state IN ('revealed','approved') THEN 43 ELSE 0 END
   AND length(sealed) = CASE WHEN state='approved' THEN 1559 ELSE 0 END
   AND length(packet_signature) = CASE WHEN state='approved' THEN 86 ELSE 0 END
 END),
 PRIMARY KEY (org_id, user_id, id),
 FOREIGN KEY (org_id, user_id) REFERENCES keyrings(org_id, user_id) ON DELETE CASCADE,
 FOREIGN KEY (org_id, user_id, approver_device) REFERENCES keyring_wrappers(org_id, user_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX keyring_transfer_live_session ON keyring_transfers(org_id, user_id, request_session)
 WHERE state IN ('pending','nonce_set','revealed','approved');
CREATE INDEX keyring_transfer_expiry ON keyring_transfers(expires_at);
CREATE INDEX keyring_transfer_session ON keyring_transfers(request_session);
CREATE INDEX keyring_transfer_approver ON keyring_transfers(approver_session);
CREATE TABLE keyring_transfer_ledger (
 org_id TEXT NOT NULL REFERENCES orgs(id), user_id TEXT NOT NULL, id TEXT NOT NULL, created_at BIGINT NOT NULL,
 PRIMARY KEY (org_id, user_id, id),
 FOREIGN KEY (org_id, user_id) REFERENCES keyrings(org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX keyring_transfer_ledger_created ON keyring_transfer_ledger(created_at);
`

func migrateKeyringKYT3(tx *sql.Tx) error {
	return migrateKeyringKYT3WithTriggers(tx, sqliteTriggerSQL)
}

func migrateKeyringKYT3Postgres(tx *sql.Tx) error {
	return migrateKeyringKYT3WithTriggers(tx, func(t tenancyTrigger, cond string) string {
		return strings.ReplaceAll(pgTriggerSQL(t, cond), "CREATE FUNCTION ", "CREATE OR REPLACE FUNCTION ")
	})
}

func migrateKeyringKYT3WithTriggers(tx *sql.Tx, triggerSQL func(tenancyTrigger, string) string) error {
	if _, err := tx.Exec(keyringKYT3Schema); err != nil {
		return err
	}
	refusals := tenancyRefusals("unixepoch()")
	for _, table := range []string{"keyring_transfers", "keyring_transfer_ledger"} {
		for _, t := range []tenancyTrigger{
			{table + "_org_exists", "BEFORE INSERT", table, "org_missing", msgOrgMissing},
			{table + "_org_immutable", "BEFORE UPDATE OF org_id", table, "org_changed", msgOrgChanged},
		} {
			if _, err := tx.Exec(triggerSQL(t, refusals[t.refusal])); err != nil {
				return err
			}
		}
	}
	return nil
}
