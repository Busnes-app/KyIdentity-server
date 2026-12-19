package store

import "database/sql"

// hostedRefreshClients are the confidential suite clients a hosted (multi-tenant)
// install gives refresh tokens by default, at the hosted ceilings (8 h idle, 24 h
// absolute). kyvault has had it since schema version 44. kydrive needs it for the
// seen-heads record (docs/SEEN-HEADS.md): the KyDrive server reads the record with a
// KyIdentity access token, which expires after 15 minutes. A self-hosted install keeps
// refresh off until an administrator turns it on in the app's sign-in policy.
var hostedRefreshClients = map[string]bool{"kyvault": true, "kydrive": true}

// migrateHostedKyDriveRefresh (schema version 54; version 53 is #470's storage_fence)
// gives an existing hosted install's confidential kydrive client the refresh policy
// CreateOAuthClient gives a new one, as version 44 did for kyvault. It changes only a kydrive app whose refresh is off, so a
// policy an administrator already set is kept, and a public kydrive client (which cannot
// hold refresh tokens) is left alone. The policy edit bumps auth_revision and drops
// KyDrive's unredeemed codes, as version 44 does. Single-tenant databases are untouched.
//
// Migrations here are append-only and have no down step. To undo this one on a running
// install, an administrator turns refresh off in KyDrive's sign-in policy (step-up,
// audited, and every KyDrive token is revoked, as for any policy edit).
func migrateHostedKyDriveRefresh(tx *sql.Tx) error {
	var multi bool
	if err := tx.QueryRow(`SELECT ` + orgEnrollmentEnabled).Scan(&multi); err != nil || !multi {
		return err
	}
	res, err := tx.Exec(`UPDATE app_registry
 SET auth_refresh_idle=?, auth_refresh_lifetime=?, auth_revision=auth_revision+1, revision=revision+1
 WHERE client_id='kydrive' AND auth_refresh_idle=0 AND auth_refresh_lifetime=0
 AND EXISTS(SELECT 1 FROM oauth_clients c WHERE c.id=app_registry.client_id AND c.client_type='confidential')`,
		HostedMaxRefreshIdle, HostedMaxRefreshLifetime)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n > 0 {
		if _, err := tx.Exec(`DELETE FROM authorization_codes WHERE client_id='kydrive'`); err != nil {
			return err
		}
	}
	return nil
}
