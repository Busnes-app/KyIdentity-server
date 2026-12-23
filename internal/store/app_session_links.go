package store

import (
	"database/sql"
	"strconv"
	"time"
)

// AppSessionLinkRetention is how long a link is kept after its browser session ended. No
// login can start an app session after that moment, so it must cover the longest an app holds
// one from there:
//
//	24 h  a hosted app's web session, opened as the browser session ended (HostedMaxSessionTTL)
//	 2 m  a pairing code shown as that web session ended
//	30 d  the phone or computer paired with it (KyPost, KyDrive)
//
// 31 days and 2 minutes; two more days leave room for clocks and late clean-up. Sessions an
// app opens from the sign-in itself (KyCalendar, KyNotes) end after 30 days. An app must end
// its sessions within this time (docs/INTEGRATIONS.md).
const AppSessionLinkRetention = 33 * 24 * time.Hour

// maxAppSessionLinks bounds the links one user has with one app. Reaching it takes more
// than thirty sign-ins to that app a day for a month; the oldest logins past it are ended.
const maxAppSessionLinks = 1000

// LinkedDevicesClient is the one app that ends linked devices on DevicesSIDPrefix.
const LinkedDevicesClient = "kydrive"

// DevicesSIDPrefix starts the sid of a logout that names no login: "devices.<unix
// seconds>.<random>" tells LinkedDevicesClient to disconnect the devices the subject linked
// before that time (docs/INTEGRATIONS.md). A login's sid is 64 hex digits, so it can never
// start this way, and a receiver that does not know the form finds no login to end.
const DevicesSIDPrefix = "devices."

// logoutQueuedSQL holds while the logout of sid is owed and no attempt has begun.
func logoutQueuedSQL(sid string) string {
	return `EXISTS(SELECT 1 FROM logout_deliveries d WHERE d.sid=` + sid + ` AND d.status='queued' AND d.attempts=0)`
}

// app_session_links keeps what a logout needs (sid, client, user) once the browser session
// it came from is gone: an app session outlives it. The trigger writes the row, so an older
// replica's cleanup keeps links too. A login ended by a revocation has its logout queued in
// the same transaction and leaves no link.
const (
	appSessionLinksTableSQL = `CREATE TABLE IF NOT EXISTS app_session_links (
 sid TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ended_at BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_app_session_links_user ON app_session_links(user_id, client_id);
CREATE INDEX IF NOT EXISTS idx_app_session_links_ended ON app_session_links(ended_at);
CREATE INDEX IF NOT EXISTS idx_logout_deliveries_sid ON logout_deliveries(sid);
`
	keepAppSessionLinkSQL = ` FROM users u JOIN oauth_clients c ON c.id=OLD.client_id
 WHERE u.id=OLD.user_id AND c.backchannel_logout_uri<>''`
)

func migrateAppSessionLinks(tx *sql.Tx) error {
	_, err := tx.Exec(appSessionLinksTableSQL + `CREATE TRIGGER IF NOT EXISTS oidc_client_sessions_keep_link AFTER DELETE ON oidc_client_sessions FOR EACH ROW
 WHEN NOT ` + logoutQueuedSQL("OLD.sid") + `
 BEGIN INSERT OR IGNORE INTO app_session_links(sid, client_id, user_id, ended_at) SELECT OLD.sid, OLD.client_id, OLD.user_id, unixepoch()` + keepAppSessionLinkSQL + `; END;`)
	return err
}

func migrateAppSessionLinksPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	_, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `';
` + appSessionLinksTableSQL + `CREATE OR REPLACE FUNCTION oidc_client_sessions_keep_link() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NOT ` + logoutQueuedSQL("OLD.sid") + ` THEN
  INSERT INTO app_session_links(sid, client_id, user_id, ended_at) SELECT OLD.sid, OLD.client_id, OLD.user_id, floor(extract(epoch from statement_timestamp()))::bigint` + keepAppSessionLinkSQL + ` ON CONFLICT DO NOTHING;
 END IF;
 RETURN NULL; END $$;
CREATE TRIGGER oidc_client_sessions_keep_link AFTER DELETE ON oidc_client_sessions FOR EACH ROW EXECUTE FUNCTION oidc_client_sessions_keep_link();`)
	return err
}

// endKeptLinksTx queues the logout of every kept link (alias cs: sid, client_id, user_id)
// matching where, and removes it. Cleanup takes no writer lock, so a link it adds between
// the two statements stays for the next event; only a link whose logout is queued, or whose
// client takes none, is removed.
func endKeptLinksTx(tx *sql.Tx, now time.Time, where string, args ...any) error {
	if err := enqueueLogoutFromTx(tx, now, "app_session_links", `NOT `+logoutQueuedSQL("cs.sid")+` AND (`+where+`)`, args...); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM app_session_links AS cs WHERE (`+logoutQueuedSQL("cs.sid")+`
 OR NOT EXISTS(SELECT 1 FROM oauth_clients c WHERE c.id=cs.client_id AND c.enabled AND c.backchannel_logout_uri<>'')) AND (`+where+`)`, args...)
	return err
}

// keptLinks is the choice every caller of revokeSessionsTx makes: which logins whose browser
// session is already gone end with the sessions it names. It is a struct, not a string, so a
// call that leaves the choice out does not compile. TestEverySessionEndingPathIsKnown lists
// the paths that end none, and those that remove sessions without revokeSessionsTx.
type keptLinks struct{ userID string }

// noKeptLinks is for an event about one named session, one workstation app or an expiry. One
// app's logins end by enqueueLogoutTx, which covers its kept links itself.
var noKeptLinks keptLinks

// keptLinksOf is for an event about a user's logins at large. Where the event keeps a
// session, none of the kept links can be that one's: its row still exists.
func keptLinksOf(userID string) keptLinks { return keptLinks{userID} }

// endLinkedDevicesTx tells LinkedDevicesClient to disconnect the devices userID linked
// before now. Only an event the account's owner or an administrator means as "sign out
// everywhere" calls it: signing out other sessions, an administrator revoking sessions, and
// a password change or reset. Signing out one browser never does.
func endLinkedDevicesTx(tx *sql.Tx, now time.Time, userID string) error {
	id, err := generateSID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), c.id, u.id, ?, 'queued', 0, ?, ?, ?
 FROM users u JOIN oauth_clients c ON c.id=? WHERE u.id=? AND c.enabled AND c.backchannel_logout_uri<>''`,
		DevicesSIDPrefix+strconv.FormatInt(now.Unix(), 10)+"."+id, now, now, now, LinkedDevicesClient, userID)
	return err
}

// DeleteExpiredAppSessionLinks drops links past AppSessionLinkRetention, whose app sessions
// have ended by themselves, and ends the oldest logins past maxAppSessionLinks.
func (p *PlatformStore) DeleteExpiredAppSessionLinks(now time.Time) error {
	if err := p.s.deleteExpiredBatched(
		`DELETE FROM app_session_links WHERE ended_at<?`,
		`DELETE FROM app_session_links WHERE ctid IN (SELECT ctid FROM app_session_links WHERE ended_at<? LIMIT 1000)`,
		now.Add(-AppSessionLinkRetention).Unix()); err != nil {
		return err
	}
	return p.trimAppSessionLinks(now, maxAppSessionLinks)
}

func (p *PlatformStore) trimAppSessionLinks(now time.Time, limit int) error {
	over, err := p.s.pollHasWork(`SELECT EXISTS(SELECT 1 FROM app_session_links GROUP BY user_id, client_id HAVING COUNT(*)>?)`, limit)
	if err != nil || !over {
		return err
	}
	return p.s.auditedTx(nil, func(tx *sql.Tx) error {
		return endKeptLinksTx(tx, now, `cs.sid IN (SELECT sid FROM (SELECT sid, ROW_NUMBER() OVER (PARTITION BY user_id, client_id ORDER BY ended_at DESC, sid) AS n FROM app_session_links) ranked WHERE n>?)`, limit)
	})
}
