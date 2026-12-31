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

// A marker is a logout that names no login: its sid is "<prefix><unix seconds>.<random>", and
// it ends one kind of thing the subject holds at one app since before that time
// (docs/INTEGRATIONS.md). A login's sid is 64 hex digits, so it can never start with a
// prefix. A marker goes only to the clients listed: an app that does not know the form may end
// more than the sid names.
const (
	DevicesSIDPrefix = "devices." // computers, phones and service tokens at KyDrive
	AgentsSIDPrefix  = "agents."  // AI agent tokens at KyPost, bot tokens at KyMessages
)

// markerClients is each app that gets a marker. KyMessages is registered as kymessage or
// kymessages, depending on the install.
var markerClients = []struct{ client, prefix string }{
	{"kydrive", DevicesSIDPrefix},
	{"kypost", AgentsSIDPrefix},
	{"kymessage", AgentsSIDPrefix},
	{"kymessages", AgentsSIDPrefix},
}

// logoutEvent is why logouts are queued. Every path that queues them names one, so that a
// delivery can be treated by its reason.
type logoutEvent int

const (
	logoutSignOut         logoutEvent = iota + 1 // the owner signs this session out
	logoutSessionRevoked                         // one other session, by its owner or an administrator
	logoutOtherSessions                          // "Sign out other sessions"
	logoutAdminRevoke                            // an administrator's "Revoke sessions"
	logoutPasswordChange                         // by the signed-in owner
	logoutPasswordReset                          // by a reset link or a recovery contact
	logoutActivation                             // a new account's first password
	logoutMFAReset                               // factors reset by an administrator
	logoutTOTPReplaced                           // another authenticator app, by the signed-in owner
	logoutBrowserRemoved                         // a trusted browser removed with "sign out others"
	logoutRightsChanged                          // role, delegations, account holder
	logoutAppRole                                // a role in one app
	logoutAppRevoked                             // one app, for one user
	logoutAppAccessLost                          // one app, by policy, group or end date
	logoutAppPolicy                              // one workstation app, for everybody
	logoutAppReset                               // KyDrive's grants, when its record is reset
	logoutAccountDisabled                        // also by a directory source or an end date
	logoutAccountDeleted                         // also erased, and with its organisation
	logoutOrgNotActive                           // organisation suspended or scheduled for deletion
	logoutSessionLimits                          // past new session limits
	logoutReplayedCode                           // a device code presented twice, as after a lost answer
	logoutLinkLimit                              // past maxAppSessionLinks
)

// everywhere holds for what the account's owner or an administrator means as "sign out
// everywhere", and for an account that is disabled, deleted or erased. A suspended or resumed
// organisation and an app that is switched off are never one: devices stay linked and tokens
// stay.
func (e logoutEvent) everywhere() bool {
	switch e {
	case logoutOtherSessions, logoutAdminRevoke, logoutPasswordChange, logoutPasswordReset,
		logoutAccountDisabled, logoutAccountDeleted:
		return true
	}
	return false
}

// reason is what the event's logout tokens say about the cause (ky_reason). Losing an app starts
// as the organisation's doing; revokeUsersLostAppAccessTx gives LogoutAccessRevoked to everyone
// whose own access is gone.
func (e logoutEvent) reason() string {
	switch e {
	case logoutOrgNotActive, logoutAppAccessLost:
		return LogoutOrgNotActive
	case logoutSessionRevoked, logoutOtherSessions, logoutAdminRevoke, logoutBrowserRemoved, logoutAppRevoked,
		logoutAccountDisabled, logoutAccountDeleted:
		return LogoutAccessRevoked
	}
	return LogoutSignInAgain
}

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
 WHERE u.id=OLD.user_id AND c.had_logout_receiver`
)

// oauth_clients.had_logout_receiver says that a client registered a logout receiver at some
// time; it is never cleared. What such a client is owed is queued also while its address is
// gone, and waits for it (logoutClientOnSQL). A client that never had one is owed nothing.
// Triggers set it, so every writer does, an older replica included.
const markLogoutReceiversSQL = `UPDATE oauth_clients SET had_logout_receiver=TRUE WHERE backchannel_logout_uri<>'' AND NOT had_logout_receiver`

func addLogoutReceiverColumn(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('oauth_clients') WHERE name='had_logout_receiver'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE oauth_clients ADD COLUMN had_logout_receiver BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(markLogoutReceiversSQL)
	return err
}

func addLogoutReceiverColumnPostgres(tx *sql.Tx) error {
	_, err := tx.Exec(`ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS had_logout_receiver BOOLEAN NOT NULL DEFAULT FALSE;
` + markLogoutReceiversSQL)
	return err
}

func migrateAppSessionLinks(tx *sql.Tx) error {
	if err := addLogoutReceiverColumn(tx); err != nil {
		return err
	}
	_, err := tx.Exec(appSessionLinksTableSQL + `CREATE TRIGGER IF NOT EXISTS oauth_clients_receiver_insert AFTER INSERT ON oauth_clients FOR EACH ROW
 WHEN NEW.backchannel_logout_uri<>'' AND NOT NEW.had_logout_receiver
 BEGIN UPDATE oauth_clients SET had_logout_receiver=TRUE WHERE id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS oauth_clients_receiver_update AFTER UPDATE OF backchannel_logout_uri ON oauth_clients FOR EACH ROW
 WHEN NEW.backchannel_logout_uri<>'' AND NOT NEW.had_logout_receiver
 BEGIN UPDATE oauth_clients SET had_logout_receiver=TRUE WHERE id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS oidc_client_sessions_keep_link AFTER DELETE ON oidc_client_sessions FOR EACH ROW
 WHEN NOT ` + logoutQueuedSQL("OLD.sid") + `
 BEGIN INSERT OR IGNORE INTO app_session_links(sid, client_id, user_id, ended_at) SELECT OLD.sid, OLD.client_id, OLD.user_id, unixepoch()` + keepAppSessionLinkSQL + `; END;`)
	return err
}

func migrateAppSessionLinksPostgres(tx *sql.Tx) error {
	// Wait briefly for each lock: sign-ins queue behind a waiting migration. applyMigration retries.
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	if err := addLogoutReceiverColumnPostgres(tx); err != nil {
		return err
	}
	_, err := tx.Exec(appSessionLinksTableSQL + `CREATE OR REPLACE FUNCTION oauth_clients_receiver() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.backchannel_logout_uri<>'' THEN NEW.had_logout_receiver := TRUE; END IF;
 RETURN NEW; END $$;
CREATE TRIGGER oauth_clients_receiver_insert BEFORE INSERT ON oauth_clients FOR EACH ROW EXECUTE FUNCTION oauth_clients_receiver();
CREATE TRIGGER oauth_clients_receiver_update BEFORE UPDATE OF backchannel_logout_uri ON oauth_clients FOR EACH ROW EXECUTE FUNCTION oauth_clients_receiver();
CREATE OR REPLACE FUNCTION oidc_client_sessions_keep_link() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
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
// client is gone, is removed.
func endKeptLinksTx(tx *sql.Tx, now time.Time, event logoutEvent, where string, args ...any) error {
	if err := enqueueLogoutFromTx(tx, now, event, "app_session_links", `NOT `+logoutQueuedSQL("cs.sid")+` AND (`+where+`)`, args...); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM app_session_links AS cs WHERE (`+logoutQueuedSQL("cs.sid")+`
 OR NOT EXISTS(SELECT 1 FROM oauth_clients c WHERE c.id=cs.client_id AND c.had_logout_receiver)) AND (`+where+`)`, args...)
	return err
}

// keptLinks is the choice every caller of revokeSessionsTx makes: which logins whose browser
// session is already gone end with the sessions it names. It is a struct, not a string, so a
// call that leaves the choice out does not compile. TestEverySessionEndingPathIsKnown lists
// the paths that end none, and those that remove sessions without revokeSessionsTx.
type keptLinks struct{ users []string }

// noKeptLinks is for an event about one named session, one workstation app or an expiry. One
// app's logins end by enqueueLogoutTx, which covers its kept links itself.
var noKeptLinks keptLinks

// keptLinksOf is for an event about some users' logins at large. Where the event keeps a
// session, none of the kept links can be that one's: its row still exists.
func keptLinksOf(users ...string) keptLinks { return keptLinks{users} }

// endEverywhereTx queues the users' markers when event means "everywhere". They need no login
// and no kept link. They carry the event's reason, also for somebody whose own access is over: a
// new password never makes KyDrive delete what linked phones and computers keep, and losing the
// app is told by the account update. Their time is read here, under the write lock, not the
// caller's now: that may be from before a wait for the lock, and what the subject created
// meanwhile must end too.
func endEverywhereTx(tx *sql.Tx, now time.Time, event logoutEvent, users []string) error {
	if !event.everywhere() {
		return nil
	}
	return queueMarkersTx(tx, now, event.reason(), users)
}

// queueMarkersTx queues the users' markers with that reason.
func queueMarkersTx(tx *sql.Tx, now time.Time, reason string, users []string) error {
	where, ids := inListSQL(`u.id`, users)
	before := strconv.FormatInt(max(now.Unix(), time.Now().Unix()), 10)
	for _, m := range markerClients {
		if _, err := tx.Exec(`INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, reason, status, attempts, next_attempt_at, created_at, updated_at)
 SELECT u.org_id, lower(hex(randomblob(16))), c.id, u.id, CAST(? AS TEXT)||lower(hex(randomblob(16)))||lower(hex(randomblob(16))), '`+reason+`', 'queued', 0, ?, ?, ?
 FROM users u JOIN oauth_clients c ON c.id=? WHERE `+where+` AND c.had_logout_receiver`,
			m.prefix+before+".", now, now, now, m.client, ids); err != nil {
			return err
		}
	}
	return nil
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
		return endKeptLinksTx(tx, now, logoutLinkLimit, `cs.sid IN (SELECT sid FROM (SELECT sid, ROW_NUMBER() OVER (PARTITION BY user_id, client_id ORDER BY ended_at DESC, sid) AS n FROM app_session_links) ranked WHERE n>?)`, limit)
	})
}
