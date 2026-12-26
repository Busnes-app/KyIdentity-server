package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// AppGrant summarises one client's live access tokens for a user. It is derived from the
// token registry, so it shows which apps can still call back, not whether an app's own
// cookie session is alive; downstream logout is a later contract.
type AppGrant struct {
	ClientID   string    `json:"clientId"`
	ClientName string    `json:"clientName"`
	Tokens     int       `json:"tokens"`
	IssuedAt   time.Time `json:"issuedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// ListUserSessions returns the browser sessions the middleware would still accept, most
// recently active first. The token hash is never loaded.
func (o *OrgStore) ListUserSessions(userID string, idleTTL time.Duration) ([]Session, error) {
	s := o.s
	now := time.Now().UTC()
	// Workstation sessions have their own sliding expiry and no browser limits.
	rows, err := s.rdb.Query(`SELECT id, user_id, ip_address, user_agent, expires_at, created_at, last_active_at, factor_method, COALESCE(workstation_client_id,''), COALESCE((SELECT client_name FROM oauth_clients c WHERE c.id=sessions.workstation_client_id),'') FROM sessions WHERE user_id=? AND user_id IN (SELECT id FROM users WHERE org_id=?) AND expires_at>? AND (workstation_client_id IS NOT NULL OR (last_active_at>? AND created_at>? AND `+exportOnlyAgeSQL("sessions")+`)) ORDER BY last_active_at DESC`, userID, o.org, now, now.Add(-idleTTL), now.Add(-s.SessionLimits().AbsoluteTTL()), now.Add(-ExportOnlySessionTTL))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt, &sess.CreatedAt, &sess.LastActiveAt, &sess.FactorMethod, &sess.WorkstationClientID, &sess.WorkstationApp); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListUserAppGrants groups a user's live tokens by client, most recently issued first.
// Grouping happens here because SQLite aggregates over DATETIME columns come back as text.
func (o *OrgStore) ListUserAppGrants(userID string) ([]AppGrant, error) {
	rows, err := o.s.rdb.Query(`SELECT t.client_id, COALESCE(c.client_name, t.client_id), t.created_at, t.expires_at FROM issued_tokens t LEFT JOIN oauth_clients c ON c.id=t.client_id WHERE t.user_id=? AND t.user_id IN (SELECT id FROM users WHERE org_id=?) AND t.revoked_at IS NULL AND t.expires_at>? ORDER BY t.created_at DESC`, userID, o.org, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppGrant{}
	index := map[string]int{}
	for rows.Next() {
		var clientID, name string
		var issued, expires time.Time
		if err := rows.Scan(&clientID, &name, &issued, &expires); err != nil {
			return nil, err
		}
		i, ok := index[clientID]
		if !ok {
			i = len(out)
			index[clientID] = i
			out = append(out, AppGrant{ClientID: clientID, ClientName: name, IssuedAt: issued, ExpiresAt: expires})
		}
		g := &out[i]
		g.Tokens++
		if issued.Before(g.IssuedAt) {
			g.IssuedAt = issued
		}
		if expires.After(g.ExpiresAt) {
			g.ExpiresAt = expires
		}
	}
	return out, rows.Err()
}

// SignOut is RevokeSession for the session its owner is using: apps end it as expired, and a
// phone keeps its data.
func (o *OrgStore) SignOut(userID, sessionID string, audit *AuditEvent) error {
	return o.endSession(userID, sessionID, logoutSignOut, audit)
}

// RevokeSession removes one of userID's sessions with everything it minted. A session that
// does not exist or belongs to someone else is ErrNotFound and writes nothing. It touches
// only userID's rows, so it takes the sign-in scope: other users' sign-ins in the org run
// on, while userID's own sign-in writes and every org and global writer still exclude it.
func (o *OrgStore) RevokeSession(userID, sessionID string, audit *AuditEvent) error {
	return o.endSession(userID, sessionID, logoutSessionRevoked, audit)
}

func (o *OrgStore) endSession(userID, sessionID string, event logoutEvent, audit *AuditEvent) error {
	o.s.prepareAuditForWrite(audit)
	tx, err := o.s.beginNarrowWrite(o.org, "user:"+userID)
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, o.org, audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, userID); err != nil {
			return err
		}
		n, err := revokeSessionsPipelineTx(tx, o.s.postgres, time.Now().UTC(), event, noKeptLinks, `id=? AND user_id=?`, sessionID, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// RevokeOtherSessions signs out every session of userID except keepSessionID. It touches
// only userID's rows, so it takes the user-scoped narrow write lock rather than the global lock.
func (o *OrgStore) RevokeOtherSessions(userID, keepSessionID string, audit *AuditEvent) error {
	o.s.prepareAuditForWrite(audit)
	tx, err := o.s.beginNarrowWrite(o.org, "user:"+userID)
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, "", audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, userID); err != nil {
			return err
		}
		return endOtherSessionsTx(tx, o.s.postgres, time.Now().UTC(), logoutOtherSessions, userID, keepSessionID)
	})
}

// endOtherSessionsTx ends every sign-in of userID except keep, also those whose browser session
// is already gone, and gives their earlier logouts event's reason.
func endOtherSessionsTx(tx *sql.Tx, pipeline bool, now time.Time, event logoutEvent, userID, keep string) error {
	if _, err := revokeSessionsPipelineTx(tx, pipeline, now, event, keptLinksOf(userID), `user_id=? AND id<>?`, userID, keep); err != nil {
		return err
	}
	if err := settleLogoutReasonTx(tx, now, event, `user_id=? AND session_id<>?`, userID, keep); err != nil {
		return err
	}
	// Forward sessions outlive their login row; end those whose login is already gone.
	_, err := tx.Exec(`DELETE FROM forward_sessions WHERE user_id=? AND session_id<>?`, userID, keep)
	return err
}

// RevokeUserClientAccess revokes one app's tokens and pending codes for a user while
// leaving browser sessions and other apps alone.
func (o *OrgStore) RevokeUserClientAccess(userID, clientID string, audit *AuditEvent) error {
	return o.auditedOrgWrite(audit, func(tx *sql.Tx) error {
		if err := requireOrgUserTx(tx, o.org, userID); err != nil {
			return err
		}
		return endUserClientTx(tx, []string{userID}, clientID, logoutAppRevoked, time.Now().UTC())
	})
}

// endUserClientTx ends everything one app holds for each of users: it queues the back-channel
// logout of each login the app saw and drops those sid mappings (a later sign-in gets a
// new sid), revokes the app's tokens, ends its workstation sessions, withdraws approved
// device codes and deletes pending codes. Browser sessions and other apps stay.
func endUserClientTx(tx *sql.Tx, users []string, clientID string, event logoutEvent, now time.Time) error {
	theirs, ids := inListSQL(`user_id`, users)
	if err := enqueueLogoutTx(tx, now, event, `cs.`+theirs+` AND cs.client_id=?`, ids, clientID); err != nil {
		return err
	}
	if err := settleLogoutReasonTx(tx, now, event, theirs+` AND client_id=?`, ids, clientID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM oidc_client_sessions WHERE `+theirs+` AND client_id=?`, ids, clientID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE issued_tokens SET revoked_at=? WHERE `+theirs+` AND client_id=? AND revoked_at IS NULL`, now, ids, clientID); err != nil {
		return err
	}
	if err := endWorkstationsTx(tx, now, event, theirs+` AND workstation_client_id=?`, ids, clientID); err != nil {
		return err
	}
	if err := denyApprovedDeviceCodesTx(tx, users, clientID); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM authorization_codes WHERE `+theirs+` AND client_id=?`, ids, clientID)
	return err
}

// revokeSessionsTx ends every session matching sessionWhere: it queues back-channel
// logout for the clients that saw those logins, invalidates everything the sessions
// minted, then deletes the rows. event says why; one that means "everywhere" also sends the
// markers (endEverywhereTx). kept says whose logins without a browser session end too.
// It reports how many sessions were removed.
func revokeSessionsTx(tx *sql.Tx, now time.Time, event logoutEvent, kept keptLinks, sessionWhere string, args ...any) (int64, error) {
	return revokeSessionsPipelineTx(tx, false, now, event, kept, sessionWhere, args...)
}

// endWorkstationsTx is revokeSessionsTx for workstation sessions. Few apps have any, so it
// looks first: a change for many people asks this for each app and pass.
func endWorkstationsTx(tx *sql.Tx, now time.Time, event logoutEvent, sessionWhere string, args ...any) error {
	var found bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sessions WHERE `+sessionWhere+`)`, args...).Scan(&found); err != nil || !found {
		return err
	}
	_, err := revokeSessionsTx(tx, now, event, noKeptLinks, sessionWhere, args...)
	return err
}

// revokeSessionsPipelineTx is revokeSessionsTx; with pipeline (Postgres only) the grant
// statements go as one script, one round trip under the writer lock.
func revokeSessionsPipelineTx(tx *sql.Tx, pipeline bool, now time.Time, event logoutEvent, kept keptLinks, sessionWhere string, args ...any) (int64, error) {
	theirs := `session_id IN (SELECT id FROM sessions WHERE ` + sessionWhere + `)`
	if err := enqueueLogoutFromTx(tx, now, event, "oidc_client_sessions", `cs.`+theirs, args...); err != nil {
		return 0, err
	}
	if len(kept.users) > 0 {
		where, ids := inListSQL(`cs.user_id`, kept.users)
		if err := endKeptLinksTx(tx, now, event, where, ids); err != nil {
			return 0, err
		}
		if err := endEverywhereTx(tx, now, event, kept.users); err != nil {
			return 0, err
		}
	}
	statements := sessionGrantStatements(theirs, now, args)
	if event.reason() != LogoutOrgNotActive { // an app may have kept these logins for the organisation's sake
		statements = append(statements, sqlStatement{settleLogoutReasonSQL(event, `reason<>'' AND `+theirs), append([]any{now, now, now}, args...)})
	}
	if err := execStatements(tx, pipeline, statements); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM sessions WHERE `+sessionWhere, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// revokeSessionGrantsTx invalidates the codes, tokens, step-up grants, pending
// authorization interactions and forward-auth sessions selected by a session predicate. Pending step-up challenges
// cascade with the session row.
func revokeSessionGrantsTx(tx *sql.Tx, where string, now time.Time, args ...any) error {
	return revokeSessionGrantsPipelineTx(tx, false, where, now, args...)
}

func revokeSessionGrantsPipelineTx(tx *sql.Tx, pipeline bool, where string, now time.Time, args ...any) error {
	return execStatements(tx, pipeline, sessionGrantStatements(where, now, args))
}

type sqlStatement struct {
	sql  string
	args []any
}

func sessionGrantStatements(where string, now time.Time, args []any) []sqlStatement {
	return []sqlStatement{
		{`UPDATE issued_tokens SET revoked_at=? WHERE revoked_at IS NULL AND ` + where, append([]any{now}, args...)},
		{`DELETE FROM authorization_codes WHERE ` + where, args},
		{`UPDATE step_up_tokens SET used_at=? WHERE used_at IS NULL AND ` + where, append([]any{now}, args...)},
		{`UPDATE step_up_challenges SET used_at=? WHERE used_at IS NULL AND ` + where, append([]any{now}, args...)},
		{`DELETE FROM authorization_interactions WHERE ` + where, args},
		{`DELETE FROM forward_codes WHERE ` + where, args},
		{`DELETE FROM forward_sessions WHERE ` + where, args},
	}
}

func execStatements(tx *sql.Tx, pipeline bool, statements []sqlStatement) error {
	script, bound := make([]string, len(statements)), make([][]any, len(statements))
	for i, st := range statements {
		script[i], bound[i] = st.sql, st.args
	}
	return execScript(tx, pipeline, script, bound)
}

// execScript runs statements, each with its own arguments. With pipeline (Postgres only)
// they go as one script, which the driver sends as one pipeline: one round trip. SQLite
// binds every statement of a script from the first argument, so there they run one by one.
func execScript(db interface {
	Exec(string, ...any) (sql.Result, error)
}, pipeline bool, statements []string, args [][]any) error {
	if pipeline {
		_, err := db.Exec(strings.Join(statements, ";\n"), slices.Concat(args...)...)
		return err
	}
	for i, q := range statements {
		if _, err := db.Exec(q, args[i]...); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) auditedTx(audit *AuditEvent, fn func(tx *sql.Tx) error) error {
	return s.auditedTxInOrg("", "", audit, fn)
}

// auditedTx records the mutation in the org bound to the store, including when
// the audit target is a global resource and the actor is from another org.
func (o *OrgStore) auditedTx(audit *AuditEvent, fn func(tx *sql.Tx) error) error {
	return o.s.auditedTxInOrg(o.org, "", audit, fn)
}

func (o *OrgStore) auditedOrgWrite(audit *AuditEvent, fn func(tx *sql.Tx) error) error {
	return o.s.auditedTxInOrg(o.org, o.org, audit, fn)
}

func (s *Store) auditedTxInOrg(org, writeOrg string, audit *AuditEvent, fn func(tx *sql.Tx) error) error {
	s.prepareAuditForWrite(audit)
	var orgs []string
	if writeOrg != "" {
		orgs = append(orgs, writeOrg)
	}
	tx, err := s.beginOrgWrite(context.Background(), orgs...)
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, org, audit, fn)
}

func commitAuditedWrite(tx *sql.Tx, org string, audit *AuditEvent, fn func(*sql.Tx) error) error {
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := recordAuditInOrgTx(tx, org, audit); err != nil {
		return err
	}
	return tx.Commit()
}
