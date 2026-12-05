package store

import (
	"database/sql"
	"errors"
	"time"
)

// RecoveryNotice reads only this account's last committed reset. Audit retention bounds it.
func (o *OrgStore) RecoveryNotice(user string) (string, error) {
	var at time.Time
	err := o.s.rdb.QueryRow(`SELECT a.created_at FROM audit_events a JOIN users u ON u.id=a.target_id AND u.org_id=a.org_id
 WHERE a.org_id=? AND a.target_id=? AND u.hosted_guided AND a.action='auth.password_reset' AND a.outcome='success'
 ORDER BY a.created_at DESC,a.id DESC LIMIT 1`, o.org, user).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return "Your password was reset on " + at.UTC().Format("2 Jan 2006 at 15:04 UTC") + " and every device was signed out. If this was not you, contact support now.", nil
}
