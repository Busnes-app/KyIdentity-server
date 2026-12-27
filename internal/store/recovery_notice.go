package store

import (
	"database/sql"
	"errors"
	"time"
)

// RecoveryNotice reads only this account's last committed reset, for auditFactsKept.
func (o *OrgStore) RecoveryNotice(user string) (string, error) {
	var at time.Time
	err := o.s.rdb.QueryRow(`SELECT r.reset_at FROM password_resets r JOIN users u ON u.id=r.user_id WHERE u.org_id=? AND u.id=? AND u.hosted_guided`, o.org, user).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return "Your password was reset on " + at.UTC().Format("2 Jan 2006 at 15:04 UTC") + " and every device was signed out. If this was not you, contact support now.", nil
}
