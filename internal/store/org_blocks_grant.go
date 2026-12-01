package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

// IssueOrgBlocksGrant releases a grant only after the holder check and audit commit.
// mint signs locally: it must not use the network or a second database connection.
func (p *PlatformStore) IssueOrgBlocksGrant(ctx context.Context, org, sub, client, jti string, caller PlatformCaller, mint func(cell, grantID string, now time.Time) (string, error)) (string, error) {
	tx, err := p.s.beginOrgWrite(ctx, org)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	var cell string
	err = tx.QueryRowContext(ctx, `SELECT o.home_region`+keyringPrincipalSQL+holderTokenSQL+`
 AND (u.email_verified_at IS NOT NULL OR (u.hosted_passkey AND u.hosted_passkey_activated_at IS NOT NULL))
 AND o.home_region<>'' AND `+keyringAppAccessSQL+` LIMIT 1`, org, sub, now, client, jti, now, sub, client).Scan(&cell)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrHolderToken
	}
	if err != nil {
		return "", err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	grant, err := mint(cell, id.String(), now)
	if err != nil {
		return "", err
	}
	audit := caller.audit("platform.org_blocks_grant_issued", org, "org", now)
	audit.ActorID, audit.ActorUsername = sub, ""
	if err := orgAuditTx(tx, org, audit, map[string]any{"grant_id": id.String(), "platform_token_id": caller.TokenID}, now); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return grant, nil
}
