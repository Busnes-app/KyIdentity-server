package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

type NameException struct {
	Org    string    `json:"org_id"`
	Target string    `json:"target"`
	Claim  NameClaim `json:"claim"`
	Reason string    `json:"reason"`
	Case   string    `json:"case_reference"`
}

func (p *PlatformStore) GrantNameException(ctx context.Context, staff OrgID, in NameException, actor *AuditEvent) (string, error) {
	if len(in.Target) == 0 || len(in.Target) > 160 || !validNameClaim(in.Claim) ||
		len(strings.TrimSpace(in.Reason)) == 0 || len(in.Reason) > 512 || len(strings.TrimSpace(in.Case)) == 0 || len(in.Case) > 128 {
		return "", errInvalidName
	}
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return "", err
	}
	ownerOrg := in.Org
	if ownerOrg == "" {
		ownerOrg = staff.id
		if !strings.HasPrefix(in.Target, "org-create:") && !strings.HasPrefix(in.Target, "holder-create:") {
			return "", errInvalidName
		}
	} else if err := namedOrgExists(tx, in.Org); err != nil {
		return "", err
	}
	policy, err := loadNamePolicy(tx, in.Org)
	if err != nil {
		return "", err
	}
	ids, operatorOnly, err := policy.matches(in.Claim)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 || operatorOnly {
		return "", InputError("claim is not eligible for an exception")
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(`DELETE FROM reserved_name_exceptions WHERE org_id=? AND expires_at<=?`, ownerOrg, now.Unix()); err != nil {
		return "", err
	}
	id := uuid.NewString()
	if _, err := tx.Exec(`INSERT INTO reserved_name_exceptions (id,org_id,provisional,target,field,value_hash,rules,expires_at)
 VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(org_id,provisional,target,field,value_hash)
 DO UPDATE SET id=excluded.id,rules=excluded.rules,expires_at=excluded.expires_at`, id, ownerOrg, in.Org == "", in.Target, in.Claim.Field,
		in.Claim.hash(), strings.Join(ids, ","), now.Add(7*24*time.Hour).Unix()); err != nil {
		return "", err
	}
	if err := nameAudit(tx, staff.id, in.Target, "reserved_name.exception_granted", actor, map[string]any{
		"exception_id": id, "org_id": in.Org, "field": in.Claim.Field, "rules": ids, "revision": policy.revision,
		"reason": in.Reason, "case_reference": in.Case,
	}, now); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func (p *PlatformStore) RevokeNameException(ctx context.Context, staff OrgID, id string, actor *AuditEvent) error {
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return err
	}
	var org, target, field string
	err = tx.QueryRow(`SELECT org_id,target,field FROM reserved_name_exceptions WHERE id=?`, id).Scan(&org, &target, &field)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM reserved_name_exceptions WHERE org_id=? AND id=?`, org, id); err != nil {
		return err
	}
	if err := nameAudit(tx, staff.id, target, "reserved_name.exception_revoked", actor, map[string]any{
		"exception_id": id, "org_id": org, "field": field,
	}, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func verifyNameStaffTx(tx *sql.Tx, staff OrgID, actor *AuditEvent) error {
	if actor == nil {
		return ErrNotFound
	}
	var allowed bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=? AND o.id=? AND o.kind='staff' AND o.status='active' AND u.role='admin' AND u.status='active' AND NOT u.pending)`, actor.ActorID, staff.id).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrNotFound
	}
	return nil
}

func namedOrgExists(tx *sql.Tx, org string) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind<>'default' AND status<>'deleted')`, org).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

// Additions are exact reservations only. Staff may set org additions until the hosted
// admin model has a tenant-admin role for policy editing.
func (p *PlatformStore) EditNameRule(ctx context.Context, staff OrgID, org, id, value string, actor *AuditEvent) (string, error) {
	if (id == "") == (value == "") {
		return "", errInvalidName
	}
	if value != "" {
		if _, err := reservedKeys(value); err != nil {
			return "", err
		}
	}
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return "", err
	}
	shared, ownerOrg := org == "", org
	if shared {
		ownerOrg = staff.id
	} else if err := namedOrgExists(tx, org); err != nil {
		return "", err
	}
	action := "reserved_name.rule_added"
	if id == "" {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM reserved_name_rules WHERE org_id=? AND shared=?`, ownerOrg, shared).Scan(&count); err != nil {
			return "", err
		}
		if count >= 128 {
			return "", InputError("reserved-name scope is full")
		}
		id = uuid.NewString()
		if _, err := tx.Exec(`INSERT INTO reserved_name_rules (org_id,shared,id,value) VALUES(?,?,?,?)`, ownerOrg, shared, id, value); err != nil {
			return "", err
		}
	} else {
		action = "reserved_name.rule_removed"
		res, err := tx.Exec(`DELETE FROM reserved_name_rules WHERE org_id=? AND shared=? AND id=?`, ownerOrg, shared, id)
		if err != nil {
			return "", err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return "", err
			}
			return "", ErrNotFound
		}
	}
	if err := bumpNamePolicyTx(tx); err != nil {
		return "", err
	}
	policy, err := loadNamePolicy(tx, org)
	if err != nil {
		return "", err
	}
	if err := nameAudit(tx, staff.id, id, action, actor, map[string]any{"org_id": org, "revision": policy.revision}, time.Now().UTC()); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

type NameMatch struct {
	Target string   `json:"target"`
	Field  string   `json:"field"`
	Rules  []string `json:"rules"`
	Status string   `json:"status"`
}

type NameReport struct {
	Revision string      `json:"policy_revision"`
	Matches  []NameMatch `json:"matches"`
	Next     string      `json:"next_cursor,omitempty"`
}

// ReservedNameReport reads at most one page of identities, regardless of match count.
func (o *OrgStore) ReservedNameReport(ctx context.Context, cursor string) (NameReport, error) {
	out := NameReport{Matches: []NameMatch{}}
	tx, err := o.s.nameReadTx(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	p, err := loadNamePolicy(tx, o.org)
	if err != nil {
		return out, err
	}
	out.Revision = p.revision
	add := func(target, status string, claim NameClaim) {
		if ids, _, _ := p.matches(claim); len(ids) > 0 {
			out.Matches = append(out.Matches, NameMatch{Target: target, Field: claim.Field, Rules: ids, Status: status})
		}
	}
	if cursor == "" {
		var name, status string
		if err := tx.QueryRow(`SELECT name,status FROM orgs WHERE id=?`, o.org).Scan(&name, &status); err != nil {
			return out, err
		}
		add(o.org, status, NameClaim{Field: nameOrg, Value: name})
	}
	rows, err := tx.Query(`SELECT id,username,display_name,email,COALESCE(mailbox_address,''),status FROM users WHERE org_id=? AND id>? ORDER BY id LIMIT 101`, o.org, cursor)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var last string
	for i := 0; rows.Next(); i++ {
		if i == 100 {
			out.Next = last
			break
		}
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.MailboxAddress, &u.Status); err != nil {
			return out, err
		}
		for _, c := range accountNameClaims(nil, &u) {
			add(u.ID, u.Status, c)
		}
		if u.MailboxAddress != "" {
			add(u.ID, u.Status, NameClaim{Field: nameMailbox, Value: u.MailboxAddress})
		}
		last = u.ID
	}
	return out, rows.Err()
}
