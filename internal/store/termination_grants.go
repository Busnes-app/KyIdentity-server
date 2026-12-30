package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
)

const (
	TerminationGrantPrefix = "kyt_"
	terminationGrantTTL    = 10 * time.Minute
	terminationHolderSQL   = ` FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.kind='` + customerKind + `' AND o.status='suspended' AND u.role='user' AND `
)

func migrateTerminationGrants(tx *sql.Tx) error {
	return migrateTerminationGrantsWith(tx, "unixepoch()", sqliteTriggerSQL, false)
}

func migrateTerminationGrantsPostgres(tx *sql.Tx) error {
	return migrateTerminationGrantsWith(tx, `extract(epoch from now())`, pgTriggerSQL, true)
}

func migrateTerminationGrantsWith(tx *sql.Tx, now string, triggerSQL func(tenancyTrigger, string) string, postgres bool) error {
	var b strings.Builder
	b.WriteString(`CREATE TABLE IF NOT EXISTS termination_grants (
 org_id TEXT NOT NULL PRIMARY KEY REFERENCES orgs(id), holder_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 revision BIGINT NOT NULL, token_hash TEXT NOT NULL, expires_at BIGINT NOT NULL, consumed BOOLEAN NOT NULL DEFAULT FALSE);
`)
	// An immediate erasure in a suspended org requires proof consumed in this transaction.
	spent := func(org string) string {
		return `EXISTS(SELECT 1 FROM termination_grants g WHERE g.org_id=` + org + `.id AND g.holder_id=` + org + `.account_holder_user_id AND g.revision=` + org + `.revision AND g.consumed)`
	}
	refusals := tenancyRefusals(now)
	for _, t := range []tenancyTrigger{
		{"termination_grants_org_exists", "BEFORE INSERT", "termination_grants", refusals["org_missing"], msgOrgMissing},
		{"termination_grants_org_immutable", "BEFORE UPDATE OF org_id", "termination_grants", refusals["org_changed"], msgOrgChanged},
		{"orgs_account_holder_update", "BEFORE UPDATE OF account_holder_user_id", "orgs", `NEW.account_holder_user_id IS DISTINCT FROM OLD.account_holder_user_id AND CASE WHEN NEW.account_holder_user_id IS NULL
 THEN NOT (NEW.status='deleted' AND (OLD.status='deletion_scheduled' OR ` + holderErasedSQL + ` AND (OLD.status='active' OR OLD.status='suspended' AND ` + spent("OLD") + `)))
 ELSE NOT EXISTS(SELECT 1 FROM users u WHERE u.id=NEW.account_holder_user_id AND u.org_id=NEW.id AND ` + liveHolder("u") + `) END`, msgHolderNotLive},
		{"orgs_status", "BEFORE UPDATE OF status", "orgs", `NEW.status IS DISTINCT FROM OLD.status AND (OLD.status='deleted' OR NEW.status='deleted'
 AND NOT (OLD.status='deletion_scheduled' AND OLD.delete_after IS NOT NULL AND OLD.delete_after<=` + now + `)
 AND NOT (` + holderErasedSQL + ` AND (OLD.status='active' OR OLD.status='suspended' AND ` + spent("OLD") + `)))`, msgDeleted},
		{"org_erasures_holder", "BEFORE INSERT", "org_erasures", `NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.account_holder_user_id=NEW.holder_user_id AND o.kind='` + customerKind + `'
 AND (o.status='active' OR o.status='suspended' AND NEW.immediate AND ` + spent("o") + `))
 OR (NEW.immediate) <> (NOT ` + otherLiveSQL("NEW.org_id", "NEW.holder_user_id") + `)`, msgErasureAskCustomer},
	} {
		if postgres {
			fmt.Fprintf(&b, "DROP TRIGGER IF EXISTS %s ON %s;\nDROP FUNCTION IF EXISTS %s();\n", t.name, t.table, t.name)
		} else {
			fmt.Fprintf(&b, "DROP TRIGGER IF EXISTS %s;\n", t.name)
		}
		b.WriteString(triggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

// terminationWaitsTrigger is org_erasures_holder from migration 24, except that a suspended
// org's request with a consumed grant may also wait for its other members, and that a member
// whose end date is still to come is one of them.
func terminationWaitsTrigger(now string) tenancyTrigger {
	return tenancyTrigger{"org_erasures_holder", "BEFORE INSERT", "org_erasures", `NOT EXISTS(SELECT 1 FROM orgs o WHERE o.id=NEW.org_id AND o.account_holder_user_id=NEW.holder_user_id AND o.kind='` + customerKind + `'
 AND (o.status='active' OR o.status='suspended'
 AND EXISTS(SELECT 1 FROM termination_grants g WHERE g.org_id=o.id AND g.holder_id=o.account_holder_user_id AND g.revision=o.revision AND g.consumed)))
 OR (NEW.immediate) <> (NOT ` + otherMemberSQL("NEW.org_id", "NEW.holder_user_id", now) + `)`, msgErasureAskCustomer}
}

func migrateTerminationWaits(tx *sql.Tx) error {
	t := terminationWaitsTrigger("unixepoch()")
	_, err := tx.Exec("DROP TRIGGER IF EXISTS org_erasures_holder;\n" + sqliteTriggerSQL(t, t.refusal))
	return err
}

func migrateTerminationWaitsPostgres(tx *sql.Tx) error {
	t := terminationWaitsTrigger(`extract(epoch from now())`)
	_, err := tx.Exec("DROP TRIGGER IF EXISTS org_erasures_holder ON org_erasures;\nDROP FUNCTION IF EXISTS org_erasures_holder();\n" + pgTriggerSQL(t, t.refusal))
	return err
}

// IssueTerminationGrant returns a code only for delivery to the suspended holder's sign-in address.
func (p *PlatformStore) IssueTerminationGrant(email, ip, ua string, allow func(string) bool) (*Invite, error) {
	where := terminationHolderSQL + liveHolder("u") + ` AND u.email=?`
	var holder string
	err := p.s.db.QueryRow(`SELECT u.id`+where, email).Scan(&holder)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !allow(holder) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var grant *Invite
	err = p.s.inTx(func(tx *sql.Tx) error {
		var org, address string
		var revision int64
		err := tx.QueryRow(`SELECT o.id,u.email,o.revision`+where+` AND u.id=?`, email, holder).Scan(&org, &address, &revision)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		secret, err := crypto.GenerateRandomHex(32)
		if err != nil {
			return err
		}
		raw, now := TerminationGrantPrefix+secret, rowTime()
		proof := crypto.HashSHA256(raw + "\n" + address)
		if _, err := tx.Exec(`INSERT INTO termination_grants(org_id,holder_id,revision,token_hash,expires_at) VALUES(?,?,?,?,?)
 ON CONFLICT(org_id) DO UPDATE SET holder_id=excluded.holder_id,revision=excluded.revision,token_hash=excluded.token_hash,expires_at=excluded.expires_at,consumed=FALSE`,
			org, holder, revision, proof, now.Add(terminationGrantTTL).Unix()); err != nil {
			return err
		}
		e := &AuditEvent{ID: uuid.NewString(), Action: "account.termination_grant_issued", TargetID: org, TargetType: "org",
			IPAddress: ip, UserAgent: ua, Outcome: "success", CreatedAt: now}
		if err := recordAuditTx(tx, e); err != nil {
			return err
		}
		staff, err := staffAdminsTx(tx)
		if err != nil {
			return err
		}
		alert := alertSpec{"termination_grant_issued", e.ID, "critical", "Suspended organisation termination requested",
			"A termination code was issued to the account holder of organisation " + org + ".", 1}
		if err := raiseAlertTx(tx, now, alert, staff, sql.NullString{}); err != nil {
			return err
		}
		grant = &Invite{UserID: holder, Email: address, Raw: raw, Proof: proof}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return grant, nil
}

// expireTerminationGrantTx ends the holder's open code: it was mailed to an address they left.
func expireTerminationGrantTx(tx *sql.Tx, org, holder string) error {
	_, err := tx.Exec(`UPDATE termination_grants SET expires_at=0 WHERE org_id=? AND holder_id=? AND NOT consumed`, org, holder)
	return err
}

func consumeTerminationGrantTx(tx *sql.Tx, now time.Time, org, raw string) error {
	var holder, address string
	var revision int64
	err := tx.QueryRow(`SELECT u.id,u.email,o.revision`+terminationHolderSQL+liveHolder("u")+` AND o.id=?`, org).Scan(&holder, &address, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHolderToken
	}
	if err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE termination_grants SET consumed=TRUE
 WHERE org_id=? AND holder_id=? AND revision=? AND token_hash=? AND expires_at>? AND NOT consumed`,
		org, holder, revision, crypto.HashSHA256(raw+"\n"+address), now.Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ErrHolderToken
	}
	return err
}
