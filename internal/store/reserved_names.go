package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/idna"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

var (
	ErrReservedName = errors.New("name_unavailable")
	ErrNamePolicy   = errors.New("name_policy_unavailable")
	errInvalidName  = InputError("invalid name")
)

func migrateReservedNames(tx *sql.Tx) error {
	return migrateReservedNamesWith(tx, sqliteTriggerSQL)
}

func migrateReservedNamesPostgres(tx *sql.Tx) error {
	return migrateReservedNamesWith(tx, func(t tenancyTrigger, cond string) string {
		return fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s;\nDROP FUNCTION IF EXISTS %s();\n", t.name, t.table, t.name) + pgTriggerSQL(t, cond)
	})
}

func migrateReservedNamesWith(tx *sql.Tx, triggerSQL func(tenancyTrigger, string) string) error {
	var ddl strings.Builder
	ddl.WriteString(`
CREATE TABLE IF NOT EXISTS reserved_name_policy (id BIGINT NOT NULL PRIMARY KEY CHECK (id=1), revision BIGINT NOT NULL);
INSERT INTO reserved_name_policy(id,revision) VALUES(1,1) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS reserved_name_rules (
 org_id TEXT NOT NULL REFERENCES orgs(id), shared BOOLEAN NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL,
 PRIMARY KEY(org_id,id)
);
CREATE TABLE IF NOT EXISTS reserved_name_exceptions (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), provisional BOOLEAN NOT NULL, target TEXT NOT NULL,
 field TEXT NOT NULL, value_hash TEXT NOT NULL,
 rules TEXT NOT NULL, expires_at BIGINT NOT NULL,
 UNIQUE(org_id,provisional,target,field,value_hash)
);
CREATE INDEX IF NOT EXISTS reserved_name_exceptions_expiry ON reserved_name_exceptions(expires_at);
CREATE INDEX IF NOT EXISTS reserved_name_provisional_target ON reserved_name_exceptions(target) WHERE provisional;
`)
	r := tenancyRefusals("")
	for _, table := range []string{"reserved_name_rules", "reserved_name_exceptions"} {
		ddl.WriteString(triggerSQL(tenancyTrigger{table + "_org_exists", "BEFORE INSERT", table, r["org_missing"], msgOrgMissing}, r["org_missing"]))
		ddl.WriteString(triggerSQL(tenancyTrigger{table + "_org_immutable", "BEFORE UPDATE OF org_id", table, r["org_changed"], msgOrgChanged}, r["org_changed"]))
	}
	_, err := tx.Exec(ddl.String())
	return err
}

const (
	nameOrg      = "org_name"
	nameDisplay  = "display_name"
	nameLogin    = "signin_address"
	nameUsername = "username"
	nameMailbox  = "mailbox_address"
	nameNative   = "native_address"
	nameSendAs   = "send_as_address"
	nameSender   = "sender_label"
	nameGuest    = "guest_label"
)

type NameClaim struct {
	Field   string `json:"field"`
	Value   string `json:"value"`
	Address string `json:"address,omitempty"`
}

type namePolicy struct {
	revision  string
	domains   []string
	additions []reservedRule
	// custom are the org's verified custom domains: its own namespace, where roles are
	// allowed and only its additions reserve local parts (design section 5).
	custom []string
	// staff: the org is the staff org, whose accounts carry StaffNamePrefix.
	staff bool
}

func loadNamePolicy(tx *sql.Tx, org string) (p namePolicy, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(ErrNamePolicy, err)
		}
	}()
	var revision int64
	if err := tx.QueryRow(`SELECT revision FROM reserved_name_policy WHERE id=1`).Scan(&revision); err != nil {
		return p, err
	}
	// The first number is the built-in list, to be raised with it; the second counts the staff's rules.
	p.revision = fmt.Sprintf("2.%d", revision)
	p.domains, err = suiteEmailDomains(settingsTx{tx})
	if err != nil {
		return p, err
	}
	if org != "" {
		if p.staff, err = isStaffOrgTx(tx, org); err != nil {
			return p, err
		}
		if p.custom, err = scanStrings(tx.Query(`SELECT domain FROM org_domains WHERE org_id=? AND state='verified' ORDER BY domain LIMIT 64`, org)); err != nil {
			return p, err
		}
	}
	rows, err := tx.Query(`SELECT id,value FROM reserved_name_rules WHERE shared OR org_id=? LIMIT 257`, org)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, value string
		if err := rows.Scan(&id, &value); err != nil {
			return p, err
		}
		keys, err := reservedKeys(value)
		if err != nil || len(p.additions) >= 256 {
			return p, ErrNamePolicy
		}
		p.additions = append(p.additions, reservedRule{id: "addition:" + id, keys: keys})
	}
	return p, rows.Err()
}

func (p namePolicy) matches(c NameClaim) (ids []string, operatorOnly bool, err error) {
	value := c.Value
	isAddress := c.Field == nameLogin || c.Field == nameMailbox || c.Field == nameNative || c.Field == nameSendAs
	if isAddress {
		// They can make an address read as another one; reservedKeys refuses them in the rest.
		if strings.ContainsFunc(value, hiddenControl) {
			return nil, false, errInvalidName
		}
		at := strings.LastIndexByte(value, '@')
		if at < 1 || !validMemberEmail(value) {
			return nil, false, errInvalidName
		}
		domain, err := idna.Lookup.ToASCII(strings.ToLower(value[at+1:]))
		if err != nil {
			return nil, false, errInvalidName
		}
		own := slices.Contains(p.custom, domain)
		custom := own && c.Field == nameNative
		if !slices.Contains(p.domains, domain) {
			if !custom && (c.Field == nameNative || c.Field == nameMailbox) {
				return nil, false, ErrMailboxDomain
			}
			// A sign-in address is also the account's user name here, and the org's own
			// domain gets its mail from here, so the staff rule counts there too. Only the
			// underscore does, as in free text: "adm.smith" is somebody's own address and
			// shown as one. A send-as address elsewhere stays its owner's business.
			if (own || c.Field == nameLogin) && !p.staff && looksLikeStaffName(value[:at], true) {
				return []string{staffNameRule}, true, nil
			}
			if !custom {
				return nil, false, nil
			}
		}
		value, _, _ = strings.Cut(value[:at], "+")
		if custom {
			return p.matchRules(value, [][]reservedRule{p.additions}, false)
		}
	}
	ids, operatorOnly, err = p.matchRules(value, [][]reservedRule{reservedDefaults, p.additions}, isAddress)
	if err == nil && !p.staff && staffNameClaimed(c, value) {
		// No exception: nobody but staff has such a name.
		ids, operatorOnly = append(ids, staffNameRule), true
	}
	return ids, operatorOnly, err
}

func (p namePolicy) matchRules(value string, ruleSets [][]reservedRule, isAddress bool) (ids []string, operatorOnly bool, err error) {
	name, err := readName(value)
	if err != nil {
		return nil, false, err
	}
	for _, rules := range ruleSets {
		for _, rule := range rules {
			if matchName(name, rule) {
				ids = append(ids, rule.id)
				operatorOnly = operatorOnly || (isAddress && rule.operator)
			}
		}
	}
	slices.Sort(ids)
	return ids, operatorOnly, nil
}

func (c NameClaim) hash() string { return crypto.HashSHA256(c.Address + "\x00" + c.Value) }

func (s *Store) nameReadTx(ctx context.Context) (*sql.Tx, error) {
	opt := sql.TxOptions{ReadOnly: true}
	if s.postgres {
		opt.Isolation = sql.LevelRepeatableRead
	}
	return s.rdb.BeginTx(ctx, &opt)
}

func bumpNamePolicyTx(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE reserved_name_policy SET revision=revision+1 WHERE id=1`)
	return err
}

// A provisional key is only for one new claim transaction, not the eventual user or org ID.
func provisionalName(kind string, parts ...string) string {
	return kind + ":" + crypto.HashSHA256(strings.Join(parts, "\x00"))
}

func (s *Store) checkNamesTx(tx *sql.Tx, org, target string, actor *AuditEvent, claims ...NameClaim) error {
	if org == DefaultOrgID || len(claims) == 0 {
		return nil
	}
	scope := org
	if strings.HasPrefix(target, "org-create:") || strings.HasPrefix(target, "holder-create:") {
		scope = ""
	}
	p, err := loadNamePolicy(tx, scope)
	if err != nil {
		return err
	}
	for _, claim := range claims {
		if claim.Field == nameLogin || claim.Field == nameMailbox {
			if retired, err := s.addressRetiredTx(tx, claim.Value, target, true); err != nil {
				return errors.Join(ErrNamePolicy, err)
			} else if retired && claim.Field == nameLogin {
				return ErrEmailInUse
			} else if retired {
				return ErrMailboxAddressTaken
			}
		}
		// A sign-in email on a bound custom domain is mail its org controls (design section 5).
		if claim.Field == nameLogin {
			if inUse, err := mailboxInUseTx(tx, claim.Value, target); err != nil {
				return errors.Join(ErrNamePolicy, err)
			} else if inUse {
				return ErrEmailInUse
			}
			if hosted, err := customHostedTx(tx, claim.Value); err != nil {
				return errors.Join(ErrNamePolicy, err)
			} else if hosted {
				return ErrEmailInUse
			}
		}
		if err := p.admit(tx, scope, org, target, "", actor, claim); err != nil {
			if errors.Is(err, ErrReservedName) && claim.Field == nameLogin {
				return ErrEmailInUse
			}
			return err
		}
	}
	return nil
}

func (p namePolicy) admit(tx *sql.Tx, scope, org, target, decision string, actor *AuditEvent, c NameClaim) error {
	ids, operatorOnly, err := p.matches(c)
	if err != nil || len(ids) == 0 {
		return err
	}
	if operatorOnly {
		return ErrReservedName
	}
	now := time.Now().UTC()
	var id, exceptionOrg string
	match := strings.Join(ids, ",")
	err = tx.QueryRow(`SELECT id,org_id FROM reserved_name_exceptions WHERE ((org_id=? AND NOT provisional) OR (? AND provisional)) AND target=? AND field=? AND value_hash=? AND rules=? AND expires_at>?`,
		scope, scope == "", target, c.Field, c.hash(), match, now.Unix()).Scan(&id, &exceptionOrg)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrReservedName
	}
	if err != nil {
		return errors.Join(ErrNamePolicy, err)
	}
	// Local claims commit with the grant consumption. Remote retries use the same
	// immutable app claim ID and must ask again; no grant may be rebound to another ID.
	if decision == "" {
		if _, err := tx.Exec(`DELETE FROM reserved_name_exceptions WHERE org_id=? AND id=?`, exceptionOrg, id); err != nil {
			return errors.Join(ErrNamePolicy, err)
		}
	}
	if err := nameAudit(tx, org, target, "reserved_name.exception_used", actor, map[string]any{
		"exception_id": id, "field": c.Field, "rules": ids, "revision": p.revision, "decision_id": decision,
	}, now); err != nil {
		return errors.Join(ErrNamePolicy, err)
	}
	return nil
}

func nameAudit(tx *sql.Tx, org, target, action string, actor *AuditEvent, details map[string]any, now time.Time) error {
	var e AuditEvent
	if actor != nil {
		e = *actor
	}
	e.ID, e.Outcome, e.DetailsJSON = "", "success", ""
	e.Action, e.TargetType, e.TargetID = action, "reserved_name", target
	return orgAuditTx(tx, org, &e, details, now)
}

func accountNameClaims(current, next *User) []NameClaim {
	var claims []NameClaim
	if next.DisplayName != "" && (current == nil || next.DisplayName != current.DisplayName) {
		claims = append(claims, NameClaim{Field: nameDisplay, Value: next.DisplayName})
	}
	if next.Email != "" && (current == nil || next.Email != current.Email) {
		claims = append(claims, NameClaim{Field: nameLogin, Value: next.Email})
	}
	if next.Username != "" && next.Username != next.Email && (current == nil || next.Username != current.Username) {
		// A username that is itself an address follows the same namespace rule.
		field := nameUsername
		if validMemberEmail(next.Username) {
			field = nameLogin
		}
		claims = append(claims, NameClaim{Field: field, Value: next.Username})
	}
	return claims
}

// CheckSuiteNames is an admission, never an address allocation or an authorization to send.
func (s *Store) CheckSuiteNames(ctx context.Context, client, org, region, target string, claims []NameClaim) (string, string, error) {
	parsed, err := uuid.Parse(target)
	if err != nil || target != parsed.String() || parsed == uuid.Nil || len(claims) == 0 || len(claims) > 2 || !ValidHomeRegion(region) {
		return "", "", errInvalidName
	}
	seen := map[string]string{}
	for _, c := range claims {
		if !(client == "kypost" && (c.Field == nameNative || c.Field == nameSendAs || c.Field == nameSender) || client == "kymessage" && c.Field == nameGuest) {
			return "", "", ErrNotFound
		}
		if seen[c.Field] != "" || !validNameClaim(c) {
			return "", "", errInvalidName
		}
		seen[c.Field] = c.Value
		if c.Field == nameSender {
			seen[c.Field] = c.Address
		}
	}
	if len(claims) == 2 && (seen[nameSender] == "" || seen[nameSender] != seen[nameNative] && seen[nameSender] != seen[nameSendAs]) {
		return "", "", errInvalidName
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", errors.Join(ErrNamePolicy, err)
	}
	defer tx.Rollback()
	var allowed bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs o JOIN app_registry a ON a.client_id=?
 WHERE o.id=? AND o.home_region=? AND o.status='active' AND o.kind<>'default' AND a.enabled
 AND EXISTS(SELECT 1 FROM client_region_origins r WHERE r.client_id=a.client_id AND r.region=o.home_region)
 AND (o.all_apps OR EXISTS(SELECT 1 FROM org_apps x WHERE x.org_id=o.id AND x.app_id=a.id AND x.enabled)))`, client, org, region).Scan(&allowed)
	if err != nil {
		return "", "", errors.Join(ErrNamePolicy, err)
	}
	if !allowed {
		return "", "", ErrNotFound
	}
	p, err := loadNamePolicy(tx, org)
	if err != nil {
		return "", "", err
	}
	decision := uuid.NewString()
	actor := &AuditEvent{ActorID: client}
	for _, c := range claims {
		if c.Field == nameSendAs {
			if bound, err := sendAsBlockedTx(tx, c.Value); err != nil {
				return "", "", errors.Join(ErrNamePolicy, err)
			} else if bound {
				return "", "", ErrReservedName
			}
		}
		if err := p.admit(tx, org, org, target, decision, actor, c); err != nil {
			return "", "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", "", errors.Join(ErrNamePolicy, err)
	}
	return p.revision, decision, nil
}

func validNameClaim(c NameClaim) bool {
	if len(c.Value) == 0 || len(c.Value) > 512 {
		return false
	}
	if c.Field == nameSender {
		return validMemberEmail(c.Address)
	}
	if c.Address != "" {
		return false
	}
	switch c.Field {
	case nameNative, nameMailbox:
		addr, err := NormalizeMailboxAddress(c.Value)
		return err == nil && addr == c.Value
	case nameLogin, nameSendAs:
		return validMemberEmail(c.Value)
	case nameDisplay, nameUsername, nameOrg, nameGuest:
		return true
	}
	return false
}
