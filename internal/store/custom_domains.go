package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
)

// Hosted custom email domains, binding only (design
// docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md, build step I1). A
// domain is bound to at most one org on the install, and only after a live DNS proof made
// with that org's own token. Nothing here routes or sends mail; KyPost reads the bindings
// later (I2). Multi-tenant installs only, behind CustomDomainsSetting, off by default.

// CustomDomainsSetting turns the feature on ("true"); anything else, or unset, is off.
const CustomDomainsSetting = "custom_domains_enabled"

const (
	DomainPending   = "pending"
	DomainVerified  = "verified"
	DomainLapsed    = "lapsed"
	DomainReleasing = "releasing"
	DomainRemoved   = "removed"

	// The proof is a random per-binding token at _kcdx.<domain> (owner, 18 Dec): it names
	// no org, cell or region, so an org move needs no DNS change.
	domainProofPrefix = "_kcdx."
	domainProofValue  = "kcdx-v1="
	// The first label, still accepted during the transition; its value maps to the new one.
	legacyProofPrefix = "_krotri-domain."
	legacyProofValue  = "krotri-domain-verify="

	domainPendingTTL   = 14 * 24 * time.Hour
	domainRecheck      = 24 * time.Hour
	domainMissConfirm  = time.Hour
	domainTempLimit    = 7 * 24 * time.Hour
	domainLapseRemove  = 30 * 24 * time.Hour
	domainReleaseDelay = 72 * time.Hour
	domainOverrideTTL  = 7 * 24 * time.Hour
	maxPendingDomains  = 10
	maxDomainAddsDaily = 5
)

var (
	// ErrDomainUnavailable is the one refusal for a domain that cannot be added: the
	// platform list, a lookalike, a subdomain of another org's domain. Which rule refused
	// is never said.
	ErrDomainUnavailable = errors.New("domain_unavailable")
	// ErrDomainLimit is the plan's cap on bound domains, or the pending and daily limits.
	ErrDomainLimit = errors.New("domain_limit")
	// ErrDomainsUnavailable is the feature switched off, or a caller who is not the
	// active account holder of an active customer org. Answered as not found.
	ErrDomainsUnavailable = errors.New("custom_domains_unavailable")
	// ErrDomainChanged is a staff decision about a state the domain is no longer in.
	ErrDomainChanged = errors.New("domain_changed")
)

// Platform domains are never bindable and no override applies to them or their
// subdomains. The suite mail domains (SuiteEmailDomainsSetting) are added at run time.
var platformDomains = []string{"krotri.com", "krotri.app", "krotrimail.com", "kpamail.com", "busnes.app", "zentrimail.com", "zentri.me"}

// specialUse are RFC 6761/6762/7686/9476 names and the RFC 2606 second-level examples.
var specialUse = []string{"localhost", "local", "internal", "arpa", "test", "example", "invalid", "onion", "alt",
	"example.com", "example.net", "example.org"}

// domainPlanCap is the owner's cap on bound domains per plan (owner answer 1, 2 Dec 2026).
// An unknown plan gets none.
func domainPlanCap(plan string) int {
	switch plan {
	case "personal", "couple":
		return 1
	case "family":
		return 2
	case "business":
		return 5
	}
	return 0
}

// OrgDomain is one binding row as the holder sees it, with the record to publish.
type OrgDomain struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	Display    string `json:"display"`
	State      string `json:"state"`
	RecordName string `json:"record_name"`
	RecordText string `json:"record_value"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	VerifiedAt int64  `json:"verified_at,omitempty"`
	CheckedAt  int64  `json:"checked_at,omitempty"`
	LapsedAt   int64  `json:"lapsed_at,omitempty"`
	ReleaseAt  int64  `json:"release_at,omitempty"`
	// Mail is what the holder's page shows of KyPost's report, once a DKIM label exists.
	Mail *DomainMail `json:"mail,omitempty"`
	// Setup is the other records to publish; only ListOrgDomains fills it, once proved.
	Setup []DomainSetupRecord `json:"setup,omitempty"`
}

// DomainNotice is mail to an org's account holder, sent by the caller after commit.
type DomainNotice struct {
	User, Email, Name, Subject, Body string
}

// TXTLookup is a DNS read; dnscheck.Resolver.TXT in production.
type TXTLookup func(ctx context.Context, name string) ([]string, dnscheck.Result)

func migrateCustomDomains(tx *sql.Tx) error {
	return migrateCustomDomainsWith(tx, sqliteTriggerSQL)
}

func migrateCustomDomainsPostgres(tx *sql.Tx) error {
	return migrateCustomDomainsWith(tx, pgTriggerSQL)
}

func migrateCustomDomainsWith(tx *sql.Tx, triggerSQL func(tenancyTrigger, string) string) error {
	var ddl strings.Builder
	ddl.WriteString(`
CREATE TABLE IF NOT EXISTS org_domains (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), domain TEXT NOT NULL,
 state TEXT NOT NULL CHECK (state IN ('pending','verified','lapsed','releasing','removed')),
 token TEXT NOT NULL UNIQUE, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
 checked_at BIGINT NOT NULL DEFAULT 0, verified_at BIGINT, miss_at BIGINT, temp_since BIGINT,
 lapsed_at BIGINT, release_at BIGINT, ended_at BIGINT, reclaim_at BIGINT, verified_seq BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS org_domains_bound ON org_domains(domain) WHERE state IN ('verified','lapsed','releasing');
CREATE UNIQUE INDEX IF NOT EXISTS org_domains_open ON org_domains(org_id,domain) WHERE state IN ('pending','verified','lapsed','releasing');
CREATE INDEX IF NOT EXISTS org_domains_due ON org_domains(state,checked_at);
CREATE TABLE IF NOT EXISTS org_domain_overrides (
 id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), domain TEXT NOT NULL,
 rules TEXT NOT NULL, expires_at BIGINT NOT NULL, binding_id TEXT,
 UNIQUE(org_id,domain)
);
`)
	r := tenancyRefusals("")
	for _, table := range []string{"org_domains", "org_domain_overrides"} {
		ddl.WriteString(triggerSQL(tenancyTrigger{table + "_org_exists", "BEFORE INSERT", table, r["org_missing"], msgOrgMissing}, r["org_missing"]))
		ddl.WriteString(triggerSQL(tenancyTrigger{table + "_org_immutable", "BEFORE UPDATE OF org_id", table, r["org_changed"], msgOrgChanged}, r["org_changed"]))
	}
	_, err := tx.Exec(ddl.String())
	return err
}

// NormalizeCustomDomain returns the lowercase A-label of a domain a customer may try to
// bind, or an InputError. It refuses special-use names and public suffixes themselves.
func NormalizeCustomDomain(raw string) (string, error) {
	d, err := NormalizeEmailDomain(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if err != nil {
		return "", err
	}
	bad := InputError("not a domain that can be added")
	// The proof record's name must fit in a DNS name too.
	if len(domainProofName(d)) > 253 {
		return "", bad
	}
	labels := strings.Split(d, ".")
	for _, s := range specialUse {
		if d == s || strings.HasSuffix(d, "."+s) || labels[len(labels)-1] == s {
			return "", bad
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil {
		return "", bad
	}
	return d, nil
}

func domainProofName(domain string) string { return domainProofPrefix + domain }

// lookupProof reads both proof labels. Any TXT answer wins (legacy values rewritten to the
// current form), then a temporary error, then a DNSSEC-bogus answer, then absence.
func lookupProof(ctx context.Context, look TXTLookup, domain string) ([]string, dnscheck.Result) {
	values, result := look(ctx, domainProofName(domain))
	// A name too long for DNS cannot hold a record; asking would only time out.
	old, oldResult := []string(nil), dnscheck.Absent
	if len(legacyProofPrefix+domain) <= 253 {
		old, oldResult = look(ctx, legacyProofPrefix+domain)
	}
	for _, v := range old {
		if token, ok := strings.CutPrefix(v, legacyProofValue); ok && oldResult == dnscheck.Found {
			values = append(values, domainProofValue+token)
		}
	}
	rank := map[dnscheck.Result]int{dnscheck.Found: 3, dnscheck.Temporary: 2, dnscheck.Bogus: 1, dnscheck.Absent: 0}
	if rank[oldResult] > rank[result] {
		result = oldResult
	}
	if result != dnscheck.Found {
		values = nil
	}
	return values, result
}
func domainProofText(token string) string { return domainProofValue + token }

// domainTokenLen is the length of newDomainToken's output: 32 random bytes in unpadded,
// lower-case base32.
const domainTokenLen = 52

// wellFormedDomainToken reports whether tok has newDomainToken's shape. It looks only at
// length and alphabet, never at a stored token's bytes, so it leaks nothing about one.
func wellFormedDomainToken(tok string) bool {
	if len(tok) != domainTokenLen {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// proofMatches reports whether any TXT value is the kcdx proof for token. Each value's
// form is checked first (the kcdx-v1= prefix, then the token's length and alphabet); the
// token itself is compared in constant time, and every answer is compared, so neither the
// time taken nor the order of the answers says how much of the stored token a value
// shares. Legacy values reach here already rewritten to the kcdx-v1= form by lookupProof.
func proofMatches(values []string, token string) bool {
	if !wellFormedDomainToken(token) {
		return false
	}
	want := []byte(token)
	match := 0
	for _, v := range values {
		got, ok := strings.CutPrefix(v, domainProofValue)
		if !ok || !wellFormedDomainToken(got) {
			continue
		}
		match |= subtle.ConstantTimeCompare([]byte(got), want)
	}
	return match == 1
}

func underOrAt(domain, parent string) bool {
	return domain == parent || strings.HasSuffix(domain, "."+parent)
}

func isPlatformDomain(tx *sql.Tx, domain string) (bool, error) {
	suite, err := suiteEmailDomains(settingsTx{tx})
	if err != nil {
		return false, err
	}
	for _, p := range append(slices.Clone(platformDomains), suite...) {
		if underOrAt(domain, p) {
			return true, nil
		}
	}
	return false, nil
}

// domainLookalike returns the reserved-name rule IDs the domain's labels match (owner
// answer 9: lookalike domains follow the lookalike-address rules). Brand rules and the
// org's and install's additions apply; bare role words (support, info) do not, since a
// role is not a lookalike of anyone, and neither do reservedNames. A brand that only counts
// as a word of a name counts anywhere in a label here: "appleid-login.com". A label outside
// the UTS #39 moderately restrictive mixed-script profile is a match too.
func domainLookalike(tx *sql.Tx, org, domain string) ([]string, error) {
	suffix, _ := publicsuffix.PublicSuffix(domain)
	name := strings.TrimSuffix(domain, "."+suffix)
	unicodeName, err := idna.Lookup.ToUnicode(name)
	if err != nil {
		return nil, InputError("not a domain that can be added")
	}
	policy, err := loadNamePolicy(tx, org)
	if err != nil {
		return nil, err
	}
	// The whole name (labels run together) and each label on its own, so an exact rule
	// such as "ups" or a staff addition still matches one label of mail.ups.example.
	labels := strings.Split(unicodeName, ".")
	var ids []string
	for _, part := range append([]string{unicodeName}, labels...) {
		keys, err := nameKeys(part)
		if err != nil {
			return nil, err
		}
		for _, rules := range [][]reservedRule{reservedDefaults, policy.additions} {
			for _, rule := range rules {
				if strings.HasPrefix(rule.id, "role:") || strings.HasPrefix(rule.id, reservedNamePrefix) {
					continue
				}
				rule.contains = rule.contains || rule.words
				if matchReserved(keys, rule) {
					ids = append(ids, rule.id)
				}
			}
		}
	}
	for _, label := range labels {
		if !scriptsAllowed(label) {
			ids = append(ids, "script:mixed")
			break
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// scriptsAllowed is UTS #39 section 5.2 "moderately restrictive" without the recommended
// script list: one script, Latin with Han and Japanese kana or Bopomofo or Hangul, or
// Latin with one other script that is neither Cyrillic nor Greek.
func scriptsAllowed(label string) bool {
	seen := map[string]bool{}
	for _, r := range label {
		if r < 0x80 && r != 0 {
			if unicode.IsLetter(r) {
				seen["Latin"] = true
			}
			continue
		}
		for name, table := range unicode.Scripts {
			if name != "Common" && name != "Inherited" && unicode.Is(table, r) {
				seen[name] = true
				break
			}
		}
	}
	if len(seen) <= 1 {
		return true
	}
	within := func(set ...string) bool {
		for s := range seen {
			if !slices.Contains(set, s) {
				return false
			}
		}
		return true
	}
	if within("Latin", "Han", "Hiragana", "Katakana") || within("Latin", "Han", "Bopomofo") || within("Latin", "Han", "Hangul") {
		return true
	}
	return len(seen) == 2 && seen["Latin"] && !seen["Cyrillic"] && !seen["Greek"]
}

// CustomDomainsEnabled reports the staff switch; an unreadable setting is off.
func (s *Store) CustomDomainsEnabled() bool {
	v, err := s.GetSetting(CustomDomainsSetting)
	return err == nil && v == "true"
}

func domainsEnabledTx(tx *sql.Tx) (bool, error) {
	v, err := getSetting(tx, CustomDomainsSetting)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return v == "true", err
}

// holderOrgTx admits only the active account holder of an active customer org while the
// switch is on, and returns the org's plan and holder contact.
func holderOrgTx(tx *sql.Tx, org, userID string) (plan string, err error) {
	on, err := domainsEnabledTx(tx)
	if err != nil {
		return "", err
	}
	if !on {
		return "", ErrDomainsUnavailable
	}
	err = tx.QueryRow(`SELECT o.plan FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND u.id=? AND o.kind='customer' AND o.status='active' AND u.status='active' AND NOT u.pending`, org, userID).Scan(&plan)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDomainsUnavailable
	}
	return plan, err
}

// customDomainHolderSQL is holderOrgTx's rule as one expression, for /api/auth/me. Its
// arguments are CustomDomainsSetting, the org and the user.
const customDomainHolderSQL = `EXISTS(SELECT 1 FROM system_settings ds JOIN orgs o ON o.kind='customer' AND o.status='active'
 JOIN users hu ON hu.id=o.account_holder_user_id AND hu.org_id=o.id
 WHERE ds.key=? AND ds.value='true' AND o.id=? AND hu.id=? AND hu.status='active' AND NOT hu.pending)`

const orgDomainColumns = `id,domain,state,token,created_at,expires_at,checked_at,COALESCE(verified_at,0),COALESCE(lapsed_at,0),COALESCE(release_at,0),revision,mail_status,
 COALESCE((SELECT l.label FROM domain_dkim_labels l WHERE l.binding_id=org_domains.id),''),rotation_id,rotation_at,rotation_revision,rotation_outcome,rotation_ended_at`

func (s *Store) scanOrgDomain(row interface{ Scan(...any) error }) (*OrgDomain, string, error) {
	var d OrgDomain
	var token, mail, label string
	var revision int64
	var rot domainRotation
	if err := row.Scan(&d.ID, &d.Domain, &d.State, &token, &d.CreatedAt, &d.ExpiresAt, &d.CheckedAt, &d.VerifiedAt, &d.LapsedAt, &d.ReleaseAt, &revision, &mail, &label, &rot.id, &rot.at, &rot.revision, &rot.outcome, &rot.endedAt); err != nil {
		return nil, "", err
	}
	d.Mail = domainMail(&d, revision, label, s.dkimTargetSuffix(), mail, rot, time.Now())
	d.Display, _ = idna.Lookup.ToUnicode(d.Domain)
	d.RecordName, d.RecordText = domainProofName(d.Domain), domainProofText(token)
	if d.State != DomainPending {
		d.ExpiresAt = 0
	}
	return &d, token, nil
}

// ListOrgDomains lists the org's open bindings for its account holder.
func (s *Store) ListOrgDomains(ctx context.Context, org, userID string) ([]OrgDomain, error) {
	tx, err := s.nameReadTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := holderOrgTx(tx, org, userID); err != nil {
		return nil, err
	}
	cell, err := orgMailCell(tx, s, org)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(`SELECT `+orgDomainColumns+` FROM org_domains WHERE org_id=? AND state<>'removed' ORDER BY domain`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrgDomain{}
	for rows.Next() {
		d, _, err := s.scanOrgDomain(rows)
		if err != nil {
			return nil, err
		}
		d.Setup = domainSetup(d, cell)
		out = append(out, *d)
	}
	return out, rows.Err()
}

func boundCountTx(tx *sql.Tx, org string) (int, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM org_domains WHERE org_id=? AND state IN ('verified','lapsed','releasing')`, org).Scan(&n)
	return n, err
}

// otherOrgHoldsTx reports whether another org has a binding on domain's parent chain
// (above it). A binding on the exact name is the reclaim flow's, not a refusal.
func otherOrgHoldsParentTx(tx *sql.Tx, org, domain string) (bool, error) {
	labels := strings.Split(domain, ".")
	var parents []any
	for i := 1; i < len(labels)-1; i++ {
		parents = append(parents, strings.Join(labels[i:], "."))
	}
	if len(parents) == 0 {
		return false, nil
	}
	var held bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_domains WHERE org_id<>? AND state IN ('verified','lapsed','releasing') AND domain IN (?`+
		strings.Repeat(",?", len(parents)-1)+`))`, append([]any{org}, parents...)...).Scan(&held)
	return held, err
}

func otherOrgHoldsChildTx(tx *sql.Tx, org, domain string) (bool, error) {
	var held bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_domains WHERE org_id<>? AND state IN ('verified','lapsed','releasing') AND domain LIKE ?)`,
		org, "%."+domain).Scan(&held)
	return held, err
}

// overrideRulesTx is the staff override that admits domain for org: unspent and current
// when binding is "", else the one spent on that binding or an unspent one to attach.
func overrideRulesTx(tx *sql.Tx, org, domain, binding string, now time.Time) (string, string, error) {
	var id, rules string
	var err error
	if binding == "" {
		err = tx.QueryRow(`SELECT id,rules FROM org_domain_overrides WHERE org_id=? AND domain=? AND binding_id IS NULL AND expires_at>?`, org, domain, now.Unix()).Scan(&id, &rules)
	} else {
		// The override spent on this binding, or a fresh one staff granted after a revoke.
		err = tx.QueryRow(`SELECT id,rules FROM org_domain_overrides WHERE org_id=? AND domain=? AND (binding_id=? OR binding_id IS NULL AND expires_at>?)
 ORDER BY binding_id IS NULL LIMIT 1`, org, domain, binding, now.Unix()).Scan(&id, &rules)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return id, rules, err
}

// admitNameTx is every refusal that does not depend on DNS: the platform list, another
// org's parent binding and a lookalike without its exact override. It returns the
// override to spend, if one applies.
func admitNameTx(tx *sql.Tx, org, domain, binding string, now time.Time) (string, error) {
	if platform, err := isPlatformDomain(tx, domain); err != nil || platform {
		return "", errors.Join(err, ErrDomainUnavailable)
	}
	if held, err := otherOrgHoldsParentTx(tx, org, domain); err != nil || held {
		return "", errors.Join(err, ErrDomainUnavailable)
	}
	ids, err := domainLookalike(tx, org, domain)
	if err != nil || len(ids) == 0 {
		return "", err
	}
	id, rules, err := overrideRulesTx(tx, org, domain, binding, now)
	if err != nil || id == "" || rules != strings.Join(ids, ",") {
		return "", errors.Join(err, ErrDomainUnavailable)
	}
	if binding != "" {
		if _, err := tx.Exec(`UPDATE org_domain_overrides SET binding_id=? WHERE org_id=? AND id=? AND binding_id IS NULL`, binding, org, id); err != nil {
			return "", err
		}
	}
	return id, nil
}

func domainAudit(tx *sql.Tx, org, target, action string, actor *AuditEvent, details map[string]any, now time.Time) error {
	var e AuditEvent
	if actor != nil {
		e = *actor
	}
	e.ID, e.Outcome, e.DetailsJSON = "", "success", ""
	e.Action, e.TargetType, e.TargetID = action, "custom_domain", target
	return orgAuditTx(tx, org, &e, details, now)
}

func newDomainToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])), nil
}

// AddOrgDomain issues a challenge for domain. Adding a domain another org has bound is
// allowed: proving it starts the reclaim flow.
func (s *Store) AddOrgDomain(ctx context.Context, org, userID, raw string, actor *AuditEvent) (*OrgDomain, error) {
	domain, err := NormalizeCustomDomain(raw)
	if err != nil {
		return nil, err
	}
	token, err := newDomainToken()
	if err != nil {
		return nil, err
	}
	// Every domain write takes the install-wide writer lock: bindings are unique across orgs.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	plan, err := holderOrgTx(tx, org, userID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if err := expireDomainsTx(tx, org, now); err != nil {
		return nil, err
	}
	var open, pending, recent int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM org_domains WHERE org_id=? AND domain=? AND state<>'removed'`, org, domain).Scan(&open); err != nil {
		return nil, err
	}
	if open > 0 {
		return nil, InputError("this domain is already added")
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM org_domains WHERE org_id=? AND state='pending'`, org).Scan(&pending); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM org_domains WHERE org_id=? AND created_at>?`, org, now.Add(-24*time.Hour).Unix()).Scan(&recent); err != nil {
		return nil, err
	}
	bound, err := boundCountTx(tx, org)
	if err != nil {
		return nil, err
	}
	if pending >= maxPendingDomains || recent >= maxDomainAddsDaily || bound >= domainPlanCap(plan) {
		return nil, ErrDomainLimit
	}
	override, err := admitNameTx(tx, org, domain, "", now)
	if err != nil {
		return nil, err
	}
	id := uuid.NewString()
	if _, err := domainExec(tx, `INSERT INTO org_domains(id,org_id,domain,state,token,created_at,expires_at,revision) VALUES(?,?,?,'pending',?,?,?,`+nextDomainRevisionSQL+`)`,
		id, org, domain, token, now.Unix(), now.Add(domainPendingTTL).Unix()); err != nil {
		return nil, err
	}
	details := map[string]any{"domain": domain}
	if override != "" {
		if _, err := tx.Exec(`UPDATE org_domain_overrides SET binding_id=? WHERE org_id=? AND id=?`, id, org, override); err != nil {
			return nil, err
		}
		details["override_id"] = override
	}
	if err := domainAudit(tx, org, id, "custom_domain.added", actor, details, now); err != nil {
		return nil, err
	}
	d, _, err := s.scanOrgDomain(tx.QueryRow(`SELECT `+orgDomainColumns+` FROM org_domains WHERE org_id=? AND id=?`, org, id))
	if err != nil {
		return nil, err
	}
	return d, tx.Commit()
}

// RemoveOrgDomain ends the org's binding or challenge. Mail and addresses are KyPost's and
// are never deleted here; a later binding of the same domain is a new binding.
func (s *Store) RemoveOrgDomain(ctx context.Context, org, userID, id string, actor *AuditEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := holderOrgTx(tx, org, userID); err != nil {
		return err
	}
	now := time.Now().UTC()
	var domain string
	err = tx.QueryRow(`SELECT domain FROM org_domains WHERE org_id=? AND id=? AND state<>'removed'`, org, id).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := endBindingTx(tx, org, id, now); err != nil {
		return err
	}
	if err := settleTx(tx, org, id); err != nil {
		return err
	}
	if err := domainAudit(tx, org, id, "custom_domain.removed", actor, map[string]any{"domain": domain}, now); err != nil {
		return err
	}
	return tx.Commit()
}

// endBindingTx ends a binding. A release that expires keeps release_at on the row, which
// is what makes a later claimant meet the released holder's record (bindTx); a staff
// decision or the holder's own removal settles the domain and clears it (settleTx).
// Ending a bound row reveals any remaining pending claims for that domain in SuiteDomains,
// so their revisions advance for incremental cursors.
func endBindingTx(tx *sql.Tx, org, id string, now time.Time) error {
	var domain, prevState string
	if err := tx.QueryRow(`SELECT domain,state FROM org_domains WHERE org_id=? AND id=?`, org, id).Scan(&domain, &prevState); err != nil {
		return err
	}
	if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='removed',ended_at=? WHERE org_id=? AND id=?`, now.Unix(), org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM org_domain_overrides WHERE org_id=? AND binding_id=?`, org, id); err != nil {
		return err
	}
	if prevState == DomainVerified || prevState == DomainLapsed || prevState == DomainReleasing {
		return revealPendingDomainsTx(tx, domain)
	}
	return nil
}

// revealPendingDomainsTx advances revisions of pending claims on domains that just lost a
// bound row, so incremental SuiteDomains readers whose cursor already passed those claims
// receive them when they become visible.
func revealPendingDomainsTx(tx *sql.Tx, domains ...string) error {
	for _, domain := range domains {
		pending, err := domainPairs(tx, `SELECT org_id,id FROM org_domains WHERE domain=? AND state='pending' ORDER BY id`, domain)
		if err != nil {
			return err
		}
		for _, p := range pending {
			if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+` WHERE org_id=? AND id=?`, p[0], p[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func settleTx(tx *sql.Tx, org, id string) error {
	_, err := tx.Exec(`UPDATE org_domains SET release_at=NULL WHERE org_id=? AND id=?`, org, id)
	return err
}

// expireDomainsTx closes the org's lapsed challenges.
func expireDomainsTx(tx *sql.Tx, org string, now time.Time) error {
	ids, err := scanStrings(tx.Query(`SELECT id FROM org_domains WHERE org_id=? AND state='pending' AND expires_at<=?`, org, now.Unix()))
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := endBindingTx(tx, org, id, now); err != nil {
			return err
		}
	}
	return nil
}

// VerifyOrgDomain checks the org's record now, for its holder. The DNS read happens
// before the write transaction, which must never wait on the network.
func (s *Store) VerifyOrgDomain(ctx context.Context, org, userID, id string, look TXTLookup, actor *AuditEvent) (*OrgDomain, []DomainNotice, error) {
	var domain string
	err := s.db.QueryRowContext(ctx, `SELECT domain FROM org_domains WHERE org_id=? AND id=? AND state<>'removed'`, org, id).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	values, result := lookupProof(ctx, look, domain)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	if _, err := holderOrgTx(tx, org, userID); err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	if err := expireDomainsTx(tx, org, now); err != nil {
		return nil, nil, err
	}
	notices, err := applyProofTx(tx, org, id, values, result, actor, now)
	if err != nil {
		return nil, nil, err
	}
	d, _, err := s.scanOrgDomain(tx.QueryRow(`SELECT `+orgDomainColumns+` FROM org_domains WHERE org_id=? AND id=?`, org, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	return d, notices, tx.Commit()
}

type domainRow struct {
	id, org, domain, state, token           string
	missAt, tempSince, releaseAt, reclaimAt sql.NullInt64
}

func readDomainTx(tx *sql.Tx, org, id string) (*domainRow, error) {
	r := domainRow{id: id, org: org}
	err := tx.QueryRow(`SELECT domain,state,token,miss_at,temp_since,release_at,reclaim_at FROM org_domains WHERE org_id=? AND id=?`, org, id).
		Scan(&r.domain, &r.state, &r.token, &r.missAt, &r.tempSince, &r.releaseAt, &r.reclaimAt)
	return &r, err
}

// applyProofTx moves one binding on a DNS answer (design section 1). A definitive miss
// is NXDOMAIN, no data, other values only or a DNSSEC-bogus answer; a temporary error
// changes nothing until it has lasted seven days.
func applyProofTx(tx *sql.Tx, org, id string, values []string, result dnscheck.Result, actor *AuditEvent, now time.Time) ([]DomainNotice, error) {
	r, err := readDomainTx(tx, org, id)
	if err != nil {
		return nil, err
	}
	matched := result == dnscheck.Found && proofMatches(values, r.token)
	miss := result == dnscheck.Absent || result == dnscheck.Bogus || result == dnscheck.Found && !matched
	if _, err := tx.Exec(`UPDATE org_domains SET checked_at=? WHERE org_id=? AND id=?`, now.Unix(), org, id); err != nil {
		return nil, err
	}
	switch r.state {
	case DomainPending:
		if matched {
			return bindTx(tx, r, values, actor, now)
		}
		return nil, nil
	case DomainReleasing:
		// The holder put its record back during the release: it keeps the domain, and the
		// claimant's next proof sees both records and goes to staff.
		if !matched {
			return nil, nil
		}
		// Only a binding that still passes admission and fits the plan comes back.
		if _, err := admitNameTx(tx, org, r.domain, id, now); errors.Is(err, ErrDomainUnavailable) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		if over, err := overPlanCapTx(tx, r); err != nil || over {
			return nil, err
		}
		if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='verified',release_at=NULL,miss_at=NULL,temp_since=NULL WHERE org_id=? AND id=?`, org, id); err != nil {
			return nil, err
		}
		return nil, domainAudit(tx, org, id, "custom_domain.release_cancelled", nil, map[string]any{"domain": r.domain}, now)
	case DomainVerified, DomainLapsed:
	default:
		return nil, nil
	}
	if matched {
		// A proof is not enough on its own: the binding must still pass admission (an
		// override revoked, the platform list or another org's parent binding since).
		if _, err := admitNameTx(tx, org, r.domain, id, now); errors.Is(err, ErrDomainUnavailable) {
			return refuseBindingTx(tx, r, actor, now)
		} else if err != nil {
			return nil, err
		}
		// After a downgrade, bindings past the plan's cap (newest first) lapse and end
		// after the usual 30 days; a proof cannot keep or restore them.
		if over, err := overPlanCapTx(tx, r); err != nil {
			return nil, err
		} else if over {
			return refuseBindingTx(tx, r, actor, now)
		}
		bump := ""
		if r.state == DomainLapsed {
			bump = "revision=" + nextDomainRevisionSQL + ","
		}
		if _, err := domainExec(tx, `UPDATE org_domains SET `+bump+`state='verified',miss_at=NULL,temp_since=NULL,lapsed_at=NULL WHERE org_id=? AND id=?`, org, id); err != nil {
			return nil, err
		}
		if r.state == DomainLapsed {
			return nil, domainAudit(tx, org, id, "custom_domain.restored", actor, map[string]any{"domain": r.domain}, now)
		}
		return nil, nil
	}
	if !miss {
		if !r.tempSince.Valid {
			_, err := tx.Exec(`UPDATE org_domains SET temp_since=? WHERE org_id=? AND id=?`, now.Unix(), org, id)
			return nil, err
		}
		if now.Sub(time.Unix(r.tempSince.Int64, 0)) < domainTempLimit {
			return nil, nil
		}
	} else if _, err := tx.Exec(`UPDATE org_domains SET temp_since=NULL WHERE org_id=? AND id=?`, org, id); err != nil {
		return nil, err
	}
	if !r.missAt.Valid {
		_, err := tx.Exec(`UPDATE org_domains SET miss_at=? WHERE org_id=? AND id=?`, now.Unix(), org, id)
		return nil, err
	}
	if r.state != DomainVerified || now.Sub(time.Unix(r.missAt.Int64, 0)) < domainMissConfirm {
		return nil, nil
	}
	if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='lapsed',lapsed_at=? WHERE org_id=? AND id=?`, now.Unix(), org, id); err != nil {
		return nil, err
	}
	if err := domainAudit(tx, org, id, "custom_domain.lapsed", actor, map[string]any{"domain": r.domain}, now); err != nil {
		return nil, err
	}
	return holderNotice(tx, org, "Your domain "+r.domain+" stopped verifying",
		"We could no longer find the Krotri verification record for "+r.domain+" in its DNS. Sending from it is paused. Put the record back to resume, or remove the domain.")
}

// overPlanCapTx reports whether r falls outside its org's plan cap: verified bindings
// count in the order they were verified (verified_seq, unique and rising, so bindings
// verified in the same second still have an order), and a lapsed one comes after them.
func overPlanCapTx(tx *sql.Tx, r *domainRow) (bool, error) {
	var plan string
	if err := tx.QueryRow(`SELECT plan FROM orgs WHERE id=?`, r.org).Scan(&plan); err != nil {
		return false, err
	}
	var ahead int
	err := tx.QueryRow(`SELECT COUNT(*) FROM org_domains o WHERE o.org_id=? AND o.state='verified' AND o.id<>?
 AND (?<>'verified' OR o.verified_seq<(SELECT verified_seq FROM org_domains WHERE org_id=? AND id=?))`,
		r.org, r.id, r.state, r.org, r.id).Scan(&ahead)
	return ahead >= domainPlanCap(plan), err
}

// refuseBindingTx lapses a verified binding that no longer passes admission, at once, and
// keeps a lapsed one lapsed; the 30-day end follows as for any lapse.
func refuseBindingTx(tx *sql.Tx, r *domainRow, actor *AuditEvent, now time.Time) ([]DomainNotice, error) {
	if r.state != DomainVerified {
		return nil, nil
	}
	if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='lapsed',lapsed_at=? WHERE org_id=? AND id=?`, now.Unix(), r.org, r.id); err != nil {
		return nil, err
	}
	return nil, domainAudit(tx, r.org, r.id, "custom_domain.refused", actor, map[string]any{"domain": r.domain}, now)
}

// bindTx binds a pending row whose proof matched, or starts the reclaim flow when another
// org holds the same name.
func bindTx(tx *sql.Tx, r *domainRow, values []string, actor *AuditEvent, now time.Time) ([]DomainNotice, error) {
	// The claimant org and its account holder must still be active and eligible (plan cap,
	// current admission) before anything, including another org's binding, changes.
	var plan string
	err := tx.QueryRow(`SELECT o.plan FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND o.kind='customer' AND o.status='active' AND u.status='active' AND NOT u.pending`, r.org).Scan(&plan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDomainsUnavailable
	}
	if err != nil {
		return nil, err
	}
	bound, err := boundCountTx(tx, r.org)
	if err != nil {
		return nil, err
	}
	if bound >= domainPlanCap(plan) {
		return nil, ErrDomainLimit
	}
	// A rule added since the challenge, or an override revoked, needs fresh approval.
	if _, err := admitNameTx(tx, r.org, r.domain, r.id, now); err != nil {
		return nil, err
	}
	var otherID, otherOrg, otherState, otherToken string
	err = tx.QueryRow(`SELECT id,org_id,state,token FROM org_domains WHERE domain=? AND org_id<>? AND state IN ('verified','lapsed','releasing')`, r.domain, r.org).
		Scan(&otherID, &otherOrg, &otherState, &otherToken)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// After a release, any claimant (the reclaim or a fresh challenge): if the holder that
	// was released has its record back, staff decide, as when both records were there at
	// the start. A removed row keeps release_at only when a release ended it.
	if otherID == "" {
		var oldToken string
		err := tx.QueryRow(`SELECT token FROM org_domains WHERE domain=? AND org_id<>? AND state='removed' AND release_at IS NOT NULL ORDER BY ended_at DESC LIMIT 1`,
			r.domain, r.org).Scan(&oldToken)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if oldToken != "" && proofMatches(values, oldToken) {
			return nil, domainAudit(tx, r.org, r.id, "custom_domain.review_needed", actor, map[string]any{"domain": r.domain, "reason": "both_proofs_present"}, now)
		}
	}
	if otherID != "" {
		if otherState == DomainReleasing {
			return nil, nil
		}
		if proofMatches(values, otherToken) {
			return nil, domainAudit(tx, r.org, r.id, "custom_domain.review_needed", actor, map[string]any{"domain": r.domain, "reason": "both_proofs_present"}, now)
		}
		if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='releasing',release_at=? WHERE org_id=? AND id=?`, now.Add(domainReleaseDelay).Unix(), otherOrg, otherID); err != nil {
			return nil, err
		}
		// The previous holder's log names no one from the claiming org: no actor, IP or agent.
		if err := domainAudit(tx, otherOrg, otherID, "custom_domain.releasing", nil, map[string]any{"domain": r.domain}, now); err != nil {
			return nil, err
		}
		if err := domainAudit(tx, r.org, r.id, "custom_domain.reclaim_started", actor, map[string]any{"domain": r.domain}, now); err != nil {
			return nil, err
		}
		// The scheduler keeps rechecking this challenge until it binds or expires.
		if _, err := tx.Exec(`UPDATE org_domains SET reclaim_at=? WHERE org_id=? AND id=?`, now.Unix(), r.org, r.id); err != nil {
			return nil, err
		}
		return holderNotice(tx, otherOrg, "Your domain "+r.domain+" is being claimed",
			"Another Krotri account proved control of "+r.domain+", and your verification record is gone from its DNS. Mail for the domain has stopped, and the domain leaves your account in 72 hours. If this is a mistake, put your record back and contact support now.")
	}
	if held, err := otherOrgHoldsChildTx(tx, r.org, r.domain); err != nil || held {
		if err != nil {
			return nil, err
		}
		return nil, domainAudit(tx, r.org, r.id, "custom_domain.review_needed", actor, map[string]any{"domain": r.domain, "reason": "subdomain_held"}, now)
	}
	if _, err := domainExec(tx, `UPDATE org_domains SET revision=`+nextDomainRevisionSQL+`,state='verified',verified_at=?,verified_seq=(SELECT COALESCE(MAX(verified_seq),0)+1 FROM org_domains),miss_at=NULL,temp_since=NULL WHERE org_id=? AND id=?`, now.Unix(), r.org, r.id); err != nil {
		return nil, err
	}
	if err := recordProvedTx(tx, r.domain, now); err != nil {
		return nil, err
	}
	// Other orgs' challenges for the name close; each audit stays in its own org.
	rows, err := tx.Query(`SELECT org_id,id FROM org_domains WHERE domain=? AND state='pending' AND org_id<>?`, r.domain, r.org)
	if err != nil {
		return nil, err
	}
	var closed [][2]string
	for rows.Next() {
		var o, i string
		if err := rows.Scan(&o, &i); err != nil {
			rows.Close()
			return nil, err
		}
		closed = append(closed, [2]string{o, i})
	}
	rows.Close()
	for _, c := range closed {
		if err := endBindingTx(tx, c[0], c[1], now); err != nil {
			return nil, err
		}
	}
	return nil, domainAudit(tx, r.org, r.id, "custom_domain.verified", actor, map[string]any{"domain": r.domain}, now)
}

func holderNotice(tx *sql.Tx, org, subject, body string) ([]DomainNotice, error) {
	var n DomainNotice
	err := tx.QueryRow(`SELECT u.id,u.email,u.display_name FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id WHERE o.id=?`, org).Scan(&n.User, &n.Email, &n.Name)
	if errors.Is(err, sql.ErrNoRows) || n.Email == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n.Subject = subject
	n.Body = "Hello " + n.Name + ",\r\n\r\n" + body + "\r\n"
	return []DomainNotice{n}, nil
}

// RecheckDomains is the scheduler's pass (design section 1): close expired challenges,
// end lapsed and releasing bindings that are due, then recheck up to limit bound domains
// whose last check is a day old, or an hour old after a miss. With look nil (no resolver
// configured) only the deadlines run. DNS reads happen outside
// any transaction; each binding is applied in its own.
func (s *Store) RecheckDomains(ctx context.Context, look TXTLookup, limit int) ([]DomainNotice, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if on, err := domainsEnabledTx(tx); err != nil || !on {
		return nil, err
	}
	ended, err := domainPairs(tx, `SELECT org_id,id FROM org_domains WHERE state='pending' AND expires_at<=?
 UNION ALL SELECT org_id,id FROM org_domains WHERE state='lapsed' AND lapsed_at<=?
 UNION ALL SELECT org_id,id FROM org_domains WHERE state='releasing' AND release_at<=?`,
		now.Unix(), now.Add(-domainLapseRemove).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	for _, p := range ended {
		var domain, state string
		if err := tx.QueryRow(`SELECT domain,state FROM org_domains WHERE org_id=? AND id=?`, p[0], p[1]).Scan(&domain, &state); err != nil {
			return nil, err
		}
		if err := endBindingTx(tx, p[0], p[1], now); err != nil {
			return nil, err
		}
		if state != DomainPending {
			if err := domainAudit(tx, p[0], p[1], "custom_domain.ended", nil, map[string]any{"domain": domain, "from": state}, now); err != nil {
				return nil, err
			}
		}
	}
	// A reclaim challenge is retried every pass once the old binding has ended, until it
	// binds or expires, so one temporary DNS failure cannot stall the transfer.
	// Oldest check first, so a backlog over the limit never starves a binding.
	due, err := domainPairs(tx, `SELECT org_id,id FROM (SELECT org_id,id,checked_at FROM org_domains WHERE state IN ('verified','lapsed') AND (checked_at<=? OR miss_at IS NOT NULL AND checked_at<=?)
 UNION ALL SELECT org_id,id,checked_at FROM org_domains WHERE state='releasing' AND checked_at<=?
 UNION ALL SELECT d.org_id,d.id,d.checked_at FROM org_domains d
  JOIN orgs g ON g.id=d.org_id
  JOIN users u ON u.id=g.account_holder_user_id AND u.org_id=g.id
  WHERE d.state='pending' AND d.reclaim_at IS NOT NULL AND d.checked_at<=?
  AND g.kind='customer' AND g.status='active' AND u.status='active' AND NOT u.pending
  AND NOT EXISTS(SELECT 1 FROM org_domains o WHERE o.domain=d.domain AND o.org_id<>d.org_id AND o.state='releasing')) due
 ORDER BY checked_at,id LIMIT ?`, now.Add(-domainRecheck).Unix(), now.Add(-domainMissConfirm).Unix(), now.Add(-domainMissConfirm).Unix(), now.Add(-domainMissConfirm).Unix(), limit)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	var notices []DomainNotice
	if look == nil {
		return nil, nil // no resolver: deadlines only, no DNS rechecks
	}
	for _, p := range due {
		n, err := s.recheckOne(ctx, p[0], p[1], look)
		if err != nil {
			return notices, err
		}
		notices = append(notices, n...)
	}
	return notices, nil
}

func domainPairs(tx *sql.Tx, query string, args ...any) ([][2]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var p [2]string
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) recheckOne(ctx context.Context, org, id string, look TXTLookup) ([]DomainNotice, error) {
	var domain string
	if err := s.db.QueryRowContext(ctx, `SELECT domain FROM org_domains WHERE org_id=? AND id=?`, org, id).Scan(&domain); err != nil {
		return nil, err
	}
	values, result := lookupProof(ctx, look, domain)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	notices, err := applyProofTx(tx, org, id, values, result, nil, now)
	if errors.Is(err, ErrDomainLimit) || errors.Is(err, ErrDomainUnavailable) || errors.Is(err, ErrDomainsUnavailable) {
		// A reclaim the plan, policy, or org status refuses stays pending; its check time
		// still advances, so it waits its turn behind other bindings.
		_ = tx.Rollback()
		_, err := s.db.ExecContext(ctx, `UPDATE org_domains SET checked_at=? WHERE org_id=? AND id=? AND state='pending'`, now.Unix(), org, id)
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

// SetCustomDomainsEnabled is the staff switch. Turning it off stops new adds and proofs;
// it keeps every binding.
func (p *PlatformStore) SetCustomDomainsEnabled(ctx context.Context, staff OrgID, on bool, actor *AuditEvent) error {
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return err
	}
	if err := setSetting(tx, CustomDomainsSetting, fmt.Sprint(on)); err != nil {
		return err
	}
	if err := domainAudit(tx, staff.id, CustomDomainsSetting, "custom_domain.switch", actor, map[string]any{"enabled": on}, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// DomainOverride is a stepped-up staff grant for one lookalike domain and one org.
type DomainOverride struct {
	Org    string `json:"org_id"`
	Domain string `json:"domain"`
	Reason string `json:"reason"` // older callers send it; it is dropped
	Case   string `json:"case_reference"`
}

// GrantDomainOverride admits exactly one lookalike domain for one org, for the rules it
// matches now, until an add spends it or seven days pass. It never covers the platform
// list or any refusal other than the lookalike rules.
func (p *PlatformStore) GrantDomainOverride(ctx context.Context, staff OrgID, in DomainOverride, actor *AuditEvent) (string, error) {
	domain, err := NormalizeCustomDomain(in.Domain)
	if err != nil {
		return "", err
	}
	if err := requireCaseReference(in.Case); err != nil {
		return "", err
	}
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return "", err
	}
	var customer bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='customer' AND status<>'deleted')`, in.Org).Scan(&customer); err != nil {
		return "", err
	}
	if !customer {
		return "", ErrNotFound
	}
	if platform, err := isPlatformDomain(tx, domain); err != nil || platform {
		return "", errors.Join(err, InputError("domain is not eligible for an override"))
	}
	ids, err := domainLookalike(tx, in.Org, domain)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", InputError("domain is not eligible for an override")
	}
	now := time.Now().UTC()
	id := uuid.NewString()
	if _, err := tx.Exec(`DELETE FROM org_domain_overrides WHERE org_id=? AND domain=? AND binding_id IS NULL`, in.Org, domain); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO org_domain_overrides(id,org_id,domain,rules,expires_at) VALUES(?,?,?,?,?)`,
		id, in.Org, domain, strings.Join(ids, ","), now.Add(domainOverrideTTL).Unix()); err != nil {
		return "", errors.Join(err, InputError("this domain already has an override in use; revoke it first"))
	}
	for _, org := range []string{staff.id, in.Org} {
		if err := domainAudit(tx, org, id, "custom_domain.override_granted", actor, map[string]any{
			"org_id": in.Org, "domain": domain, "rules": ids, "case_reference": in.Case}, now); err != nil {
			return "", err
		}
	}
	return id, tx.Commit()
}

// RevokeDomainOverride withdraws a grant. A verified binding it admitted lapses at once
// (sending stops); every later proof needs a current override and keeps it lapsed. inUse is
// what staff saw: a grant spent meanwhile is not withdrawn as an unused one.
func (p *PlatformStore) RevokeDomainOverride(ctx context.Context, staff OrgID, id string, inUse bool, actor *AuditEvent) error {
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return err
	}
	var org, domain string
	err = tx.QueryRow(`SELECT org_id,domain FROM org_domain_overrides WHERE id=?`, id).Scan(&org, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var binding sql.NullString
	if err := tx.QueryRow(`SELECT binding_id FROM org_domain_overrides WHERE org_id=? AND id=?`, org, id).Scan(&binding); err != nil {
		return err
	}
	if binding.Valid != inUse {
		return ErrDomainChanged
	}
	if _, err := tx.Exec(`DELETE FROM org_domain_overrides WHERE org_id=? AND id=?`, org, id); err != nil {
		return err
	}
	// The binding it admitted stops sending now, not at its next proof.
	if binding.Valid {
		r, err := readDomainTx(tx, org, binding.String)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if _, err := refuseBindingTx(tx, r, actor, time.Now().UTC()); err != nil {
				return err
			}
		}
	}
	for _, o := range []string{staff.id, org} {
		if err := domainAudit(tx, o, id, "custom_domain.override_revoked", actor, map[string]any{"org_id": org, "domain": domain}, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EndDomainBinding is staff ending a binding after review (a transfer with evidence, a
// both-proofs case, abuse), or settling a domain whose released holder put its record
// back, so a claimant can bind. The org's mail and addresses are untouched. seen is the
// state staff decided on: a claim that became verified meanwhile is never ended as a claim.
func (p *PlatformStore) EndDomainBinding(ctx context.Context, staff OrgID, id, seen, caseRef string, actor *AuditEvent) error {
	switch seen {
	case DomainPending, DomainVerified, DomainLapsed, DomainReleasing, DomainRemoved:
	default:
		return InputError("state must be the state shown in the staff list")
	}
	if err := requireCaseReference(caseRef); err != nil {
		return err
	}
	tx, err := p.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return err
	}
	// A live binding, or one a release ended whose dispute staff now settle.
	var org, domain, state string
	err = tx.QueryRow(`SELECT org_id,domain,state FROM org_domains WHERE id=? AND (state<>'removed' OR release_at IS NOT NULL)`, id).Scan(&org, &domain, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != seen {
		return ErrDomainChanged
	}
	now := time.Now().UTC()
	if state != DomainRemoved {
		if err := endBindingTx(tx, org, id, now); err != nil {
			return err
		}
	}
	if err := settleTx(tx, org, id); err != nil {
		return err
	}
	for _, o := range []string{staff.id, org} {
		if err := domainAudit(tx, o, id, "custom_domain.ended_by_staff", actor, map[string]any{
			"org_id": org, "domain": domain, "case_reference": caseRef}, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// StaffDomain is one binding in the staff view.
type StaffDomain struct {
	ID        string `json:"id"`
	Org       string `json:"org_id"`
	OrgName   string `json:"org_name"`
	Domain    string `json:"domain"`
	Display   string `json:"display"`
	State     string `json:"state"`
	CreatedAt int64  `json:"created_at"`
	CheckedAt int64  `json:"checked_at,omitempty"`
}

// StaffListDomains lists open bindings and challenges, optionally for one domain.
func (p *PlatformStore) StaffListDomains(ctx context.Context, staff OrgID, domain string, actor *AuditEvent) ([]StaffDomain, error) {
	tx, err := p.s.nameReadTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return nil, err
	}
	where, args := `d.state<>'removed'`, []any{}
	if domain != "" {
		where, args = where+` AND d.domain=?`, append(args, domain)
	}
	return staffDomainsTx(tx, where+` ORDER BY d.domain,d.created_at LIMIT 500`, args...)
}
