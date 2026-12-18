package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// What KyPost reads and reports about custom domains (design section 9, I2), and the
// domain policy other writers consult: a bound domain is the custom namespace of its org
// and never a sign-in email, recovery contact or another org's send-as address.

// nextDomainRevisionSQL is the install-wide feed revision, from a counter that outlives
// erased orgs' rows, so a revision is never handed out twice. domainExec advances it
// before any statement that takes it; every domain write holds the global writer lock.
const nextDomainRevisionSQL = `(SELECT revision FROM org_domain_feed WHERE id=1)`

func domainExec(tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	if strings.Contains(query, nextDomainRevisionSQL) {
		if _, err := tx.Exec(`UPDATE org_domain_feed SET revision=revision+1 WHERE id=1`); err != nil {
			return nil, err
		}
	}
	return tx.Exec(query, args...)
}

func migrateCustomDomainFeed(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('org_domains') WHERE name='revision'`).Scan(&n); err != nil || n == 1 {
		return err
	}
	return customDomainFeedDDL(tx, `ALTER TABLE org_domains ADD COLUMN revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE org_domains ADD COLUMN mail_status TEXT NOT NULL DEFAULT '{}';`)
}

func migrateCustomDomainFeedPostgres(tx *sql.Tx) error {
	return customDomainFeedDDL(tx, `ALTER TABLE org_domains ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE org_domains ADD COLUMN IF NOT EXISTS mail_status TEXT NOT NULL DEFAULT '{}';`)
}

func customDomainFeedDDL(tx *sql.Tx, columns string) error {
	_, err := tx.Exec(columns + `
CREATE INDEX IF NOT EXISTS org_domains_revision ON org_domains(revision,id);
UPDATE org_domains SET revision=(SELECT COUNT(*) FROM org_domains d WHERE d.created_at<org_domains.created_at OR d.created_at=org_domains.created_at AND d.id<=org_domains.id);
CREATE TABLE IF NOT EXISTS org_domain_feed (id BIGINT NOT NULL PRIMARY KEY CHECK (id=1), revision BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS proved_domains (domain TEXT PRIMARY KEY, first_proved_at BIGINT NOT NULL);
INSERT INTO proved_domains(domain,first_proved_at) SELECT domain,MIN(verified_at) FROM org_domains WHERE verified_at IS NOT NULL GROUP BY domain ON CONFLICT (domain) DO NOTHING;
INSERT INTO org_domain_feed(id,revision) SELECT 1,COALESCE(MAX(revision),0) FROM org_domains WHERE TRUE ON CONFLICT (id) DO NOTHING;`)
	return err
}

// SuiteDomain is one binding in KyPost's feed. Proof is populated only on verified
// bindings: KyPost matches it before it allocates or sends (design section 1, "Before use").
type SuiteDomain struct {
	ID         string `json:"id"`
	Org        string `json:"org_id"`
	HomeRegion string `json:"home_region"`
	Domain     string `json:"domain"`
	State      string `json:"state"`
	ProofName  string `json:"proof_name,omitempty"`
	Proof      string `json:"proof,omitempty"`
	Revision   int64  `json:"revision"`
	// LapsedAt and ReleaseAt (unix seconds) let a cache rebuilt from since=0 enforce the
	// 7-day receiving window and the release; absent when not set.
	LapsedAt  int64 `json:"lapsed_at,omitempty"`
	ReleaseAt int64 `json:"release_at,omitempty"`
}

// SuiteDomains lists bindings of the orgs KyPost is told about (as SuiteOrgs), ordered by
// (revision, id) after the cursor. Contested pending reclaim claims (for a domain already
// bound to another org) are omitted, and only verified bindings carry proof_name and proof.
// Only the kypost client is answered; an erased org's rows are gone and its org.deleted
// tombstone in /api/suite/orgs ends them.
//
// org, when set, limits the list to one org: KyPost reads it from since=0 when
// /api/suite/orgs first shows that org enabled for it, since bindings made before then
// carry revisions its cursor has already passed.
func (p *PlatformStore) SuiteDomains(clientID, org string, afterRevision int64, afterID string, limit int) ([]SuiteDomain, error) {
	if clientID != "kypost" {
		return nil, ErrNotFound
	}
	app, err := p.s.suiteAppID(clientID)
	if err != nil || app == "" {
		return []SuiteDomain{}, err
	}
	rows, err := p.s.rdb.Query(`SELECT d.id,d.org_id,o.home_region,d.domain,d.state,d.token,d.revision,COALESCE(d.lapsed_at,0),COALESCE(d.release_at,0)
 FROM org_domains d JOIN orgs o ON o.id=d.org_id
 WHERE `+suiteOrgVisibleSQL+` AND (?='' OR d.org_id=?) AND (d.revision,d.id)>(?,?) AND (?<>'' OR d.revision>?)
 AND (d.state<>'pending' OR NOT EXISTS(SELECT 1 FROM org_domains b WHERE b.domain=d.domain AND b.org_id<>d.org_id AND b.state IN ('verified','lapsed','releasing')))
 ORDER BY d.revision,d.id LIMIT ?`, app, org, org, afterRevision, afterID, afterID, afterRevision, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SuiteDomain{}
	for rows.Next() {
		var d SuiteDomain
		var token string
		if err := rows.Scan(&d.ID, &d.Org, &d.HomeRegion, &d.Domain, &d.State, &token, &d.Revision, &d.LapsedAt, &d.ReleaseAt); err != nil {
			return nil, err
		}
		if d.State == DomainVerified {
			d.ProofName, d.Proof = domainProofName(d.Domain), domainProofText(token)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DomainCell is one row of the routing table: a verified custom domain and its org's cell.
type DomainCell struct {
	Domain string `json:"domain"`
	Cell   string `json:"cell"`
}

// DomainCells is the domain → cell table (owner, 18 Dec): verified bindings of active
// customer orgs with KyPost enabled, in a cell registered for it. The cell is the org's
// home_region read at query time, so an org move changes this answer and nothing in DNS.
// cell, when set, limits it to that cell. Only the kypost client is answered.
func (p *PlatformStore) DomainCells(clientID, cell string) ([]DomainCell, error) {
	if clientID != "kypost" {
		return nil, ErrNotFound
	}
	rows, err := p.s.rdb.Query(`SELECT d.domain,o.home_region FROM org_domains d JOIN orgs o ON o.id=d.org_id JOIN app_registry a ON a.client_id=?
 WHERE d.state='verified' AND o.kind='customer' AND o.status='active' AND (?='' OR o.home_region=?)
 AND (o.all_apps OR EXISTS(SELECT 1 FROM org_apps x WHERE x.org_id=o.id AND x.app_id=a.id AND x.enabled))
 AND EXISTS(SELECT 1 FROM client_region_origins r WHERE r.client_id=a.client_id AND r.region=o.home_region)
 ORDER BY d.domain`, clientID, cell, cell)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainCell{}
	for rows.Next() {
		var d DomainCell
		if err := rows.Scan(&d.Domain, &d.Cell); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DomainMailStatus is KyPost's report on a binding: the SES identity, its Easy DKIM
// tokens, the bounce domain, and whether the cell's MX accepts the domain.
type DomainMailStatus struct {
	DKIMTokens     []string `json:"dkim_tokens"`
	Identity       string   `json:"identity"`
	DKIM           string   `json:"dkim"`
	MailFrom       string   `json:"mail_from"`
	ReceivingReady bool     `json:"receiving_ready"`
}

var sesStatuses = []string{"not_started", "pending", "success", "failed", "temporary_failure"}

func (m DomainMailStatus) valid() bool {
	if len(m.DKIMTokens) > 3 || !slices.Contains(sesStatuses, m.Identity) || !slices.Contains(sesStatuses, m.DKIM) || !slices.Contains(sesStatuses, m.MailFrom) {
		return false
	}
	for _, t := range m.DKIMTokens {
		if len(t) == 0 || len(t) > 63 || strings.Trim(t, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
			return false
		}
	}
	return true
}

// suiteDomainTx is a bound domain KyPost may report on: of an org it is told about, in a
// cell registered for it, and bound (verified, lapsed, or releasing; never pending or removed).
func suiteDomainTx(tx *sql.Tx, clientID, id string) (org string, err error) {
	if clientID != "kypost" {
		return "", ErrNotFound
	}
	err = tx.QueryRow(`SELECT d.org_id FROM org_domains d JOIN orgs o ON o.id=d.org_id JOIN app_registry a ON a.client_id=?
 WHERE d.id=? AND d.state IN ('verified','lapsed','releasing') AND o.status<>'deleted' AND (o.all_apps OR EXISTS(SELECT 1 FROM org_apps x WHERE x.org_id=o.id AND x.app_id=a.id))
 AND EXISTS(SELECT 1 FROM client_region_origins r WHERE r.client_id=a.client_id AND r.region=o.home_region)`, clientID, id).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return org, err
}

// SetDomainMailStatus stores KyPost's latest report for the holder's page.
func (s *Store) SetDomainMailStatus(ctx context.Context, clientID, id string, m DomainMailStatus) error {
	if !m.valid() {
		return InputError("invalid mail status")
	}
	if m.DKIMTokens == nil {
		m.DKIMTokens = []string{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	org, err := suiteDomainTx(tx, clientID, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_domains SET mail_status=? WHERE org_id=? AND id=?`, string(b), org, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ReportDomainMiss is KyPost's definitive miss on its live check: the binding is rechecked
// on the next scheduler pass instead of within a day.
func (s *Store) ReportDomainMiss(ctx context.Context, clientID, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	org, err := suiteDomainTx(tx, clientID, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_domains SET checked_at=0 WHERE org_id=? AND id=? AND state IN ('verified','lapsed')`, org, id); err != nil {
		return err
	}
	return tx.Commit()
}

// domainParents is domain and every parent above its registrable part.
func domainParents(domain string) []any {
	labels := strings.Split(domain, ".")
	out := []any{}
	// Never empty: a single-label domain (localhost) is its own only entry.
	for i := 0; i < max(len(labels)-1, 1); i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

func addressDomain(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	d, err := idna.Lookup.ToASCII(strings.ToLower(address[at+1:]))
	if err != nil {
		return ""
	}
	return d
}

// boundDomainOrgTx is the org holding a verified binding on exactly domain, "" when none.
func boundDomainOrgTx(tx *sql.Tx, domain string) (string, error) {
	var org string
	err := tx.QueryRow(`SELECT org_id FROM org_domains WHERE domain=? AND state='verified'`, domain).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return org, err
}

// recordProvedTx remembers that some org proved domain. proved_domains is platform data:
// org erasure deletes the binding, never this, so the reset and sign-in refusals outlive
// the org that held the domain.
func recordProvedTx(tx *sql.Tx, domain string, now time.Time) error {
	_, err := tx.Exec(`INSERT INTO proved_domains(domain,first_proved_at) VALUES(?,?) ON CONFLICT (domain) DO NOTHING`, domain, now.Unix())
	return err
}

// customHostedTx reports whether address is on, or under, a domain some org has proved
// (verified at least once, whatever became of the binding or its org): Krotri hosts or
// hosted that mail, so whoever controlled the binding controlled the mailbox. A challenge
// that was never proved blocks nothing. Such an address is never a new sign-in email or a
// recovery contact, and no reset mail goes to it.
func customHostedTx(q interface {
	QueryRow(string, ...any) *sql.Row
}, address string) (bool, error) {
	d := addressDomain(address)
	if d == "" {
		return false, nil
	}
	parents := domainParents(d)
	var hosted bool
	err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM proved_domains WHERE domain IN (?`+strings.Repeat(",?", len(parents)-1)+`))`, parents...).Scan(&hosted)
	return hosted, err
}

// EmailOnCustomDomain is customHostedTx for the reset and recovery paths.
func (s *Store) EmailOnCustomDomain(address string) (bool, error) {
	return customHostedTx(s.rdb, address)
}

// sendAsBlockedTx refuses a send-as address on, or under, a domain bound to any org: SES
// would sign it with that org's DKIM (design section 5, Send-as).
func sendAsBlockedTx(tx *sql.Tx, address string) (bool, error) {
	d := addressDomain(address)
	if d == "" {
		return false, nil
	}
	parents := domainParents(d)
	var bound bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_domains WHERE org_id<>'' AND state IN ('verified','lapsed','releasing') AND domain IN (?`+strings.Repeat(",?", len(parents)-1)+`))`, parents...).Scan(&bound)
	return bound, err
}

// withMailStatus adds KyPost's stored report, once it has sent one.
func (d *OrgDomain) withMailStatus(raw string) {
	var m DomainMailStatus
	if json.Unmarshal([]byte(raw), &m) == nil && m.Identity != "" {
		d.Mail = &m
	}
}
