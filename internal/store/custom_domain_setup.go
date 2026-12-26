package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/dnscheck"
)

// DomainSetupRecord is a record the holder publishes beside the proof and the DKIM CNAMEs.
type DomainSetupRecord struct {
	Kind  string `json:"kind"` // mx, spf or dmarc
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// DomainRecordCheck is what public DNS says about one record right now. It is shown to the
// holder and decides nothing: KyPost makes its own checks before it sends or receives.
type DomainRecordCheck struct {
	Kind       string          `json:"kind"` // ownership, dkim, mx, spf or dmarc
	Selector   string          `json:"selector,omitempty"`
	Status     dnscheck.Status `json:"status"`
	Found      []string        `json:"found,omitempty"`
	Warning    string          `json:"warning,omitempty"`
	Suggestion string          `json:"suggestion,omitempty"`
}

// SetMailCells sets where each home region's mail goes. Call it before the store serves a
// request.
func (s *Store) SetMailCells(cells map[string]config.MailCell) { s.mailCells = cells }

func orgMailCell(tx *sql.Tx, s *Store, org string) (*config.MailCell, error) {
	var region string
	if err := tx.QueryRow(`SELECT home_region FROM orgs WHERE id=?`, org).Scan(&region); err != nil {
		return nil, err
	}
	if cell, ok := s.mailCells[region]; ok {
		return &cell, nil
	}
	return nil, nil
}

// domainSetup lists the records of a proved domain. Without a configured cell it names no MX
// or SPF rather than a guess.
func domainSetup(d *OrgDomain, cell *config.MailCell) []DomainSetupRecord {
	if d.State != DomainVerified && d.State != DomainLapsed {
		return nil
	}
	var out []DomainSetupRecord
	if cell != nil {
		out = append(out, DomainSetupRecord{"mx", d.Domain, "MX", "10 " + cell.MX + "."},
			DomainSetupRecord{"spf", d.Domain, "TXT", dnscheck.NewSPF(cell.IPs)})
	}
	return append(out, DomainSetupRecord{"dmarc", "_dmarc." + d.Domain, "TXT", dnscheck.DefaultDMARC})
}

// CheckDomainRecords reads the holder's records from public DNS. It changes nothing, and
// no DNS read runs inside a transaction.
func (s *Store) CheckDomainRecords(ctx context.Context, org, userID, id string, dns dnscheck.Reader) ([]DomainRecordCheck, error) {
	d, token, cell, err := s.domainForCheck(ctx, org, userID, id)
	if err != nil {
		return nil, err
	}
	var jobs []func() DomainRecordCheck
	add := func(kind, selector string, check func() dnscheck.Check) {
		jobs = append(jobs, func() DomainRecordCheck {
			c := check()
			return DomainRecordCheck{Kind: kind, Selector: selector, Status: c.Status, Found: c.Found, Warning: c.Warning, Suggestion: c.Suggest}
		})
	}
	add("ownership", "", func() dnscheck.Check {
		values, res := lookupProof(ctx, dns.TXT, d.Domain)
		switch {
		case res == dnscheck.Temporary:
			return dnscheck.Check{Status: dnscheck.StatusUnknown}
		case res == dnscheck.Bogus:
			return dnscheck.Check{Status: dnscheck.StatusInvalid}
		case proofMatches(values, token):
			return dnscheck.Check{Status: dnscheck.StatusOK}
		}
		// Another value there may be another account's proof, so it is not shown.
		return dnscheck.Check{Status: dnscheck.StatusMissing}
	})
	if d.Mail != nil {
		for _, r := range d.Mail.Records {
			add("dkim", r.Selector, func() dnscheck.Check { return dnscheck.CheckCNAME(ctx, dns, r.RecordName, r.RecordValue) })
		}
	}
	if cell != nil {
		add("mx", "", func() dnscheck.Check { return dnscheck.CheckMX(ctx, dns, d.Domain, cell.MX) })
		add("spf", "", func() dnscheck.Check { return dnscheck.CheckSPF(ctx, dns, d.Domain, cell.IPs) })
	}
	add("dmarc", "", func() dnscheck.Check { return dnscheck.CheckDMARC(ctx, dns, d.Domain) })
	out := make([]DomainRecordCheck, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Go(func() { out[i] = job() })
	}
	wg.Wait()
	return out, ctx.Err()
}

func (s *Store) domainForCheck(ctx context.Context, org, userID, id string) (*OrgDomain, string, *config.MailCell, error) {
	tx, err := s.nameReadTx(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	defer tx.Rollback()
	if _, err := holderOrgTx(tx, org, userID); err != nil {
		return nil, "", nil, err
	}
	d, token, err := s.scanOrgDomain(tx.QueryRow(`SELECT `+orgDomainColumns+` FROM org_domains WHERE org_id=? AND id=? AND state IN ('verified','lapsed')`, org, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil, ErrNotFound
	}
	if err != nil {
		return nil, "", nil, err
	}
	cell, err := orgMailCell(tx, s, org)
	return d, token, cell, err
}

// StaffDomainOverride is a lookalike grant that is waiting or in use.
type StaffDomainOverride struct {
	ID        string `json:"id"`
	Org       string `json:"org_id"`
	OrgName   string `json:"org_name"`
	Domain    string `json:"domain"`
	ExpiresAt int64  `json:"expires_at"`
	InUse     bool   `json:"in_use"`
}

// DomainReview is a proved challenge that cannot bind until staff decide between it and
// its holders. Ending one side settles it.
type DomainReview struct {
	StaffDomain
	Reason    string        `json:"reason"` // both_proofs_present or subdomain_held
	SeenAt    int64         `json:"seen_at"`
	ExpiresAt int64         `json:"expires_at"`
	Holders   []StaffDomain `json:"holders"`
}

const (
	staffDomainSQL = `SELECT d.id,d.org_id,o.name,d.domain,d.state,d.created_at,d.checked_at FROM org_domains d JOIN orgs o ON o.id=d.org_id WHERE `
	maxReviews     = 100
)

func staffDomainsTx(tx *sql.Tx, where string, args ...any) ([]StaffDomain, error) {
	rows, err := tx.Query(staffDomainSQL+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StaffDomain{}
	for rows.Next() {
		var d StaffDomain
		if err := rows.Scan(&d.ID, &d.Org, &d.OrgName, &d.Domain, &d.State, &d.CreatedAt, &d.CheckedAt); err != nil {
			return nil, err
		}
		d.Display, _ = idna.Lookup.ToUnicode(d.Domain)
		out = append(out, d)
	}
	return out, rows.Err()
}

// StaffDomainWork lists the open review cases, oldest challenge first, and the overrides.
func (p *PlatformStore) StaffDomainWork(ctx context.Context, staff OrgID, actor *AuditEvent) ([]DomainReview, []StaffDomainOverride, error) {
	tx, err := p.s.nameReadTx(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	if err := verifyNameStaffTx(tx, staff, actor); err != nil {
		return nil, nil, err
	}
	now := time.Now().Unix()
	reviews, err := openReviewsTx(tx, now, maxReviews)
	if err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(`SELECT v.id,v.org_id,o.name,v.domain,v.expires_at,v.binding_id IS NOT NULL FROM org_domain_overrides v JOIN orgs o ON o.id=v.org_id
 WHERE v.binding_id IS NOT NULL OR v.expires_at>? ORDER BY v.domain,v.id LIMIT 500`, now)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	overrides := []StaffDomainOverride{}
	for rows.Next() {
		var v StaffDomainOverride
		if err := rows.Scan(&v.ID, &v.Org, &v.OrgName, &v.Domain, &v.ExpiresAt, &v.InUse); err != nil {
			return nil, nil, err
		}
		overrides = append(overrides, v)
	}
	return reviews, overrides, rows.Err()
}

// openReviewsTx lists up to limit cases that still have a holder. It reads on past claims
// whose holder has gone, so those never hide a later case.
func openReviewsTx(tx *sql.Tx, now int64, limit int) ([]DomainReview, error) {
	reviews := []DomainReview{}
	var after StaffDomain
	for {
		claims, err := staffDomainsTx(tx, `d.state='pending' AND d.expires_at>? AND (d.created_at>? OR (d.created_at=? AND d.id>?)) AND EXISTS(SELECT 1 FROM audit_events a
 WHERE a.org_id=d.org_id AND a.target_id=d.id AND a.action='custom_domain.review_needed') ORDER BY d.created_at,d.id LIMIT ?`,
			now, after.CreatedAt, after.CreatedAt, after.ID, limit)
		if err != nil {
			return nil, err
		}
		for _, c := range claims {
			r, err := reviewTx(tx, c)
			if err != nil {
				return nil, err
			}
			// The holder has gone since: the next check binds the challenge, so staff have
			// nothing to decide.
			if len(r.Holders) == 0 {
				continue
			}
			if reviews = append(reviews, r); len(reviews) == limit {
				return reviews, nil
			}
		}
		if len(claims) < limit {
			return reviews, nil
		}
		after = claims[len(claims)-1]
	}
}

func reviewTx(tx *sql.Tx, c StaffDomain) (DomainReview, error) {
	r := DomainReview{StaffDomain: c}
	var details string
	var seen time.Time
	if err := tx.QueryRow(`SELECT details_json,created_at FROM audit_events WHERE org_id=? AND target_id=? AND action='custom_domain.review_needed'
 ORDER BY created_at DESC,id DESC LIMIT 1`, c.Org, c.ID).Scan(&details, &seen); err != nil {
		return r, err
	}
	var d struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(details), &d); err != nil {
		return r, err
	}
	r.Reason, r.SeenAt = d.Reason, seen.Unix()
	if err := tx.QueryRow(`SELECT expires_at FROM org_domains WHERE org_id=? AND id=?`, c.Org, c.ID).Scan(&r.ExpiresAt); err != nil {
		return r, err
	}
	var err error
	r.Holders, err = reviewHoldersTx(tx, c, r.Reason)
	return r, err
}

// reviewHoldersTx finds who stands in the way of a claim, by the same rules as bindTx.
func reviewHoldersTx(tx *sql.Tx, c StaffDomain, reason string) ([]StaffDomain, error) {
	if reason == "subdomain_held" {
		return staffDomainsTx(tx, `d.org_id<>? AND d.state IN ('verified','lapsed','releasing') AND d.domain LIKE ? ORDER BY d.domain LIMIT 50`,
			c.Org, "%."+c.Domain)
	}
	bound, err := staffDomainsTx(tx, `d.org_id<>? AND d.domain=? AND d.state IN ('verified','lapsed','releasing')`, c.Org, c.Domain)
	if err != nil {
		return nil, err
	}
	if len(bound) > 0 {
		if bound[0].State == DomainReleasing {
			return nil, nil
		}
		return bound, nil
	}
	return staffDomainsTx(tx, `d.org_id<>? AND d.domain=? AND d.state='removed' AND d.release_at IS NOT NULL ORDER BY d.ended_at DESC LIMIT 1`, c.Org, c.Domain)
}
