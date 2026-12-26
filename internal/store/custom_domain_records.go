package store

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// Public DKIM records of custom domains (docs/SUITE-DIRECTORY.md, "Mail status, version
// 2"): the label KyPost assigns once per binding, its report on the three selectors, and
// the holder's rotation requests. KyPost owns the keys and every sending decision; nothing
// here grants a send or changes who holds a domain.

const (
	dkimKeyPrefix = "v=DKIM1; k=rsa; p="
	maxReportSeq  = 1<<53 - 1
	reportSkew    = 30 * time.Second
	// After these ages a report no longer shows anything as ready.
	signerReportAge    = 5 * time.Minute
	receivingReportAge = 10 * time.Minute
	lapsedReceiving    = 7 * 24 * time.Hour
)

var (
	ErrStaleBinding        = errors.New("the binding has another revision")
	ErrLabelConflict       = errors.New("the DKIM label is fixed or taken")
	ErrLabelMissing        = errors.New("the binding has no DKIM label")
	ErrRotationUnavailable = errors.New("the domain cannot rotate its key now")
	ErrRotationOpen        = errors.New("a rotation request is open")
	ErrRotationClosed      = errors.New("the rotation request has another outcome")
	errMailStatus          = InputError("invalid mail status")
)

// StaleReportError carries the stored report_seq, which the next report must exceed.
type StaleReportError int64

func (e StaleReportError) Error() string { return fmt.Sprintf("stale report: stored %d", int64(e)) }

func migrateDomainDKIMRecords(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('org_domains') WHERE name='rotation_id'`).Scan(&n); err != nil {
		return err
	}
	return domainDKIMRecordsDDL(tx, "", n == 0)
}

// migrateDomainDKIMRecordsPostgres waits at most pgMigration52LockTimeout for each lock, so
// readers of org_domains never queue behind it for long.
func migrateDomainDKIMRecordsPostgres(tx *sql.Tx) error {
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + pgMigration52LockTimeout + `'`); err != nil {
		return err
	}
	return domainDKIMRecordsDDL(tx, "IF NOT EXISTS ", true)
}

// domainDKIMRecordsDDL also clears version 1 reports: their readiness meant SES.
// domain_dkim_labels is platform data and outlives an erased org, so a label is never
// handed to a second binding.
func domainDKIMRecordsDDL(tx *sql.Tx, guard string, columns bool) error {
	ddl := `CREATE TABLE IF NOT EXISTS domain_dkim_labels (label TEXT PRIMARY KEY, binding_id TEXT NOT NULL UNIQUE, assigned_at BIGINT NOT NULL);
UPDATE org_domains SET mail_status='{}' WHERE mail_status<>'{}';`
	if columns {
		for _, c := range []string{`rotation_id TEXT NOT NULL DEFAULT ''`, `rotation_at BIGINT NOT NULL DEFAULT 0`, `rotation_revision BIGINT NOT NULL DEFAULT 0`,
			`rotation_outcome TEXT NOT NULL DEFAULT ''`, `rotation_ended_at BIGINT NOT NULL DEFAULT 0`} {
			ddl += "\nALTER TABLE org_domains ADD COLUMN " + guard + c + ";"
		}
	}
	_, err := tx.Exec(ddl)
	return err
}

// DomainRecord is one DKIM selector: the customer's CNAME, the public key at its end, and
// what KyPost last saw of both.
type DomainRecord struct {
	Selector           string  `json:"selector"`
	State              string  `json:"state"`
	KeyGeneration      *int64  `json:"key_generation"`
	RecordName         string  `json:"record_name"`
	RecordType         string  `json:"record_type"`
	RecordValue        string  `json:"record_value"`
	PublicKey          *string `json:"public_key"`
	DelegationCheck    string  `json:"delegation_check"`
	KeyCheck           string  `json:"key_check"`
	CheckedAt          int64   `json:"checked_at"`
	CreatedAt          int64   `json:"created_at,omitempty"`
	ActivatedAt        int64   `json:"activated_at,omitempty"`
	KeepPublishedUntil int64   `json:"keep_published_until,omitempty"`
	SwitchNotBefore    int64   `json:"switch_not_before,omitempty"`
}

// DomainMailStatus is KyPost's version 2 report on a binding.
type DomainMailStatus struct {
	Version         int            `json:"version"`
	BindingRevision int64          `json:"binding_revision"`
	ReportSeq       int64          `json:"report_seq"`
	KeyGeneration   *int64         `json:"key_generation"`
	CheckedAt       int64          `json:"checked_at"`
	Signing         string         `json:"signing"`
	ReceivingReady  *bool          `json:"receiving_ready"`
	Records         []DomainRecord `json:"records"`
}

var (
	dkimSelectors  = []string{"k1", "k2", "k3"}
	signingStates  = []string{"preparing", "awaiting_dns", "ready", "key_unavailable", "held"}
	selectorStates = []string{"active", "next", "retiring", "removable"}
	recordChecks   = []string{"not_checked", "ok", "missing", "wrong", "conflict", "invalid", "temporary_failure"}
)

// SetDKIMSuffix sets the zone customers' DKIM CNAMEs point into. Call it before the store
// serves a request.
func (s *Store) SetDKIMSuffix(suffix string) { s.dkimSuffix = suffix }

func (s *Store) dkimTargetSuffix() string {
	if s.dkimSuffix == "" {
		return config.DefaultDKIMSuffix
	}
	return s.dkimSuffix
}

// dkimCNAME is the record the customer publishes for one selector, for the binding's life.
func dkimCNAME(selector, domain, label, suffix string) (name, value string) {
	return selector + "._domainkey." + domain, selector + "." + label + "." + suffix
}

// validDKIMKey accepts only the canonical record of an RSA-2048 key.
func validDKIMKey(record string) bool {
	b64, ok := strings.CutPrefix(record, dkimKeyPrefix)
	if !ok || len(b64) > 512 {
		return false
	}
	der, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(der) != b64 {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	key, ok := pub.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 2048 || key.E != 65537 {
		return false
	}
	again, err := x509.MarshalPKIXPublicKey(key)
	return err == nil && string(again) == string(der)
}

// validate checks a report against the binding it names, and orders its records.
func (m *DomainMailStatus) validate(domain, label, suffix string, now time.Time) bool {
	latest, horizon := now.Add(reportSkew).Unix(), now.AddDate(1, 0, 0).Unix()
	past := func(t int64) bool { return t > 0 && t <= latest }
	if m.Version != 2 || m.ReportSeq < 1 || m.ReportSeq > maxReportSeq || m.KeyGeneration == nil || m.ReceivingReady == nil ||
		!past(m.CheckedAt) || !slices.Contains(signingStates, m.Signing) || len(m.Records) != len(dkimSelectors) {
		return false
	}
	slices.SortFunc(m.Records, func(a, b DomainRecord) int { return strings.Compare(a.Selector, b.Selector) })
	states, generations, keys := map[string]bool{}, map[int64]bool{}, map[string]bool{}
	var activeGeneration int64
	delegated, activeOK := true, false
	for i, r := range m.Records {
		name, value := dkimCNAME(dkimSelectors[i], domain, label, suffix)
		if r.Selector != dkimSelectors[i] || r.RecordName != name || r.RecordType != "CNAME" || r.RecordValue != value ||
			!slices.Contains(selectorStates, r.State) || r.KeyGeneration == nil || !past(r.CheckedAt) || !slices.Contains(recordChecks, r.DelegationCheck) {
			return false
		}
		idle, generation := r.State == "removable", *r.KeyGeneration
		if idle != (r.KeyCheck == "standby") || !idle && !slices.Contains(recordChecks, r.KeyCheck) ||
			idle && r.PublicKey != nil || r.KeyCheck == "ok" && r.PublicKey == nil {
			return false
		}
		if generation < 0 || generation > maxReportSeq || generation == 0 && !idle || generation > 0 && generations[generation] || !idle && states[r.State] {
			return false
		}
		generations[generation], states[r.State] = true, true
		if r.PublicKey != nil {
			if keys[*r.PublicKey] || !validDKIMKey(*r.PublicKey) {
				return false
			}
			keys[*r.PublicKey] = true
		}
		if generation > 0 != (r.CreatedAt != 0) || r.CreatedAt != 0 && !past(r.CreatedAt) || r.ActivatedAt != 0 && !past(r.ActivatedAt) {
			return false
		}
		if (r.State == "active" || r.State == "retiring") && r.ActivatedAt == 0 || (r.State == "next" || generation == 0) && r.ActivatedAt != 0 {
			return false
		}
		if r.KeepPublishedUntil < 0 || r.KeepPublishedUntil > horizon || r.State == "retiring" && r.KeepPublishedUntil == 0 ||
			r.KeepPublishedUntil != 0 && r.State != "retiring" && (!idle || generation == 0) {
			return false
		}
		if r.SwitchNotBefore < 0 || r.SwitchNotBefore > horizon || r.SwitchNotBefore != 0 && r.State != "next" {
			return false
		}
		delegated = delegated && r.DelegationCheck == "ok"
		if r.State == "active" {
			activeGeneration, activeOK = generation, r.KeyCheck == "ok"
		}
	}
	return *m.KeyGeneration == activeGeneration && (m.Signing != "ready" || activeOK && delegated)
}

// SetDomainDKIMLabel records the label KyPost chose for a binding: once, and never one any
// binding has had.
func (s *Store) SetDomainDKIMLabel(ctx context.Context, clientID, id string, revision int64, label string) error {
	if !wellFormedDomainToken(label) {
		return InputError("invalid DKIM label")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := suiteBindingTx(tx, clientID, id)
	if err != nil {
		return err
	}
	switch {
	case b.state == DomainReleasing:
		return ErrNotFound
	case b.revision != revision:
		return ErrStaleBinding
	case b.label == label:
		return nil
	case b.label != "":
		return ErrLabelConflict
	case b.state != DomainVerified:
		return ErrStaleBinding
	}
	now := time.Now().UTC()
	res, err := tx.Exec(`INSERT INTO domain_dkim_labels(label,binding_id,assigned_at) VALUES(?,?,?) ON CONFLICT (label) DO NOTHING`, label, id, now.Unix())
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrLabelConflict
	}
	if err := domainAudit(tx, b.org, id, "custom_domain.dkim_label_assigned", nil, map[string]any{"domain": b.domain}, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SetDomainMailStatus stores KyPost's latest report for the holder's page. Reports of one
// binding are ordered by report_seq, so a late or replayed one never replaces a newer one.
// The transaction holds the store's writer lock from its start, so two reports never compare
// against the same stored one.
func (s *Store) SetDomainMailStatus(ctx context.Context, clientID, id string, m DomainMailStatus) error {
	if m.Version != 2 {
		return errMailStatus
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := suiteBindingTx(tx, clientID, id)
	if err != nil {
		return err
	}
	if m.BindingRevision != b.revision {
		return ErrStaleBinding
	}
	if b.label == "" {
		return ErrLabelMissing
	}
	if !m.validate(b.domain, b.label, s.dkimTargetSuffix(), time.Now()) {
		return errMailStatus
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var stored string
	if err := tx.QueryRow(`SELECT mail_status FROM org_domains WHERE org_id=? AND id=?`, b.org, id).Scan(&stored); err != nil {
		return err
	}
	if stored == string(raw) {
		return nil
	}
	if old, ok := parseMailStatus(stored); ok && m.ReportSeq <= old.ReportSeq {
		return StaleReportError(old.ReportSeq)
	}
	if _, err := tx.Exec(`UPDATE org_domains SET mail_status=? WHERE org_id=? AND id=?`, string(raw), b.org, id); err != nil {
		return err
	}
	return tx.Commit()
}

// parseMailStatus reads a stored report. Only version 2 counts: an older replica can still
// store the version 1 shape during a rollout.
func parseMailStatus(raw string) (*DomainMailStatus, bool) {
	var m DomainMailStatus
	if json.Unmarshal([]byte(raw), &m) != nil || m.Version != 2 || m.KeyGeneration == nil || m.ReceivingReady == nil || len(m.Records) != len(dkimSelectors) {
		return nil, false
	}
	return &m, true
}

// DomainMail is what the holder sees: the three records, and readiness that only a fresh
// report about the current binding can show.
type DomainMail struct {
	Signing      string              `json:"signing"`
	SigningReady bool                `json:"signing_ready"`
	Receiving    string              `json:"receiving"`
	CheckedAt    int64               `json:"checked_at,omitempty"`
	Records      []DomainRecord      `json:"records"`
	Rotation     *DomainMailRotation `json:"rotation,omitempty"`
}

// DomainMailRotation is the holder's latest request: open, started, already_running,
// refused, or ended (the binding changed before KyPost answered).
type DomainMailRotation struct {
	Status      string `json:"status"`
	RequestedAt int64  `json:"requested_at"`
	EndedAt     int64  `json:"ended_at,omitempty"`
}

type domainRotation struct {
	id, outcome           string
	at, revision, endedAt int64
}

func (r domainRotation) open(state string, revision int64) bool {
	return r.id != "" && r.outcome == "" && r.revision == revision && state == DomainVerified
}

func domainMail(d *OrgDomain, revision int64, label, suffix, raw string, rot domainRotation, now time.Time) *DomainMail {
	if label == "" || d.State == DomainPending || d.State == DomainRemoved {
		return nil
	}
	out := &DomainMail{Signing: "not_reported", Receiving: "unknown"}
	if rot.id != "" {
		out.Rotation = &DomainMailRotation{Status: rot.outcome, RequestedAt: rot.at, EndedAt: rot.endedAt}
		if rot.open(d.State, revision) {
			out.Rotation.Status = "open"
		} else if rot.outcome == "" {
			out.Rotation.Status = "ended"
		}
	}
	m, ok := parseMailStatus(raw)
	// A report from before a change of the suffix names records that no longer count.
	if !ok || m.BindingRevision != revision || !strings.HasSuffix(m.Records[0].RecordValue, "."+label+"."+suffix) {
		for _, selector := range dkimSelectors {
			r := DomainRecord{Selector: selector, State: "removable", KeyGeneration: new(int64), RecordType: "CNAME", DelegationCheck: "not_checked", KeyCheck: "not_checked"}
			r.RecordName, r.RecordValue = dkimCNAME(selector, d.Domain, label, suffix)
			out.Records = append(out.Records, r)
		}
		return out
	}
	fresh := func(t int64, age time.Duration) bool { return now.Unix()-t <= int64(age/time.Second) }
	signer := m.CheckedAt
	for _, r := range m.Records {
		// Readiness rests on the active record and on all three delegations.
		signer = min(signer, r.CheckedAt)
		if !fresh(r.CheckedAt, signerReportAge) {
			r.DelegationCheck, r.KeyCheck = "unknown", "unknown"
		}
		out.Records = append(out.Records, r)
	}
	out.CheckedAt, out.Signing = m.CheckedAt, m.Signing
	switch {
	case !fresh(signer, signerReportAge):
		out.Signing = "unknown"
	case d.State != DomainVerified:
		out.Signing = "held"
	}
	out.SigningReady = out.Signing == "ready"
	receives := d.State == DomainVerified || d.State == DomainLapsed && fresh(d.LapsedAt, lapsedReceiving)
	switch {
	case !receives:
		out.Receiving = "not_ready"
	case !fresh(m.CheckedAt, receivingReportAge):
		out.Receiving = "unknown"
	case *m.ReceivingReady:
		out.Receiving = "ready"
	default:
		out.Receiving = "not_ready"
	}
	return out
}

// RequestDomainRotation stores the holder's request for a new DKIM key. KyPost picks it up;
// any change of the binding's revision or state ends it without a write.
func (s *Store) RequestDomainRotation(ctx context.Context, org, userID, id string, actor *AuditEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := holderOrgTx(tx, org, userID); err != nil {
		return err
	}
	var domain, state string
	var revision int64
	var labelled bool
	var rot domainRotation
	err = tx.QueryRow(`SELECT domain,state,revision,rotation_id,rotation_revision,rotation_outcome,EXISTS(SELECT 1 FROM domain_dkim_labels l WHERE l.binding_id=org_domains.id)
 FROM org_domains WHERE org_id=? AND id=? AND state<>'removed'`, org, id).Scan(&domain, &state, &revision, &rot.id, &rot.revision, &rot.outcome, &labelled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != DomainVerified || !labelled {
		return ErrRotationUnavailable
	}
	if rot.open(state, revision) {
		return ErrRotationOpen
	}
	now, request := time.Now().UTC(), uuid.NewString()
	if _, err := tx.Exec(`UPDATE org_domains SET rotation_id=?,rotation_at=?,rotation_revision=?,rotation_outcome='',rotation_ended_at=0 WHERE org_id=? AND id=?`,
		request, now.Unix(), revision, org, id); err != nil {
		return err
	}
	if err := domainAudit(tx, org, id, "custom_domain.rotation_requested", actor, map[string]any{"domain": domain, "request_id": request}, now); err != nil {
		return err
	}
	return tx.Commit()
}

// DomainRotation is one open request in KyPost's list.
type DomainRotation struct {
	Request     string `json:"request_id"`
	Domain      string `json:"domain_id"`
	Org         string `json:"org_id"`
	HomeRegion  string `json:"home_region"`
	Revision    int64  `json:"binding_revision"`
	RequestedAt int64  `json:"requested_at"`
}

// DomainRotations lists up to 500 open rotation requests KyPost could answer, oldest first.
func (p *PlatformStore) DomainRotations(clientID, cell string) ([]DomainRotation, error) {
	if clientID != "kypost" {
		return nil, ErrNotFound
	}
	rows, err := p.s.rdb.Query(`SELECT d.rotation_id,d.id,d.org_id,o.home_region,d.revision,d.rotation_at FROM org_domains d JOIN orgs o ON o.id=d.org_id JOIN app_registry a ON a.client_id=?
 WHERE d.state='verified' AND d.rotation_id<>'' AND d.rotation_outcome='' AND d.rotation_revision=d.revision AND o.kind='customer' AND o.status='active' AND (?='' OR o.home_region=?)
 AND (o.all_apps OR EXISTS(SELECT 1 FROM org_apps x WHERE x.org_id=o.id AND x.app_id=a.id AND x.enabled))
 AND EXISTS(SELECT 1 FROM client_region_origins r WHERE r.client_id=a.client_id AND r.region=o.home_region)
 ORDER BY d.rotation_at,d.rotation_id LIMIT 500`, clientID, cell, cell)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainRotation{}
	for rows.Next() {
		var r DomainRotation
		if err := rows.Scan(&r.Request, &r.Domain, &r.Org, &r.HomeRegion, &r.Revision, &r.RequestedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AnswerDomainRotation closes a rotation request with KyPost's outcome.
func (s *Store) AnswerDomainRotation(ctx context.Context, clientID, id, request, outcome string) error {
	if request == "" || !slices.Contains([]string{"started", "already_running", "refused"}, outcome) {
		return InputError("invalid rotation answer")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := suiteBindingTx(tx, clientID, id)
	if err != nil {
		return err
	}
	var rot domainRotation
	if err := tx.QueryRow(`SELECT rotation_id,rotation_revision,rotation_outcome FROM org_domains WHERE org_id=? AND id=?`, b.org, id).Scan(&rot.id, &rot.revision, &rot.outcome); err != nil {
		return err
	}
	switch {
	case rot.id != request:
		return ErrNotFound
	case rot.outcome == outcome:
		return nil
	case rot.outcome != "":
		return ErrRotationClosed
	case !rot.open(b.state, b.revision):
		return ErrNotFound
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(`UPDATE org_domains SET rotation_outcome=?,rotation_ended_at=? WHERE org_id=? AND id=?`, outcome, now.Unix(), b.org, id); err != nil {
		return err
	}
	if err := domainAudit(tx, b.org, id, "custom_domain.rotation_answered", nil, map[string]any{"domain": b.domain, "request_id": request, "outcome": outcome}, now); err != nil {
		return err
	}
	return tx.Commit()
}
