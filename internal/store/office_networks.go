package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/google/uuid"
)

// Per-org office networks (spec docs/superpowers/specs/2026-12-19-org-office-networks-design.md,
// contract docs/OFFICE-NETWORKS.md). This file holds the ranges, their verification and
// lifecycle; office_denylist.go holds the deny-list reference data. Nothing here holds a
// visitor address: a range is org configuration, and evidence is (range, user, day).

// Office network states (spec §1.1).
const (
	OfficePending   = "pending"
	OfficeVerified  = "verified"
	OfficeLapsed    = "lapsed"
	OfficeSuspended = "suspended"
)

// Office network origins.
const (
	OfficeOriginOrgAdmin     = "org_admin"
	OfficeOriginStaffInterim = "staff_interim"
)

// Office network limits (spec §1.2, §2.2, §2.4, §4.2).
const (
	OfficeMaxRanges        = 8
	OfficeMaxPending       = 4
	OfficeMaxRangesCeiling = 32
	OfficeLabelMax         = 48
	OfficePendingLife      = 14 * 24 * time.Hour
	OfficeLapseAfter       = 30 * 24 * time.Hour
	OfficeLapseDelete      = 90 * 24 * time.Hour
	// OfficeEvidenceMembers is N's ceiling: N = min(3, active members).
	OfficeEvidenceMembers = 3
	OfficeEvidenceDays    = 2
	// OfficeBudgetCeilingMax is the platform ceiling, login:org_all / 8 (spec §4.2, Q6).
	OfficeBudgetCeilingMax = 500
	officeBudgetMin        = 25
	officeBudgetDefaultMax = 300
	// OfficeSuspendReasonMax bounds a staff suspension reason (opaque, a ticket reference).
	OfficeSuspendReasonMax = 64
	// officeSupportRefMax bounds the opaque support-system id.
	officeSupportRefMax = 64
)

// OfficeNetworksRevisionSetting is the system_settings counter every range write bumps;
// replicas poll it to rebuild their index (spec §6.2).
const OfficeNetworksRevisionSetting = "office_networks_revision"

// DefaultOfficeBudget is B's default for an org: clamp(ceil(1.5 × max_seats), 25, 300).
func DefaultOfficeBudget(maxSeats int64) int64 {
	b := int64(math.Ceil(1.5 * float64(maxSeats)))
	return min(max(b, officeBudgetMin), officeBudgetDefaultMax)
}

var (
	// ErrOfficeNotEligible: the org may not hold office networks (not an active Business
	// customer org, or its account holder is not active with a second factor).
	ErrOfficeNotEligible = errors.New("store: organisation not eligible for office networks")
	// ErrOfficeDenyUnavailable: the deny list is not fresh enough to declare or verify.
	ErrOfficeDenyUnavailable = errors.New("store: office deny list unavailable")
	// ErrOfficeSecondApprover: the interim approval needs a different staff administrator.
	ErrOfficeSecondApprover = errors.New("store: a second staff administrator must approve")
	// ErrOfficeNotHolder: the caller is not the org's active account holder.
	ErrOfficeNotHolder = errors.New("store: only the account holder may confirm")
	// ErrOfficeNotInside: the confirmation did not come from inside the range. Answered the
	// same whether the range exists or not.
	ErrOfficeNotInside = errors.New("store: not inside the network")
	// ErrOfficeState: the range is not in a state that allows the step.
	ErrOfficeState = errors.New("store: office network state does not allow this")
	// ErrOfficeStepUp: no live second-factor grant for this operation.
	ErrOfficeStepUp = errors.New("store: second-factor step-up required")
	// ErrOfficeRevision: If-Match names an older revision.
	ErrOfficeRevision = errors.New("store: office network changed")
)

// OfficeRefusal is a declaration the rules refuse, with its spec §5.1 reason.
type OfficeRefusal struct{ Reason string }

func (e *OfficeRefusal) Error() string { return "store: office network refused: " + e.Reason }

// Refusal reasons the store decides; parsing and the deny list give the others.
const (
	OfficeRefusedUnavailable = "unavailable" // overlaps another org's pending or verified range
	OfficeRefusedLimit       = "limit"
	OfficeRefusedDuplicate   = "duplicate"
	OfficeRefusedLabel       = "label"
)

// OfficeDenyCheck returns the deny category a prefix overlaps, or "" when it is clear. A
// nil check means the deny list is not fresh: declaration and verification are refused.
type OfficeDenyCheck func(netip.Prefix) string

// OfficeNetwork is one declared range.
type OfficeNetwork struct {
	ID              string                `json:"id"`
	OrgID           string                `json:"orgId,omitempty"`
	Prefix          string                `json:"prefix"`
	Family          int                   `json:"family"`
	Bits            int                   `json:"bits"`
	Label           string                `json:"label"`
	State           string                `json:"state"`
	Origin          string                `json:"origin"`
	CreatedBy       string                `json:"-"`
	AttestedBy      string                `json:"-"`
	AttestedAt      *time.Time            `json:"attestedAt,omitempty"`
	ConfirmedBy     string                `json:"-"`
	ConfirmedAt     *time.Time            `json:"confirmedAt,omitempty"`
	CreatedAt       time.Time             `json:"createdAt"`
	VerifyBy        *time.Time            `json:"verifyBy,omitempty"`
	VerifiedAt      *time.Time            `json:"verifiedAt,omitempty"`
	VerifiedBy      string                `json:"-"`
	LapsedAt        *time.Time            `json:"lapsedAt,omitempty"`
	LastSeenOn      string                `json:"lastSeenOn,omitempty"`
	SuspendedReason string                `json:"suspendedReason,omitempty"`
	Revision        int64                 `json:"revision"`
	Request         *OfficeNetworkRequest `json:"request,omitempty"`
	Evidence        OfficeEvidence        `json:"evidence"`
}

// Org is the range's org, for its OrgStore.
func (n *OfficeNetwork) Org() OrgID { return OrgID{n.OrgID} }

// OfficeNetworkRequest is the interim staff path's record (spec §2.5).
type OfficeNetworkRequest struct {
	SupportRef        string     `json:"supportRef"`
	RequestedBy       string     `json:"requestedBy,omitempty"`
	StaffActor        string     `json:"staffActor,omitempty"`
	StaffApprover     string     `json:"staffApprover,omitempty"`
	HolderConfirmedAt *time.Time `json:"holderConfirmedAt,omitempty"`
}

// OfficeEvidence is a pending range's progress, as counts only (spec §1.4).
type OfficeEvidence struct {
	Members       int `json:"members"`
	MembersNeeded int `json:"membersNeeded"`
	Days          int `json:"days"`
	DaysNeeded    int `json:"daysNeeded"`
}

// Complete reports whether the counts meet the rule.
func (e OfficeEvidence) Complete() bool {
	return e.Members >= e.MembersNeeded && e.Days >= e.DaysNeeded
}

func officeNetworksSQL(ts, num string) string {
	return `CREATE TABLE IF NOT EXISTS org_office_networks (
 id TEXT PRIMARY KEY,
 org_id TEXT NOT NULL REFERENCES orgs(id),
 prefix TEXT NOT NULL,
 family ` + num + ` NOT NULL CHECK (family IN (4,6)),
 bits ` + num + ` NOT NULL,
 label TEXT NOT NULL DEFAULT '' CHECK (length(label)<=` + strconv.Itoa(OfficeLabelMax) + `),
 state TEXT NOT NULL CHECK (state IN ('pending','verified','lapsed','suspended')),
 origin TEXT NOT NULL CHECK (origin IN ('org_admin','staff_interim')),
 created_by TEXT NOT NULL,
 attested_by TEXT, attested_at ` + ts + `,
 confirmed_by TEXT, confirmed_at ` + ts + `,
 created_at ` + ts + ` NOT NULL,
 verify_by ` + ts + `, verified_at ` + ts + `, verified_by TEXT,
 lapsed_at ` + ts + `,
 last_seen_on TEXT,
 suspended_by TEXT, suspended_reason TEXT, suspended_from TEXT,
 verify_refused TEXT,
 revision ` + num + ` NOT NULL,
 UNIQUE (org_id, prefix),
 CHECK ((family=4 AND bits BETWEEN 24 AND 32) OR (family=6 AND bits BETWEEN 48 AND 64)));
CREATE INDEX IF NOT EXISTS org_office_networks_state ON org_office_networks(state);
CREATE TABLE IF NOT EXISTS org_office_network_evidence (
 network_id TEXT NOT NULL REFERENCES org_office_networks(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, day TEXT NOT NULL,
 PRIMARY KEY (network_id, user_id, day));
CREATE TABLE IF NOT EXISTS org_office_network_requests (
 network_id TEXT PRIMARY KEY REFERENCES org_office_networks(id) ON DELETE CASCADE,
 support_ref TEXT NOT NULL, requested_by TEXT NOT NULL, staff_actor TEXT NOT NULL,
 staff_approver TEXT, holder_confirmed_at ` + ts + `);
CREATE TABLE IF NOT EXISTS office_denylist (
 source TEXT NOT NULL, prefix TEXT NOT NULL, PRIMARY KEY (source, prefix));
CREATE TABLE IF NOT EXISTS office_denylist_sources (
 source TEXT PRIMARY KEY, fetched_at ` + ts + ` NOT NULL, digest TEXT NOT NULL);
`
}

var officeOrgColumns = [][2]string{
	{"office_budget", "CHECK (office_budget IS NULL OR office_budget BETWEEN 0 AND " + strconv.Itoa(OfficeBudgetCeilingMax) + ")"},
	{"office_budget_ceiling", "CHECK (office_budget_ceiling IS NULL OR office_budget_ceiling BETWEEN 0 AND " + strconv.Itoa(OfficeBudgetCeilingMax) + ")"},
	{"office_networks_max", "CHECK (office_networks_max IS NULL OR office_networks_max BETWEEN 0 AND " + strconv.Itoa(OfficeMaxRangesCeiling) + ")"},
}

func officeNetworkTriggers(now string) []tenancyTrigger {
	r := tenancyRefusals(now)
	return []tenancyTrigger{
		{"org_office_networks_org_exists", "BEFORE INSERT", "org_office_networks", r["org_missing"], msgOrgMissing},
		{"org_office_networks_org_immutable", "BEFORE UPDATE OF org_id", "org_office_networks", r["org_changed"], msgOrgChanged},
	}
}

// migrateOfficeNetworks (schema version 57, org_office_networks) adds the org office
// network tables, the deny-list reference tables and the three orgs columns. A re-run
// finds each column and skips it. The decoy tables are not here: login_decoys comes with
// the login/start equal-work change, webauthn_challenge_decoys with Tier 1.
func migrateOfficeNetworks(tx *sql.Tx) error {
	for _, c := range officeOrgColumns {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('orgs') WHERE name=?`, c[0]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE orgs ADD COLUMN ` + c[0] + ` INTEGER ` + c[1]); err != nil {
				return err
			}
		}
	}
	var b strings.Builder
	b.WriteString(officeNetworksSQL("DATETIME", "INTEGER"))
	for _, t := range officeNetworkTriggers("unixepoch()") {
		b.WriteString(sqliteTriggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

func migrateOfficeNetworksPostgres(tx *sql.Tx) error {
	var b strings.Builder
	for _, c := range officeOrgColumns {
		b.WriteString(`ALTER TABLE orgs ADD COLUMN IF NOT EXISTS ` + c[0] + ` BIGINT ` + c[1] + ";\n")
	}
	b.WriteString(officeNetworksSQL("TIMESTAMPTZ", "BIGINT"))
	for _, t := range officeNetworkTriggers(`extract(epoch from now())`) {
		b.WriteString(pgTriggerSQL(t, t.refusal))
	}
	_, err := tx.Exec(b.String())
	return err
}

// DeleteErasedOrgOfficeNetworks deletes the office ranges of erased orgs; their evidence
// and requests cascade. deleteOrgTx already empties them: this removes what an erasure by a
// replica that predates the office tables left behind during a rolling upgrade. It is one
// idempotent pass, run by housekeeping on every replica: a read on Store.rdb, and only for
// an erased org that still has ranges, a range write that deletes them and raises
// office_networks_revision, so every replica drops them from its index on its next poll.
func (s *Store) DeleteErasedOrgOfficeNetworks() error {
	rows, err := s.rdb.Query(`SELECT DISTINCT n.org_id FROM org_office_networks n JOIN orgs o ON o.id=n.org_id WHERE o.status='deleted' ORDER BY n.org_id`)
	if err != nil {
		return err
	}
	var orgs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		orgs = append(orgs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, org := range orgs {
		if err := s.deleteErasedOrgOfficeNetworks(org); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) deleteErasedOrgOfficeNetworks(org string) error {
	tx, err := s.beginOfficeWrite(context.Background(), org)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM org_office_networks WHERE org_id=? AND org_id IN (SELECT id FROM orgs WHERE status='deleted')`, org)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return nil
	}
	if _, err := nextOfficeRevisionTx(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// officeDay is the evidence and last_seen_on granularity: a UTC calendar day.
func officeDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// ValidOfficeLabel checks a display label: at most 48 printable characters, no control,
// format, surrogate or private-use characters, no whitespace but the plain space.
func ValidOfficeLabel(label string) bool {
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > OfficeLabelMax || strings.TrimSpace(label) != label {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) || unicode.Is(unicode.Cs, r) || (unicode.IsSpace(r) && r != ' ') {
			return false
		}
	}
	return true
}

func validOpaqueRef(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.:#", r)) {
			return false
		}
	}
	return true
}

// ValidOfficeSupportRef checks an opaque support-system id: no free text (spec §1.1).
func ValidOfficeSupportRef(s string) bool { return validOpaqueRef(s, officeSupportRefMax) }

// ValidOfficeSuspendReason checks a suspension reason: an opaque code or ticket id.
func ValidOfficeSuspendReason(s string) bool { return validOpaqueRef(s, OfficeSuspendReasonMax) }

// beginOfficeWrite opens an org writer for org (X4: the writer key shared and the org key
// exclusive, in one statement before any data statement), then takes the narrow global
// office_networks key (X4 rule 4), which serialises the cross-org overlap and count
// invariants and the revision counter. SQLite has its single writer.
func (s *Store) beginOfficeWrite(ctx context.Context, org string) (*sql.Tx, error) {
	tx, err := s.beginOrgWrite(pgdialect.WithLockCaller(ctx, pgdialect.LockOfficeNetworks), org)
	if err != nil {
		return nil, err
	}
	if s.postgres {
		hi, lo := pgdialect.RequestLockKey(s.writerKey, "", "office_networks")
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?, ?)`, hi, lo); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	return tx, nil
}

// officeWrite runs fn as a range write with its audit row(s) in one transaction.
func (o *OrgStore) officeWrite(audit *AuditEvent, fn func(tx *sql.Tx) error) error {
	o.s.prepareAuditForWrite(audit)
	tx, err := o.s.beginOfficeWrite(context.Background(), string(o.org))
	if err != nil {
		return err
	}
	return commitAuditedWrite(tx, string(o.org), audit, fn)
}

// nextOfficeRevisionTx bumps the install-wide revision. Every caller holds the
// office_networks key (or SQLite's writer), so increments never race.
func nextOfficeRevisionTx(tx *sql.Tx) (int64, error) {
	var raw string
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'0')`, OfficeNetworksRevisionSetting).Scan(&raw); err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("store: %s: %w", OfficeNetworksRevisionSetting, err)
	}
	n++
	return n, setSetting(tx, OfficeNetworksRevisionSetting, strconv.FormatInt(n, 10))
}

// OfficeNetworksRevision reads the install-wide revision counter.
func (s *Store) OfficeNetworksRevision() (int64, error) {
	var raw string
	if err := s.rdb.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'0')`, OfficeNetworksRevisionSetting).Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

func officeAuditDetails(audit *AuditEvent, details map[string]any) {
	if audit == nil {
		return
	}
	// Keep what the caller put there (a deny category, say); the store's keys win.
	merged := map[string]any{}
	if audit.DetailsJSON != "" {
		_ = json.Unmarshal([]byte(audit.DetailsJSON), &merged)
	}
	for k, v := range details {
		merged[k] = v
	}
	b, _ := json.Marshal(merged)
	audit.DetailsJSON = string(b)
}

// recordExtraAuditTx writes a second audit row in the same transaction: the interim
// path's activation row beside system.office_network_verified (spec §2.5).
func (s *Store) recordExtraAuditTx(tx *sql.Tx, org string, e *AuditEvent) error {
	s.prepareAuditForWrite(e)
	return recordAuditInOrgTx(tx, org, e)
}

// officeOrgTx checks the org may hold office networks: an active Business customer org
// whose account holder is active, activated and has a second factor (Q1, §2.5). It returns
// the holder and the org's range limit.
func officeOrgTx(tx *sql.Tx, org string) (holder string, maxRanges int, err error) {
	var max sql.NullInt64
	err = tx.QueryRow(`SELECT u.id, o.office_networks_max FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND o.kind='`+customerKind+`' AND o.status='active' AND o.plan='business'
 AND u.status='active' AND NOT u.pending AND (u.ends_at IS NULL OR u.ends_at>?)
 AND EXISTS(SELECT 1 FROM enrolled_factors_v2 f WHERE f.user_id=u.id)`, org, time.Now().Unix()).Scan(&holder, &max)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrOfficeNotEligible
	}
	if err != nil {
		return "", 0, err
	}
	maxRanges = OfficeMaxRanges
	if max.Valid {
		maxRanges = int(max.Int64)
	}
	return holder, maxRanges, nil
}

// officeOverlapTx refuses p when it overlaps another org's pending or verified range
// ("unavailable", never naming it), or any range of this org ("duplicate"). The caller
// holds the office_networks key, so no concurrent write can slip past.
func officeOverlapTx(tx *sql.Tx, org, selfID string, p netip.Prefix) error {
	rows, err := tx.Query(`SELECT id, org_id, prefix, state FROM org_office_networks WHERE family=?`, familyOf(p))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, owner, prefix, state string
		if err := rows.Scan(&id, &owner, &prefix, &state); err != nil {
			return err
		}
		q, err := netip.ParsePrefix(prefix)
		if err != nil || id == selfID || !q.Overlaps(p) {
			continue
		}
		if owner == org {
			return &OfficeRefusal{OfficeRefusedDuplicate}
		}
		if state == OfficePending || state == OfficeVerified {
			return &OfficeRefusal{OfficeRefusedUnavailable}
		}
	}
	return rows.Err()
}

func familyOf(p netip.Prefix) int {
	if p.Addr().Is4() {
		return 4
	}
	return 6
}

// OfficeNetworkInput is a staff administrator's interim request (spec §2.5 step 2).
type OfficeNetworkInput struct {
	Prefix     netip.Prefix
	Label      string
	SupportRef string
	StaffActor string
}

// StaffRequestOfficeNetwork records an interim range as pending, on the account holder's
// request through support. The staff administrator must meet the D14 rules. The range must
// be clear of the deny list (deny nil: the list is stale, ErrOfficeDenyUnavailable) and of
// every other org's pending or verified range, within the org's counts. The audit row is
// staff.office_network_requested.
func (o *OrgStore) StaffRequestOfficeNetwork(in OfficeNetworkInput, deny OfficeDenyCheck, audit *AuditEvent) (*OfficeNetwork, error) {
	if !ValidOfficeLabel(in.Label) {
		return nil, &OfficeRefusal{OfficeRefusedLabel}
	}
	if !ValidOfficeSupportRef(in.SupportRef) {
		return nil, &OfficeRefusal{"support_ref"}
	}
	p := in.Prefix.Masked()
	if deny == nil {
		return nil, ErrOfficeDenyUnavailable
	}
	if reason := deny(p); reason != "" {
		return nil, &OfficeRefusal{reason}
	}
	var out *OfficeNetwork
	err := o.officeWrite(audit, func(tx *sql.Tx) error {
		now := rowTime()
		holder, maxRanges, err := officeOrgTx(tx, string(o.org))
		if err != nil {
			return err
		}
		if err := checkResetParticipant(tx, in.StaffActor, now, ErrRequesterNotEligible); err != nil {
			return err
		}
		var total, pending int
		if err := tx.QueryRow(`SELECT count(*), COALESCE(SUM(CASE WHEN state='pending' THEN 1 ELSE 0 END),0) FROM org_office_networks WHERE org_id=?`, o.org).Scan(&total, &pending); err != nil {
			return err
		}
		if total >= maxRanges || pending >= OfficeMaxPending {
			return &OfficeRefusal{OfficeRefusedLimit}
		}
		if err := officeOverlapTx(tx, string(o.org), "", p); err != nil {
			return err
		}
		rev, err := nextOfficeRevisionTx(tx)
		if err != nil {
			return err
		}
		verifyBy := now.Add(OfficePendingLife)
		n := &OfficeNetwork{ID: uuid.NewString(), OrgID: string(o.org), Prefix: p.String(), Family: familyOf(p), Bits: p.Bits(), Label: in.Label,
			State: OfficePending, Origin: OfficeOriginStaffInterim, CreatedBy: in.StaffActor, CreatedAt: now, VerifyBy: &verifyBy, Revision: rev,
			Request: &OfficeNetworkRequest{SupportRef: in.SupportRef, RequestedBy: holder, StaffActor: in.StaffActor}}
		if _, err := tx.Exec(`INSERT INTO org_office_networks(id,org_id,prefix,family,bits,label,state,origin,created_by,created_at,verify_by,revision)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, n.ID, o.org, n.Prefix, n.Family, n.Bits, n.Label, n.State, n.Origin, n.CreatedBy, now, verifyBy, rev); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO org_office_network_requests(network_id,support_ref,requested_by,staff_actor) VALUES(?,?,?,?)`,
			n.ID, in.SupportRef, holder, in.StaffActor); err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"networkId": n.ID, "supportRef": in.SupportRef, "requestedBy": holder, "staffActor": in.StaffActor, "family": n.Family, "bits": n.Bits})
		if audit != nil {
			audit.TargetID, audit.TargetType = n.ID, "office_network"
		}
		out = n
		return nil
	})
	return out, err
}

// StaffApproveOfficeNetwork is the interim path's first confirmation (spec §2.5 step 3): a
// staff administrator other than the one who entered it, meeting the D14 rules.
func (o *OrgStore) StaffApproveOfficeNetwork(id, approver string, audit *AuditEvent) error {
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		var actor, state string
		var existing sql.NullString
		err := tx.QueryRow(`SELECT r.staff_actor, r.staff_approver, n.state FROM org_office_network_requests r JOIN org_office_networks n ON n.id=r.network_id
 WHERE n.id=? AND n.org_id=?`, id, o.org).Scan(&actor, &existing, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != OfficePending || existing.Valid {
			return ErrOfficeState
		}
		if actor == approver {
			return ErrOfficeSecondApprover
		}
		if err := checkResetParticipant(tx, approver, rowTime(), ErrApproverNotEligible); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE org_office_network_requests SET staff_approver=? WHERE network_id=? AND staff_approver IS NULL`, approver, id); err != nil {
			return err
		}
		if err := bumpOfficeNetworkTx(tx, string(o.org), id); err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"networkId": id, "approver": approver})
		if audit != nil {
			audit.TargetID, audit.TargetType = id, "office_network"
		}
		return nil
	})
}

func bumpOfficeNetworkTx(tx *sql.Tx, org, id string) error {
	rev, err := nextOfficeRevisionTx(tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE org_office_networks SET revision=? WHERE id=? AND org_id=?`, rev, id, org)
	return err
}

// OfficeConfirmation is the account holder's confirmation from inside the range (spec §2.5
// step 4, §2.2 items 1 and 2). From must be the request's client address; it is compared
// in memory and never stored.
type OfficeConfirmation struct {
	NetworkID string
	HolderID  string
	SessionID string
	GrantHash string // the spent second-factor step-up, operation Operation
	Operation string
	From      netip.Addr
	Attest    bool
}

// HolderConfirmOfficeNetwork records the holder's attestation and confirmation, spending a
// second-factor step-up grant in the same transaction, and adds the holder's evidence row
// for today. A range that does not exist, belongs to another org, or does not contain From
// is ErrOfficeNotInside, alike. The audit row is org.office_network_holder_confirmed.
func (o *OrgStore) HolderConfirmOfficeNetwork(c OfficeConfirmation, audit *AuditEvent) error {
	if !c.Attest {
		return &OfficeRefusal{"attestation_required"}
	}
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		now := rowTime()
		var prefix, state, origin string
		var approver sql.NullString
		err := tx.QueryRow(`SELECT n.prefix, n.state, n.origin, r.staff_approver FROM org_office_networks n
 LEFT JOIN org_office_network_requests r ON r.network_id=n.id WHERE n.id=? AND n.org_id=?`, c.NetworkID, o.org).Scan(&prefix, &state, &origin, &approver)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOfficeNotInside
		}
		if err != nil {
			return err
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil || !c.From.IsValid() || !p.Contains(c.From.Unmap()) {
			return ErrOfficeNotInside
		}
		var holder string
		err = tx.QueryRow(`SELECT o.account_holder_user_id FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND u.id=? AND u.status='active' AND NOT u.pending`, o.org, c.HolderID).Scan(&holder)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOfficeNotHolder
		}
		if err != nil {
			return err
		}
		if origin != OfficeOriginStaffInterim || !approver.Valid || (state != OfficePending && state != OfficeLapsed) {
			return ErrOfficeState
		}
		res, err := tx.Exec(`UPDATE step_up_tokens SET used_at=? WHERE token_hash=? AND user_id=? AND session_id=? AND operation=? AND used_at IS NULL AND expires_at>?
 AND factor_method IN ('totp','push','webauthn')
 AND EXISTS(SELECT 1 FROM sessions s WHERE s.id=step_up_tokens.session_id AND s.expires_at>? AND s.workstation_client_id IS NULL AND `+sessionAuthoritySQL("s")+`)`,
			now, c.GrantHash, c.HolderID, c.SessionID, c.Operation, now, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrOfficeStepUp
		}
		if _, err := tx.Exec(`UPDATE org_office_networks SET attested_by=?, attested_at=?, confirmed_by=?, confirmed_at=? WHERE id=? AND org_id=?`,
			c.HolderID, now, c.HolderID, now, c.NetworkID, o.org); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE org_office_network_requests SET holder_confirmed_at=? WHERE network_id=?`, now, c.NetworkID); err != nil {
			return err
		}
		// A lapsed range may need fresh evidence too (TryVerifyOfficeNetwork). The holder's
		// row counts only if the holder is a member by officeMemberSQL, like anyone else's.
		if _, err := tx.Exec(`INSERT INTO org_office_network_evidence(network_id,user_id,day)
 SELECT ?, u.id, ? FROM users u WHERE u.id=? AND u.org_id=? AND `+officeMemberSQL("u")+` ON CONFLICT DO NOTHING`,
			c.NetworkID, officeDay(now), c.HolderID, o.org, now.Unix()); err != nil {
			return err
		}
		if err := bumpOfficeNetworkTx(tx, string(o.org), c.NetworkID); err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"networkId": c.NetworkID, "holder": c.HolderID})
		if audit != nil {
			audit.TargetID, audit.TargetType = c.NetworkID, "office_network"
		}
		return nil
	})
}

// officeMemberSQL is the one definition of an office-network member (spec §2.2 item 3):
// an ordinary account (role user) of the range's org that is active, not pending, and whose
// end date has not passed. Only such a member's sign-in adds evidence or moves
// last_seen_on, and only such members count, both toward the evidence and toward the
// members needed. alias names the users row; its one parameter is now in unix seconds. The
// caller joins it to the range's org.
func officeMemberSQL(alias string) string {
	return alias + `.status='active' AND NOT ` + alias + `.pending AND ` + alias + `.role='user' AND (` + alias + `.ends_at IS NULL OR ` + alias + `.ends_at>?)`
}

// officeEvidenceTx counts a range's evidence from active members and the members needed.
func officeEvidenceTx(q interface {
	QueryRow(string, ...any) *sql.Row
}, org, id string, now time.Time) (OfficeEvidence, error) {
	var e OfficeEvidence
	var active int
	if err := q.QueryRow(`SELECT count(*) FROM users u WHERE u.org_id=? AND `+officeMemberSQL("u"), org, now.Unix()).Scan(&active); err != nil {
		return e, err
	}
	err := q.QueryRow(`SELECT count(DISTINCT e.user_id), count(DISTINCT e.day) FROM org_office_network_evidence e
 JOIN users u ON u.id=e.user_id AND u.org_id=? AND `+officeMemberSQL("u")+`
 WHERE e.network_id=?`, org, now.Unix(), id).Scan(&e.Members, &e.Days)
	e.MembersNeeded, e.DaysNeeded = max(1, min(OfficeEvidenceMembers, active)), OfficeEvidenceDays
	return e, err
}

// OfficeVerifyResult says what a verification attempt found.
type OfficeVerifyResult struct {
	Verified bool
	// Missing lists the rule items not yet met: attestation, confirmation, approval,
	// evidence. Deny-list and overlap refusals are errors instead.
	Missing  []string
	Evidence OfficeEvidence
	// RefusalAudited is set with an *OfficeRefusal whose denied audit row committed: the
	// reason differs from the range's last one. A repeated reason commits nothing.
	RefusalAudited bool
}

// TryVerifyOfficeNetwork re-checks every item of spec §2.2 in one transaction and, when all
// hold, verifies the range: it deletes its evidence, writes system.office_network_verified
// (and system.office_network_activated for an interim range) and bumps the revision. A
// lapsed range needs a confirmation newer than its lapse, and fresh evidence only when it
// lapsed more than OfficeLapseAfter ago. deny nil is ErrOfficeDenyUnavailable.
//
// A deny-list or overlap refusal is returned as *OfficeRefusal. The range keeps the last
// refusal reason (verify_refused): a refusal with a new reason commits it together with the
// audit row, turned into a denied system.office_network_verified with the reason, and sets
// RefusalAudited; a refusal repeating the stored reason writes nothing, so the hourly retry
// does not log the same refusal again. Verification, suspension and unsuspension clear it.
func (o *OrgStore) TryVerifyOfficeNetwork(id string, deny OfficeDenyCheck, now time.Time, audit *AuditEvent) (OfficeVerifyResult, error) {
	var out OfficeVerifyResult
	if deny == nil {
		return out, ErrOfficeDenyUnavailable
	}
	var activated *AuditEvent
	if audit != nil {
		a := *audit
		activated = &a
		activated.ID, activated.Action = uuid.NewString(), "system.office_network_activated"
	}
	errNotYet := errors.New("not yet")
	var refusal *OfficeRefusal
	err := o.officeWrite(audit, func(tx *sql.Tx) error {
		var prefix, state, origin string
		var attested, confirmedBy, approver, lastRefused sql.NullString
		var confirmedAt, lapsedAt, verifyBy, holderConfirmed sql.NullTime
		err := tx.QueryRow(`SELECT n.prefix, n.state, n.origin, n.attested_by, n.confirmed_by, n.confirmed_at, n.lapsed_at, n.verify_by, n.verify_refused, r.staff_approver, r.holder_confirmed_at
 FROM org_office_networks n LEFT JOIN org_office_network_requests r ON r.network_id=n.id WHERE n.id=? AND n.org_id=?`, id, o.org).
			Scan(&prefix, &state, &origin, &attested, &confirmedBy, &confirmedAt, &lapsedAt, &verifyBy, &lastRefused, &approver, &holderConfirmed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != OfficePending && state != OfficeLapsed {
			return ErrOfficeState
		}
		if state == OfficePending && verifyBy.Valid && !now.Before(verifyBy.Time) {
			return ErrOfficeState
		}
		if _, _, err := officeOrgTx(tx, string(o.org)); err != nil {
			return err
		}
		if !attested.Valid {
			out.Missing = append(out.Missing, "attestation")
		}
		if !confirmedAt.Valid || state == OfficeLapsed && lapsedAt.Valid && !confirmedAt.Time.After(lapsedAt.Time) {
			out.Missing = append(out.Missing, "confirmation")
		}
		if origin == OfficeOriginStaffInterim && (!approver.Valid || !holderConfirmed.Valid) {
			out.Missing = append(out.Missing, "approval")
		}
		needEvidence := state == OfficePending || lapsedAt.Valid && now.Sub(lapsedAt.Time) > OfficeLapseAfter
		if out.Evidence, err = officeEvidenceTx(tx, string(o.org), id, now); err != nil {
			return err
		}
		if needEvidence && !out.Evidence.Complete() {
			out.Missing = append(out.Missing, "evidence")
		}
		if len(out.Missing) > 0 {
			return errNotYet
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return err
		}
		refuse := func(r *OfficeRefusal) error {
			if lastRefused.Valid && lastRefused.String == r.Reason {
				return r // already audited for this range: roll back, write nothing
			}
			// The marker changes nothing a match reads, so the revision stays.
			if _, err := tx.Exec(`UPDATE org_office_networks SET verify_refused=? WHERE id=? AND org_id=?`, r.Reason, id, o.org); err != nil {
				return err
			}
			officeAuditDetails(audit, map[string]any{"networkId": id, "reason": r.Reason})
			if audit != nil {
				audit.Outcome, audit.TargetID, audit.TargetType = "denied", id, "office_network"
			}
			refusal = r
			return nil
		}
		if reason := deny(p); reason != "" {
			return refuse(&OfficeRefusal{reason})
		}
		if err := officeOverlapTx(tx, string(o.org), id, p); err != nil {
			var r *OfficeRefusal
			if errors.As(err, &r) {
				return refuse(r)
			}
			return err
		}
		rev, err := nextOfficeRevisionTx(tx)
		if err != nil {
			return err
		}
		t := now.UTC().Truncate(time.Microsecond)
		if _, err := tx.Exec(`UPDATE org_office_networks SET state='verified', verified_at=?, verified_by=?, verify_by=NULL, lapsed_at=NULL, verify_refused=NULL, last_seen_on=?, revision=? WHERE id=? AND org_id=?`,
			t, confirmedBy.String, officeDay(t), rev, id, o.org); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM org_office_network_evidence WHERE network_id=?`, id); err != nil {
			return err
		}
		details := map[string]any{"networkId": id, "members": out.Evidence.Members, "days": out.Evidence.Days, "origin": origin}
		officeAuditDetails(audit, details)
		if audit != nil {
			audit.TargetID, audit.TargetType = id, "office_network"
		}
		if origin == OfficeOriginStaffInterim && activated != nil {
			officeAuditDetails(activated, details)
			activated.TargetID, activated.TargetType = id, "office_network"
			if err := o.s.recordExtraAuditTx(tx, string(o.org), activated); err != nil {
				return err
			}
		}
		out.Verified = true
		return nil
	})
	if errors.Is(err, errNotYet) {
		return out, nil
	}
	if err == nil && refusal != nil {
		out.RefusalAudited = true
		return out, refusal
	}
	return out, err
}

// OfficeSignIn is what session creation records for an office network (spec §2.2 item 3,
// §2.4): an evidence row for a pending range of the user's org, and today's last_seen_on
// for a verified one. The handler matched the client address in memory; neither write
// holds it. Both are single-row conditional writes inside the session transaction.
type OfficeSignIn struct {
	EvidenceFor string // pending or lapsed range id, or ""
	SeenFor     string // verified range id, or ""
	Day         string // officeDay of the sign-in
}

func recordOfficeSignInTx(tx *sql.Tx, userID string, o *OfficeSignIn, now time.Time) error {
	if o == nil {
		return nil
	}
	if o.EvidenceFor != "" {
		if _, err := tx.Exec(`INSERT INTO org_office_network_evidence(network_id,user_id,day)
 SELECT n.id, u.id, ? FROM org_office_networks n JOIN users u ON u.id=? AND u.org_id=n.org_id AND `+officeMemberSQL("u")+`
 WHERE n.id=? AND (n.state='pending' AND n.verify_by>? OR n.state='lapsed')
 ON CONFLICT DO NOTHING`, o.Day, userID, now.Unix(), o.EvidenceFor, now); err != nil {
			return err
		}
	}
	if o.SeenFor != "" {
		if _, err := tx.Exec(`UPDATE org_office_networks SET last_seen_on=? WHERE id=? AND state='verified'
 AND org_id=(SELECT u.org_id FROM users u WHERE u.id=? AND `+officeMemberSQL("u")+`) AND (last_seen_on IS NULL OR last_seen_on<?)`, o.Day, o.SeenFor, userID, now.Unix(), o.Day); err != nil {
			return err
		}
	}
	return nil
}

const officeNetworkColumns = `n.id, n.org_id, n.prefix, n.family, n.bits, n.label, n.state, n.origin, n.created_by,
 n.attested_by, n.attested_at, n.confirmed_by, n.confirmed_at, n.created_at, n.verify_by, n.verified_at, n.verified_by,
 n.lapsed_at, n.last_seen_on, n.suspended_reason, n.revision,
 r.support_ref, r.requested_by, r.staff_actor, r.staff_approver, r.holder_confirmed_at`

func scanOfficeNetwork(row interface{ Scan(...any) error }) (*OfficeNetwork, error) {
	var n OfficeNetwork
	var attestedBy, confirmedBy, verifiedBy, lastSeen, suspendedReason sql.NullString
	var attestedAt, confirmedAt, verifyBy, verifiedAt, lapsedAt, holderConfirmed sql.NullTime
	var ref, requestedBy, actor, approver sql.NullString
	if err := row.Scan(&n.ID, &n.OrgID, &n.Prefix, &n.Family, &n.Bits, &n.Label, &n.State, &n.Origin, &n.CreatedBy,
		&attestedBy, &attestedAt, &confirmedBy, &confirmedAt, &n.CreatedAt, &verifyBy, &verifiedAt, &verifiedBy,
		&lapsedAt, &lastSeen, &suspendedReason, &n.Revision, &ref, &requestedBy, &actor, &approver, &holderConfirmed); err != nil {
		return nil, err
	}
	t := func(v sql.NullTime) *time.Time {
		if !v.Valid {
			return nil
		}
		u := v.Time.UTC()
		return &u
	}
	n.AttestedBy, n.AttestedAt = attestedBy.String, t(attestedAt)
	n.ConfirmedBy, n.ConfirmedAt = confirmedBy.String, t(confirmedAt)
	n.VerifyBy, n.VerifiedAt, n.VerifiedBy, n.LapsedAt = t(verifyBy), t(verifiedAt), verifiedBy.String, t(lapsedAt)
	n.LastSeenOn, n.SuspendedReason = lastSeen.String, suspendedReason.String
	n.CreatedAt = n.CreatedAt.UTC()
	if ref.Valid {
		n.Request = &OfficeNetworkRequest{SupportRef: ref.String, RequestedBy: requestedBy.String, StaffActor: actor.String, StaffApprover: approver.String, HolderConfirmedAt: t(holderConfirmed)}
	}
	return &n, nil
}

func (s *Store) listOfficeNetworks(where string, args ...any) ([]*OfficeNetwork, error) {
	rows, err := s.rdb.Query(`SELECT `+officeNetworkColumns+` FROM org_office_networks n LEFT JOIN org_office_network_requests r ON r.network_id=n.id
 WHERE `+where+` ORDER BY n.org_id, n.created_at, n.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OfficeNetwork
	for rows.Next() {
		n, err := scanOfficeNetwork(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	for _, n := range out {
		if n.State == OfficePending {
			if n.Evidence, err = officeEvidenceTx(s.rdb, n.OrgID, n.ID, now); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// ListOfficeNetworks lists the org's ranges with each pending range's evidence counts.
func (o *OrgStore) ListOfficeNetworks() ([]*OfficeNetwork, error) {
	return o.s.listOfficeNetworks(`n.org_id=?`, o.org)
}

// OfficeNetwork returns one of the org's ranges, or ErrNotFound.
func (o *OrgStore) OfficeNetwork(id string) (*OfficeNetwork, error) {
	list, err := o.s.listOfficeNetworks(`n.org_id=? AND n.id=?`, o.org, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return list[0], nil
}

// ListAllOfficeNetworks lists every org's ranges for the platform operator report (spec
// §5.3). state "" lists every state.
func (s *Store) ListAllOfficeNetworks(state string) ([]*OfficeNetwork, error) {
	if state == "" {
		return s.listOfficeNetworks(`1=1`)
	}
	return s.listOfficeNetworks(`n.state=?`, state)
}

// OfficeBudget is an org's sign-in budget settings (spec §4.2).
type OfficeBudget struct {
	PerMinute int64  `json:"perMinute"`
	Default   int64  `json:"default"`
	Ceiling   *int64 `json:"ceiling,omitempty"`
	Set       *int64 `json:"set,omitempty"`
	MaxRanges int    `json:"maxRanges"`
}

// OfficeBudget reads the org's budget: the Org Admin's value when set, else the default,
// never above the platform ceiling.
func (o *OrgStore) OfficeBudget() (OfficeBudget, error) {
	var seats int64
	var set, ceiling, maxRanges sql.NullInt64
	err := o.s.rdb.QueryRow(`SELECT max_seats, office_budget, office_budget_ceiling, office_networks_max FROM orgs WHERE id=?`, o.org).Scan(&seats, &set, &ceiling, &maxRanges)
	if errors.Is(err, sql.ErrNoRows) {
		return OfficeBudget{}, ErrNotFound
	}
	if err != nil {
		return OfficeBudget{}, err
	}
	return officeBudgetOf(seats, set, ceiling, maxRanges), nil
}

func officeBudgetOf(seats int64, set, ceiling, maxRanges sql.NullInt64) OfficeBudget {
	b := OfficeBudget{Default: DefaultOfficeBudget(seats), MaxRanges: OfficeMaxRanges}
	b.PerMinute = b.Default
	if ceiling.Valid {
		c := ceiling.Int64
		b.Ceiling = &c
	}
	if set.Valid {
		v := set.Int64
		b.Set = &v
		b.PerMinute = v
	}
	if b.Ceiling != nil {
		b.PerMinute = min(b.PerMinute, *b.Ceiling)
	} else {
		b.PerMinute = min(b.PerMinute, b.Default)
	}
	if maxRanges.Valid {
		b.MaxRanges = int(maxRanges.Int64)
	}
	return b
}

// SetOfficeLimits sets the platform overrides for one org (spec §5.3): the budget ceiling
// (at most OfficeBudgetCeilingMax, the configuration invariant ceiling ≤ org_all / 8) and
// the range count (at most OfficeMaxRangesCeiling). nil clears an override. The audit row is
// staff.office_budget_ceiling_changed.
func (o *OrgStore) SetOfficeLimits(ceiling *int64, maxRanges *int, audit *AuditEvent) error {
	if ceiling != nil && (*ceiling < 0 || *ceiling > OfficeBudgetCeilingMax) {
		return InputError("the ceiling must be between 0 and " + strconv.Itoa(OfficeBudgetCeilingMax))
	}
	if maxRanges != nil && (*maxRanges < 0 || *maxRanges > OfficeMaxRangesCeiling) {
		return InputError("the range count must be between 0 and " + strconv.Itoa(OfficeMaxRangesCeiling))
	}
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		var oldCeiling, oldMax sql.NullInt64
		if err := tx.QueryRow(`SELECT office_budget_ceiling, office_networks_max FROM orgs WHERE id=? AND kind='`+customerKind+`'`, o.org).Scan(&oldCeiling, &oldMax); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrOfficeNotEligible
			}
			return err
		}
		if _, err := tx.Exec(`UPDATE orgs SET office_budget_ceiling=?, office_networks_max=? WHERE id=?`, nullableInt64(ceiling), nullableInt(maxRanges), o.org); err != nil {
			return err
		}
		if _, err := nextOfficeRevisionTx(tx); err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"from": nullValue(oldCeiling), "to": ptrValue(ceiling), "maxRangesFrom": nullValue(oldMax), "maxRangesTo": ptrValueInt(maxRanges)})
		return nil
	})
}

func nullableInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullableInt(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullValue(v sql.NullInt64) any {
	if !v.Valid {
		return nil
	}
	return v.Int64
}

func ptrValue(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func ptrValueInt(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

// SuspendOfficeNetwork suspends a range (staff, spec §5.3). The audit row is
// staff.office_network_suspended with the reason. A suspended range never matches.
func (o *OrgStore) SuspendOfficeNetwork(id, staffID, reason string, audit *AuditEvent) error {
	if !ValidOfficeSuspendReason(reason) {
		return InputError("the reason must be a short code or ticket reference")
	}
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		return suspendOfficeNetworkTx(tx, string(o.org), id, staffID, reason, audit)
	})
}

func suspendOfficeNetworkTx(tx *sql.Tx, org, id, by, reason string, audit *AuditEvent) error {
	var state string
	err := tx.QueryRow(`SELECT state FROM org_office_networks WHERE id=? AND org_id=?`, id, org).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state == OfficeSuspended {
		return ErrOfficeState
	}
	rev, err := nextOfficeRevisionTx(tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE org_office_networks SET state='suspended', suspended_by=?, suspended_reason=?, suspended_from=?, verify_refused=NULL, revision=? WHERE id=? AND org_id=?`,
		by, reason, state, rev, id, org); err != nil {
		return err
	}
	officeAuditDetails(audit, map[string]any{"networkId": id, "reason": reason})
	if audit != nil {
		audit.TargetID, audit.TargetType = id, "office_network"
	}
	return nil
}

// UnsuspendOfficeNetwork lifts a suspension. A range suspended while pending returns to
// pending with a fresh window, after the same overlap check as a declaration: a suspended
// range is invisible to other orgs' declarations, so another org may now hold an
// overlapping pending or verified range, and returning this one would break the
// one-range-per-address rule the index relies on; that is an *OfficeRefusal
// ("unavailable") and the range stays suspended. One suspended while verified or lapsed
// returns as lapsed, so it matches again only after a new confirmation from inside and the
// deny-list and overlap checks (spec §2.4's re-verification). A range the current deny
// list covers stays suspended (*OfficeRefusal with its category), since the next deny pass
// would suspend it again; a nil deny is ErrOfficeDenyUnavailable. The audit row is
// staff.office_network_unsuspended.
func (o *OrgStore) UnsuspendOfficeNetwork(id string, deny OfficeDenyCheck, now time.Time, audit *AuditEvent) error {
	if deny == nil {
		return ErrOfficeDenyUnavailable
	}
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		var state, prefix string
		var from sql.NullString
		err := tx.QueryRow(`SELECT state, suspended_from, prefix FROM org_office_networks WHERE id=? AND org_id=?`, id, o.org).Scan(&state, &from, &prefix)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != OfficeSuspended {
			return ErrOfficeState
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return err
		}
		// A range the list covers would be suspended again by the next deny pass.
		if reason := deny(p.Masked()); reason != "" {
			return &OfficeRefusal{reason}
		}
		if from.String == OfficePending {
			if err := officeOverlapTx(tx, string(o.org), id, p); err != nil {
				return err
			}
		}
		rev, err := nextOfficeRevisionTx(tx)
		if err != nil {
			return err
		}
		t := now.UTC().Truncate(time.Microsecond)
		if from.String == OfficePending {
			_, err = tx.Exec(`UPDATE org_office_networks SET state='pending', verify_by=?, suspended_by=NULL, suspended_reason=NULL, suspended_from=NULL, verify_refused=NULL, revision=? WHERE id=? AND org_id=?`,
				t.Add(OfficePendingLife), rev, id, o.org)
		} else {
			_, err = tx.Exec(`UPDATE org_office_networks SET state='lapsed', lapsed_at=?, suspended_by=NULL, suspended_reason=NULL, suspended_from=NULL, verify_refused=NULL, revision=? WHERE id=? AND org_id=?`,
				t, rev, id, o.org)
		}
		if err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"networkId": id})
		if audit != nil {
			audit.TargetID, audit.TargetType = id, "office_network"
		}
		return nil
	})
}

// RemoveOfficeNetwork deletes a range with its evidence and request. Audit history stays
// (spec §1.1, Q9). The audit row is the caller's (staff.office_network_removed).
func (o *OrgStore) RemoveOfficeNetwork(id string, audit *AuditEvent) error {
	return o.officeWrite(audit, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM org_office_networks WHERE id=? AND org_id=?`, id, o.org)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		if _, err := nextOfficeRevisionTx(tx); err != nil {
			return err
		}
		officeAuditDetails(audit, map[string]any{"networkId": id})
		if audit != nil {
			audit.TargetID, audit.TargetType = id, "office_network"
		}
		return nil
	})
}

// OfficeIndexRange is one range a replica matches requests against: pending ranges for
// evidence, verified ones for exemption and last_seen_on. Only ranges of active Business
// customer orgs are returned (spec §6.2: "verified ranges of active, eligible orgs").
type OfficeIndexRange struct {
	ID     string
	OrgID  string
	Prefix netip.Prefix
	State  string
	Budget OfficeBudget
}

// OfficeIndexRanges reads every range a replica's index holds, with the revision it read
// them at: pending and lapsed ranges (sign-in evidence only) and verified ones (the only
// state that ever matches a limit). A failed read returns the error; the caller keeps its current index.
func (s *Store) OfficeIndexRanges() ([]OfficeIndexRange, int64, error) {
	tx, err := s.rdb.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var raw string
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'0')`, OfficeNetworksRevisionSetting).Scan(&raw); err != nil {
		return nil, 0, err
	}
	rev, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(`SELECT n.id, n.org_id, n.prefix, n.state, o.max_seats, o.office_budget, o.office_budget_ceiling, o.office_networks_max
 FROM org_office_networks n JOIN orgs o ON o.id=n.org_id
 WHERE n.state IN ('pending','verified','lapsed') AND o.kind='` + customerKind + `' AND o.status='active' AND o.plan='business'
 ORDER BY n.id`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []OfficeIndexRange
	for rows.Next() {
		var r OfficeIndexRange
		var prefix string
		var seats int64
		var set, ceiling, maxRanges sql.NullInt64
		if err := rows.Scan(&r.ID, &r.OrgID, &prefix, &r.State, &seats, &set, &ceiling, &maxRanges); err != nil {
			return nil, 0, err
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			continue
		}
		r.Prefix, r.Budget = p, officeBudgetOf(seats, set, ceiling, maxRanges)
		out = append(out, r)
	}
	return out, rev, rows.Err()
}

// OfficeLapseCandidates lists the ranges a lifecycle pass may change now, by the database's
// clock (never a replica's): pending past verify_by, verified unseen for OfficeLapseAfter of
// service time, lapsed for OfficeLapseDelete of service time (office_service.go: time with
// the switch off does not count). Each is then re-checked in its own org writer
// (ApplyOfficeLapse), which reads the clock again.
func (s *Store) OfficeLapseCandidates() ([]OfficeLapseCandidate, error) {
	return s.officeLapseCandidates(s.databaseClock)
}

func (s *Store) officeLapseCandidates(clock officeClock) ([]OfficeLapseCandidate, error) {
	tx, err := s.rdb.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now, err := clock(tx)
	if err != nil {
		return nil, err
	}
	sv, err := readOfficeService(tx)
	if err != nil {
		return nil, err
	}
	cut := sv.lifecycleCutoffs(now)
	rows, err := tx.Query(`SELECT id, org_id FROM org_office_networks WHERE
 (state='pending' AND verify_by<=?) OR (state='verified' AND COALESCE(last_seen_on,'')<?) OR (state='lapsed' AND lapsed_at<=?)
 ORDER BY id`, now, cut.LapseBefore, cut.DeleteAt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfficeLapseCandidate
	for rows.Next() {
		var c OfficeLapseCandidate
		if err := rows.Scan(&c.ID, &c.OrgID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// OfficeLapseCandidate is a range a lifecycle pass looks at.
type OfficeLapseCandidate struct{ ID, OrgID string }

// Org is the candidate's org, for its OrgStore.
func (c OfficeLapseCandidate) Org() OrgID { return OrgID{c.OrgID} }

// ApplyOfficeLapse applies the lifecycle rules (spec §2.4) to one range, re-reading it under
// its org writer, and returns the audit action it wrote ("" when nothing applied):
//   - pending past verify_by: deleted, system.office_network_expired;
//   - verified, not seen for OfficeLapseAfter: lapsed, system.office_network_lapsed;
//   - lapsed for OfficeLapseDelete: deleted, system.office_network_deleted.
//
// Now is the database's clock, read in this transaction, so a replica whose clock is wrong
// neither lapses early nor keeps a range late. Both ages count service time only (the
// ledger, read in this transaction too); the pending window is a deadline and counts wall
// time. audit is the system row to write; its action is filled in here.
func (o *OrgStore) ApplyOfficeLapse(id string, audit *AuditEvent) (string, error) {
	return o.applyOfficeLapse(id, o.s.databaseClock, audit)
}

func (o *OrgStore) applyOfficeLapse(id string, clock officeClock, audit *AuditEvent) (string, error) {
	var action string
	errNothing := errors.New("nothing")
	err := o.officeWrite(audit, func(tx *sql.Tx) error {
		now, err := clock(tx)
		if err != nil {
			return err
		}
		var state string
		var verifyBy, lapsedAt sql.NullTime
		var lastSeen sql.NullString
		err = tx.QueryRow(`SELECT state, verify_by, lapsed_at, last_seen_on FROM org_office_networks WHERE id=? AND org_id=?`, id, o.org).Scan(&state, &verifyBy, &lapsedAt, &lastSeen)
		if errors.Is(err, sql.ErrNoRows) {
			return errNothing
		}
		if err != nil {
			return err
		}
		sv, err := readOfficeService(tx)
		if err != nil {
			return err
		}
		cut := sv.lifecycleCutoffs(now)
		del := false
		switch {
		case state == OfficePending && verifyBy.Valid && !now.Before(verifyBy.Time):
			action, del = "system.office_network_expired", true
		case state == OfficeVerified && lastSeen.String < cut.LapseBefore:
			action = "system.office_network_lapsed"
		case state == OfficeLapsed && lapsedAt.Valid && !lapsedAt.Time.After(cut.DeleteAt):
			action, del = "system.office_network_deleted", true
		default:
			return errNothing
		}
		if del {
			if _, err := tx.Exec(`DELETE FROM org_office_networks WHERE id=? AND org_id=?`, id, o.org); err != nil {
				return err
			}
			if _, err := nextOfficeRevisionTx(tx); err != nil {
				return err
			}
		} else {
			rev, err := nextOfficeRevisionTx(tx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE org_office_networks SET state='lapsed', lapsed_at=?, revision=? WHERE id=? AND org_id=?`, now.UTC().Truncate(time.Microsecond), rev, id, o.org); err != nil {
				return err
			}
		}
		if audit != nil {
			audit.Action, audit.TargetID, audit.TargetType = action, id, "office_network"
		}
		officeAuditDetails(audit, map[string]any{"networkId": id})
		return nil
	})
	if errors.Is(err, errNothing) {
		return "", nil
	}
	return action, err
}

// OfficeDenyCandidates lists every range that is not already suspended, for the re-check
// after each deny-list refresh (spec §1.3).
func (s *Store) OfficeDenyCandidates() ([]OfficeDenyCandidate, error) {
	rows, err := s.rdb.Query(`SELECT id, org_id, prefix FROM org_office_networks WHERE state<>'suspended' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfficeDenyCandidate
	for rows.Next() {
		var c OfficeDenyCandidate
		var prefix string
		if err := rows.Scan(&c.ID, &c.OrgID, &prefix); err != nil {
			return nil, err
		}
		if c.Prefix, err = netip.ParsePrefix(prefix); err != nil {
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// OfficeDenyCandidate is a stored range the deny re-check looks at.
type OfficeDenyCandidate struct {
	ID, OrgID string
	Prefix    netip.Prefix
}

// Org is the candidate's org, for its OrgStore.
func (c OfficeDenyCandidate) Org() OrgID { return OrgID{c.OrgID} }

// SuspendDenylistedOfficeNetwork suspends a stored range the refreshed deny list now
// covers, with reason "denylisted" and the system audit row system.office_network_denylisted.
// It reports false, with nothing written, when the range is gone or already suspended.
func (o *OrgStore) SuspendDenylistedOfficeNetwork(id string, audit *AuditEvent) (bool, error) {
	err := o.officeWrite(audit, func(tx *sql.Tx) error {
		return suspendOfficeNetworkTx(tx, string(o.org), id, "system", "denylisted", audit)
	})
	if errors.Is(err, ErrOfficeState) || errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// OfficeHolderEmail is the org's active account holder and their email, for best-effort notices;
// "" when there is none.
func (o *OrgStore) OfficeHolderEmail() (id, email string, err error) {
	err = o.s.rdb.QueryRow(`SELECT u.id,u.email FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND u.status='active' AND NOT u.pending`, o.org).Scan(&id, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return id, email, err
}

// AccountHolder reports whether userID is this org's account holder, pending or not.
func (o *OrgStore) AccountHolder(userID string) (bool, error) {
	var n int
	err := o.s.rdb.QueryRow(`SELECT COUNT(*) FROM orgs WHERE id=? AND account_holder_user_id=?`, o.org, userID).Scan(&n)
	return n == 1, err
}

// OfficeHolder reports whether userID is this org's active account holder.
func (o *OrgStore) OfficeHolder(userID string) (bool, error) {
	var n int
	err := o.s.rdb.QueryRow(`SELECT COUNT(*) FROM orgs o JOIN users u ON u.id=o.account_holder_user_id AND u.org_id=o.id
 WHERE o.id=? AND u.id=? AND u.status='active' AND NOT u.pending`, o.org, userID).Scan(&n)
	return n == 1, err
}
