package store

import (
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Staff close an organisation for abuse on the staff page, and only staff lift such a block or
// one of their own (ResumeOrg refuses both). Neither touches a deletion date or the plan.

// blockCategories are what the activity log says about a block. The note never goes there.
var blockCategories = []string{"spam", "fraud", "legal", "other"}

const maxBlockNote = 200 // runes

// staffClosed says that staff alone open an organisation closed for reason.
func staffClosed(reason string) bool { return reason == "abuse" || reason == "operator" }

// OrgBlock is a block for abuse as staff ask for it. OrgRevision is what they saw. Note is for
// staff alone: it stays in the organisation's row and goes with the organisation.
type OrgBlock struct {
	OrgRevision int64  `json:"org_revision"`
	Category    string `json:"category"`
	Note        string `json:"note"`
}

// BlockOrg closes an organisation for abuse at once, also one that waits for its deletion:
// that keeps its status and its date.
func (p *PlatformStore) BlockOrg(org OrgID, b OrgBlock, audit *AuditEvent) (*PlatformOrg, error) {
	b.Note = strings.TrimSpace(b.Note)
	if !slices.Contains(blockCategories, b.Category) {
		return nil, InputError("category must be " + strings.Join(blockCategories, ", "))
	}
	if n := utf8.RuneCountInString(b.Note); !utf8.ValidString(b.Note) || n == 0 || n > maxBlockNote || strings.ContainsFunc(b.Note, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return nil, InputError("note must have 1 to 200 characters on one line")
	}
	return p.staffStatus(org, b.OrgRevision, audit, &b, func(o *PlatformOrg, now time.Time) (string, string, string, error) {
		switch {
		case staffClosed(o.StatusReason):
			return "", "", "", ErrOrgState
		case o.Status == "deletion_scheduled":
			return o.Status, "abuse", "org.suspended", nil
		case o.Status == "active" || o.Status == "suspended":
			return "suspended", "abuse", "org.suspended", nil
		}
		return "", "", "", ErrOrgState
	})
}

// OrgBlockLift is what a block gives way to: active, suspended (for an open payment, so members
// can export), or deletion_scheduled for an organisation that waits for its deletion.
type OrgBlockLift struct {
	OrgRevision int64  `json:"org_revision"`
	Status      string `json:"status"`
}

// blockLiftGrace is what a lifted block still leaves before a deletion: nobody could export
// during the block. An account holder's own Delete everything keeps its date.
const blockLiftGrace = 7 * 24 * time.Hour

// LiftOrgBlock takes a block for abuse or by staff off. Before a scheduled deletion the
// members can export again, for blockLiftGrace at least; once the date has passed nothing is
// left to open.
func (p *PlatformStore) LiftOrgBlock(org OrgID, l OrgBlockLift, audit *AuditEvent) (*PlatformOrg, error) {
	if l.Status != "active" && l.Status != "suspended" && l.Status != "deletion_scheduled" {
		return nil, InputError("status must be active, suspended or deletion_scheduled")
	}
	return p.staffStatus(org, l.OrgRevision, audit, nil, func(o *PlatformOrg, now time.Time) (string, string, string, error) {
		switch {
		case !staffClosed(o.StatusReason) || (l.Status == "deletion_scheduled") != (o.Status == "deletion_scheduled"):
			return "", "", "", ErrOrgState
		case o.Status == "deletion_scheduled":
			if o.DeleteAfter == nil || *o.DeleteAfter <= now.Unix() {
				return "", "", "", ErrOrgState
			}
			// Not org.deletion_scheduled, which is a new cancellation. An organisation that was
			// paid during the block is billing's to resume, so it has to read it again.
			return o.Status, "", "org.suspended", nil
		case o.Status == "suspended" && l.Status == "active":
			return "active", "", "org.resumed", nil
		case o.Status == "suspended":
			return "suspended", "payment", "org.suspended", nil
		}
		return "", "", "", ErrOrgState
	})
}

// staffStatus is one staff decision about an organisation no restore holds: next names the
// status, the reason and the event. billing_revision stays billing's alone.
func (p *PlatformStore) staffStatus(org OrgID, revision int64, audit *AuditEvent, block *OrgBlock, next func(*PlatformOrg, time.Time) (status, reason, event string, err error)) (*PlatformOrg, error) {
	tx, err := p.s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	o, err := platformOrgTx(tx, org.id) // customers only: never staff's own organisation
	if err != nil {
		return nil, err
	}
	if o.RestoreHold != "" {
		return nil, ErrRestoreReconciliation
	}
	if revision != o.OrgRevision {
		return nil, &StaleRevisionError{Current: o.OrgRevision}
	}
	status, reason, event, err := next(o, now)
	if err != nil {
		return nil, err
	}
	after := o.DeleteAfter
	if status != "deletion_scheduled" {
		after = nil
	} else if soon := now.Add(blockLiftGrace).Unix(); block == nil && *after < soon {
		var asked bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_erasures WHERE org_id=?)`, o.ID).Scan(&asked); err != nil {
			return nil, err
		}
		if !asked {
			after = &soon
		}
	}
	if err := applyOrgStatusTx(tx, now, o, status, reason, after, event); err != nil {
		return nil, err
	}
	details := map[string]any{"from": o.Status, "to": status, "was": o.StatusReason, "reason": reason}
	if block != nil {
		details["category"] = block.Category
		if _, err := tx.Exec(`UPDATE orgs SET block_category=?,block_note=?,blocked_at=? WHERE id=?`, block.Category, block.Note, now.Unix(), o.ID); err != nil {
			return nil, err
		}
	}
	if err := orgAuditTx(tx, o.ID, audit, details, now); err != nil {
		return nil, err
	}
	out, err := platformOrgTx(tx, o.ID)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// StaffBlock is the last block staff set on the page, for the page alone.
type StaffBlock struct {
	Category string `json:"category"`
	Note     string `json:"note"`
	At       int64  `json:"at"`
}

// StaffBlock is nil when staff never set one. One the platform asked for leaves none.
func (p *PlatformStore) StaffBlock(org OrgID) (*StaffBlock, error) {
	var b StaffBlock
	if err := p.s.rdb.QueryRow(`SELECT block_category,block_note,COALESCE(blocked_at,0) FROM orgs WHERE id=?`, org.id).Scan(&b.Category, &b.Note, &b.At); err != nil {
		return nil, err
	}
	if b.At == 0 {
		return nil, nil
	}
	return &b, nil
}
