package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"sort"
	"time"
)

// The office-network service clock. The lapse rules (a verified range unseen for
// OfficeLapseAfter lapses, a lapsed range is deleted after OfficeLapseDelete) count only
// time the KYIDENTITY_ORG_OFFICE_NETWORKS switch was on and a server was running. While the
// switch is off no sign-in records last_seen_on, so counting that time would lapse every
// range the first pass after the switch is turned on again.
//
// Every replica with the switch on marks service at start and every OfficeServiceMarkEvery
// (MarkOfficeService). Marks and the lapse rules read the database's clock inside their own
// transaction (leaseNow), never a replica's: a replica whose clock ran hours fast would
// otherwise see a gap after a correct replica's mark and credit time the switch was on. A mark that finds the previous one older than twice
// OfficeServiceGrace records the time between as a pause, shortened by OfficeServiceGrace at
// each end, so a pause is never longer than the time the switch was really off: the lapse
// clock can run early by up to two hours, never late. The ledger is one system_settings row,
// rewritten in one serialised transaction, so replicas starting together record a pause once.
const (
	// OfficeServiceSetting holds the ledger: the last mark and the recorded pauses.
	OfficeServiceSetting = "office_networks_service"
	// OfficeServiceMarkEvery is how often a replica with the switch on marks service.
	OfficeServiceMarkEvery = 15 * time.Minute
	// OfficeServiceGrace is taken off each end of a gap between marks before it counts as a
	// pause. It exceeds OfficeServiceMarkEvery, so a gap left by a missed tick or a restart
	// with the switch on is never credited.
	OfficeServiceGrace = time.Hour
	// officeServiceMaxPauses bounds the ledger. Dropping the oldest pause only shortens
	// credit, so the lapse clock still never runs late.
	officeServiceMaxPauses = 64
)

// officePause is one stretch of wall time that does not count toward the lapse rules.
type officePause struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// officeService is the ledger stored under OfficeServiceSetting. Pauses are in time order
// and never overlap.
type officeService struct {
	MarkedAt time.Time     `json:"markedAt"`
	Pauses   []officePause `json:"pauses,omitempty"`
}

// officeQuerier is a *sql.DB or *sql.Tx to read with.
type officeQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// officeClock is the time an office lifecycle step runs at, read through the step's own
// transaction: the database's clock (databaseClock), or a fixed time in store tests.
type officeClock func(q officeQuerier) (time.Time, error)

// databaseClock reads the database's clock (leaseNow: SQLite unixepoch('subsec'), PostgreSQL
// clock_timestamp()), the one clock every replica shares.
func (s *Store) databaseClock(q officeQuerier) (time.Time, error) {
	var ms int64
	if err := q.QueryRow(`SELECT ` + s.leaseNow()).Scan(&ms); err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(ms).UTC(), nil
}

func fixedOfficeClock(at time.Time) officeClock {
	return func(officeQuerier) (time.Time, error) { return at.UTC(), nil }
}

// readOfficeService reads the ledger. A missing row is an empty ledger. A row that does not
// parse is logged and read as empty: no pause is credited, which can only lapse a range
// sooner, never keep one longer.
func readOfficeService(q officeQuerier) (officeService, error) {
	var raw string
	err := q.QueryRow(`SELECT value FROM system_settings WHERE key=?`, OfficeServiceSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return officeService{}, nil
	}
	if err != nil {
		return officeService{}, err
	}
	var sv officeService
	if err := json.Unmarshal([]byte(raw), &sv); err != nil {
		log.Printf("office networks: %s does not parse; counting no pauses", OfficeServiceSetting)
		return officeService{}, nil
	}
	sort.Slice(sv.Pauses, func(i, j int) bool { return sv.Pauses[i].From.Before(sv.Pauses[j].From) })
	return sv, nil
}

// cutoff returns the wall-clock time before now from which d of service time (time outside
// every pause) runs to now. With no pauses it is now-d.
func (sv officeService) cutoff(now time.Time, d time.Duration) time.Time {
	t, left := now, d
	for i := len(sv.Pauses) - 1; i >= 0; i-- {
		p := sv.Pauses[i]
		if !p.To.Before(t) {
			// The pause reaches t: none of it counts, so continue from its start.
			if p.From.Before(t) {
				t = p.From
			}
			continue
		}
		if run := t.Sub(p.To); run >= left {
			return t.Add(-left)
		} else {
			left -= run
		}
		t = p.From
	}
	return t.Add(-left)
}

// officeLifecycleCutoffs are the lapse pass's bounds at now: a verified range whose
// last_seen_on is before LapseBefore lapses; a range lapsed at or before DeleteAt is deleted.
type officeLifecycleCutoffs struct {
	LapseBefore string
	DeleteAt    time.Time
}

func (sv officeService) lifecycleCutoffs(now time.Time) officeLifecycleCutoffs {
	return officeLifecycleCutoffs{
		LapseBefore: officeDay(sv.cutoff(now, OfficeLapseAfter)),
		DeleteAt:    sv.cutoff(now, OfficeLapseDelete),
	}
}

// OfficeServiceMark is what MarkOfficeService recorded: the pause it added, if any.
type OfficeServiceMark struct {
	Paused   bool
	From, To time.Time
}

// MarkOfficeService records that the switch is on now, by the database's clock read inside
// the mark's transaction (so after any concurrent mark it waited for). When the previous mark is older
// than twice OfficeServiceGrace it adds the gap, less OfficeServiceGrace at each end, as a
// pause and writes audit (system.office_networks_resumed, filled in here) in the same
// transaction; otherwise it writes no audit row. The first mark ever records no pause. A
// mark never moves backwards, so a replica whose clock is behind cannot reopen a gap.
func (s *Store) MarkOfficeService(audit *AuditEvent) (OfficeServiceMark, error) {
	return s.markOfficeService(s.databaseClock, audit)
}

// MarkOfficeServiceAtForTest marks service at a given time instead of the database's
// clock, for tests outside this package that stage a time the switch went off.
func MarkOfficeServiceAtForTest(s *Store, at time.Time) (OfficeServiceMark, error) {
	return s.markOfficeService(fixedOfficeClock(at), nil)
}

func (s *Store) markOfficeService(clock officeClock, audit *AuditEvent) (OfficeServiceMark, error) {
	s.prepareAuditForWrite(audit)
	// A global write: it excludes every org writer, so no lapse pass reads the ledger
	// half-written, and replicas marking at once are serialised.
	tx, err := s.beginOrgWrite(context.Background())
	if err != nil {
		return OfficeServiceMark{}, err
	}
	defer tx.Rollback()
	now, err := clock(tx)
	if err != nil {
		return OfficeServiceMark{}, err
	}
	now = now.Truncate(time.Second)
	sv, err := readOfficeService(tx)
	if err != nil {
		return OfficeServiceMark{}, err
	}
	var mark OfficeServiceMark
	if !sv.MarkedAt.IsZero() {
		from, to := sv.MarkedAt.Add(OfficeServiceGrace), now.Add(-OfficeServiceGrace)
		if to.After(from) {
			mark = OfficeServiceMark{Paused: true, From: from, To: to}
			sv.Pauses = append(sv.Pauses, officePause{From: from, To: to})
		}
	}
	if !now.After(sv.MarkedAt) {
		return mark, nil // no later than the last mark: nothing to write, and no gap
	}
	sv.MarkedAt = now
	// Pauses that end before the oldest cutoff any rule reads can no longer change one.
	oldest := sv.cutoff(now, OfficeLapseDelete)
	kept := sv.Pauses[:0]
	for _, p := range sv.Pauses {
		if p.To.After(oldest) {
			kept = append(kept, p)
		}
	}
	if len(kept) > officeServiceMaxPauses {
		kept = kept[len(kept)-officeServiceMaxPauses:]
	}
	sv.Pauses = kept
	raw, err := json.Marshal(sv)
	if err != nil {
		return OfficeServiceMark{}, err
	}
	if err := setSetting(tx, OfficeServiceSetting, string(raw)); err != nil {
		return OfficeServiceMark{}, err
	}
	if mark.Paused && audit != nil {
		audit.Action, audit.TargetType = "system.office_networks_resumed", "office_networks"
		officeAuditDetails(audit, map[string]any{
			"pausedFrom":    mark.From.Format(time.RFC3339),
			"pausedTo":      mark.To.Format(time.RFC3339),
			"creditedHours": int64(mark.To.Sub(mark.From) / time.Hour),
		})
		if err := recordAuditInOrgTx(tx, "", audit); err != nil {
			return OfficeServiceMark{}, err
		}
	}
	return mark, tx.Commit()
}
