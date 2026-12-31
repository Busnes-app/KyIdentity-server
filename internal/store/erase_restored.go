package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
)

// EraseRestoredReport counts what EraseRestored did, never names it.
type EraseRestoredReport struct {
	Erased      int // accounts
	OrgsEnded   int // organisations, with everybody in them
	Holders     int // organisations that got their later account holder first
	ErasedOnly  int // notes of an erasure copied
	AlreadyDone int // entries of an earlier run
	OrgsWaiting int // organisations whose earlier date staff have to set again
}

func (r EraseRestoredReport) changes() int { return r.Erased + r.OrgsEnded + r.Holders + r.ErasedOnly }

// EraseRestoredOptions belongs to EraseRestored.
type EraseRestoredOptions struct {
	DryRun bool
	// Alone, if set, is asked once no server can write any more; its error undoes everything.
	Alone func() error
}

// ErrEraseRestored is a refusal: the list doesn't belong to this database as it is now.
var ErrEraseRestored = errors.New("the accounts can't be erased")

func refuseErase(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrEraseRestored}, args...)...)
}

// EraseRestored erases what list says was erased before the restore and is in the restored
// database again: the usual erasure, so apps are told and the notes stay. All of it or nothing,
// in one transaction with the audit row, on a fenced database that no server has started on. An
// entry that doesn't fit is a RefusedRows. A second run changes nothing. A trial run does the
// work and takes it back.
func (s *Store) EraseRestored(list EraseAgainList, audit *AuditEvent, opt EraseRestoredOptions) (EraseRestoredReport, error) {
	var report EraseRestoredReport
	if !s.postgres {
		return report, refuseErase("this is for PostgreSQL only")
	}
	if older, err := s.SchemaIsOlder(); err != nil {
		return report, err
	} else if older {
		return report, refuseErase("the database has the schema of an older release")
	}
	mark, _, _, err := s.databaseNow()
	if err != nil {
		return report, err
	}
	err = s.auditedTx(audit, func(tx *sql.Tx) error {
		if err := carrySession(tx); err != nil {
			return err
		}
		if opt.Alone != nil {
			if err := opt.Alone(); err != nil {
				return err
			}
		}
		if err := fencedAndUnused(tx, mark, refuseErase); err != nil {
			return err
		}
		accounts, here, err := readDirectory(tx)
		if err != nil {
			return carryReadError("restored", err)
		}
		if here.restore != list.Restore {
			return refuseErase("the list was made for another restore. Run carry-keyrings again on this one")
		}
		if here.orgRevision < list.OrgRevision || here.erasedRevision < list.ErasedRevision {
			return refuseErase("apps have heard of higher numbers than the restored database would give out, so they would miss this. Is the clock of the database server right?")
		}
		work, err := checkEraseAgain(tx, list, accounts, here, &report)
		if err != nil {
			return err
		}
		if err := s.eraseAgainTx(tx, work, time.Now().UTC()); err != nil {
			return err
		}
		if opt.DryRun || report.changes() == 0 {
			return errDryRun
		}
		return auditCounts(audit, map[string]int{"erased": report.Erased, "organisationsEnded": report.OrgsEnded, "holders": report.Holders,
			"erasedOnly": report.ErasedOnly, "alreadyDone": report.AlreadyDone})
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return report, err
}

type eraseAgainWork struct {
	orgs    []string
	holders map[string]string
	people  map[string][]string // by organisation
	notes   []EraseAgainLine
}

// checkEraseAgain holds every line against the database before the first change, so that a
// refusal names all that don't fit.
func checkEraseAgain(tx *sql.Tx, list EraseAgainList, accounts map[keyringPerson]keyringAccount, here directorySnapshot, report *EraseRestoredReport) (eraseAgainWork, error) {
	work := eraseAgainWork{holders: map[string]string{}, people: map[string][]string{}}
	var generation string
	var now int64
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),''),unixepoch()`, RestoreGenerationSetting).Scan(&generation, &now); err != nil {
		return work, err
	}
	var refused []RefusedRow
	var ids []string
	for _, l := range list.Lines {
		no := func(reason string) { refused = append(refused, RefusedRow{reason, l.OrgID, l.UserID}) }
		org, exists := here.orgs[l.OrgID]
		at := here.orgOf[l.UserID] // the organisation of the account, if there is one
		trace, traced := here.traces[l.UserID]
		switch l.Kind {
		case AgainEndOrg:
			switch {
			case !exists:
				no(RefusedNoOrg)
			case org.status == "deleted":
				report.AlreadyDone++
			case org.kind != customerKind || org.hold == "" || org.hold != generation || org.status == "active":
				no(RefusedOpened)
			case org.status == "deletion_scheduled" && org.holderErases && (!org.deleteAfter.Valid || org.deleteAfter.Int64 > now):
				no(RefusedNotDue)
			default:
				work.orgs = append(work.orgs, l.OrgID)
				report.OrgsEnded++
			}
		case AgainHolder:
			if !exists || org.status == "deleted" {
				no(RefusedNoOrg)
				continue
			}
			ok, err := canHoldTx(tx, l.OrgID, l.UserID)
			switch {
			case err != nil:
				return work, err
			case !ok:
				no(RefusedHolder)
			case org.holder == l.UserID:
				report.AlreadyDone++
			default:
				work.holders[l.OrgID] = l.UserID
				report.Holders++
			}
		case AgainErase:
			_, there := accounts[keyringPerson{l.OrgID, l.UserID}]
			switch {
			case there && org.holder == l.UserID && work.holders[l.OrgID] == "":
				no(RefusedHolder)
			case there:
				work.people[l.OrgID], ids = append(work.people[l.OrgID], l.UserID), append(ids, l.UserID)
				report.Erased++
			case at != "" || traced && trace.org != l.OrgID:
				no(RefusedOtherOrg)
			case traced && (trace.erasedAt.Valid || org.kind == "default"): // a self-hosted server keeps no other note
				report.AlreadyDone++
			default:
				no(RefusedNoAccount)
			}
		case AgainErasedOnly:
			switch {
			case !exists:
				no(RefusedNoOrg)
			case at != "":
				no(RefusedStillExists)
			case trace.erasedAt.Valid && trace.org != l.OrgID:
				no(RefusedOtherOrg)
			case trace.erasedAt.Valid:
				report.AlreadyDone++
			default:
				work.notes = append(work.notes, l)
				report.ErasedOnly++
			}
		case AgainOrgWaits:
			report.OrgsWaiting++
		case AgainOrgMissing, AgainCancelled:
		default:
			return work, refuseErase("the list has an entry of an unknown kind")
		}
	}
	if err := refusalOf(refused); err != nil {
		return work, err
	}
	if left, err := adminLeftTx(tx, ids); err != nil {
		return work, err
	} else if !left {
		return work, refuseErase("no administrator would be left, so nobody could sign in as one")
	}
	return work, nil
}

func (s *Store) eraseAgainTx(tx *sql.Tx, work eraseAgainWork, now time.Time) error {
	for _, org := range work.orgs {
		// The date of the old database has passed; only one the holder confirmed is still here.
		if _, err := tx.Exec(`UPDATE orgs SET status='deletion_scheduled',status_reason='',restore_hold='',hosted_expiry_at=NULL,
 delete_after=CASE WHEN EXISTS(SELECT 1 FROM org_erasures e WHERE e.org_id=orgs.id) THEN delete_after ELSE unixepoch()-1 END WHERE id=?`, org); err != nil {
			return erasureError(err)
		}
		audit := &AuditEvent{ID: uuid.NewString(), ActorID: cliActor, Action: "org.erased", TargetID: org, TargetType: "org", Outcome: "success", CreatedAt: now}
		setAuditDetails(audit, map[string]any{"orgId": org})
		if err := s.deleteOrgTx(tx, org, audit, now); err != nil {
			return err
		}
	}
	for _, org := range slices.Sorted(maps.Keys(work.holders)) {
		if err := setHolderTx(tx, org, work.holders[org], now); err != nil {
			return err
		}
	}
	for _, org := range slices.Sorted(maps.Keys(work.people)) {
		for chunk := range slices.Chunk(work.people[org], erasureBatch) {
			theirs, list := inListSQL(`id`, chunk)
			users, err := scanUsers(tx.Query(`SELECT `+userColumns+` FROM users WHERE org_id=? AND `+theirs, org, list))
			if err != nil {
				return err
			}
			naming, err := auditNaming(context.Background(), tx, org, users, time.Time{})
			if err != nil {
				return err
			}
			audits := make([]*AuditEvent, len(users))
			for i, u := range users {
				audits[i] = erasureAudit(u.ID, map[string]any{"via": "cli"})
				audits[i].ActorID, audits[i].ActorUsername = cliActor, ""
			}
			if err := s.eraseUsersTx(tx, org, users, naming, true, audits, now); err != nil {
				return err
			}
		}
	}
	for _, l := range work.notes {
		if err := s.tombstoneTx(tx, l.OrgID, []string{l.UserID}, l.At); err != nil {
			return err
		}
	}
	return nil
}
