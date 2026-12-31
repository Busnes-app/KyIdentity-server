package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/jackc/pgx/v5/pgconn"
)

// KeyringAtRisk is one app key of the old database that the restored one doesn't hold, or holds
// with other contents: what the app sealed with it opens only with the old key. With
// AtRiskEraseAgain and AtRiskDeleteAgain it is an account instead, and with RecordOlder and the
// other reasons beside it a person's seen-heads record that is not carried. ClientID is empty then.
type KeyringAtRisk struct{ OrgID, UserID, ClientID, After string }

// What becomes of an app key at risk once the keyrings are carried.
const (
	AtRiskCarried    = "carried"
	AtRiskClientLeft = "client_left_out"
	AtRiskNoAccount  = "no_account"
	// AtRiskEraseAgain: the old database had erased the account, the restored one has it again.
	// EraseRestored erases it.
	AtRiskEraseAgain = "erase_again"
	// AtRiskDeleteAgain: the restored database has the account, and the old one has neither the
	// account nor any trace of it. Nobody knows why, so a person has to look.
	AtRiskDeleteAgain = "delete_again"
)

// KeyringCarryReport counts people, never names them.
type KeyringCarryReport struct {
	InOld        int // people with a keyring in the old database
	Carried      int // replaced or added in the restored one
	Unchanged    int // the same in both already
	Deleted      int // erased in the old database, or their organisation is gone
	NoAccount    int // made after the restore point: not in the restored database
	OtherAccount int // the same ID, but not the same account
	AppKeysLeft  int // app keys left out with their OAuth client
	AtRisk       int // app keys at risk without the carry
	DeleteAgain  int // accounts, with or without a keyring, that are live here and unknown in the old database

	Deletions      int // accounts waiting for their erasure in the old database that now wait here too
	EraseAgain     int // accounts erased in the old database that are here again, their organisation aside
	EndAgain       int // organisations erased in the old database that are here again
	ErasedOnly     int // erased in the old database and never here: only the note of it is missing
	OrgsWaiting    int // organisations with a date for their erasure that isn't the one here
	OrgsMissing    int // organisations with such notes that the restored database doesn't have
	CancelledSince int // accounts that wait for their erasure here only: it was cancelled later

	Records          int // people with a seen-heads record in the old database
	RecordsCarried   int
	RecordsUnchanged int
	RecordsDeleted   int // erased in the old database, or their organisation is gone
	RecordsLeft      int // people whose record is not carried: AtRisk lists them
}

// KeyringCarryOptions belongs to CarryKeyrings.
type KeyringCarryOptions struct {
	DryRun bool
	// WithoutClients are OAuth clients the restored database doesn't have, whose app keys are
	// left out on purpose.
	WithoutClients []string
	// AtRisk, if set, gets the list before anything is committed; its error undoes everything.
	AtRisk func([]KeyringAtRisk) error
	// Receipt checks the entries of a seen-heads record. Without it none can be carried.
	Receipt SeenReceiptCheck
	// EraseAgain, if set, gets what EraseRestored needs, in the same way.
	EraseAgain func(EraseAgainList) error
	// Alone, if set, is asked once no server can write to either database any more; its error
	// undoes everything.
	Alone func() error
}

// ErrKeyringCarry is a refusal: the two databases don't fit together.
var ErrKeyringCarry = errors.New("the keyrings can't be carried over")

func refuseCarry(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrKeyringCarry}, args...)...)
}

type keyringPerson struct{ org, user string }

type keyringRows struct {
	version  string
	wrappers []keyringWrapperRow
	apps     []keyringAppRow
	notices  []keyringNoticeRow // the mails still owed about the wrappers
	attempts []noticeAttemptRow // what BeginNotice noted for the person; no difference by itself
}

// noticeAttemptRow keeps a notice that may be out from going out again.
type noticeAttemptRow struct {
	id            string
	expires, next int64
}

type keyringWrapperRow struct{ id, kind, sealed, deviceHash, credentialID string }

type keyringAppRow struct {
	clientID string
	version  int64
	sealed   string
}

type keyringNoticeRow struct {
	id, kind, wrapper         string
	recovery                  bool
	email, contactID, contact string
	added, next, attempts     int64
}

func (r *keyringRows) equal(o *keyringRows) bool {
	return r.version == o.version && slices.Equal(r.wrappers, o.wrappers) && slices.Equal(r.apps, o.apps) && slices.Equal(r.notices, o.notices)
}

type keyringAccount struct {
	createdAt time.Time
	gone      bool // deleted, waiting to be, or erased
	orgGone   bool
	deletion  *accountDeletion // waiting to be erased
}

type keyringSnapshot struct {
	accounts map[keyringPerson]keyringAccount
	rings    map[keyringPerson]*keyringRows
	directorySnapshot
}

// OpenCarrySource opens the old database for CarryKeyrings with read-only sessions that carry
// the application name app. Nothing is ever migrated or written there.
func OpenCarrySource(databaseURL, app string) (*Store, error) {
	named, err := WithApplicationName(databaseURL, app)
	if err != nil {
		return nil, err
	}
	return openPostgres(named, "", false, true, false, config.PostgresPoolConfig{})
}

// CarryKeyrings makes the keyrings of the restored database s those of old, the database as it
// was before the restore: per person all their keyring tables or none, in one transaction with the
// audit row. The seen-heads record goes the same way (seenCarry). Only the account that old still
// has, and is the same one here, gets its keyring back. One
// that waits for its erasure in old waits here too, with the dates it had.
// Transfers are not carried. It refuses unless s was fenced and no server started on it since.
// Nothing can change a keyring or an account in old from before it is read until s has committed,
// so what is carried is the last state old had. ErrCarryUncertain means the commit may or may not
// have happened, ErrCarryStale that it did and old may have changed just before.
// If nothing differs it writes only the audit row, and not even that once there is one since the
// restore: RaiseSeenGeneration goes by it.
func (s *Store) CarryKeyrings(old *Store, audit *AuditEvent, opt KeyringCarryOptions) (KeyringCarryReport, error) {
	var report KeyringCarryReport
	if !s.postgres || !old.postgres {
		return report, refuseCarry("this is for PostgreSQL only")
	}
	for _, side := range []struct {
		name string
		s    *Store
	}{{"restored", s}, {"old", old}} {
		older, err := side.s.SchemaIsOlder()
		if err != nil {
			return report, refuseCarry("the %s one: %w", side.name, err)
		}
		if older {
			return report, refuseCarry("the %s database has the schema of an older release. Use the release that last ran on the old database", side.name)
		}
	}
	now, _, _, err := s.databaseNow()
	if err != nil {
		return report, err
	}
	held, err := old.holdWriters()
	if err != nil {
		return report, err
	}
	defer held.Rollback()
	source, err := old.readCarrySource()
	if err != nil {
		return report, carryReadError("old", err)
	}
	defer source.tx.Rollback()
	from := source.snap
	written := false
	err = s.auditedTx(audit, func(tx *sql.Tx) error {
		if err := carrySession(tx); err != nil {
			return err
		}
		if opt.Alone != nil {
			if err := opt.Alone(); err != nil {
				return err
			}
		}
		if err := carryTarget(tx, now, source.lastUse); err != nil {
			return err
		}
		to, err := readKeyringSnapshot(tx)
		if err != nil {
			return carryReadError("restored", err)
		}
		missing, err := missingClients(tx, from, to, opt.WithoutClients)
		if err != nil {
			return err
		}
		var atRisk []KeyringAtRisk
		var changed []keyringPerson
		var plan restorePlan
		if report, atRisk, changed, err = compareKeyrings(from, to, missing); err != nil {
			return err
		}
		if plan, err = planRestore(from, to); err != nil {
			return err
		}
		if err := plan.checkDeletions(tx); err != nil {
			return err
		}
		plan.count(&report)
		atRisk = append(atRisk, plan.atRisk...)
		here, err := readSeenRecords(tx)
		if err != nil {
			return carryReadError("restored", err)
		}
		records := &seenCarry{old: source.tx, tx: tx, from: source.records, to: here, receipt: opt.Receipt, dryRun: opt.DryRun}
		if records.receipt == nil {
			records.receipt = func(string, SeenLink, []byte) error { return errors.New("no check") }
		}
		left, err := records.run(from, to, &report)
		if err != nil {
			return fmt.Errorf("carrying the device records: %w", err)
		}
		atRisk = append(atRisk, left...)
		slices.SortFunc(atRisk, compareAtRisk)
		if opt.AtRisk != nil {
			if err := opt.AtRisk(atRisk); err != nil {
				return err
			}
		}
		if opt.EraseAgain != nil {
			if err := opt.EraseAgain(plan.list); err != nil {
				return err
			}
		}
		if opt.DryRun {
			return errDryRun
		}
		if len(changed) == 0 && len(plan.deletions) == 0 && report.RecordsCarried == 0 {
			if noted, err := carriedSinceRestore(tx); err != nil {
				return err
			} else if noted {
				return errDryRun
			}
		}
		if err := writeKeyrings(tx, from, changed); err != nil {
			return err
		}
		if err := plan.writeDeletions(tx, time.Now().UTC()); err != nil {
			return err
		}
		if err := carryAudit(audit, report); err != nil {
			return err
		}
		// The lock is gone if its connection is.
		if _, err := held.Exec(`SELECT 1`); err != nil {
			return fmt.Errorf("the connection to the old database was lost: %w", err)
		}
		written = true
		return nil
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	if err != nil && written {
		err = s.settleCarry(audit.ID, err)
	}
	if err == nil && !opt.DryRun {
		// The same connection still answers, so the lock outlived the commit.
		if _, lost := held.Exec(`SELECT 1`); lost != nil {
			err = fmt.Errorf("%w: %w", ErrCarryStale, lost)
		}
	}
	return report, err
}

// ErrCarryStale is a carry that is done, but the lock on the old database may have ended before it.
var ErrCarryStale = errors.New("the carry is done, but the connection to the old database was lost at its end, so the last change there may be missing")

// ErrCarryUncertain is a commit whose outcome could not be read back.
var ErrCarryUncertain = errors.New("it is not known whether the keyrings were carried")

// settleCarry finds out what became of a commit that answered with failed: its audit row is there
// or it isn't. Begin waits for the writer lock, which an unfinished commit still holds.
func (s *Store) settleCarry(auditID string, failed error) error {
	var there bool
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=?)`, auditID).Scan(&there)
	}
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w; and then: %w", ErrCarryUncertain, failed, err)
	case there:
		return nil
	}
	return failed
}

// holdWriters keeps everybody from changing what readKeyringSnapshot reads until the answer is
// rolled back. It has its own connection, apart from the snapshot, which would else be older than
// the lock. It locks the tables and not the servers' advisory key: that one follows the
// search_path in each server's address, which may differ from this one's for the same tables.
func (s *Store) holdWriters() (*sql.Tx, error) {
	tx, err := s.rdb.Begin()
	if err != nil {
		return nil, err
	}
	if err = carrySession(tx); err == nil {
		_, err = tx.Exec(`LOCK TABLE orgs,org_erasures,users,system_settings,erased_subjects,deleted_accounts,earlier_deletions,keyrings,keyring_wrappers,keyring_app_keys,keyring_notices,recovery_outbox,
 seen_head_accounts,seen_head_logs,seen_head_entries,seen_head_devices IN SHARE MODE`)
	}
	if err != nil {
		_ = tx.Rollback()
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			switch pg.Code {
			case "55P03", "40P01": // lock_timeout, deadlock
				return nil, refuseCarry("something is still writing to the old database. Stop every KyIdentity server that uses it")
			case "42501":
				return nil, refuseCarry("the role may not lock the tables of the old database (%s). Use the role that owns the tables", pg.Message)
			}
		}
		return nil, err
	}
	return tx, nil
}

// carrySession is for this transaction only: reading and comparing may take longer than the
// pool's idle limit, and a row-level security policy is an error instead of hidden rows.
func carrySession(tx *sql.Tx) error {
	for _, q := range []string{`SET LOCAL row_security = off`, `SET LOCAL idle_in_transaction_session_timeout = 0`, `SET LOCAL statement_timeout = 0`} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

func carryReadError(side string, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "42501" {
		return refuseCarry("the role may not read every row of the %s database (%s). Use the role that owns the tables", side, pg.Message)
	}
	return fmt.Errorf("reading the %s database: %w", side, err)
}

// carrySource is the old database in one snapshot. The entries of the seen-heads records are too
// much to hold, so tx stays open for them.
type carrySource struct {
	tx      *sql.Tx
	snap    *keyringSnapshot
	records map[keyringPerson]*seenRecord
	lastUse time.Time
}

// readCarrySource reads the old database. The caller ends its transaction.
func (s *Store) readCarrySource() (*carrySource, error) {
	tx, err := s.rdb.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	src := &carrySource{tx: tx}
	if err = carrySession(tx); err == nil {
		src.lastUse, err = lastUseOf(tx)
	}
	if err == nil {
		src.snap, err = readKeyringSnapshot(tx)
	}
	if err == nil {
		src.records, err = readSeenRecords(tx)
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return src, nil
}

// lastUseOf is when a server last used the old database.
func lastUseOf(tx *sql.Tx) (time.Time, error) {
	_, mark, err := readMark(tx, DatabaseMarkSetting)
	if err != nil {
		return time.Time{}, err
	}
	last, err := lastAudit(tx)
	if at := time.UnixMicro(mark.At); at.After(last) {
		last = at
	}
	return last, err
}

// lastAudit is the time of the newest audit row that shows use of the database. Left out are an
// operator's, a start's, the fence's own, and what EraseRestored erased, so that carry-keyrings can
// run again after it.
func lastAudit(tx *sql.Tx) (time.Time, error) {
	var at sql.NullTime
	if err := tx.QueryRow(`SELECT MAX(created_at) FROM audit_events WHERE action NOT LIKE 'system.%' AND action NOT IN ('admin.replica_config_accepted',?)
 AND NOT (COALESCE(actor_id,'')=? AND action IN ('account.erased','org.erased'))`, restoreOrgAction, cliActor).Scan(&at); err != nil {
		return time.Time{}, err
	}
	held, err := lastForeignHold(tx)
	if err != nil || at.Time.After(held) {
		return at.Time, err
	}
	return held, nil
}

// lastForeignHold is the time of the newest restoreOrgAction row that isn't from a run of the
// fence. A run writes one for each customer organisation, all with its own time and with the
// generation that its system.restored row gives.
func lastForeignHold(tx *sql.Tx) (time.Time, error) {
	var last time.Time
	marks, err := scanStrings(tx.Query(`SELECT COALESCE(details_json,'') FROM audit_events WHERE action='system.restored' AND actor_id='kyidentity-cli' AND outcome='success'`))
	if err != nil {
		return last, err
	}
	runs := map[string]time.Time{}
	for _, details := range marks {
		var mark struct {
			Source     string    `json:"source"`
			RestoredAt time.Time `json:"restoredAt"`
		}
		if json.Unmarshal([]byte(details), &mark) == nil && mark.Source == FenceSource && !mark.RestoredAt.IsZero() {
			runs[restoreGeneration(mark.RestoredAt)] = time.Time{}
		}
	}
	rows, err := tx.Query(`SELECT a.created_at,COALESCE(a.org_id,''),COALESCE(a.details_json,''),
 a.actor_id='system' AND a.outcome='success' AND a.target_type='org' AND a.target_id=a.org_id AND EXISTS(SELECT 1 FROM orgs o WHERE o.id=a.org_id AND o.kind='customer')
 FROM audit_events a WHERE a.action=? ORDER BY a.created_at,a.id`, restoreOrgAction)
	if err != nil {
		return last, err
	}
	defer rows.Close()
	seen := map[[2]string]bool{}
	for rows.Next() {
		var at time.Time
		var org, details string
		var own sql.NullBool
		if err := rows.Scan(&at, &org, &details, &own); err != nil {
			return last, err
		}
		var hold struct {
			Restore string `json:"restore"`
		}
		if json.Unmarshal([]byte(details), &hold) == nil && own.Bool {
			began, known := runs[hold.Restore]
			row := [2]string{hold.Restore, org}
			if known && !seen[row] && (began.IsZero() || began.Equal(at)) {
				runs[hold.Restore], seen[row] = at, true
				continue
			}
		}
		last = at // in the order of time
	}
	return last, rows.Err()
}

// carryTarget refuses a database that wasn't fenced, that a server has used since, or that is
// newer than the old one.
func carryTarget(tx *sql.Tx, now databaseMark, lastUse time.Time) error {
	return usedBefore(tx, now, lastUse, refuseCarry)
}

// usedBefore is carryTarget with the refusal of another command.
func usedBefore(tx *sql.Tx, now databaseMark, lastUse time.Time, refuse func(string, ...any) error) error {
	if err := fencedAndUnused(tx, now, refuse); err != nil {
		return err
	}
	last, err := lastAudit(tx)
	if err != nil {
		return err
	}
	if last.After(lastUse) {
		return refuse("the restored database was used later (%s) than the old one (%s). Are the two the wrong way round?",
			last.UTC().Format(time.RFC3339), lastUse.UTC().Format(time.RFC3339))
	}
	return nil
}

// fencedHere refuses a database that wasn't fenced after its restore.
func fencedHere(tx *sql.Tx, now databaseMark, refuse func(string, ...any) error) error {
	raw, mark, err := readMark(tx, DatabaseMarkSetting)
	if err != nil {
		return err
	}
	pending := raw != "" && mark == (databaseMark{})
	if err := notFenced(tx, now); err == nil || pending {
		return refuse("the restored database isn't fenced. Run `kyidentity fence-restored-database` on it first")
	} else if !errors.Is(err, ErrAlreadyFenced) {
		return err
	}
	return nil
}

// fencedAndUnused refuses a database that wasn't fenced or that a server has used since.
func fencedAndUnused(tx *sql.Tx, now databaseMark, refuse func(string, ...any) error) error {
	if err := fencedHere(tx, now, refuse); err != nil {
		return err
	}
	var started bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=?)`, config.ReplicaConfigSetting).Scan(&started); err != nil {
		return err
	}
	if started {
		return refuse("a server has started on the restored database since the fence, so people may have changed things there")
	}
	return nil
}

func readKeyringSnapshot(tx *sql.Tx) (*keyringSnapshot, error) {
	snap := &keyringSnapshot{rings: map[keyringPerson]*keyringRows{}}
	var err error
	if snap.accounts, snap.directorySnapshot, err = readDirectory(tx); err != nil {
		return nil, err
	}
	each := func(query string, dest []any, fn func() error) error { return eachRow(tx, query, dest, fn) }
	var p keyringPerson
	var version string
	if err := each(`SELECT org_id,user_id,version FROM keyrings`, []any{&p.org, &p.user, &version}, func() error {
		snap.rings[p] = &keyringRows{version: version}
		return nil
	}); err != nil {
		return nil, err
	}
	ring := func() (*keyringRows, error) {
		if r := snap.rings[p]; r != nil {
			return r, nil
		}
		return nil, errors.New("a keyring row has no keyring")
	}
	var w keyringWrapperRow
	if err := each(`SELECT org_id,user_id,id,kind,sealed,device_hash,credential_id FROM keyring_wrappers ORDER BY org_id,user_id,id`,
		[]any{&p.org, &p.user, &w.id, &w.kind, &w.sealed, &w.deviceHash, &w.credentialID}, func() error {
			r, err := ring()
			if err == nil {
				r.wrappers = append(r.wrappers, w)
			}
			return err
		}); err != nil {
		return nil, err
	}
	var n keyringNoticeRow
	if err := each(`SELECT u.org_id,u.id,n.id,n.kind,n.wrapper,n.to_recovery,n.email,n.contact_id,n.contact,n.added_at,n.next_attempt_at,n.attempts
 FROM keyring_notices n JOIN users u ON u.id=n.user_id ORDER BY n.id`,
		[]any{&p.org, &p.user, &n.id, &n.kind, &n.wrapper, &n.recovery, &n.email, &n.contactID, &n.contact, &n.added, &n.next, &n.attempts}, func() error {
			if r := snap.rings[p]; r != nil { // a notice may outlive its keyring
				r.notices = append(r.notices, n)
			}
			return nil
		}); err != nil {
		return nil, err
	}
	var a noticeAttemptRow
	if err := each(`SELECT u.org_id,u.id,o.id,o.expires_at,o.next_at FROM recovery_outbox o JOIN users u ON u.id=o.user_id WHERE o.proof_id='`+noticeAttempt+`' ORDER BY o.id`,
		[]any{&p.org, &p.user, &a.id, &a.expires, &a.next}, func() error {
			if r := snap.rings[p]; r != nil {
				r.attempts = append(r.attempts, a)
			}
			return nil
		}); err != nil {
		return nil, err
	}
	var k keyringAppRow
	return snap, each(`SELECT org_id,user_id,client_id,key_version,sealed FROM keyring_app_keys ORDER BY org_id,user_id,client_id`,
		[]any{&p.org, &p.user, &k.clientID, &k.version, &k.sealed}, func() error {
			r, err := ring()
			if err == nil {
				r.apps = append(r.apps, k)
			}
			return err
		})
}

// carryState is what becomes of the keyring somebody has in the old database.
type carryState int

const (
	carryLive carryState = iota // the same account in both, live or waiting for its erasure: carried or unchanged
	carryDeleted
	carryNoAccount
	carryOtherAccount
)

func carryStateOf(from, to *keyringSnapshot, p keyringPerson) carryState {
	was := from.accounts[p]
	here, exists := to.accounts[p]
	switch {
	case was.orgGone, here.orgGone, was.gone && (was.deletion == nil || !exists):
		return carryDeleted
	case !exists:
		return carryNoAccount
	case !was.createdAt.Equal(here.createdAt):
		return carryOtherAccount
	}
	return carryLive
}

// missingClients are the OAuth clients the restored database doesn't have, of the app keys of
// people who are carried. Each has to be in leave, and leave may name no other.
func missingClients(tx *sql.Tx, from, to *keyringSnapshot, leave []string) (map[string]bool, error) {
	have := map[string]bool{}
	rows, err := tx.Query(`SELECT id FROM oauth_clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		have[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	missing := map[string]bool{}
	for p, r := range from.rings {
		if carryStateOf(from, to, p) != carryLive {
			continue
		}
		for _, k := range r.apps {
			if !have[k.clientID] {
				missing[k.clientID] = true
			}
		}
	}
	var unnamed []string
	for id := range missing {
		if !slices.Contains(leave, id) {
			unnamed = append(unnamed, id)
		}
	}
	if len(unnamed) > 0 {
		slices.Sort(unnamed)
		return nil, refuseCarry("the restored database has no OAuth client %s, so its app keys have no place. To go on without them, add --without-client for each", strings.Join(unnamed, ", "))
	}
	for _, id := range leave {
		if !missing[id] {
			return nil, refuseCarry("--without-client %s: no app key needs that. It is only for a client the restored database doesn't have and somebody who is carried has a key for", id)
		}
	}
	return missing, nil
}

// compareKeyrings decides person by person; changed are those whose rows from replace the ones
// in to. It takes the app keys of missing clients out of from.
func compareKeyrings(from, to *keyringSnapshot, missing map[string]bool) (report KeyringCarryReport, atRisk []KeyringAtRisk, changed []keyringPerson, err error) {
	report.InOld = len(from.rings)
	for p, theirs := range from.rings {
		state := carryStateOf(from, to, p)
		switch state {
		case carryDeleted:
			report.Deleted++
			continue
		case carryOtherAccount:
			report.OtherAccount++
			continue
		}
		mine := to.rings[p]
		if mine == nil {
			mine = &keyringRows{}
		}
		kept := make([]keyringAppRow, 0, len(theirs.apps))
		for _, k := range theirs.apps {
			after := AtRiskCarried
			switch {
			case state == carryNoAccount:
				after = AtRiskNoAccount
			case missing[k.clientID]:
				after = AtRiskClientLeft
				report.AppKeysLeft++
			default:
				kept = append(kept, k)
			}
			if k.sealed != "" && !slices.ContainsFunc(mine.apps, func(m keyringAppRow) bool { return m.clientID == k.clientID && m.sealed == k.sealed }) {
				atRisk = append(atRisk, KeyringAtRisk{p.org, p.user, k.clientID, after})
			}
		}
		if state == carryNoAccount {
			report.NoAccount++
			continue
		}
		theirs.apps = kept
		if theirs.equal(mine) {
			report.Unchanged++
			continue
		}
		report.Carried++
		changed = append(changed, p)
	}
	for p := range to.rings {
		if a, ok := from.accounts[p]; ok && !a.gone && !a.orgGone && from.rings[p] == nil && a.createdAt.Equal(to.accounts[p].createdAt) {
			// A keyring ends only with its account.
			return report, nil, nil, refuseCarry("somebody has a keyring in the restored database and none in the old one. Is the old database really the later one?")
		}
	}
	report.AtRisk = len(atRisk)
	slices.SortFunc(changed, comparePeople)
	return report, atRisk, changed, nil
}

func compareAtRisk(a, b KeyringAtRisk) int {
	return cmp.Or(cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.UserID, b.UserID), cmp.Compare(a.ClientID, b.ClientID), cmp.Compare(a.After, b.After))
}

func comparePeople(a, b keyringPerson) int {
	return cmp.Or(cmp.Compare(a.org, b.org), cmp.Compare(a.user, b.user))
}

// writeKeyrings replaces the rows of people and drops their transfers. The keyring's own row is
// updated, never deleted: that would take the ledger of the hourly transfer limit along.
func writeKeyrings(tx *sql.Tx, from *keyringSnapshot, people []keyringPerson) error {
	var rings, wrappers, apps, notices, attempts [][]any
	for _, p := range people {
		for _, q := range []string{
			`DELETE FROM keyring_transfers WHERE org_id=? AND user_id=?`,
			`DELETE FROM keyring_app_keys WHERE org_id=? AND user_id=?`,
			`DELETE FROM keyring_wrappers WHERE org_id=? AND user_id=?`,
		} {
			if _, err := tx.Exec(q, p.org, p.user); err != nil {
				return err
			}
		}
		r := from.rings[p]
		rings = append(rings, []any{p.org, p.user, r.version})
		for _, w := range r.wrappers {
			wrappers = append(wrappers, []any{p.org, p.user, w.id, w.kind, w.sealed, w.deviceHash, w.credentialID})
		}
		for _, k := range r.apps {
			apps = append(apps, []any{p.org, p.user, k.clientID, k.version, k.sealed})
		}
		for _, n := range r.notices {
			notices = append(notices, []any{n.id, p.user, n.kind, n.wrapper, n.recovery, n.email, n.contactID, n.contact, n.added, n.next, n.attempts})
		}
		for _, a := range r.attempts {
			attempts = append(attempts, []any{a.id, "email", p.user, "", true, "", a.expires, a.next, noticeAttempt, true, 1, a.id})
		}
	}
	for _, t := range []struct {
		insert string
		rows   [][]any
		end    string
	}{
		{`INSERT INTO keyrings(org_id,user_id,version) VALUES `, rings, ` ON CONFLICT (org_id,user_id) DO UPDATE SET version=excluded.version`},
		{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id) VALUES `, wrappers, ``},
		{`INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES `, apps, ``},
		{`INSERT INTO keyring_notices(id,user_id,kind,wrapper,to_recovery,email,contact_id,contact,added_at,next_attempt_at,attempts) VALUES `, notices, ``},
		{`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,proof_id,attempted,attempts,attempt_id) VALUES `, attempts, ` ON CONFLICT(id) DO NOTHING`},
	} {
		if strings.HasPrefix(t.insert, `INSERT INTO keyring_notices`) {
			// The restored ones and those the trigger just made for the wrappers above.
			for _, p := range people {
				if _, err := tx.Exec(`DELETE FROM keyring_notices WHERE user_id=?`, p.user); err != nil {
					return err
				}
			}
		}
		for chunk := range slices.Chunk(t.rows, 500) {
			one := "(?" + strings.Repeat(",?", len(chunk[0])-1) + ")"
			if _, err := tx.Exec(t.insert+one+strings.Repeat(","+one, len(chunk)-1)+t.end, slices.Concat(chunk...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// carriedSinceRestore finds the audit row of a carry that no later restore made worthless.
func carriedSinceRestore(tx *sql.Tx) (carried bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_events c WHERE c.action='system.keyrings_carried' AND c.outcome='success'
 AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.action='system.restored' AND r.outcome='success' AND r.created_at>=c.created_at))`).Scan(&carried)
	return carried, err
}

func carryAudit(audit *AuditEvent, r KeyringCarryReport) error {
	return auditCounts(audit, map[string]int{"carried": r.Carried, "unchanged": r.Unchanged, "deleted": r.Deleted, "noAccount": r.NoAccount,
		"otherAccount": r.OtherAccount, "appKeysLeftOut": r.AppKeysLeft, "appKeysAtRisk": r.AtRisk, "deleteAgain": r.DeleteAgain,
		"deletions": r.Deletions, "eraseAgain": r.EraseAgain, "endAgain": r.EndAgain, "erasedOnly": r.ErasedOnly,
		"recordsCarried": r.RecordsCarried, "recordsUnchanged": r.RecordsUnchanged, "recordsDeleted": r.RecordsDeleted, "recordsLeftOut": r.RecordsLeft})
}

// auditCounts adds the counts to what the audit row says already.
func auditCounts(audit *AuditEvent, counts map[string]int) error {
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
	}
	for name, n := range counts {
		details[name] = n
	}
	body, err := json.Marshal(details)
	audit.DetailsJSON = string(body)
	return err
}
