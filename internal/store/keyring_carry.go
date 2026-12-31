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
// AtRiskDeleteAgain and AtRiskPasskeyLeft it is an account instead, and ClientID is empty.
type KeyringAtRisk struct{ OrgID, UserID, ClientID, After string }

// What becomes of an app key at risk once the keyrings are carried.
const (
	AtRiskCarried    = "carried"
	AtRiskClientLeft = "client_left_out"
	AtRiskNoAccount  = "no_account"
	// AtRiskDeleteAgain: the old database has the account as deleted or erased, the restored one
	// has it live.
	AtRiskDeleteAgain = "delete_again"
	// AtRiskPasskeyLeft: a passkey that opened this person's data isn't in the restored database.
	AtRiskPasskeyLeft = "passkey_left_out"
)

// KeyringCarryReport counts people, never names them.
type KeyringCarryReport struct {
	InOld        int // people with a keyring in the old database
	Carried      int // replaced or added in the restored one
	Unchanged    int // the same in both already
	Deleted      int // deleted, erased or in the bin in the old database, or their organisation is gone
	NoAccount    int // made after the restore point: not in the restored database
	OtherAccount int // the same ID, but not the same account
	AppKeysLeft  int // app keys left out with their OAuth client
	PasskeysLeft int // passkeys that opened the keyring and that the restored database doesn't have
	PasskeyLinks int // passkeys that open data in the restored database after the carry
	AtRisk       int // app keys at risk without the carry
	DeleteAgain  int // accounts, with or without a keyring, that are live here and deleted in the old database
}

// KeyringCarryOptions belongs to CarryKeyrings.
type KeyringCarryOptions struct {
	DryRun bool
	// WithoutClients are OAuth clients the restored database doesn't have, whose app keys are
	// left out on purpose.
	WithoutClients []string
	// AtRisk, if set, gets the list before anything is committed; its error undoes everything.
	AtRisk func([]KeyringAtRisk) error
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
}

// signIn and capability are "" unless a sign-in passkey opens the wrapper.
type keyringWrapperRow struct{ id, kind, sealed, deviceHash, credentialID, signIn, capability string }

// signInPasskeys are the sign-in passkeys of a database by ID.
type signInPasskeys map[string]struct{ user, credentialID string }

// opens says that w needs no sign-in passkey, or that p's own is here.
func (k signInPasskeys) opens(p keyringPerson, w keyringWrapperRow) bool {
	c, here := k[w.signIn]
	return w.signIn == "" || here && c.user == p.user && c.credentialID == w.credentialID
}

type keyringAppRow struct {
	clientID string
	version  int64
	sealed   string
}

func (r *keyringRows) equal(o *keyringRows) bool {
	return r.version == o.version && slices.Equal(r.wrappers, o.wrappers) && slices.Equal(r.apps, o.apps)
}

type keyringAccount struct {
	createdAt time.Time
	gone      bool // deleted, waiting to be, or erased
	orgGone   bool
}

type keyringSnapshot struct {
	accounts map[keyringPerson]keyringAccount
	rings    map[keyringPerson]*keyringRows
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
// was before the restore: per person all three tables or none, in one transaction with the audit
// row. Only the account that is live in old and is the same one here gets its keyring back.
// Transfers are not carried. It refuses unless s was fenced and no server started on it since.
// Nothing can change a keyring or an account in old from before it is read until s has committed,
// so what is carried is the last state old had. ErrCarryUncertain means the commit may or may not
// have happened, ErrCarryStale that it did and old may have changed just before.
// If nothing differs it writes nothing, not even the audit row.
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
	from, lastUse, err := old.readCarrySource()
	if err != nil {
		return report, carryReadError("old", err)
	}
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
		if err := carryTarget(tx, now, lastUse); err != nil {
			return err
		}
		to, err := readKeyringSnapshot(tx)
		if err != nil {
			return carryReadError("restored", err)
		}
		passkeys, err := readSignInPasskeys(tx)
		if err != nil {
			return carryReadError("restored", err)
		}
		missing, err := missingClients(tx, from, to, opt.WithoutClients)
		if err != nil {
			return err
		}
		var atRisk []KeyringAtRisk
		var changed []keyringPerson
		if report, atRisk, changed, err = compareKeyrings(from, to, missing, passkeys); err != nil {
			return err
		}
		if opt.AtRisk != nil {
			if err := opt.AtRisk(atRisk); err != nil {
				return err
			}
		}
		if opt.DryRun || len(changed) == 0 {
			return errDryRun
		}
		if err := writeKeyrings(tx, from, changed); err != nil {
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
		_, err = tx.Exec(`LOCK TABLE orgs,users,erased_subjects,deleted_accounts,earlier_deletions,keyrings,keyring_wrappers,keyring_app_keys IN SHARE MODE`)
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

// readCarrySource reads the old database in one snapshot, and when a server last used it.
func (s *Store) readCarrySource() (*keyringSnapshot, time.Time, error) {
	tx, err := s.rdb.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, time.Time{}, err
	}
	defer tx.Rollback()
	if err := carrySession(tx); err != nil {
		return nil, time.Time{}, err
	}
	_, mark, err := readMark(tx, DatabaseMarkSetting)
	if err != nil {
		return nil, time.Time{}, err
	}
	last, err := lastAudit(tx)
	if err != nil {
		return nil, time.Time{}, err
	}
	if at := time.UnixMicro(mark.At); at.After(last) {
		last = at
	}
	snap, err := readKeyringSnapshot(tx)
	return snap, last, err
}

// lastAudit is the time of the newest audit row that isn't an operator's, a start's or the fence's own.
func lastAudit(tx *sql.Tx) (time.Time, error) {
	var at sql.NullTime
	err := tx.QueryRow(`SELECT created_at FROM audit_events WHERE action NOT LIKE 'system.%' AND action NOT IN ('admin.replica_config_accepted',?) ORDER BY created_at DESC LIMIT 1`, restoreOrgAction).Scan(&at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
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
	raw, mark, err := readMark(tx, DatabaseMarkSetting)
	if err != nil {
		return err
	}
	pending := raw != "" && mark == (databaseMark{})
	if err := notFenced(tx, now); err == nil || pending {
		return refuseCarry("the restored database isn't fenced. Run `kyidentity fence-restored-database` on it first")
	} else if !errors.Is(err, ErrAlreadyFenced) {
		return err
	}
	var started bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM system_settings WHERE key=?)`, config.ReplicaConfigSetting).Scan(&started); err != nil {
		return err
	}
	if started {
		return refuseCarry("a server has started on the restored database since the fence, so people may have made new keys there")
	}
	last, err := lastAudit(tx)
	if err != nil {
		return err
	}
	if last.After(lastUse) {
		return refuseCarry("the restored database was used later (%s) than the old one (%s). Are the two the wrong way round?",
			last.UTC().Format(time.RFC3339), lastUse.UTC().Format(time.RFC3339))
	}
	return nil
}

func readSignInPasskeys(tx *sql.Tx) (signInPasskeys, error) {
	rows, err := tx.Query(`SELECT id,user_id,credential_id FROM webauthn_credentials`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := signInPasskeys{}
	for rows.Next() {
		var id string
		var c struct{ user, credentialID string }
		if err := rows.Scan(&id, &c.user, &c.credentialID); err != nil {
			return nil, err
		}
		all[id] = c
	}
	return all, rows.Err()
}

func readKeyringSnapshot(tx *sql.Tx) (*keyringSnapshot, error) {
	snap := &keyringSnapshot{accounts: map[keyringPerson]keyringAccount{}, rings: map[keyringPerson]*keyringRows{}}
	each := func(query string, dest []any, fn func() error) error {
		rows, err := tx.Query(query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(dest...); err != nil {
				return err
			}
			if err := fn(); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	var p keyringPerson
	var a keyringAccount
	if err := each(`SELECT u.org_id,u.id,u.created_at,o.status='deleted',u.erase_after IS NOT NULL OR u.deleted_at IS NOT NULL
 OR EXISTS(SELECT 1 FROM erased_subjects e WHERE e.subject=u.id) OR EXISTS(SELECT 1 FROM deleted_accounts d WHERE d.user_id=u.id)
 OR EXISTS(SELECT 1 FROM earlier_deletions b WHERE b.subject=u.id)
 FROM users u JOIN orgs o ON o.id=u.org_id`, []any{&p.org, &p.user, &a.createdAt, &a.orgGone, &a.gone}, func() error {
		snap.accounts[p] = a
		return nil
	}); err != nil {
		return nil, err
	}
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
	if err := each(`SELECT org_id,user_id,id,kind,sealed,device_hash,credential_id,COALESCE(sign_in_credential,''),COALESCE(capability_hash,'') FROM keyring_wrappers ORDER BY org_id,user_id,id`,
		[]any{&p.org, &p.user, &w.id, &w.kind, &w.sealed, &w.deviceHash, &w.credentialID, &w.signIn, &w.capability}, func() error {
			r, err := ring()
			if err == nil {
				r.wrappers = append(r.wrappers, w)
			}
			return err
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
	carryLive carryState = iota // the same live account in both: carried or unchanged
	carryDeleted
	carryNoAccount
	carryOtherAccount
)

func carryStateOf(from, to *keyringSnapshot, p keyringPerson) carryState {
	was := from.accounts[p]
	here, exists := to.accounts[p]
	switch {
	case was.gone, was.orgGone, here.orgGone:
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

// linked counts the wrappers that a sign-in passkey opens.
func (r *keyringRows) linked() (n int) {
	for _, w := range r.wrappers {
		if w.signIn != "" {
			n++
		}
	}
	return n
}

// compareKeyrings decides person by person; changed are those whose rows from replace the ones
// in to. It takes the app keys of missing clients out of from, and the wrappers of sign-in
// passkeys that aren't among passkeys, the restored database's.
func compareKeyrings(from, to *keyringSnapshot, missing map[string]bool, passkeys signInPasskeys) (report KeyringCarryReport, atRisk []KeyringAtRisk, changed []keyringPerson, err error) {
	report.InOld = len(from.rings)
	var noPasskey []KeyringAtRisk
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
		all := len(theirs.wrappers)
		theirs.wrappers = slices.DeleteFunc(theirs.wrappers, func(w keyringWrapperRow) bool { return !passkeys.opens(p, w) })
		if left := all - len(theirs.wrappers); left > 0 {
			report.PasskeysLeft += left
			noPasskey = append(noPasskey, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: AtRiskPasskeyLeft})
		}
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
	for p, rows := range to.rings {
		if !slices.Contains(changed, p) {
			report.PasskeyLinks += rows.linked()
		}
	}
	for _, p := range changed {
		report.PasskeyLinks += from.rings[p].linked()
	}
	report.AtRisk = len(atRisk)
	atRisk = append(atRisk, noPasskey...)
	for p, here := range to.accounts {
		was, ok := from.accounts[p]
		if !here.gone && !here.orgGone && (!ok || was.gone || was.orgGone) {
			report.DeleteAgain++
			atRisk = append(atRisk, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: AtRiskDeleteAgain})
		}
	}
	slices.SortFunc(atRisk, func(a, b KeyringAtRisk) int {
		return cmp.Or(cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.UserID, b.UserID), cmp.Compare(a.ClientID, b.ClientID))
	})
	slices.SortFunc(changed, func(a, b keyringPerson) int {
		return cmp.Or(cmp.Compare(a.org, b.org), cmp.Compare(a.user, b.user))
	})
	return report, atRisk, changed, nil
}

// writeKeyrings replaces the rows of people and drops their transfers. The keyring's own row is
// updated, never deleted: that would take the ledger of the hourly transfer limit along.
func writeKeyrings(tx *sql.Tx, from *keyringSnapshot, people []keyringPerson) error {
	var rings, wrappers, apps [][]any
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
			wrappers = append(wrappers, []any{p.org, p.user, w.id, w.kind, w.sealed, w.deviceHash, w.credentialID, nullIfEmpty(w.signIn), nullIfEmpty(w.capability)})
		}
		for _, k := range r.apps {
			apps = append(apps, []any{p.org, p.user, k.clientID, k.version, k.sealed})
		}
	}
	for _, t := range []struct {
		insert string
		rows   [][]any
		end    string
	}{
		{`INSERT INTO keyrings(org_id,user_id,version) VALUES `, rings, ` ON CONFLICT (org_id,user_id) DO UPDATE SET version=excluded.version`},
		{`INSERT INTO keyring_wrappers(org_id,user_id,id,kind,sealed,device_hash,credential_id,sign_in_credential,capability_hash) VALUES `, wrappers, ``},
		{`INSERT INTO keyring_app_keys(org_id,user_id,client_id,key_version,sealed) VALUES `, apps, ``},
	} {
		for chunk := range slices.Chunk(t.rows, 500) {
			one := "(?" + strings.Repeat(",?", len(chunk[0])-1) + ")"
			if _, err := tx.Exec(t.insert+one+strings.Repeat(","+one, len(chunk)-1)+t.end, slices.Concat(chunk...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func carryAudit(audit *AuditEvent, r KeyringCarryReport) error {
	details := map[string]any{}
	if audit.DetailsJSON != "" {
		if err := json.Unmarshal([]byte(audit.DetailsJSON), &details); err != nil {
			return err
		}
	}
	for name, n := range map[string]int{"carried": r.Carried, "unchanged": r.Unchanged, "deleted": r.Deleted, "noAccount": r.NoAccount,
		"otherAccount": r.OtherAccount, "appKeysLeftOut": r.AppKeysLeft, "passkeysLeftOut": r.PasskeysLeft, "passkeysForData": r.PasskeyLinks, "appKeysAtRisk": r.AtRisk, "deleteAgain": r.DeleteAgain} {
		details[name] = n
	}
	body, err := json.Marshal(details)
	audit.DetailsJSON = string(body)
	return err
}
