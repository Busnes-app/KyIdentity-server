package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// CarryKeyrings also takes the seen-heads record along: without it a device that has seen a later
// state than the restore point refuses the restored one, rightly. A person's whole record is
// carried or none of it. It is checked as far as KyIdentity can: every entry has this server's
// receipt for its place in its log, no entry is missing in the middle, and the restored record is
// an earlier state of it. A person who fails a check keeps the restored record and is listed.

// Why a person's record is left out: the After of a KeyringAtRisk without a client.
const (
	RecordOlder        = "record_older"         // the restored one is ahead of it
	RecordForked       = "record_forked"        // the two went different ways
	RecordOtherKey     = "record_other_key"     // another record key without a change of generation
	RecordNotInOld     = "record_not_in_old"    // only the restored database has one
	RecordBroken       = "record_broken"        // it doesn't fit together, or a receipt doesn't verify
	RecordNoAccount    = "record_no_account"    // no account in the restored database
	RecordOtherAccount = "record_other_account" // the same ID, but not the same account

	RecordPrefix = "record_" // of all of them
)

// recordFault is one of these as an error; every other error ends the whole carry.
type recordFault string

func (f recordFault) Error() string { return string(f) }

// SeenReceiptCheck answers an error unless signature is this server's receipt for link in the log.
type SeenReceiptCheck func(logID string, link SeenLink, signature []byte) error

// maxSeenGeneration is what the web clients read exactly (2^53-1).
const maxSeenGeneration = 1<<53 - 1

// One insert holds at most this many entries, and no further one once it has this many bytes.
const (
	seenCarryRows  = 200
	seenCarryBytes = 4 << 20
)

// seenCarryText is more than any other text of a record has. The old database may hold longer ones:
// no more than this and one letter is read, so that the check refuses them.
const seenCarryText = 16 << 10

type seenRecord struct {
	account *seenRecordAccount
	logs    []seenRecordLog
	devices []seenRecordDevice
}

type seenRecordAccount struct {
	key        string
	generation int64
	newLog     bool
}

type seenRecordLog struct {
	index     int64
	id        string
	headSeq   int64
	headHash  string
	stored    int64
	compacted bool
	// Of its entries: how many there are, and the length of what they seal.
	entries, sealed int64
}

type seenRecordDevice struct {
	id      string
	counter int64
	pinLog  sql.NullInt64
	pinSeq  sql.NullInt64
	changed int64
}

func (r *seenRecord) equal(o *seenRecord) bool {
	return r.account != nil && o.account != nil && *r.account == *o.account && slices.Equal(r.logs, o.logs) && slices.Equal(r.devices, o.devices)
}

// blank is a record that nothing was ever appended to. It may have the generation that
// RaiseSeenGeneration gave it.
func (r *seenRecord) blank() bool {
	return (r.account == nil || r.account.key == "" && !r.account.newLog) && len(r.logs) == 0 && len(r.devices) == 0
}

// empty is as good as no record.
func (r *seenRecord) empty() bool {
	return r.blank() && (r.account == nil || r.account.generation == 0)
}

// readSeenRecords reads everything but the entries themselves.
func readSeenRecords(tx *sql.Tx) (map[keyringPerson]*seenRecord, error) {
	records := map[keyringPerson]*seenRecord{}
	var p keyringPerson
	of := func() *seenRecord {
		r := records[p]
		if r == nil {
			r = &seenRecord{}
			records[p] = r
		}
		return r
	}
	var a seenRecordAccount
	if err := eachRowOf(tx, `SELECT u.org_id,u.id,LEFT(a.record_key,?),a.key_generation,a.new_log_required FROM seen_head_accounts a JOIN users u ON u.id=a.user_id`,
		[]any{seenCarryText + 1}, []any{&p.org, &p.user, &a.key, &a.generation, &a.newLog}, func() error {
			own := a
			of().account = &own
			return nil
		}); err != nil {
		return nil, err
	}
	var l seenRecordLog
	if err := eachRowOf(tx, `SELECT u.org_id,u.id,l.log_index,LEFT(l.log_id,?),l.head_seq,LEFT(l.head_hash,?),l.stored_bytes,l.compacted,COALESCE(e.n,0),COALESCE(e.sealed,0)
 FROM seen_head_logs l JOIN users u ON u.id=l.user_id
 LEFT JOIN (SELECT user_id,log_index,COUNT(*) AS n,CAST(SUM(octet_length(sealed)) AS bigint) AS sealed FROM seen_head_entries GROUP BY user_id,log_index) e
 ON e.user_id=l.user_id AND e.log_index=l.log_index ORDER BY l.user_id,l.log_index`,
		[]any{seenCarryText + 1, seenCarryText + 1}, []any{&p.org, &p.user, &l.index, &l.id, &l.headSeq, &l.headHash, &l.stored, &l.compacted, &l.entries, &l.sealed}, func() error {
			r := of()
			r.logs = append(r.logs, l)
			return nil
		}); err != nil {
		return nil, err
	}
	var d seenRecordDevice
	return records, eachRowOf(tx, `SELECT u.org_id,u.id,LEFT(d.device,?),d.counter,d.pin_log,d.pin_seq,d.changed_ms FROM seen_head_devices d JOIN users u ON u.id=d.user_id ORDER BY d.user_id,d.device`,
		[]any{seenCarryText + 1}, []any{&p.org, &p.user, &d.id, &d.counter, &d.pinLog, &d.pinSeq, &d.changed}, func() error {
			if r := of(); len(r.devices) <= seenHeadsMaxDeviceRows { // one too many is enough for check
				r.devices = append(r.devices, d)
			}
			return nil
		})
}

// check finds what can't be, without the entries.
func (r *seenRecord) check() error {
	a := r.account
	if a == nil || a.generation < 0 || a.generation > maxSeenGeneration || len(r.devices) > seenHeadsMaxDeviceRows || len(a.key) > seenCarryText {
		return recordFault(RecordBroken)
	}
	if key, err := base64.StdEncoding.Strict().DecodeString(a.key); err != nil || (len(key) == 0) != r.blank() {
		return recordFault(RecordBroken)
	}
	// A reset raises the generation and compacts every log, and the next append starts one.
	if n := len(r.logs); a.newLog != (n > 0 && r.logs[n-1].compacted) || a.newLog && a.generation == 0 {
		return recordFault(RecordBroken)
	}
	var stored int64
	for i, l := range r.logs {
		ok := l.index == int64(i) && ValidDigest(l.id) && ValidDigest(l.headHash) && l.headSeq >= 1 && l.headSeq <= SeenHeadsMaxLogEntries &&
			(l.headSeq > 1 || l.headHash == l.id) && l.stored == l.sealed
		if l.compacted {
			ok = ok && l.entries == 0 && l.stored == 0 && (i == 0 || r.logs[i-1].compacted) // the oldest go first
		} else {
			ok = ok && l.entries == l.headSeq
		}
		if stored += l.stored; !ok || stored > SeenReserveHold.limit() {
			return recordFault(RecordBroken)
		}
	}
	live := 0
	for _, d := range r.devices {
		ok := SeenDeviceID(d.id) && d.counter >= 1 && d.changed >= 0 && d.pinLog.Valid == d.pinSeq.Valid
		if d.pinLog.Valid {
			live++
			ok = ok && d.pinLog.Int64 >= 0 && d.pinLog.Int64 < int64(len(r.logs)) && !r.logs[d.pinLog.Int64].compacted &&
				d.pinSeq.Int64 >= 1 && d.pinSeq.Int64 <= r.logs[d.pinLog.Int64].headSeq
		}
		if !ok || live > SeenHeadsMaxDevices {
			return recordFault(RecordBroken)
		}
	}
	return nil
}

// follows finds whether r can be a later state of here, as far as that shows without the entries.
// A compacted log that went on since the restore point has no entry left to compare: its ID, the
// hash of its first entry, is the same then.
func (r *seenRecord) follows(here *seenRecord) error {
	if here.account != nil {
		if r.account.generation < here.account.generation {
			return recordFault(RecordOlder)
		}
		if r.account.generation == here.account.generation {
			if here.account.key != "" && r.account.key != here.account.key {
				return recordFault(RecordOtherKey)
			}
			// Only a reset compacts the newest log, and it raises the generation.
			if r.account.newLog && !(here.account.newLog && len(r.logs) == len(here.logs)) {
				return recordFault(RecordBroken)
			}
			for _, d := range here.devices {
				if i := slices.IndexFunc(r.devices, func(o seenRecordDevice) bool { return o.id == d.id }); i >= 0 && r.devices[i].counter < d.counter {
					return recordFault(RecordOlder)
				}
			}
		}
	}
	for i, l := range here.logs {
		if i >= len(r.logs) {
			return recordFault(RecordOlder)
		}
		o := r.logs[i]
		ended := i < len(here.logs)-1 || here.account != nil && here.account.newLog
		switch {
		case o.id != l.id, o.headSeq == l.headSeq && o.headHash != l.headHash, ended && o.headSeq > l.headSeq:
			return recordFault(RecordForked)
		case o.headSeq < l.headSeq, l.compacted && !o.compacted:
			return recordFault(RecordOlder)
		}
	}
	return nil
}

// seenCarry carries the records of from, read in the snapshot old, into tx.
type seenCarry struct {
	old, tx  *sql.Tx
	from, to map[keyringPerson]*seenRecord
	receipt  SeenReceiptCheck
	dryRun   bool
}

// run decides person by person and writes who is carried, unless it is a dry run. It answers
// the people left out.
func (c *seenCarry) run(was, here *keyringSnapshot, report *KeyringCarryReport) ([]KeyringAtRisk, error) {
	var left []KeyringAtRisk
	people := make([]keyringPerson, 0, len(c.from))
	leave := func(p keyringPerson, why string) {
		left = append(left, KeyringAtRisk{OrgID: p.org, UserID: p.user, After: why})
	}
	for p := range c.from {
		people = append(people, p)
	}
	for p, r := range c.to {
		if _, known := was.accounts[p]; known && c.from[p] == nil && !r.empty() && carryStateOf(was, here, p) == carryLive {
			leave(p, RecordNotInOld)
		}
	}
	slices.SortFunc(people, comparePeople)
	for _, p := range people {
		theirs := c.from[p]
		if theirs.empty() && (c.to[p] == nil || c.to[p].empty()) {
			continue
		}
		report.Records++
		switch carryStateOf(was, here, p) {
		case carryDeleted:
			report.RecordsDeleted++
			continue
		case carryNoAccount:
			leave(p, RecordNoAccount)
			continue
		case carryOtherAccount:
			leave(p, RecordOtherAccount)
			continue
		}
		mine := c.to[p]
		if mine == nil {
			mine = &seenRecord{}
		}
		same, err := c.person(p, theirs, mine)
		if fault := recordFault(""); errors.As(err, &fault) {
			leave(p, string(fault))
			continue
		} else if err != nil {
			return nil, err
		}
		if same {
			report.RecordsUnchanged++
		} else {
			report.RecordsCarried++
		}
	}
	report.RecordsLeft = len(left)
	return left, nil
}

// person checks one record and replaces the restored one with it, unless that is the same. After a
// recordFault the restored one is as it was.
func (c *seenCarry) person(p keyringPerson, theirs, mine *seenRecord) (same bool, err error) {
	if err := theirs.check(); err != nil {
		return false, err
	}
	if err := theirs.follows(mine); err != nil {
		return false, err
	}
	equal := theirs.equal(mine)
	if c.dryRun || equal {
		if err := c.entries(c.old, p, theirs, mine, false); err != nil {
			return false, err
		}
	}
	if equal {
		// The head's hash stands for every entry that passes. If one of the restored ones doesn't,
		// the record is replaced.
		err := c.entries(c.tx, p, mine, theirs, false)
		if fault := recordFault(""); !errors.As(err, &fault) {
			return err == nil, err
		}
	}
	if c.dryRun {
		return false, nil
	}
	if _, err := c.tx.Exec(`SAVEPOINT seen_record`); err != nil {
		return false, err
	}
	err = c.replace(p, theirs, mine)
	if fault := recordFault(""); errors.As(err, &fault) {
		if _, back := c.tx.Exec(`ROLLBACK TO SAVEPOINT seen_record`); back != nil {
			return false, back
		}
	} else if err != nil {
		return false, err
	}
	if _, end := c.tx.Exec(`RELEASE SAVEPOINT seen_record`); end != nil {
		return false, end
	}
	return false, err
}

func (c *seenCarry) replace(p keyringPerson, theirs, mine *seenRecord) error {
	for _, table := range []string{"seen_head_entries", "seen_head_logs", "seen_head_devices", "seen_head_accounts"} {
		if _, err := c.tx.Exec(`DELETE FROM `+table+` WHERE user_id=?`, p.user); err != nil {
			return err
		}
	}
	a := theirs.account
	if _, err := c.tx.Exec(`INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) VALUES(?,?,?,?)`, p.user, a.key, a.generation, a.newLog); err != nil {
		return err
	}
	logs := make([][]any, len(theirs.logs))
	for i, l := range theirs.logs {
		logs[i] = []any{p.user, l.index, l.id, l.headSeq, l.headHash, l.stored, l.compacted}
	}
	if err := insertRows(c.tx, `INSERT INTO seen_head_logs(user_id,log_index,log_id,head_seq,head_hash,stored_bytes,compacted) VALUES `, logs); err != nil {
		return err
	}
	if err := c.entries(c.old, p, theirs, mine, true); err != nil {
		return err
	}
	devices := make([][]any, len(theirs.devices))
	for i, d := range theirs.devices {
		devices[i] = []any{p.user, d.id, d.counter, d.pinLog, d.pinSeq, d.changed}
	}
	return insertRows(c.tx, `INSERT INTO seen_head_devices(user_id,device,counter,pin_log,pin_seq,changed_ms) VALUES `, devices)
}

// entries checks every entry of theirs, read from source, and writes them if asked, in batches: a
// record may hold half a gigabyte.
func (c *seenCarry) entries(source *sql.Tx, p keyringPerson, theirs, mine *seenRecord, write bool) error {
	log := 0
	for log < len(theirs.logs) && theirs.logs[log].compacted {
		log++
	}
	var seq, sealed, held int64
	var previous string
	var batch [][]any
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := insertRows(c.tx, `INSERT INTO seen_head_entries(user_id,log_index,seq,previous,record,sealed,receipt) VALUES `, batch)
		clear(batch)
		batch, held = batch[:0], 0
		return err
	}
	var index int64
	var e SeenEntry
	if err := eachRowOf(source, `SELECT log_index,seq,LEFT(previous,?),LEFT(record,?),LEFT(sealed,?),LEFT(receipt,?) FROM seen_head_entries WHERE user_id=? ORDER BY log_index,seq`,
		[]any{seenCarryText + 1, seenCarryText + 1, SeenHeadsMaxSealed + 1, seenCarryText + 1, p.user}, []any{&index, &e.Link.Sequence, &e.Link.Previous, &e.Link.Record, &e.Sealed, &e.Receipt}, func() error {
			if log == len(theirs.logs) {
				return recordFault(RecordBroken)
			}
			l := theirs.logs[log]
			seq++
			sealed += int64(len(e.Sealed))
			hash := e.Link.Hash()
			if index != l.index || e.Link.Sequence != seq || e.Link.Previous != previous || !e.Link.valid() || seq == 1 && hash != l.id ||
				len(e.Sealed) == 0 || len(e.Sealed) > SeenHeadsMaxSealed || len(e.Receipt) > seenCarryText || !sealedMatches(e.Sealed, e.Link.Record) {
				return recordFault(RecordBroken)
			}
			signature, err := base64.StdEncoding.Strict().DecodeString(e.Receipt)
			if err != nil || c.receipt(l.id, e.Link, signature) != nil {
				return recordFault(RecordBroken)
			}
			if log < len(mine.logs) && mine.logs[log].headSeq == seq && mine.logs[log].headHash != hash {
				return recordFault(RecordForked)
			}
			previous = hash
			if seq == l.headSeq {
				if hash != l.headHash || sealed != l.stored {
					return recordFault(RecordBroken)
				}
				log, seq, sealed, previous = log+1, 0, 0, ""
			}
			if !write {
				return nil
			}
			batch = append(batch, []any{p.user, index, e.Link.Sequence, e.Link.Previous, e.Link.Record, e.Sealed, e.Receipt})
			if held += int64(len(e.Sealed)); held >= seenCarryBytes || len(batch) == seenCarryRows {
				return flush()
			}
			return nil
		}); err != nil {
		return err
	}
	if log != len(theirs.logs) || seq != 0 {
		return recordFault(RecordBroken)
	}
	return flush()
}

// sealedMatches tells whether record is the digest of what sealed holds in base64. It never has
// the decoded bytes in memory at once.
func sealedMatches(sealed, record string) bool {
	h := sha256.New()
	n, err := io.Copy(h, base64.NewDecoder(base64.StdEncoding.Strict(), strings.NewReader(sealed)))
	return err == nil && n > 0 && hex.EncodeToString(h.Sum(nil)) == record
}

// insertRows adds rows of equal length, a few hundred with one statement.
func insertRows(tx *sql.Tx, insert string, rows [][]any) error {
	for chunk := range slices.Chunk(rows, 500) {
		one := "(?" + strings.Repeat(",?", len(chunk[0])-1) + ")"
		if _, err := tx.Exec(insert+one+strings.Repeat(","+one, len(chunk)-1), slices.Concat(chunk...)...); err != nil {
			return err
		}
	}
	return nil
}

// ErrSeenRaise is a refusal of RaiseSeenGeneration.
var ErrSeenRaise = errors.New("the generation can't be raised")

func refuseRaise(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrSeenRaise}, args...)...)
}

// A raise goes at most seenRaiseStep above the highest generation there is, so that a slip doesn't
// use up the numbers, and never so high that devices couldn't change their key any more.
const (
	seenRaiseStep = 1 << 26
	seenRaiseMax  = 1 << 52
)

// SeenRaiseOptions belongs to RaiseSeenGeneration.
type SeenRaiseOptions struct {
	DryRun bool
	To     int64
	Users  []string // or
	All    bool
	Alone  func() error // as in KeyringCarryOptions
}

// SeenRaiseReport counts the people asked for.
type SeenRaiseReport struct {
	Raised    int
	Kept      int // at To or above already
	NoAccount int // Users that have no account here
}

// RaiseSeenGeneration sets the record generation of people to at least opt.To, for a restored
// database whose people's record was not carried: a device refuses a generation below the highest
// it has seen, whatever else fits. It lowers nobody's and changes nothing else, so no pinned key,
// log or pin. What was signed for a lower generation counts no more. Somebody without a record gets
// the generation their first append will name.
func (s *Store) RaiseSeenGeneration(audit *AuditEvent, opt SeenRaiseOptions) (SeenRaiseReport, error) {
	var report SeenRaiseReport
	if !s.postgres {
		return report, refuseRaise("this is for PostgreSQL only")
	}
	if opt.To < 1 || opt.All == (len(opt.Users) > 0) {
		return report, refuseRaise("it needs a generation above 0, and either people or everybody")
	}
	if older, err := s.SchemaIsOlder(); err != nil {
		return report, refuseRaise("%w", err)
	} else if older {
		return report, refuseRaise("the database has the schema of an older release")
	}
	now, started, _, err := s.databaseNow()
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
		if err := raiseTarget(tx, now, started, opt.All); err != nil {
			return err
		}
		var highest int64
		if err := tx.QueryRow(`SELECT COALESCE(MAX(key_generation),0) FROM seen_head_accounts`).Scan(&highest); err != nil {
			return err
		}
		if most := min(highest+seenRaiseStep, seenRaiseMax); opt.To > most {
			return refuseRaise("%d is too high: at most %d now", opt.To, most)
		}
		people := `SELECT id FROM users`
		var args []any
		if !opt.All {
			users := slices.Compact(slices.Sorted(slices.Values(opt.Users)))
			people += ` WHERE id = ANY(?)`
			args = append(args, users)
			report.NoAccount = len(users)
		}
		var there, below int
		if err := tx.QueryRow(`SELECT COUNT(*),COUNT(*) FILTER (WHERE COALESCE(a.key_generation,0)<?) FROM (`+people+`) u LEFT JOIN seen_head_accounts a ON a.user_id=u.id`,
			append([]any{opt.To}, args...)...).Scan(&there, &below); err != nil {
			return err
		}
		report.Raised, report.Kept = below, there-below
		if !opt.All {
			report.NoAccount -= there
		}
		if there == 0 {
			return refuseRaise("none of these people has an account in this database")
		}
		if opt.DryRun || below == 0 {
			return errDryRun
		}
		if _, err := tx.Exec(`INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) SELECT id,'',CAST(? AS bigint),FALSE FROM (`+people+`) u
 ON CONFLICT(user_id) DO UPDATE SET key_generation=excluded.key_generation WHERE seen_head_accounts.key_generation<excluded.key_generation`,
			append([]any{opt.To}, args...)...); err != nil {
			return err
		}
		return auditCounts(audit, map[string]int{"generation": int(opt.To), "raised": report.Raised, "kept": report.Kept, "noAccount": report.NoAccount})
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return report, err
}

// raiseTarget refuses a database that wasn't fenced after its last restore. Unlike the carry it
// takes one that servers have used since, because it may show only then who needs this. What
// MarkDatabase takes for a failover is no restore here either.
func raiseTarget(tx *sql.Tx, now databaseMark, started int64, all bool) error {
	fence, _, err := readMark(tx, RestoreFenceSetting)
	if err != nil {
		return err
	}
	raw, last, err := readMark(tx, DatabaseMarkSetting)
	if err != nil {
		return err
	}
	pending := raw != "" && last == (databaseMark{})
	rewound := raw != "" && last.Timeline != now.Timeline && started > last.At
	if fence == "" || pending || rewound {
		return refuseRaise("this database isn't one that was restored and fenced. After a restore run `kyidentity fence-restored-database` first")
	}
	if !all {
		return nil
	}
	if carried, err := carriedSinceRestore(tx); err != nil {
		return err
	} else if carried {
		return refuseRaise("the records were carried over after this restore. Name only the people who were left out")
	}
	return nil
}
