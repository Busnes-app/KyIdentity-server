package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Seen-heads record (KyDrive vault rollback protection, kydrive-server
// docs/superpowers/specs/2026-12-17-vault-rollback-protection-design.md §4.2; contract
// docs/SEEN-HEADS.md). Per account, a sequence of logs, each a vault.Link hash chain of
// sealed entries KyIdentity cannot read.
//
// Every change is signed by the account's record key (its vault signing key), which
// KyIdentity pins on the record's first append: appends, device pins, unlinks and key
// rotation. A bearer token alone reads, but cannot write or reserve anything. The
// account owner resets the pinned key with a KyIdentity session and step-up; the next
// append then starts a new log under the new key.
//
// Compaction keeps every entry from the earliest live device pin onward. A pin is a
// position the device saved durably and then reported, signed; reads move nothing. The
// newest log is never compacted. A pin not renewed for 90 days is the idle unlink.
const seenHeadsSchema = `
CREATE TABLE IF NOT EXISTS seen_head_accounts (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 record_key TEXT NOT NULL, key_generation BIGINT NOT NULL, new_log_required BOOLEAN NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_head_logs (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, log_index BIGINT NOT NULL,
 log_id TEXT NOT NULL, head_seq BIGINT NOT NULL, head_hash TEXT NOT NULL,
 stored_bytes BIGINT NOT NULL, compacted BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY (user_id, log_index)
);
CREATE TABLE IF NOT EXISTS seen_head_entries (
 user_id TEXT NOT NULL, log_index BIGINT NOT NULL, seq BIGINT NOT NULL,
 previous TEXT NOT NULL, record TEXT NOT NULL, sealed TEXT NOT NULL, receipt TEXT NOT NULL,
 PRIMARY KEY (user_id, log_index, seq),
 FOREIGN KEY (user_id, log_index) REFERENCES seen_head_logs(user_id, log_index) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS seen_head_devices (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, device TEXT NOT NULL,
 counter BIGINT NOT NULL, pin_log BIGINT, pin_seq BIGINT, changed_ms BIGINT NOT NULL,
 PRIMARY KEY (user_id, device),
 CHECK ((pin_log IS NULL) = (pin_seq IS NULL))
);
`

func migrateSeenHeads(tx *sql.Tx) error {
	_, err := tx.Exec(seenHeadsSchema)
	return err
}

const (
	// SeenHeadsPageEntries is the most entries one GET returns (spec §4.2).
	SeenHeadsPageEntries = 64
	// SeenHeadsPageBytes stops a page early; a page always holds at least one entry.
	SeenHeadsPageBytes = 8 << 20
	// SeenHeadsMaxSealed bounds one sealed entry (base64 text, as stored). The largest
	// bucket (4096 vault slots) fits with room to spare.
	SeenHeadsMaxSealed = 2 << 20
	// SeenHeadsMaxLogEntries bounds one log; the client rolls over at 512.
	SeenHeadsMaxLogEntries = 1024
	// SeenHeadsMaxStoredBytes bounds an account's retained sealed entries.
	SeenHeadsMaxStoredBytes = 512 << 20
	// SeenHeadsCancelReserve is the cancellation reserve past the stored-bytes limit: an
	// append claiming SeenReserveEvidence may use it (KyDrive's evidence tier, nine entries
	// at its largest buckets).
	SeenHeadsCancelReserve = 4 << 20
	// SeenHeadsHoldReserve is kept past SeenHeadsCancelReserve for appends claiming
	// SeenReserveHold: two entries of the largest sealed size (a rollover and the next log's
	// first), with an 8 KiB margin each.
	SeenHeadsHoldReserve = 2 * (SeenHeadsMaxSealed + 8<<10)
	// SeenHeadsMaxDevices bounds the live pins; seenHeadsMaxDeviceRows bounds them with
	// the unlinked devices whose counters are kept against replay.
	SeenHeadsMaxDevices    = 64
	seenHeadsMaxDeviceRows = 256
	// SeenHeadsIdleUnlink unlinks a device whose pin was not renewed for this long.
	SeenHeadsIdleUnlink = 90 * 24 * time.Hour
	// seenHeadsForget drops an unlinked device's counter after this long.
	seenHeadsForget = 2 * SeenHeadsIdleUnlink
)

var (
	// ErrSeenHeadsDenied: the token, session, account or app access does not admit the call.
	ErrSeenHeadsDenied = errors.New("seen-heads access denied")
	// ErrSeenHeadsKey: the record-key signature does not verify, or a pinned key is needed.
	ErrSeenHeadsKey = errors.New("seen-heads record key refused")
	// ErrSeenHeadsPrecondition: If-Match, sequence, previous hash or counter is not exact.
	ErrSeenHeadsPrecondition = errors.New("seen-heads head changed")
	// ErrSeenHeadsGap: the requested log's entries were compacted.
	ErrSeenHeadsGap = errors.New("seen-heads entries compacted")
	// ErrSeenHeadsNoLog: the requested log or entry does not exist.
	ErrSeenHeadsNoLog = errors.New("seen-heads log not found")
	// ErrSeenHeadsFull: a per-account bound (bytes, devices or log length) is reached.
	ErrSeenHeadsFull = errors.New("seen-heads record full")
	// ErrSeenHeadsInvalid: the request is malformed.
	ErrSeenHeadsInvalid = errors.New("seen-heads entry invalid")
)

// SeenReserve is the cancellation reserve tier an append claims. KyDrive claims one only
// after 409 seen_heads_full to an append that records a cancellation; the record key signs
// the tier with the append, so only the account's own devices can spend it.
type SeenReserve string

const (
	// SeenReserveNone is an ordinary append.
	SeenReserveNone SeenReserve = ""
	// SeenReserveEvidence records cancellation evidence (or holds the cancelling vault).
	SeenReserveEvidence SeenReserve = "evidence"
	// SeenReserveHold holds every vault of the account.
	SeenReserveHold SeenReserve = "hold"
)

// SeenReserveTiers are the tiers an append may claim, as every read names them: the
// capability KyDrive checks before it opens an encrypted workspace.
var SeenReserveTiers = []SeenReserve{SeenReserveEvidence, SeenReserveHold}

// Valid reports whether r is a known tier, SeenReserveNone included.
func (r SeenReserve) Valid() bool {
	return r == SeenReserveNone || r == SeenReserveEvidence || r == SeenReserveHold
}

// limit is the retained sealed bytes an append claiming r may leave behind.
func (r SeenReserve) limit() int64 {
	limit := int64(SeenHeadsMaxStoredBytes)
	switch r {
	case SeenReserveEvidence:
		limit += SeenHeadsCancelReserve
	case SeenReserveHold:
		limit += SeenHeadsCancelReserve + SeenHeadsHoldReserve
	}
	return limit
}

// SeenHeadsZero is the If-Match value of an account with no entries.
const SeenHeadsZero = "0000000000000000000000000000000000000000000000000000000000000000"

// SeenLink is a KyDrive vault.Link: field order and names are its JSON encoding.
type SeenLink struct {
	Sequence int64  `json:"sequence"`
	Previous string `json:"previous"`
	Record   string `json:"record"`
}

// Hash is vault.Link.Hash: hex SHA-256 of the link's JSON.
func (l SeenLink) Hash() string {
	data, _ := json.Marshal(l)
	return digestHex(data)
}

func digestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ValidDigest is a lowercase hex SHA-256.
func ValidDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (l SeenLink) valid() bool {
	return ValidDigest(l.Record) && (l.Sequence == 1 && l.Previous == "" ||
		l.Sequence > 1 && l.Sequence <= SeenHeadsMaxLogEntries && ValidDigest(l.Previous))
}

// SeenEntry is one stored entry: its link, the sealed bytes and the publisher's receipt
// signature over (log ID, link), both standard base64. Every entry keeps its receipt, so
// a device that lost a PUT response can still forward the receipt to the witness.
type SeenEntry struct {
	Link    SeenLink `json:"link"`
	Sealed  string   `json:"sealed"`
	Receipt string   `json:"receipt_signature"`
}

// SeenSigner signs the receipt for link in the log with ID logID.
type SeenSigner func(logID string, link SeenLink) ([]byte, error)

// SeenVerify checks the operation's record-key signature against key and the account's
// key generation. Building the signed message is the caller's: it names the operation.
type SeenVerify func(key []byte, generation int64) bool

// SeenHead is the account's newest entry. Log is the log's ID (the hash of its first
// link, as the witness names it); Hash is the head link's hash, the If-Match value.
type SeenHead struct {
	LogIndex int64  `json:"log_index"`
	Log      string `json:"log"`
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
}

// SeenKey describes the pinned record key: its fingerprint (hex SHA-256, "" when none
// is pinned), the generation every signature names, and whether the next append must
// start a new log (after a reset).
type SeenKey struct {
	Fingerprint    string `json:"fingerprint"`
	Generation     int64  `json:"generation"`
	NewLogRequired bool   `json:"new_log_required"`
}

// SeenPage answers a GET: up to SeenHeadsPageEntries entries after the requested
// sequence of one log, that log's ID, the account head (nil with no entries) and the key.
// Restore is the restore marker (backup-stream spec §7.4), always null until it is built.
type SeenPage struct {
	LogIndex  int64       `json:"log_index"`
	Log       string      `json:"log"`
	Entries   []SeenEntry `json:"entries"`
	More      bool        `json:"more"`
	Head      *SeenHead   `json:"head"`
	RecordKey SeenKey     `json:"record_key"`
	Restore   any         `json:"restore"`
	// Reserve lists the cancellation reserve tiers this server takes (SeenReserveTiers).
	// KyDrive opens no encrypted workspace against a server whose reads lack it.
	Reserve []SeenReserve `json:"reserve"`
}

// SeenCaller is a bearer token's account.
type SeenCaller struct {
	UserID string
	Client string
	JTI    string
}

const seenHeadsClient = "kydrive"

// seenHeadsTx admits the caller exactly as the keyring's bearer route does (live,
// unrestricted session of an active ordinary user, the issued token unrevoked and
// unexpired, current access to the app) and requires the token to be KyDrive's.
func (o *OrgStore) seenHeadsTx(c SeenCaller, now time.Time, run func(*sql.Tx) error) error {
	return o.seenHeadsTxAs(keyringPrincipalSQL, c, now, run)
}

func (o *OrgStore) seenHeadsTxAs(principal string, c SeenCaller, now time.Time, run func(*sql.Tx) error) error {
	if c.Client != seenHeadsClient {
		return ErrSeenHeadsDenied
	}
	tx, err := o.beginWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var allowed bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1`+principal+`
 AND EXISTS(SELECT 1 FROM issued_tokens t WHERE t.user_id=u.id AND t.client_id=? AND t.session_id=s.id AND t.jti=? AND t.revoked_at IS NULL AND t.expires_at>?))
 AND `+keyringAppAccessSQL, o.org, c.UserID, now, c.Client, c.JTI, now, c.UserID, c.Client).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrSeenHeadsDenied
	}
	if err := run(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type seenAccount struct {
	key        []byte // nil when none is pinned
	generation int64
	newLog     bool
}

func seenAccountTx(tx *sql.Tx, user string) (seenAccount, error) {
	var a seenAccount
	var key string
	err := tx.QueryRow(`SELECT record_key,key_generation,new_log_required FROM seen_head_accounts WHERE user_id=?`, user).Scan(&key, &a.generation, &a.newLog)
	if errors.Is(err, sql.ErrNoRows) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	if key != "" {
		if a.key, err = base64.StdEncoding.DecodeString(key); err != nil {
			return a, err
		}
	}
	return a, nil
}

func (a seenAccount) public() SeenKey {
	k := SeenKey{Generation: a.generation, NewLogRequired: a.newLog}
	if a.key != nil {
		k.Fingerprint = digestHex(a.key)
	}
	return k
}

// verifyPinned checks a signature by the pinned key; with none pinned nothing is signed.
func (a seenAccount) verifyPinned(verify SeenVerify) error {
	if a.key == nil || !verify(a.key, a.generation) {
		return ErrSeenHeadsKey
	}
	return nil
}

func seenHeadTx(tx *sql.Tx, user string) (*SeenHead, error) {
	var h SeenHead
	err := tx.QueryRow(`SELECT log_index,log_id,head_seq,head_hash FROM seen_head_logs WHERE user_id=? ORDER BY log_index DESC LIMIT 1`, user).
		Scan(&h.LogIndex, &h.Log, &h.Sequence, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &h, err
}

// SeenHeadsRead returns one page of log logIndex after sequence after. It changes
// nothing. A compacted log is ErrSeenHeadsGap and a missing one ErrSeenHeadsNoLog; the
// page still carries the head and the key then (S1), so a device with no pin can tell a
// reset from a gap.
func (o *OrgStore) SeenHeadsRead(c SeenCaller, logIndex, after int64, now time.Time) (SeenPage, error) {
	page := SeenPage{LogIndex: logIndex, Entries: []SeenEntry{}, Reserve: SeenReserveTiers}
	if logIndex < 0 || after < 0 {
		return page, ErrSeenHeadsInvalid
	}
	err := o.seenHeadsTxAs(exportPrincipalSQL, c, now, func(tx *sql.Tx) error {
		account, err := seenAccountTx(tx, c.UserID)
		if err != nil {
			return err
		}
		page.RecordKey = account.public()
		if page.Head, err = seenHeadTx(tx, c.UserID); err != nil || page.Head == nil {
			return err
		}
		var compacted bool
		err = tx.QueryRow(`SELECT log_id,compacted FROM seen_head_logs WHERE user_id=? AND log_index=?`, c.UserID, logIndex).Scan(&page.Log, &compacted)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSeenHeadsNoLog
		}
		if err != nil {
			return err
		}
		if compacted {
			return ErrSeenHeadsGap
		}
		rows, err := tx.Query(`SELECT seq,previous,record,sealed,receipt FROM seen_head_entries WHERE user_id=? AND log_index=? AND seq>? ORDER BY seq LIMIT ?`,
			c.UserID, logIndex, after, SeenHeadsPageEntries+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		bytes := 0
		for rows.Next() {
			var e SeenEntry
			if err := rows.Scan(&e.Link.Sequence, &e.Link.Previous, &e.Link.Record, &e.Sealed, &e.Receipt); err != nil {
				return err
			}
			if len(page.Entries) == SeenHeadsPageEntries || len(page.Entries) > 0 && bytes+len(e.Sealed) > SeenHeadsPageBytes {
				page.More = true
				break
			}
			bytes += len(e.Sealed)
			page.Entries = append(page.Entries, e)
		}
		return rows.Err()
	})
	return page, err
}

// compactSeenHeadsTx unlinks devices whose pin was not renewed for 90 days, forgets
// long-unlinked counters, then deletes the entries of every log before the earliest
// live pin's log (and before the newest log).
func compactSeenHeadsTx(tx *sql.Tx, user string, now time.Time) error {
	if _, err := tx.Exec(`UPDATE seen_head_devices SET pin_log=NULL,pin_seq=NULL,changed_ms=? WHERE user_id=? AND pin_log IS NOT NULL AND changed_ms<=?`,
		now.UnixMilli(), user, now.Add(-SeenHeadsIdleUnlink).UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM seen_head_devices WHERE user_id=? AND pin_log IS NULL AND changed_ms<=?`, user, now.Add(-seenHeadsForget).UnixMilli()); err != nil {
		return err
	}
	var newest, pinned sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(log_index) FROM seen_head_logs WHERE user_id=?`, user).Scan(&newest); err != nil || !newest.Valid {
		return err
	}
	if err := tx.QueryRow(`SELECT MIN(pin_log) FROM seen_head_devices WHERE user_id=? AND pin_log IS NOT NULL`, user).Scan(&pinned); err != nil {
		return err
	}
	keep := newest.Int64
	if pinned.Valid && pinned.Int64 < keep {
		keep = pinned.Int64
	}
	if _, err := tx.Exec(`DELETE FROM seen_head_entries WHERE user_id=? AND log_index<?`, user, keep); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE seen_head_logs SET compacted=TRUE,stored_bytes=0 WHERE user_id=? AND log_index<? AND NOT compacted`, user, keep)
	return err
}

// SeenHeadsAppend appends one entry at exactly the head: the next sequence of the newest
// log, or the first of the next log. ifMatch must be the head link's hash (SeenHeadsZero
// with no entries). verify must pass for the pinned record key; with none pinned it must
// pass for genesisKey, which is then pinned. After a reset the append must start a new
// log. sign makes the receipt inside the transaction, so no committed entry lacks one.
// reserve is the cancellation reserve tier the append claims, which verify must cover: it
// raises only the stored-bytes limit, never the entry size, log length or If-Match checks.
// An append, claim or not, adds no device pin or device row and is never counted against
// their limits (SeenHeadsMaxDevices, seenHeadsMaxDeviceRows): only SeenHeadsPin adds them.
func (o *OrgStore) SeenHeadsAppend(c SeenCaller, ifMatch string, logIndex int64, link SeenLink, sealed string, reserve SeenReserve, genesisKey []byte, verify SeenVerify, sign SeenSigner, now time.Time) (SeenHead, []byte, error) {
	var out SeenHead
	var receipt []byte
	if !link.valid() || logIndex < 0 || len(sealed) == 0 || len(sealed) > SeenHeadsMaxSealed || !ValidDigest(ifMatch) || !reserve.Valid() {
		return out, nil, ErrSeenHeadsInvalid
	}
	err := o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		account, err := seenAccountTx(tx, c.UserID)
		if err != nil {
			return err
		}
		head, err := seenHeadTx(tx, c.UserID)
		if err != nil {
			return err
		}
		current := SeenHeadsZero
		if head != nil {
			current = head.Hash
		}
		if ifMatch != current {
			return ErrSeenHeadsPrecondition
		}
		if account.key == nil {
			if len(genesisKey) == 0 || !verify(genesisKey, account.generation) {
				return ErrSeenHeadsKey
			}
			if _, err := tx.Exec(`INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) VALUES(?,?,?,FALSE)
 ON CONFLICT(user_id) DO UPDATE SET record_key=excluded.record_key`, c.UserID, base64.StdEncoding.EncodeToString(genesisKey), account.generation); err != nil {
				return err
			}
		} else if err := account.verifyPinned(verify); err != nil {
			return err
		}
		hash := link.Hash()
		switch {
		case head != nil && logIndex == head.LogIndex && !account.newLog:
			if link.Sequence != head.Sequence+1 || link.Previous != head.Hash {
				return ErrSeenHeadsPrecondition
			}
			out = SeenHead{LogIndex: logIndex, Log: head.Log, Sequence: link.Sequence, Hash: hash}
			res, err := tx.Exec(`UPDATE seen_head_logs SET head_seq=?,head_hash=?,stored_bytes=stored_bytes+? WHERE user_id=? AND log_index=? AND head_seq=? AND head_hash=?`,
				link.Sequence, hash, len(sealed), c.UserID, logIndex, head.Sequence, head.Hash)
			if err := affectedOne(res, err); err != nil {
				return err
			}
		case head == nil && logIndex == 0 || head != nil && logIndex == head.LogIndex+1:
			if link.Sequence != 1 {
				return ErrSeenHeadsPrecondition
			}
			out = SeenHead{LogIndex: logIndex, Log: hash, Sequence: 1, Hash: hash}
			if _, err := tx.Exec(`INSERT INTO seen_head_logs(user_id,log_index,log_id,head_seq,head_hash,stored_bytes,compacted) VALUES(?,?,?,?,?,?,FALSE)`,
				c.UserID, logIndex, hash, 1, hash, len(sealed)); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE seen_head_accounts SET new_log_required=FALSE WHERE user_id=?`, c.UserID); err != nil {
				return err
			}
		default:
			return ErrSeenHeadsPrecondition
		}
		if receipt, err = sign(out.Log, link); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO seen_head_entries(user_id,log_index,seq,previous,record,sealed,receipt) VALUES(?,?,?,?,?,?,?)`,
			c.UserID, logIndex, link.Sequence, link.Previous, link.Record, sealed, base64.StdEncoding.EncodeToString(receipt)); err != nil {
			return err
		}
		if err := compactSeenHeadsTx(tx, c.UserID, now); err != nil {
			return err
		}
		// The quota counts what is retained after this append and its compaction, so the
		// first append of a new log (after a reset, say) can release a full old log. A
		// reserve claim may go past the limit by its tier, and no further.
		var stored int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(stored_bytes),0) FROM seen_head_logs WHERE user_id=?`, c.UserID).Scan(&stored); err != nil {
			return err
		}
		if stored > reserve.limit() {
			return ErrSeenHeadsFull
		}
		return nil
	})
	return out, receipt, err
}

func affectedOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrSeenHeadsPrecondition
	}
	return nil
}

// SeenDeviceID is a device's own random 128-bit ID, 32 lowercase hex digits.
func SeenDeviceID(s string) bool {
	return len(s) == 32 && ValidDigest(s+s)
}

// seenCounterTx checks that counter is above the device's last one, so a replayed pin
// or unlink is refused. It reports whether the device has a row.
func seenCounterTx(tx *sql.Tx, user, device string, counter int64) (bool, error) {
	var last int64
	err := tx.QueryRow(`SELECT counter FROM seen_head_devices WHERE user_id=? AND device=?`, user, device).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if counter <= last {
		return true, ErrSeenHeadsPrecondition
	}
	return true, nil
}

// SeenHeadsPin records the device's durable pin: the entry (logIndex, seq) it saved
// locally before this call. The entry must exist and not be compacted, the counter must
// rise, and the pinned key must sign. Entries from the earliest live pin onward are kept.
func (o *OrgStore) SeenHeadsPin(c SeenCaller, device string, counter, logIndex, seq int64, verify SeenVerify, now time.Time) error {
	if !SeenDeviceID(device) || counter < 1 || logIndex < 0 || seq < 1 {
		return ErrSeenHeadsInvalid
	}
	return o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		account, err := seenAccountTx(tx, c.UserID)
		if err != nil {
			return err
		}
		if err := account.verifyPinned(verify); err != nil {
			return err
		}
		if err := compactSeenHeadsTx(tx, c.UserID, now); err != nil {
			return err
		}
		var headSeq int64
		var compacted bool
		err = tx.QueryRow(`SELECT head_seq,compacted FROM seen_head_logs WHERE user_id=? AND log_index=?`, c.UserID, logIndex).Scan(&headSeq, &compacted)
		if errors.Is(err, sql.ErrNoRows) || err == nil && seq > headSeq {
			return ErrSeenHeadsNoLog
		}
		if err != nil {
			return err
		}
		if compacted {
			return ErrSeenHeadsGap
		}
		exists, err := seenCounterTx(tx, c.UserID, device, counter)
		if err != nil {
			return err
		}
		ms := now.UnixMilli()
		// The live-pin cap counts this device only if it is not pinned now: re-pinning a
		// live device never needs a slot, re-pinning an unlinked one does.
		var live, rows int
		var pinned bool
		if err := tx.QueryRow(`SELECT count(pin_log),count(*),COALESCE(MAX(CASE WHEN device=? AND pin_log IS NOT NULL THEN 1 ELSE 0 END),0)=1 FROM seen_head_devices WHERE user_id=?`,
			device, c.UserID).Scan(&live, &rows, &pinned); err != nil {
			return err
		}
		if !pinned && live >= SeenHeadsMaxDevices || !exists && rows >= seenHeadsMaxDeviceRows {
			return ErrSeenHeadsFull
		}
		if exists {
			_, err = tx.Exec(`UPDATE seen_head_devices SET counter=?,pin_log=?,pin_seq=?,changed_ms=? WHERE user_id=? AND device=?`,
				counter, logIndex, seq, ms, c.UserID, device)
			if err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`INSERT INTO seen_head_devices(user_id,device,counter,pin_log,pin_seq,changed_ms) VALUES(?,?,?,?,?,?)`,
				c.UserID, device, counter, logIndex, seq, ms); err != nil {
				return err
			}
		}
		return compactSeenHeadsTx(tx, c.UserID, now)
	})
}

// SeenHeadsUnlink drops the device's pin, keeping its counter so the pin cannot be
// replayed. The pinned key must sign.
func (o *OrgStore) SeenHeadsUnlink(c SeenCaller, device string, counter int64, verify SeenVerify, now time.Time) error {
	if !SeenDeviceID(device) || counter < 1 {
		return ErrSeenHeadsInvalid
	}
	return o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		account, err := seenAccountTx(tx, c.UserID)
		if err != nil {
			return err
		}
		if err := account.verifyPinned(verify); err != nil {
			return err
		}
		exists, err := seenCounterTx(tx, c.UserID, device, counter)
		if err != nil {
			return err
		}
		if !exists {
			return ErrSeenHeadsNoLog
		}
		if _, err := tx.Exec(`UPDATE seen_head_devices SET counter=?,pin_log=NULL,pin_seq=NULL,changed_ms=? WHERE user_id=? AND device=?`,
			counter, now.UnixMilli(), c.UserID, device); err != nil {
			return err
		}
		return compactSeenHeadsTx(tx, c.UserID, now)
	})
}

// SeenHeadsRotate replaces the pinned key. verify must pass for the pinned key (the old
// key's signature) and newVerify for newKey; both name the current generation, which
// then rises.
func (o *OrgStore) SeenHeadsRotate(c SeenCaller, newKey []byte, verify, newVerify SeenVerify, now time.Time) error {
	if len(newKey) == 0 {
		return ErrSeenHeadsInvalid
	}
	return o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		account, err := seenAccountTx(tx, c.UserID)
		if err != nil {
			return err
		}
		if err := account.verifyPinned(verify); err != nil {
			return err
		}
		if !newVerify(newKey, account.generation) {
			return ErrSeenHeadsKey
		}
		_, err = tx.Exec(`UPDATE seen_head_accounts SET record_key=?,key_generation=key_generation+1 WHERE user_id=? AND key_generation=?`,
			base64.StdEncoding.EncodeToString(newKey), c.UserID, account.generation)
		return err
	})
}

// SeenHeadsResetKey replaces the pinned record key from the account owner's KyIdentity
// session, as the owner does after losing the key or when a key they do not hold was
// pinned. newKey is the owner's new record public key; verify must pass for it at the new
// generation (proof that the caller holds it). In one transaction it:
//
//   - spends a step-up grant for the exact operation, made within the last StepUpTTL of a
//     fresh sign-in; in a hosted (customer) org the grant must have proved a real second
//     factor (TOTP, KyAuth push or a passkey), never a password or recovery code alone;
//   - pins newKey at a raised generation, so the record is never unpinned and nothing
//     signed before applies;
//   - deletes every device pin and counter, whoever made them, and compacts every log,
//     keeping its row, so the next append starts the next log index;
//   - revokes every KyDrive access and refresh token of the account, deletes its pending
//     KyDrive codes and denies approved device codes, and queues KyDrive back-channel
//     logout, so a stolen token dies with the reset. The owner signs in to KyDrive again.
//
// keep is the record reset the owner's KyDrive browser signed (the account-cap recovery, through
// the reset page): newKey must then be the key already pinned, so a reset handed over by a link
// can only keep the owner's own key, never pin another.
//
// The next append, signed by newKey, must start a new log. The audit row carries only
// opaque IDs.
func (o *OrgStore) SeenHeadsResetKey(p KeyringSession, grant KeyringGrant, newKey []byte, keep bool, verify SeenVerify, audit *AuditEvent) error {
	if len(newKey) == 0 {
		return ErrSeenHeadsInvalid
	}
	return o.keyringTxAs(browserKeyringWriter, p, nil, audit, func(tx *sql.Tx, now time.Time) error {
		res, err := tx.Exec(`UPDATE step_up_tokens SET used_at=? WHERE token_hash=? AND user_id=? AND session_id=? AND operation=?
 AND used_at IS NULL AND expires_at>? AND created_at>?`+factorGrantSQL,
			now, grant.Hash, p.UserID, p.SessionID, grant.Operation, now, now.Add(-seenHeadsResetGrantAge))
		if err := keyringAffected(res, err, ErrKeyringStepUp); err != nil {
			return err
		}
		account, err := seenAccountTx(tx, p.UserID)
		if err != nil {
			return err
		}
		if keep && (account.key == nil || !bytes.Equal(newKey, account.key)) {
			return ErrSeenHeadsKey
		}
		generation := account.generation + 1
		if !verify(newKey, generation) {
			return ErrSeenHeadsKey
		}
		var logs int
		if err := tx.QueryRow(`SELECT count(*) FROM seen_head_logs WHERE user_id=?`, p.UserID).Scan(&logs); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) VALUES(?,?,?,?)
 ON CONFLICT(user_id) DO UPDATE SET record_key=excluded.record_key,key_generation=excluded.key_generation,new_log_required=excluded.new_log_required`,
			p.UserID, base64.StdEncoding.EncodeToString(newKey), generation, logs > 0); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM seen_head_devices WHERE user_id=?`, p.UserID); err != nil {
			return err
		}
		if err := revokeSeenHeadsClientTx(tx, p.UserID, now); err != nil {
			return err
		}
		// Every log is compacted and its row kept (backup-stream spec §7.3, as a discard): no
		// log index is reused, a device pinned in any log gets 410, and a device with no pin
		// reads the 410's head and key and starts the next log (§7.5 step 6).
		if _, err := tx.Exec(`DELETE FROM seen_head_entries WHERE user_id=?`, p.UserID); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE seen_head_logs SET compacted=TRUE,stored_bytes=0 WHERE user_id=?`, p.UserID)
		return err
	})
}

// revokeSeenHeadsClientTx ends the account's KyDrive grants, as RevokeUserClientAccess
// does for one app, but leaves the KyIdentity browser session that is resetting.
func revokeSeenHeadsClientTx(tx *sql.Tx, user string, now time.Time) error {
	if err := enqueueLogoutTx(tx, now, `cs.user_id=? AND cs.client_id=?`, user, seenHeadsClient); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE issued_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL`, now, user, seenHeadsClient); err != nil {
		return err
	}
	if err := denyApprovedDeviceCodesTx(tx, user, seenHeadsClient); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM authorization_codes WHERE user_id=? AND client_id=?`, user, seenHeadsClient)
	return err
}

// seenHeadsResetGrantAge is api.StepUpTTL: a reset grant is at most this old.
const seenHeadsResetGrantAge = 5 * time.Minute
