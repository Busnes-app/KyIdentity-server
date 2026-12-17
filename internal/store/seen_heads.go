package store

import (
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
// sealed, fixed-size entries KyIdentity cannot read. KyIdentity checks only the chain
// shape: exact append at seq+1 with prev = head, and a new log only after the latest.
//
// Compaction deletes a log's sealed entries only when every linked device's needed
// position is in a later log, or the device is unlinked (its own DELETE, or 90 days
// without a read). The newest log is never compacted. A device's needed position is the
// earliest `after` it requested in its current and previous 24-hour read windows, so a
// device that pages into log i+1 and then crashes before saving its pin still finds log i.
const seenHeadsSchema = `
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
 cur_log BIGINT NOT NULL, cur_seq BIGINT NOT NULL, window_start_ms BIGINT NOT NULL,
 prev_log BIGINT, prev_seq BIGINT, last_read_ms BIGINT NOT NULL,
 PRIMARY KEY (user_id, device)
);
CREATE INDEX IF NOT EXISTS seen_head_devices_idle ON seen_head_devices(last_read_ms);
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
	// SeenHeadsMaxDevices bounds the devices whose needed positions are kept.
	SeenHeadsMaxDevices = 64
	// SeenHeadsIdleUnlink unlinks a device that has not read the record for this long.
	SeenHeadsIdleUnlink = 90 * 24 * time.Hour
	// seenHeadsWindow is one read window for needed positions.
	seenHeadsWindow = 24 * time.Hour
)

var (
	// ErrSeenHeadsDenied: the token, session, account or app access does not admit the call.
	ErrSeenHeadsDenied = errors.New("seen-heads access denied")
	// ErrSeenHeadsPrecondition: If-Match, sequence or previous hash is not the exact head.
	ErrSeenHeadsPrecondition = errors.New("seen-heads head changed")
	// ErrSeenHeadsGap: the requested log's entries were compacted.
	ErrSeenHeadsGap = errors.New("seen-heads entries compacted")
	// ErrSeenHeadsNoLog: the requested log does not exist.
	ErrSeenHeadsNoLog = errors.New("seen-heads log not found")
	// ErrSeenHeadsFull: a per-account bound (bytes, devices or log length) is reached.
	ErrSeenHeadsFull = errors.New("seen-heads record full")
	// ErrSeenHeadsInvalid: the link is malformed or does not commit to the sealed entry.
	ErrSeenHeadsInvalid = errors.New("seen-heads entry invalid")
)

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

// SeenHead is the account's newest entry. Log is the log's ID (the hash of its first
// link, as the witness names it); Hash is the head link's hash, the If-Match value.
type SeenHead struct {
	LogIndex int64  `json:"log_index"`
	Log      string `json:"log"`
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
}

// SeenPage answers a GET: up to SeenHeadsPageEntries entries after the requested
// sequence of one log, that log's ID, and the account head (nil with no entries).
type SeenPage struct {
	LogIndex int64       `json:"log_index"`
	Log      string      `json:"log"`
	Entries  []SeenEntry `json:"entries"`
	More     bool        `json:"more"`
	Head     *SeenHead   `json:"head"`
}

// SeenCaller is a bearer token's account and the device that proved its key.
type SeenCaller struct {
	UserID string
	Client string
	JTI    string
	Device string // hex SHA-256 of the device public key
}

const seenHeadsClient = "kydrive"

// seenHeadsTx admits the caller exactly as the keyring's bearer route does (live,
// unrestricted session of an active ordinary user, the issued token unrevoked and
// unexpired, current access to the app) and requires the token to be KyDrive's.
func (o *OrgStore) seenHeadsTx(c SeenCaller, now time.Time, run func(*sql.Tx) error) error {
	if c.Client != seenHeadsClient {
		return ErrSeenHeadsDenied
	}
	tx, err := o.beginWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var allowed bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1`+keyringPrincipalSQL+`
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

func seenHeadTx(tx *sql.Tx, user string) (*SeenHead, error) {
	var h SeenHead
	err := tx.QueryRow(`SELECT log_index,log_id,head_seq,head_hash FROM seen_head_logs WHERE user_id=? ORDER BY log_index DESC LIMIT 1`, user).
		Scan(&h.LogIndex, &h.Log, &h.Sequence, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &h, err
}

// SeenHeadsRead returns one page of log logIndex after sequence after, and records the
// caller's needed position. A compacted log is ErrSeenHeadsGap and a missing one
// ErrSeenHeadsNoLog; neither moves the needed position.
func (o *OrgStore) SeenHeadsRead(c SeenCaller, logIndex, after int64, now time.Time) (SeenPage, error) {
	page := SeenPage{LogIndex: logIndex, Entries: []SeenEntry{}}
	if logIndex < 0 || after < 0 {
		return page, ErrSeenHeadsInvalid
	}
	err := o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		head, err := seenHeadTx(tx, c.UserID)
		if err != nil {
			return err
		}
		page.Head = head
		if head == nil {
			// No record yet: nothing to read and nothing to keep.
			return nil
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
		bytes := 0
		for rows.Next() {
			var e SeenEntry
			if err := rows.Scan(&e.Link.Sequence, &e.Link.Previous, &e.Link.Record, &e.Sealed, &e.Receipt); err != nil {
				rows.Close()
				return err
			}
			if len(page.Entries) == SeenHeadsPageEntries || len(page.Entries) > 0 && bytes+len(e.Sealed) > SeenHeadsPageBytes {
				page.More = true
				break
			}
			bytes += len(e.Sealed)
			page.Entries = append(page.Entries, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := recordNeededTx(tx, c.UserID, c.Device, logIndex, after, now); err != nil {
			return err
		}
		return compactSeenHeadsTx(tx, c.UserID, now)
	})
	return page, err
}

// recordNeededTx moves the device's read window. The needed position is the earlier of
// the current and previous windows' earliest reads.
func recordNeededTx(tx *sql.Tx, user, device string, logIndex, after int64, now time.Time) error {
	ms := now.UnixMilli()
	var cur struct {
		log, seq, start int64
	}
	err := tx.QueryRow(`SELECT cur_log,cur_seq,window_start_ms FROM seen_head_devices WHERE user_id=? AND device=?`, user, device).
		Scan(&cur.log, &cur.seq, &cur.start)
	if errors.Is(err, sql.ErrNoRows) {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM seen_head_devices WHERE user_id=? AND last_read_ms>?`, user, now.Add(-SeenHeadsIdleUnlink).UnixMilli()).Scan(&n); err != nil {
			return err
		}
		if n >= SeenHeadsMaxDevices {
			return ErrSeenHeadsFull
		}
		_, err := tx.Exec(`INSERT INTO seen_head_devices(user_id,device,cur_log,cur_seq,window_start_ms,prev_log,prev_seq,last_read_ms) VALUES(?,?,?,?,?,NULL,NULL,?)`,
			user, device, logIndex, after, ms, ms)
		return err
	}
	if err != nil {
		return err
	}
	if ms-cur.start >= seenHeadsWindow.Milliseconds() || ms < cur.start {
		_, err = tx.Exec(`UPDATE seen_head_devices SET prev_log=cur_log,prev_seq=cur_seq,cur_log=?,cur_seq=?,window_start_ms=?,last_read_ms=? WHERE user_id=? AND device=?`,
			logIndex, after, ms, ms, user, device)
		return err
	}
	if logIndex < cur.log || logIndex == cur.log && after < cur.seq {
		cur.log, cur.seq = logIndex, after
	}
	_, err = tx.Exec(`UPDATE seen_head_devices SET cur_log=?,cur_seq=?,last_read_ms=? WHERE user_id=? AND device=?`, cur.log, cur.seq, ms, user, device)
	return err
}

// compactSeenHeadsTx unlinks idle devices, then deletes the entries of every log before
// the earliest needed log (and before the newest log). With no linked device only the
// newest log is kept.
func compactSeenHeadsTx(tx *sql.Tx, user string, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM seen_head_devices WHERE user_id=? AND last_read_ms<=?`, user, now.Add(-SeenHeadsIdleUnlink).UnixMilli()); err != nil {
		return err
	}
	var newest sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(log_index) FROM seen_head_logs WHERE user_id=?`, user).Scan(&newest); err != nil || !newest.Valid {
		return err
	}
	keep := newest.Int64
	var needed sql.NullInt64
	err := tx.QueryRow(`SELECT MIN(CASE WHEN prev_log IS NOT NULL AND prev_log<cur_log THEN prev_log ELSE cur_log END) FROM seen_head_devices WHERE user_id=?`, user).Scan(&needed)
	if err != nil {
		return err
	}
	if needed.Valid && needed.Int64 < keep {
		keep = needed.Int64
	}
	if _, err := tx.Exec(`DELETE FROM seen_head_entries WHERE user_id=? AND log_index<?`, user, keep); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE seen_head_logs SET compacted=TRUE,stored_bytes=0 WHERE user_id=? AND log_index<? AND NOT compacted`, user, keep)
	return err
}

// SeenHeadsAppend appends one entry at exactly the head: the next sequence of the newest
// log, or the first of the next log. ifMatch must be the head link's hash (SeenHeadsZero
// with no entries). sign makes the receipt inside the transaction, so no committed
// entry lacks one. It returns the new head and the receipt signature.
func (o *OrgStore) SeenHeadsAppend(c SeenCaller, ifMatch string, logIndex int64, link SeenLink, sealed string, sign SeenSigner, now time.Time) (SeenHead, []byte, error) {
	var out SeenHead
	var receipt []byte
	if !link.valid() || logIndex < 0 || len(sealed) == 0 || len(sealed) > SeenHeadsMaxSealed || !ValidDigest(ifMatch) {
		return out, nil, ErrSeenHeadsInvalid
	}
	err := o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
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
		var stored int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(stored_bytes),0) FROM seen_head_logs WHERE user_id=?`, c.UserID).Scan(&stored); err != nil {
			return err
		}
		if stored+int64(len(sealed)) > SeenHeadsMaxStoredBytes {
			return ErrSeenHeadsFull
		}
		hash := link.Hash()
		switch {
		case head != nil && logIndex == head.LogIndex:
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
		return compactSeenHeadsTx(tx, c.UserID, now)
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

// SeenHeadsUnlink forgets the calling device's needed position. Its later reads start
// a new one; a pin into a log compacted meanwhile is a gap.
func (o *OrgStore) SeenHeadsUnlink(c SeenCaller, now time.Time) error {
	return o.seenHeadsTx(c, now, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM seen_head_devices WHERE user_id=? AND device=?`, c.UserID, c.Device); err != nil {
			return err
		}
		return compactSeenHeadsTx(tx, c.UserID, now)
	})
}
