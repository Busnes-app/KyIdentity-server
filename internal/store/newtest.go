package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// NewTest is New for test fixtures. On SQLite a path that does not exist yet starts as a
// copy of one database migrated once per test binary: migrating costs about a second
// under -race, paid by every test. On Postgres a brand-new test schema applies the current
// schema in one transaction instead of one transaction per migration. Tests about
// migrations call New. Outside test binaries it is New. An existing SQLite path is started
// by New and then opened without a sync on every write, as a new one is.
func NewTest(dbPath string) (*Store, error) {
	s, err := newTest(dbPath)
	if s != nil && testing.Testing() {
		s.sealKey = bytes.Repeat([]byte{7}, 32) // so tests may store push_auth
	}
	return s, err
}

func newTest(dbPath string) (*Store, error) {
	if !testing.Testing() || dbPath == ":memory:" {
		return New(dbPath)
	}
	if u := testDatabaseURL(); u != "" {
		s, err := newTestPostgresFast(u, dbPath)
		if s != nil {
			s.path = dbPath
		}
		return s, err
	}
	return newTestSQLiteFixture(dbPath)
}

// newTestSQLiteFixture creates a fresh SQLite test database from the cached template
// (even when KYIDENTITY_TEST_DATABASE_URL is set, for SQLite<->Postgres copy and schema
// comparison tests). If dbPath already exists, New starts it first.
func newTestSQLiteFixture(dbPath string) (*Store, error) {
	tmpl, err := sqliteTemplate()
	if err != nil {
		return nil, err
	}
	// Written aside and linked in, so a concurrent open never sees a partial copy and an
	// existing file is never replaced.
	f, err := os.CreateTemp(filepath.Dir(dbPath), ".template-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(tmpl)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	err = os.Link(f.Name(), dbPath)
	if errors.Is(err, os.ErrExist) {
		// New runs what every start runs. Its connections sync each write to disk, so a slow
		// disk could hold the write lock for longer than another writer waits.
		s, err := New(dbPath)
		if err != nil || s.postgres {
			return s, err
		}
		if err := s.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return newTestSQLite(dbPath)
}

// newTestSQLite opens a freshly copied SQLite template without re-running migrations or
// fsyncing on every test write (synchronous=OFF). The template was already migrated and
// reconciled by sqliteTemplate.
func newTestSQLite(dbPath string) (*Store, error) {
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(OFF)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_txlock=immediate&_timezone=UTC", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(runtime.NumCPU() + 4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(time.Hour)

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var busy *sqlite.Error
		if err = db.Ping(); err == nil || !errors.As(err, &busy) || busy.Code()&0xff != 5 || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	rdb, err := sql.Open("sqlite", fmt.Sprintf("%s?_pragma=synchronous(OFF)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=query_only(1)&_timezone=UTC", dbPath))
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to open sqlite read pool: %w", err)
	}
	rdb.SetMaxOpenConns(runtime.NumCPU() + 4)
	rdb.SetMaxIdleConns(4)
	rdb.SetConnMaxLifetime(time.Hour)

	return &Store{db: db, rdb: rdb, path: dbPath}, nil
}

var sqliteTemplate = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "kyidentity-template-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "template.db")
	s, err := newSQLite(path)
	if err != nil {
		return nil, err
	}
	if err := s.Close(); err != nil {
		return nil, err
	}
	// Closing the last connection checkpoints the WAL into the file; a leftover WAL
	// would mean the copy misses part of the schema.
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("template database left a WAL file behind")
	}
	return os.ReadFile(path)
})

// LeaseTicksForTest makes every lease holder renew on a receive from ticks instead of
// every ttl/4 until t ends, so a test, not the scheduler, decides when a renewal runs.
func LeaseTicksForTest(t testing.TB, ticks <-chan time.Time) {
	leaseTicks.Store(&ticks)
	t.Cleanup(func() { leaseTicks.Store(nil) })
}

// WithOlderSchemaForTest runs fn as a release that doesn't know the last schema version yet. The
// migrations are shared, so the test can't be parallel.
func WithOlderSchemaForTest(fn func()) {
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:len(all)-1]
	fn()
}

// fixedWordKeys are audit fields holding one of the server's own words. A test account may
// be called "admin" or "reset" as well.
var fixedWordKeys = map[string]bool{"role": true, "kind": true, "reason": true, "status": true}

// namingKeys are audit fields that could only hold a person's name or address.
var namingKeys = map[string]bool{"username": true, "displayname": true, "email": true, "mailboxaddress": true, "devicename": true}

// AuditDetailsNamingPeopleForTest lists the audit fields that hold the username, display
// name or address of an account of this database, whatever the field is called, and the
// fields whose name alone says so (the account may be gone by now). IDs are no names, also
// where a fixture uses the same word for both.
func (s *Store) AuditDetailsNamingPeopleForTest() ([]string, error) {
	names, ids := map[string]bool{}, map[string]bool{}
	rows, err := s.db.Query(`SELECT id,username,display_name,email,COALESCE(mailbox_address,'') FROM users`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var name [4]string
		if err := rows.Scan(&id, &name[0], &name[1], &name[2], &name[3]); err != nil {
			rows.Close()
			return nil, err
		}
		ids[id] = true
		for _, n := range name {
			names[strings.ToLower(n)] = n != ""
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if rows, err = s.db.Query(`SELECT action,COALESCE(details_json,'') FROM audit_events`); err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var action, details string
		if err := rows.Scan(&action, &details); err != nil {
			return nil, err
		}
		var v any
		if json.Unmarshal([]byte(details), &v) != nil {
			continue
		}
		var walk func(key, path string, v any)
		walk = func(key, path string, v any) {
			switch v := v.(type) {
			case map[string]any:
				for k, inner := range v {
					walk(k, path+"."+k, inner)
				}
			case []any:
				for _, inner := range v {
					walk(key, path+"[]", inner)
				}
			case string:
				if v == "" || ids[v] {
					return
				}
				if namingKeys[strings.ToLower(key)] || names[strings.ToLower(v)] && !fixedWordKeys[key] {
					found = append(found, action+" "+path+" = "+v)
					return
				}
				for n := range names {
					if strings.Contains(n, "@") && strings.Contains(strings.ToLower(v), n) {
						found = append(found, action+" "+path+" = "+v)
						return
					}
				}
			}
		}
		walk("", "", v)
	}
	return found, rows.Err()
}

// DeleteUserAtOnceForTest is a deletion as releases before schema version 71 made it: the
// account row goes at once and the apps are told user.deleted. People deleted so still exist.
// Every connector that holds the account gets a deletion through its desired state, so
// completion stays visible afterwards; connectors with no recorded account get a bare
// deletion in case they hold one from whole-directory delivery that predates tracking.
func (o *OrgStore) DeleteUserAtOnceForTest(userID string, audit *AuditEvent) error {
	if !testing.Testing() {
		panic("store: DeleteUserAtOnceForTest outside a test binary")
	}
	tx, err := o.beginCustomerWrite()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	u, err := scanUser(tx.QueryRow(`SELECT `+userColumns+` FROM users WHERE org_id=? AND id=?`, o.org, userID))
	if err != nil {
		return err
	}
	if u == nil {
		return sql.ErrNoRows
	}
	if err := o.s.deleteUserAtOnceTx(tx, o.org, u, time.Now().UTC()); err != nil {
		return err
	}
	if err := recordAuditInOrgTx(tx, o.org, audit); err != nil {
		return err
	}
	return tx.Commit()
}

// deleteUserAtOnceTx is DeleteUserAtOnceForTest's deletion of u, read in tx.
func (s *Store) deleteUserAtOnceTx(tx *sql.Tx, org string, u *User, now time.Time) error {
	userID := u.ID
	if u.Role == "admin" && u.Status == "active" {
		if err := requirePermanentAdminTx(tx, `id<>?`, userID); err != nil {
			return err
		}
	}
	if err := offboardUserTx(tx, u, true, now); err != nil {
		return err
	}
	strangers, err := scanStrings(tx.Query(`SELECT s.id FROM paired_systems s WHERE s.status<>'disabled'
 AND NOT EXISTS(SELECT 1 FROM sync_resource_state st WHERE st.system_id=s.id AND st.resource_id=? AND st.kind='user') ORDER BY s.id`, userID))
	if err != nil {
		return err
	}
	// The bare deletion is recorded as a target too, so the completion view cannot claim
	// every connector is done while it is still queued.
	for _, sys := range strangers {
		if _, err := tx.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,?,?,'user',FALSE,FALSE,0)`, org, sys, userID); err != nil {
			return err
		}
		if err := insertResourceEventTx(tx, sys, userID, "user.deleted", scimInactivePayload(userID), 0, now); err != nil {
			return err
		}
	}
	if err := s.retireAccountAddressesTx(tx, org, userID, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE org_id = ? AND id = ?`, org, userID); err != nil {
		return err
	}
	return reconcileOrgProvisioningTx(tx, now, org)
}
