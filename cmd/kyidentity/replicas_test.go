package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/backup"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// handles opens n stores on one database: n replicas as far as the database can tell.
func handles(t *testing.T, path string, n int) []*store.Store {
	t.Helper()
	out := make([]*store.Store, n)
	for i := range out {
		s, err := store.NewTest(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		out[i] = s
	}
	return out
}

func allAtOnce(stores []*store.Store, fn func(i int, s *store.Store) error) []error {
	start := make(chan struct{})
	errs := make([]error, len(stores))
	var wg sync.WaitGroup
	for i, s := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn(i, s)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

// Two first starts on one database both find no administrator. Neither may die for it,
// one account results, and the link handed over is the one that activates it.
func TestConcurrentFirstStartsCreateOneAdministrator(t *testing.T) {
	dir := t.TempDir()
	stores := handles(t, filepath.Join(dir, "test.db"), 6)
	for i, err := range allAtOnce(stores, func(_ int, s *store.Store) error {
		return bootstrapOnStart(s, "admin", "", dir, "https://id.example.test", false)
	}) {
		if err != nil {
			t.Fatalf("start %d failed: %v", i, err)
		}
	}
	u := activate(t, stores[0], linkToken(t, dir))
	if u.Username != "admin" {
		t.Fatalf("activated %q", u.Username)
	}
	if n, err := stores[0].Platform().CountAdmins(); err != nil || n != 1 {
		t.Fatalf("administrators = %d (%v), want 1", n, err)
	}
}

// A replica cannot hand a link to anyone: it writes none into its own pod and leaves the
// first administrator to bootstrap-admin.
func TestReplicaRefusesToWriteTheFirstLink(t *testing.T) {
	db, dir := testStore(t), t.TempDir()
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test", true); err != nil {
		t.Fatalf("err = %v", err)
	}
	if u, _ := db.GetUserByUsername("admin"); u != nil {
		t.Fatal("an administrator was created anyway")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files written: %v", left)
	}
	raw, _, err := bootstrapAdmin(db, "admin", "", "kyidentity-cli")
	if err != nil {
		t.Fatal(err)
	}
	activate(t, db, raw)
	if err := bootstrapOnStart(db, "admin", "", dir, "https://id.example.test", true); err != nil {
		t.Fatal("an existing administrator must satisfy a replica:", err)
	}
}

// Every replica's scheduler sees the same backup come due. One runs it.
func TestScheduledBackupRunsOnOneReplica(t *testing.T) {
	cfg, _ := commandInstance(t, true)
	cfg.BackupDir = t.TempDir()
	if _, err := loadSigningKeys(cfg); err != nil {
		t.Fatal(err)
	}
	stores := handles(t, cfg.DBPath, 4)
	capsules := func() int {
		t.Helper()
		copies, err := backup.ListLocalCopies(cfg.BackupDir, cfg.AppName)
		if err != nil {
			t.Fatal(err)
		}
		return len(copies)
	}
	for range 3 {
		allAtOnce(stores, func(_ int, s *store.Store) error {
			scheduledBackup(context.Background(), cfg, s, nil, audit.NewLogger(s))
			return nil
		})
		if n := capsules(); n != 1 {
			t.Fatalf("%d capsules after the schedule came due once, want 1", n)
		}
	}
	// The lease is given back, so the next due run is not refused.
	if release, ok, err := stores[0].AcquireLease(backup.Lease, backup.LeaseTTL); err != nil || !ok {
		t.Fatal("the backup lease was left held:", ok, err)
	} else {
		release()
	}
	// While another replica is mid-backup, this one does not start a second.
	if err := stores[0].DeleteSetting("backup_last_attempt"); err != nil {
		t.Fatal(err)
	}
	release, _, _ := stores[1].AcquireLease(backup.Lease, backup.LeaseTTL)
	scheduledBackup(context.Background(), cfg, stores[0], nil, audit.NewLogger(stores[0]))
	if n := capsules(); n != 1 {
		t.Fatalf("a second backup ran while the lease was held: %d capsules", n)
	}
	release()
	scheduledBackup(context.Background(), cfg, stores[0], nil, audit.NewLogger(stores[0]))
	if n := capsules(); n != 2 {
		t.Fatalf("the due backup did not run once the lease was free: %d capsules", n)
	}
}

// A replica whose data directory holds no recovery.pub takes the pinned key from the
// database, once its configuration names that key, and runs the due backup. With no copy to take it from, the run is audited as
// a failure: it used to return without a word, and nothing was backed up.
func TestScheduledBackupOnAReplicaWithoutTheKeyFile(t *testing.T) {
	cfg, _ := commandInstance(t, true)
	cfg.BackupDir = t.TempDir()
	if _, err := loadSigningKeys(cfg); err != nil {
		t.Fatal(err)
	}
	s := handles(t, cfg.DBPath, 1)[0]
	replica := *cfg
	replica.DataDir = t.TempDir()
	var err error
	if replica.RecoveryKeyID, err = s.GetSetting("kyrecovery_key_id"); err != nil {
		t.Fatal(err)
	}
	failures := func() int {
		t.Helper()
		_, n, err := s.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "admin.backup_run", Outcome: "failure", Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Not before its configuration names the key: the database alone does not choose it.
	unnamed := replica
	unnamed.RecoveryKeyID = ""
	for range 2 {
		scheduledBackup(context.Background(), &unnamed, s, nil, audit.NewLogger(s))
	}
	if copies, _ := backup.ListLocalCopies(cfg.BackupDir, cfg.AppName); len(copies) != 0 || failures() != 1 {
		t.Fatalf("replica with no key named: %d capsules, %d failures, want none and one", len(copies), failures())
	}
	if err := s.DeleteSetting("backup_last_attempt"); err != nil {
		t.Fatal(err)
	}

	scheduledBackup(context.Background(), &replica, s, nil, audit.NewLogger(s))
	copies, err := backup.ListLocalCopies(cfg.BackupDir, cfg.AppName)
	if err != nil || len(copies) != 1 || failures() != 1 {
		t.Fatalf("replica without recovery.pub: %d capsules, %d failures, %v", len(copies), failures(), err)
	}

	for _, key := range []string{"kyrecovery_public_key", "backup_last_attempt"} {
		if err := s.DeleteSetting(key); err != nil {
			t.Fatal(err)
		}
	}
	bare := *cfg
	bare.DataDir = t.TempDir()
	scheduledBackup(context.Background(), &bare, s, nil, audit.NewLogger(s))
	if failures() != 2 {
		t.Fatal("a pinned key this replica cannot load was skipped without an audit row")
	}
}

// Every replica purges each tick with no lease. Passes that overlap must neither fail nor
// remove a live row.
func TestHousekeepingPurgesOnEveryReplicaAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.db")
	stores := handles(t, path, 4)
	s := stores[0]
	now := time.Now().UTC()
	u := &store.User{ID: "u", Username: "ada", Email: "ada@example.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUserWithSyncEvents(u, nil); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		expires := now.Add(-time.Minute)
		if i%2 == 0 {
			expires = now.Add(time.Hour)
		}
		id := fmt.Sprintf("sess-%d", i)
		if err := s.CreateSession(&store.Session{ID: id, UserID: u.ID, SessionTokenHash: id, ExpiresAt: expires}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	old := now.Add(-181 * 24 * time.Hour)
	if _, err := raw.Exec(`INSERT INTO password_resets(user_id,reset_at) VALUES('u',?)`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO logouts_given_up(id,org_id,user_id,app,deliveries,given_up_at) VALUES('old',?,'u','a',1,?),('new',?,'u','a',1,?)`, store.DefaultOrgID, old, store.DefaultOrgID, now); err != nil {
		t.Fatal(err)
	}
	for i, err := range allAtOnce(stores, func(_ int, s *store.Store) error { return purgeExpired(s, now, config.DefaultAuditRetention) }) {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	var resets, givenUp int
	if err := raw.QueryRow(`SELECT (SELECT COUNT(*) FROM password_resets),(SELECT COUNT(*) FROM logouts_given_up)`).Scan(&resets, &givenUp); err != nil || resets != 0 || givenUp != 1 {
		t.Fatalf("%d resets and %d given-up sign-outs left, want 0 and 1 (%v)", resets, givenUp, err)
	}
	rows, err := raw.Query(`SELECT id FROM sessions ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var left []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		left = append(left, id)
	}
	want := []string{"sess-0", "sess-10", "sess-12", "sess-14", "sess-16", "sess-18", "sess-2", "sess-4", "sess-6", "sess-8"}
	if !slices.Equal(left, want) {
		t.Fatalf("sessions after overlapping purges: %v, want the live ones %v", left, want)
	}
}

// A restart that has issued its link but not yet written it, while another restart issues
// (retiring the first) and writes: without the lock the first then overwrites the live link
// with its retired one. The lock makes the second wait, so the file holds the live link.
func TestConcurrentRestartsLeaveALiveLink(t *testing.T) {
	dir := t.TempDir()
	stores := handles(t, filepath.Join(dir, "test.db"), 2)
	if err := bootstrapOnStart(stores[0], "admin", "", dir, "https://id.example.test", false); err != nil {
		t.Fatal(err)
	}
	held, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32 // not sync.Once: its Do would hold the second start too
	beforeFirstRunWrite = func() {
		if calls.Add(1) == 1 {
			close(held)
			<-release
		}
	}
	t.Cleanup(func() { beforeFirstRunWrite = func() {} })
	first := make(chan error, 1)
	go func() { first <- bootstrapOnStart(stores[0], "admin", "", dir, "https://id.example.test", false) }()
	<-held
	second := make(chan error, 1)
	go func() { second <- bootstrapOnStart(stores[1], "admin", "", dir, "https://id.example.test", false) }()
	select { // without the lock the second finishes while the first is held
	case err := <-second:
		close(release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		if err := <-second; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	activate(t, stores[0], linkToken(t, dir))
}
