package api

import (
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/google/uuid"
)

// TestPostgresSignInLoad offers Run 14's honest flow (browserSignIn) at rising rates to
// three replicas on one database, each with the cell's explicit pool budget, and reports
// pool waits per sign-in. It measures; it does not pass or fail on a number.
// KY_SIGNIN_LOAD=1 runs it; KY_SIGNIN_OPEN sets each replica's budget (default 9, the
// cell's), KY_SIGNIN_ATOMIC the atomic share (default 4, as Run 14),
// KY_SIGNIN_RATES the rates (default 10,20,25,30,40). Each replica runs the alert and
// logout-delivery workers at their production cadence (KY_SIGNIN_WORKERS=0 turns them
// off), and each rate reports writer-lock acquisitions per second by caller and scope.
func TestPostgresSignInLoad(t *testing.T) {
	if !store.OnPostgresTest() || os.Getenv("KY_SIGNIN_LOAD") == "" {
		t.Skip("set KY_SIGNIN_LOAD=1 with a PostgreSQL test database")
	}
	atomicShare, _ := strconv.Atoi(os.Getenv("KY_SIGNIN_ATOMIC"))
	if atomicShare == 0 {
		atomicShare = 4
	}
	open, _ := strconv.Atoi(os.Getenv("KY_SIGNIN_OPEN"))
	if open == 0 {
		open = 9
	}
	pools := config.PostgresPoolConfig{MaxOpen: open, AtomicOpen: atomicShare}
	f := newPoWFixture(t, withSpray, func(c *config.Config) { c.Replicated, c.PostgresPools = true, pools })
	srvs, dbs := []*Server{f.srv}, []*store.Store{f.store}
	for len(srvs) < 3 {
		s, db := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
		srvs, dbs = append(srvs, s), append(dbs, db)
	}
	w, r, a := pools.Pools()
	for _, db := range dbs {
		db.SetPoolSizesForTest(w.Open, r.Open, a.Open)
	}
	// The cell's session writes cross PgBouncer and wait for a synchronous standby.
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE FUNCTION load_delay() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_sleep(0.003); RETURN NEW; END $$;
 CREATE TRIGGER load_delay BEFORE INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION load_delay()`); err != nil {
		t.Fatal(err)
	}
	users := make([]string, 60)
	for i := range users {
		users[i] = fmt.Sprintf("load-%d", i)
		u := &store.User{ID: uuid.NewString(), Username: users[i], Email: users[i] + "@load.test", DisplayName: users[i], Role: "user", Status: "active", PasswordHash: f.user.PasswordHash}
		if err := f.store.DefaultOrg().CreateUser(u); err != nil {
			t.Fatal(err)
		}
		upgradeFixturePassword(t, f.srv, users[i], f.pass)
	}
	// A cell's tables have planner statistics; a fresh test schema has none until
	// autovacuum's first pass, and its plans would load the read pool.
	if _, err := raw.Exec(`ANALYZE`); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("KY_SIGNIN_WORKERS") != "0" {
		startLoadWorkers(t, dbs, f.store, f.srv.cfg.DBPath)
	}
	poolWaits := func() map[string][2]float64 {
		out := map[string][2]float64{}
		for _, db := range dbs {
			for pool, st := range db.PostgresPoolStats() {
				v := out[pool]
				out[pool] = [2]float64{v[0] + float64(st.WaitCount), v[1] + st.WaitDuration.Seconds()}
			}
		}
		return out
	}
	lockWaits := func() map[string]float64 {
		out := map[string]float64{}
		for _, st := range pgdialect.LockWaitStats() {
			out[st.Caller+"/"+st.Scope] += st.Seconds
		}
		return out
	}
	lockTakes := func() map[string]uint64 {
		out := map[string]uint64{}
		for _, st := range pgdialect.LockWaitStats() {
			out[st.Caller+"/"+st.Scope] += st.Attempts
		}
		return out
	}
	rates := []int{10, 20, 25, 30, 40}
	if s := os.Getenv("KY_SIGNIN_RATES"); s != "" {
		rates = nil
		for _, v := range strings.Split(s, ",") {
			n, _ := strconv.Atoi(v)
			rates = append(rates, n)
		}
	}
	var seq atomic.Int64
	for i := range 30 { // warm the pools and caches; not measured
		n := seq.Add(1)
		_ = browserSignIn(t, srvs[i%3], srvs[(i+1)%3], fmt.Sprintf("10.255.0.%d", i), users[n%int64(len(users))], f.pass)
	}
	cpu := func() float64 {
		var ru syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
		return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()).Seconds()
	}
	for _, rate := range rates {
		const window = 10 * time.Second
		total := rate * int(window/time.Second)
		lat := make([]time.Duration, total)
		var busy, failed atomic.Int64
		var wg sync.WaitGroup
		waitsBefore, locksBefore, takesBefore, cpuBefore, began := poolWaits(), lockWaits(), lockTakes(), cpu(), time.Now()
		held := sampleHolds(srvs, dbs)
		tick := time.NewTicker(time.Second / time.Duration(rate))
		for i := range total {
			<-tick.C
			wg.Add(1)
			go func() {
				defer wg.Done()
				n := seq.Add(1)
				ip := fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255)
				start := time.Now()
				if w := browserSignIn(t, srvs[n%3], srvs[(n+1)%3], ip, users[n%int64(len(users))], f.pass); w != nil {
					if w.Code == http.StatusServiceUnavailable {
						busy.Add(1)
					} else {
						failed.Add(1)
						t.Logf("rate %d: %d %s", rate, w.Code, w.Body.String())
					}
				}
				lat[i] = time.Since(start)
			}()
		}
		tick.Stop()
		wg.Wait()
		holds := held()
		slices.Sort(lat)
		waits, locks, takes := poolWaits(), lockWaits(), lockTakes()
		elapsed := time.Since(began).Seconds()
		cores := (cpu() - cpuBefore) / elapsed
		per := func(pool string) string {
			return fmt.Sprintf("%s %.2f waits %.1f s", pool, (waits[pool][0]-waitsBefore[pool][0])/float64(total), waits[pool][1]-waitsBefore[pool][1])
		}
		lockHeld := []string{}
		for k, v := range locks {
			if d := v - locksBefore[k]; d >= 0.001 {
				lockHeld = append(lockHeld, fmt.Sprintf("%s %.2f s", k, d))
			}
		}
		slices.Sort(lockHeld)
		rates := []string{}
		for k, v := range takes {
			if d := v - takesBefore[k]; d > 0 {
				rates = append(rates, fmt.Sprintf("%s %.2f/s", k, float64(d)/elapsed))
			}
		}
		slices.Sort(rates)
		t.Logf("locks | %3d/s | writer-lock acquisitions over %.1f s: %v", rate, elapsed, rates)
		t.Logf("load | open %d atomic %d | %3d/s | test process %.1f cores | p50 %6.0f ms | p95 %6.0f ms | 503 %d | other errors %d | per sign-in: %s; %s; %s | lock waits %v",
			open, atomicShare, rate, cores, ms(lat[total/2]), ms(lat[total*95/100]), busy.Load(), failed.Load(), per("write"), per("read"), per("atomic"), lockHeld)
		t.Logf("holds | %3d/s | ms held per sign-in: admission slot %.1f, write %.1f, read %.1f, atomic %.1f",
			rate, holds["slot"]/float64(total), holds["write"]/float64(total), holds["read"]/float64(total), holds["atomic"]/float64(total))
	}
}

// sampleHolds samples, every millisecond until the returned function is called, the
// admission slots and pool connections in use on every replica, and returns their
// integrals in slot- and connection-milliseconds (Little's law: hold time per request
// times requests).
func sampleHolds(srvs []*Server, dbs []*store.Store) func() map[string]float64 {
	out := map[string]float64{}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		last := time.Now()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				step := ms(now.Sub(last))
				last = now
				for _, s := range srvs {
					out["slot"] += float64(len(s.admission.active)) * step
				}
				for _, db := range dbs {
					for pool, st := range db.PostgresPoolStats() {
						out[pool] += float64(st.InUse) * step
					}
				}
			}
		}
	}()
	return func() map[string]float64 {
		close(stop)
		<-done
		return out
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// startLoadWorkers runs each replica's alert pass (sync.alertWorker) and four logout
// delivery loops (oauth.StartLogoutWorker) every 3 s, and queues one back-channel logout a
// second, so the load meets the background writers a cell runs. Mail and receivers succeed.
func startLoadWorkers(t *testing.T, dbs []*store.Store, s *store.Store, path string) {
	client := &store.OAuthClient{ID: "load-bc", ClientName: "Load", ClientType: "public", RedirectURIsJSON: `["https://app/cb"]`, AllowedScopesJSON: `["openid"]`, BackchannelLogoutURI: "https://load.test/bc", Enabled: true}
	if err := s.CreateOAuthClient(client, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	every := func(d time.Duration, fn func()) {
		go func() {
			tick := time.NewTicker(d)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					fn()
				}
			}
		}()
	}
	// Queued under the principal scope a sign-out (RevokeSession) queues under.
	signOut := pgdialect.WithWriteUser(pgdialect.WithLockCaller(ctx, pgdialect.LockSignIn), store.DefaultOrgID, "user:load")
	every(time.Second, func() {
		now := time.Now().UTC()
		_, _ = raw.ExecContext(signOut, `INSERT INTO logout_deliveries (org_id, id, client_id, user_id, sid, status, attempts, next_attempt_at, created_at, updated_at)
 VALUES ($1, gen_random_uuid()::text, 'load-bc', 'load', 'sid', 'queued', 0, $2, $2, $2)`, store.DefaultOrgID, now)
	})
	t.Cleanup(func() { _ = raw.Close() })
	for _, db := range dbs {
		every(3*time.Second, func() {
			now := time.Now().UTC()
			if err := db.EvaluateAlerts(now); err != nil && ctx.Err() == nil {
				t.Logf("alert pass: %v", err)
			}
			_, _ = db.DeliverAlerts(ctx, now, func(string, string, string) error { return nil })
		})
		for range 4 {
			every(3*time.Second, func() {
				for ctx.Err() == nil {
					d, err := db.Platform().ClaimLogoutDelivery(time.Minute)
					if err != nil || d == nil {
						return
					}
					_ = db.Platform().FinishLogoutDelivery(d, nil)
				}
			})
		}
	}
}
