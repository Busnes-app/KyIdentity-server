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
// KY_SIGNIN_LOAD=1 runs it; KY_SIGNIN_ATOMIC sets the atomic share (default 4, as Run 14),
// KY_SIGNIN_RATES the rates (default 10,20,25,30,40).
func TestPostgresSignInLoad(t *testing.T) {
	if !store.OnPostgresTest() || os.Getenv("KY_SIGNIN_LOAD") == "" {
		t.Skip("set KY_SIGNIN_LOAD=1 with a PostgreSQL test database")
	}
	atomicShare, _ := strconv.Atoi(os.Getenv("KY_SIGNIN_ATOMIC"))
	if atomicShare == 0 {
		atomicShare = 4
	}
	pools := config.PostgresPoolConfig{MaxOpen: 9, AtomicOpen: atomicShare}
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
		waitsBefore, locksBefore, cpuBefore, began := poolWaits(), lockWaits(), cpu(), time.Now()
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
		slices.Sort(lat)
		waits, locks := poolWaits(), lockWaits()
		cores := (cpu() - cpuBefore) / time.Since(began).Seconds()
		per := func(pool string) string {
			return fmt.Sprintf("%s %.2f waits %.1f s", pool, (waits[pool][0]-waitsBefore[pool][0])/float64(total), waits[pool][1]-waitsBefore[pool][1])
		}
		held := []string{}
		for k, v := range locks {
			if d := v - locksBefore[k]; d >= 0.001 {
				held = append(held, fmt.Sprintf("%s %.2f s", k, d))
			}
		}
		slices.Sort(held)
		t.Logf("load | atomic %d | %3d/s | test process %.1f cores | p50 %6.0f ms | p95 %6.0f ms | 503 %d | other errors %d | per sign-in: %s; %s; %s | lock waits %v",
			atomicShare, rate, cores, ms(lat[total/2]), ms(lat[total*95/100]), busy.Load(), failed.Load(), per("write"), per("read"), per("atomic"), held)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
