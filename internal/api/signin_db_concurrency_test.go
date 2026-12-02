package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

func signInReplicas(t *testing.T, pools config.PostgresPoolConfig) (*powFixture, []*Server) {
	t.Helper()
	f := newPoWFixture(t, func(c *config.Config) {
		c.Tenancy = "multi"
		c.Replicated = true
		c.PostgresPools = pools
		c.PoWBase, c.PoWCeiling, c.PoWBusy = config.DefaultPoWBase, config.DefaultPoWCeiling, config.DefaultPoWBusy
	})
	srvs := []*Server{f.srv}
	for len(srvs) < 3 {
		s, _ := serverOn(t, f.srv.cfg.DBPath, f.srv.cfg)
		srvs = append(srvs, s)
	}
	w, r, a := pools.Pools()
	for _, s := range srvs {
		s.store.SetPoolSizesForTest(w.Open, r.Open, a.Open)
	}
	return f, srvs
}

func signInCookies(w *httptest.ResponseRecorder) (session, csrf *http.Cookie) {
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case "kyidentity_session":
			session = c
		case "kyidentity_csrf":
			csrf = c
		}
	}
	return
}

func signInLogout(s *Server, ip string, session, csrf *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	r.RemoteAddr = ip + ":1234"
	r.AddCookie(session)
	r.AddCookie(csrf)
	r.Header.Set("X-CSRF-Token", csrf.Value)
	w := httptest.NewRecorder()
	s.httpServer.Handler.ServeHTTP(w, r)
	return w
}

func TestPostgresConcurrentPasswordSignInsAvoidGlobalLock(t *testing.T) {
	if !store.OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	f, srvs := signInReplicas(t, config.PostgresPoolConfig{MaxOpen: 7})
	mfaUser := *f.user
	mfaUser.ID, mfaUser.Username, mfaUser.Email = "mfa-proof-user", "mfa-proof-user", "mfa-proof@capacity.test"
	if err := f.store.DefaultOrg().CreateUser(&mfaUser); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetMFAMethod(&store.MFAMethod{ID: "totp", UserID: mfaUser.ID, MethodType: "totp"}, nil); err != nil {
		t.Fatal(err)
	}
	global, users, orgs := lockAttemptsBy("", "global"), lockAttemptsBy("sign_in", "shared_and_user"), lockAttemptsBy("", "shared_and_org")
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, srv := range srvs {
		for j := range 3 {
			ip := fmt.Sprintf("192.0.2.%d", i*3+j+1)
			username := f.user.Username
			if j == 2 {
				username = mfaUser.Username
			}
			proof := powProof(t, srv, ip, "login", username)
			wg.Go(func() {
				<-start
				password, want := f.pass, http.StatusOK
				if j == 1 {
					password, want = "a mistyped password", http.StatusUnauthorized
				}
				w := powPostFrom(t, srv, ip, "/api/auth/login", LoginRequest{Username: username, Password: password}, proof)
				if w.Code != want {
					t.Errorf("sign-in: %d %s, want %d", w.Code, w.Body, want)
					return
				}
				if j == 2 {
					var body LoginResponse
					if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || !body.MFARequired || body.MFAToken == "" {
						t.Error("sign-in did not issue an MFA token")
					}
					return
				}
				if want == http.StatusOK {
					session, csrf := signInCookies(w)
					if session == nil || csrf == nil {
						t.Error("sign-in did not set both cookies")
						return
					}
					if w := signInLogout(srv, ip, session, csrf); w.Code != http.StatusOK {
						t.Errorf("logout: %d %s", w.Code, w.Body)
					}
				}
			})
		}
	}
	close(start)
	wg.Wait()
	if n := lockAttemptsBy("", "global") - global; n != 0 {
		t.Errorf("sign-in or logout took the global lock %d times", n)
	}
	if n := lockAttemptsBy("", "shared_and_org") - orgs; n != 0 {
		t.Errorf("single-user writes took %d exclusive org locks", n)
	}
	if n := lockAttemptsBy("sign_in", "shared_and_user") - users; n != 9 {
		t.Errorf("session creation, revocation and MFA issuance took %d user locks, want 9", n)
	}
	alerts := lockAttemptsBy("alert_evaluation", "global")
	if err := f.store.EvaluateAlerts(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := lockAttemptsBy("alert_evaluation", "global") - alerts; n < 4 {
		t.Errorf("alert evaluator took %d labeled global locks, want at least 4", n)
	}
}

// TestPostgresPasswordSignInCapacity drives the production router on three server instances
// with their own pools and limiter state. It never targets a running installation.
func TestPostgresPasswordSignInCapacity(t *testing.T) {
	if !store.OnPostgresTest() || os.Getenv("KY_PASSWORD_CAPACITY") == "" {
		t.Skip("optional three-replica PostgreSQL capacity measurement")
	}
	rtt := os.Getenv("KY_PASSWORD_CAPACITY_RTT") != ""
	if rtt {
		delayPostgres(t, 750*time.Microsecond)
	}
	w, r, a := 0, 0, 0
	pools := config.PostgresPoolConfig{MaxOpen: 7}
	if split := os.Getenv("KY_PASSWORD_CAPACITY_SPLIT"); split != "" {
		if n, err := fmt.Sscanf(split, "%d/%d/%d", &w, &r, &a); err != nil || n != 3 || w < 2 || r < 1 || a < 1 || w+r+a > 12 {
			t.Fatalf("invalid split %q: want writer/read/atomic totaling at most 12", split)
		}
		pools.MaxOpen = w + r + a
	}
	if admission := os.Getenv("KY_PASSWORD_CAPACITY_ADMISSION"); admission != "" {
		if n, err := fmt.Sscanf(admission, "%d/%d/%d", &pools.AdmissionActive, &pools.AdmissionQueue, &pools.AdmissionWait); err != nil || n != 3 || pools.AdmissionActive < 1 || pools.AdmissionQueue < 1 || pools.AdmissionWait < 1 || pools.AdmissionWait > 1000 {
			t.Fatalf("invalid admission %q: want active/queue/wait milliseconds", admission)
		}
		pools.AdmissionWait *= time.Millisecond
	}
	f, srvs := signInReplicas(t, pools)
	if w != 0 {
		for _, srv := range srvs {
			srv.store.SetPoolSizesForTest(w, r, a)
		}
	}
	users := make([]string, 96)
	for i := range users {
		name := fmt.Sprintf("capacity-user-%d", i)
		if err := f.store.DefaultOrg().CreateUser(&store.User{ID: name, Username: name, DisplayName: name, Email: name + "@capacity.test", PasswordHash: f.user.PasswordHash, Role: "user", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		users[i] = name
	}
	if delay := os.Getenv("KY_PASSWORD_CAPACITY_WRITE_MS"); delay != "" {
		ms, err := strconv.Atoi(delay)
		if err != nil || ms < 0 || ms > 100 {
			t.Fatalf("invalid write delay %q", delay)
		}
		db, err := store.OpenRawForTest(f.srv.cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(fmt.Sprintf(`CREATE FUNCTION bench_login_delay() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN PERFORM pg_sleep(%d / 1000.0); IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW; END $$`, ms)); err != nil {
			t.Fatal(err)
		}
		tables, events := []string{"rate_limits", "pow_spent", "login_failures", "sessions", "audit_events"}, "INSERT OR UPDATE"
		if rtt {
			tables, events = []string{"sessions"}, "INSERT OR DELETE"
		}
		for _, table := range tables {
			if _, err := db.Exec(`CREATE TRIGGER bench_login_delay BEFORE ` + events + ` ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION bench_login_delay()`); err != nil {
				t.Fatal(err)
			}
		}
	}
	stats := func() (map[string]sql.DBStats, uint64) {
		pools := map[string]sql.DBStats{}
		var rejected uint64
		for _, s := range srvs {
			rejected += s.admission.rejected.Load()
			for name, now := range s.store.PostgresPoolStats() {
				st := pools[name]
				st.WaitCount += now.WaitCount
				st.WaitDuration += now.WaitDuration
				pools[name] = st
			}
		}
		return pools, rejected
	}
	sequence, second := 0, 12
	rates := []int{5, 8, 10, 12, 15, 20, 25, 30}
	if rtt {
		rates, second = rates[:4], 15
		defer runLatencyWorkers(t, srvs)()
	}
	if v := os.Getenv("KY_PASSWORD_CAPACITY_CONFIRM"); v != "" {
		rate, err := strconv.Atoi(v)
		if err != nil || !slices.Contains(rates, rate) {
			t.Fatalf("confirmation rate must be one of %v", rates)
		}
		rates, second = []int{rate}, 3000/rate+1
	}
	for _, rate := range rates {
		lat, statuses := make([]time.Duration, rate*second), make([]int, rate*second)
		before, rejected := stats()
		locks := pgdialect.LockWaitStats()
		var wg sync.WaitGroup
		start, cpu := time.Now(), signInCPU()
		for i := range lat {
			due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
			time.Sleep(time.Until(due))
			seq := sequence
			sequence++
			wg.Go(func() {
				srv := srvs[seq%len(srvs)]
				ip := fmt.Sprintf("198.18.%d.%d", seq/256, seq%256)
				statuses[i] = timedPasswordSignIn(t, srv, ip, users[seq%len(users)], f.pass, rtt)
				lat[i] = time.Since(due)
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		var failures int
		codes := map[int]int{}
		for _, code := range statuses {
			if code != http.StatusOK {
				failures++
				codes[code]++
			}
		}
		slices.Sort(lat)
		after, rejectedAfter := stats()
		t.Logf("capacity: offered=%d/s success=%.1f/s p95=%s errors=%d/%d %v admission_busy=%d", rate, float64(len(lat)-failures)/elapsed.Seconds(), lat[(95*len(lat)+99)/100-1].Round(time.Millisecond), failures, len(lat), codes, rejectedAfter-rejected)
		t.Logf("  estimated Go CPU: %.1f ms per attempt", 1000*(signInCPU()-cpu)/float64(len(lat)))
		for _, name := range []string{"write", "read", "atomic"} {
			a, b := after[name], before[name]
			t.Logf("  %s pool: %d waits in %s", name, a.WaitCount-b.WaitCount, (a.WaitDuration - b.WaitDuration).Round(time.Millisecond))
		}
		for i, st := range pgdialect.LockWaitStats() {
			if n := st.Attempts - locks[i].Attempts; n != 0 {
				t.Logf("  %s/%s: %d lock attempts in %.3fs", st.Caller, st.Scope, n, st.Seconds-locks[i].Seconds)
			}
		}
	}
}

func timedPasswordSignIn(t *testing.T, srv *Server, ip, username, password string, browserFlow bool) int {
	// Include challenge fetch and PoW solving in the end-to-end result, without assuming
	// the fetch succeeded: a rejected fetch is one failed sign-in, not a benchmark abort.
	q := url.Values{"purpose": {"login"}, "account": {username}}
	r := httptest.NewRequest(http.MethodGet, "/api/auth/pow?"+q.Encode(), nil)
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		return w.Code
	}
	var challenge auth.PoWChallenge
	if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil {
		t.Errorf("decode challenge: %v", err)
		return 0
	}
	w = powPostFrom(t, srv, ip, "/api/auth/login", LoginRequest{Username: username, Password: password}, solvePoW(t, challenge))
	if w.Code == http.StatusOK {
		session, csrf := signInCookies(w)
		if session == nil || csrf == nil {
			t.Error("successful sign-in returned no session")
			return 0
		}
		if browserFlow {
			me := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
			me.RemoteAddr = ip + ":1234"
			me.AddCookie(session)
			profile := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(profile, me)
			if profile.Code != http.StatusOK {
				return profile.Code
			}
			return signInLogout(srv, ip, session, csrf).Code
		}
	}
	return w.Code
}
