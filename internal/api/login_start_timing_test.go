package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
	"github.com/google/uuid"
)

// TestLoginStartTimingReport compares how long login/start takes for an existing member and
// for a name that matches no account, interleaved request by request. It only reports, and
// fails only when KYIDENTITY_LOGIN_START_TIMING_MAX_US is set and the medians differ by more
// than that many microseconds. Opt in with KYIDENTITY_LOGIN_START_TIMING=<requests per
// side>; KYIDENTITY_TEST_DATABASE_URL selects Postgres as usual. Off by default: wall-clock
// numbers from a shared, -race CI runner say little.
func TestLoginStartTimingReport(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("KYIDENTITY_LOGIN_START_TIMING"))
	if n <= 0 {
		t.Skip("set KYIDENTITY_LOGIN_START_TIMING=<requests per side> to measure")
	}
	for _, mode := range []struct {
		name       string
		replicated bool
		durable    bool // SQLite with the production open (synchronous=NORMAL), not the test template
	}{
		{"single", false, false},
		{"single-durable", false, true},
		{"replicated", true, false},
		{"replicated-durable", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			if mode.durable && os.Getenv("KYIDENTITY_TEST_DATABASE_URL") != "" {
				t.Skip("durable is the SQLite production open; Postgres durability is its synchronous_commit")
			}
			srv := timingServer(t, mode.durable, func(c *config.Config) { c.Replicated = mode.replicated })
			// Two pools of distinct members, as a list of names to try would hold: pool A is
			// the member side, pool B the control that shows the noise floor.
			poolA, poolB := make([]string, 150), make([]string, 150)
			for i := range poolA {
				poolA[i], poolB[i] = timingMember(t, srv), timingMember(t, srv)
			}
			ai, bi := 0, 0
			memberA := func() string { ai++; return poolA[ai%len(poolA)] }
			memberB := func() string { bi++; return poolB[bi%len(poolB)] }
			ke1s := timingKE1s(t, 2*n+400)
			// The unknown side uses a fresh name each time, as a prober would; each request
			// comes from its own address so no lockout fills.
			var known, unknown, other []time.Duration
			// A member's start right after an unknown name's against one right after a
			// member's: work an unknown name leaves running after its answer shows here.
			var afterUnknown, afterMember []time.Duration
			prevUnknown := false
			next := 0
			send := func(name string) time.Duration {
				ip := fmt.Sprintf("10.%d.%d.%d", next/65000, (next/250)%260, next%250+1)
				body, _ := json.Marshal(map[string]string{"username": name, "ke1": opaqueB64.EncodeToString(ke1s[next%len(ke1s)])})
				next++
				req := httptest.NewRequest(http.MethodPost, "/api/auth/opaque/login/start", bytes.NewReader(body))
				req.RemoteAddr = ip + ":1234"
				req.Header.Set("Content-Type", "application/json")
				csrf := "test-csrf-" + strconv.Itoa(next)
				req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
				req.Header.Set("X-CSRF-Token", csrf)
				w := httptest.NewRecorder()
				start := time.Now()
				srv.httpServer.Handler.ServeHTTP(w, req)
				took := time.Since(start)
				if w.Code != http.StatusOK {
					t.Fatalf("login/start for %q: %d %s", name, w.Code, w.Body.String())
				}
				return took
			}
			for range 200 { // warm the pools, caches and JIT-free paths alike
				send(memberA())
				send(memberB())
				send("nobody-" + uuid.NewString()[:8])
			}
			runtime.GC()
			for range n {
				order := []int{0, 1, 2}
				rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
				for _, o := range order {
					var took time.Duration
					switch o {
					case 0:
						took = send(memberA())
						known = append(known, took)
					case 1:
						unknown = append(unknown, send("nobody-"+uuid.NewString()[:8]))
					case 2:
						took = send(memberB())
						other = append(other, took)
					}
					if o != 1 {
						if prevUnknown {
							afterUnknown = append(afterUnknown, took)
						} else {
							afterMember = append(afterMember, took)
						}
					}
					prevUnknown = o == 1
				}
			}
			backend := "sqlite"
			if os.Getenv("KYIDENTITY_TEST_DATABASE_URL") != "" {
				backend = "postgres"
			}
			k, u, o := summarize(known), summarize(unknown), summarize(other)
			z := mannWhitneyZ(known, unknown)
			zc := mannWhitneyZ(known, other)
			au, am := summarize(afterUnknown), summarize(afterMember)
			report := fmt.Sprintf("%s/%s n=%d\n  members A %s\n  members B %s\n  unknown   %s\n  median(unknown)-median(member) = %+.1f us, Mann-Whitney z = %+.2f (A vs B control: %+.1f us, z = %+.2f)\n  member after member  %s\n  member after unknown %s\n  next-request effect: %+.1f us, z = %+.2f",
				backend, mode.name, n, k, o, u, u.p50-k.p50, z, o.p50-k.p50, zc, am, au, au.p50-am.p50, mannWhitneyZ(afterMember, afterUnknown))
			t.Log(report)
			if out := os.Getenv("KYIDENTITY_LOGIN_START_TIMING_OUT"); out != "" {
				if f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
					fmt.Fprintln(f, report)
					_ = f.Close()
				}
			}
			if limit, err := strconv.ParseFloat(os.Getenv("KYIDENTITY_LOGIN_START_TIMING_MAX_US"), 64); err == nil {
				if d := math.Abs(u.p50 - k.p50); d > limit {
					t.Fatalf("medians differ by %.1f us, more than %.1f", d, limit)
				}
			}
		})
	}
}

type latency struct{ p10, p25, p50, p75, p90, mean float64 }

func (l latency) String() string {
	return fmt.Sprintf("p10 %7.1f  p25 %7.1f  p50 %7.1f  p75 %7.1f  p90 %7.1f  mean %7.1f us", l.p10, l.p25, l.p50, l.p75, l.p90, l.mean)
}

func summarize(d []time.Duration) latency {
	us := make([]float64, len(d))
	sum := 0.0
	for i, v := range d {
		us[i] = float64(v.Nanoseconds()) / 1e3
		sum += us[i]
	}
	slices.Sort(us)
	q := func(p float64) float64 { return us[int(p*float64(len(us)-1))] }
	return latency{q(.10), q(.25), q(.50), q(.75), q(.90), sum / float64(len(us))}
}

// mannWhitneyZ is the normal approximation of the Mann-Whitney U statistic for b against a:
// positive when b tends to be slower. |z| > 3 is a difference far beyond chance.
func mannWhitneyZ(a, b []time.Duration) float64 {
	type obs struct {
		v    time.Duration
		side int
	}
	all := make([]obs, 0, len(a)+len(b))
	for _, v := range a {
		all = append(all, obs{v, 0})
	}
	for _, v := range b {
		all = append(all, obs{v, 1})
	}
	slices.SortFunc(all, func(x, y obs) int { return int(x.v - y.v) })
	rankB := 0.0
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].v == all[i].v {
			j++
		}
		rank := float64(i+j+1) / 2
		for k := i; k < j; k++ {
			if all[k].side == 1 {
				rankB += rank
			}
		}
		i = j
	}
	na, nb := float64(len(a)), float64(len(b))
	u := rankB - nb*(nb+1)/2
	return (u - na*nb/2) / math.Sqrt(na*nb*(na+nb+1)/12)
}

// timingServer is setupTestServerWith, but with durable on SQLite it opens the database as
// production does (store.New) rather than from the synchronous=OFF test template.
func timingServer(t *testing.T, durable bool, opts ...func(*config.Config)) *Server {
	t.Helper()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	open := store.NewTest
	if durable {
		open = store.New
	}
	db, err := open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.KeepPoolsWarmForTest(4) // production keeps connections; a cold backend per statement hides the difference
	keyPath := filepath.Join(tmpDir, "test_jwt.key")
	km := loadTestRSAKey(t, keyPath)
	encKey, _ := crypto.GenerateRandomBytes(32)
	cfg := &config.Config{Port: "5867", IssuerURL: "http://localhost:5867", RPID: "localhost", Origin: "http://localhost:5867",
		DBPath: dbPath, DataDir: tmpDir, RSAKeyPath: keyPath, EncryptionKey: encKey, SecretKey: encKey, AppName: config.DefaultAppName}
	for _, opt := range opts {
		opt(cfg)
	}
	mfaEngine := mfa.NewEngine(db, encKey)
	mfaEngine.SetIssuerOrigin(testIssuerOrigin)
	oauthEngine := oauth.NewEngine(db, km, cfg.IssuerURL)
	oauthEngine.SetUserCodeKey(cfg.SecretKey)
	return NewServer(cfg, db, km, sync.NewEngine(db, encKey), mfaEngine, oauthEngine, audit.NewLogger(db), nil)
}

func timingMember(t *testing.T, srv *Server) string {
	t.Helper()
	u := &store.User{ID: uuid.NewString(), Username: "member-" + uuid.NewString()[:8], DisplayName: "M", Email: uuid.NewString()[:8] + "@member.test", Role: "user", Status: "active"}
	if err := srv.store.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	registerFixturePassword(t, srv, u.ID, "correct-horse-battery")
	return u.Username
}

// timingKE1s makes n real KE1 messages ahead of time, so the client's work is not timed.
func timingKE1s(t *testing.T, n int) [][]byte {
	t.Helper()
	out := make([][]byte, 0, n)
	for range n {
		_, _ = testOpaque.Login([]byte("whatever"), func(ke1 []byte) ([]byte, error) {
			out = append(out, slices.Clone(ke1))
			return nil, errStopExchange
		})
	}
	return out
}
