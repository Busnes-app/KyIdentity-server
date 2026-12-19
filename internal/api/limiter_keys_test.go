package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Issue #477: after failed sign-ins and refused requests from an IPv4 address and from one
// IPv6 /64, with the limiter in the database as replicas run it, the lockout and the rate
// limits still bind per address and per /64, and no table holds the address, the /64 or the
// /48: limiter keys and lockout sources are rotating iphash tokens (limiterKey).
func TestSharedStateHoldsNoClientAddress(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	m := f.srv.middleware
	m.shared = true
	const v4 = "198.51.100.40"
	v6 := func(i int) string { return fmt.Sprintf("2001:db8:40:1::%x", 7+i) }
	traces := []string{v4, "2001:db8:40:1:", "2001:db8:40:1::/64", "2001:db8:40::/48", "2001:db8:40::"}

	login := func(ip, password string) int {
		return anonPostFrom(t, f.srv, ip, "/api/auth/login", map[string]string{"username": f.user.Username, "password": password}).Code
	}
	for i := range store.MaxFailedLogins {
		login(v4, fmt.Sprintf("wrong-v4-%d", i))
		login(v6(i), fmt.Sprintf("wrong-v6-%d", i))
	}
	if code := login(v4, f.pass); code == http.StatusOK {
		t.Fatal("the IPv4 lockout did not bind")
	}
	if code := login("2001:db8:40:1::ffff", f.pass); code == http.StatusOK {
		t.Fatal("the /64 lockout did not bind")
	}

	probe := m.RateLimit("probe", 3, 0.001)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	preauth := m.preAuthIPv6Budget(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	hit := func(h http.Handler, ip string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = ip
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 3 {
		hit(probe, v4+":1")
		hit(probe, "["+v6(i)+"]:1")
		hit(preauth, "["+v6(i)+"]:1")
	}
	if hit(probe, v4+":1") != http.StatusTooManyRequests || hit(probe, "[2001:db8:40:1::ffff]:1") != http.StatusTooManyRequests {
		t.Fatal("a per-address rate limit did not bind")
	}
	if hit(probe, "198.51.100.41:1") == http.StatusTooManyRequests || hit(probe, "[2001:db8:40:2::1]:1") == http.StatusTooManyRequests {
		t.Fatal("another address or /64 shares the window")
	}
	if code := login("198.51.100.41", f.pass); code != http.StatusOK {
		t.Fatalf("the owner is locked out from another address: %d", code)
	}

	rows := dumpTables(t, f.srv.cfg.DBPath)
	hashed := 0
	for _, row := range rows {
		if strings.HasPrefix(row, "rate_limits:") && strings.Contains(row, ":iph_") {
			hashed++
		}
		for _, trace := range traces {
			if strings.Contains(row, trace) {
				t.Fatalf("a table holds the client address (%q): %s", trace, row)
			}
		}
	}
	if hashed == 0 {
		t.Fatal("no shared window was written, so the scan proves nothing")
	}
}

// dumpTables reads every row of every table of the database at path as "table: values".
func dumpTables(t *testing.T, path string) []string {
	t.Helper()
	db, err := store.OpenRawForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	list := `SELECT name FROM sqlite_master WHERE type='table'`
	if store.OnPostgresTest() {
		list = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'`
	}
	names, err := db.Query(list)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for names.Next() {
		var name string
		if err := names.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := names.Close(); err != nil || len(tables) == 0 {
		t.Fatalf("listing tables: %v (%d)", err, len(tables))
	}
	var out []string
	for _, table := range tables {
		rows, err := db.Query(`SELECT * FROM "` + table + `"`)
		if err != nil {
			t.Fatal(table, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(table, err)
			}
			var b strings.Builder
			b.WriteString(table + ":")
			for _, v := range vals {
				if raw, ok := v.([]byte); ok {
					v = string(raw)
				}
				fmt.Fprintf(&b, " %v", v)
			}
			out = append(out, b.String())
		}
		if err := rows.Close(); err != nil {
			t.Fatal(table, err)
		}
	}
	return out
}

// Step-up password starts are bounded per account from any address (#477): the address
// lockout counts per replica, so the shared step_up_password bucket is the fleet bound.
// It answers 429, not account_locked, and a token comes back at the lockout's pace.
func TestStepUpPasswordStartsAreBoundedPerAccount(t *testing.T) {
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	start := func(ip string) *httptest.ResponseRecorder {
		return stepUpPostFrom(f, ip, "/api/auth/step-up/start", map[string]string{"ke1": opaqueB64.EncodeToString(fixtureKE1(t)), "operation": "POST /api/user/recovery-codes"})
	}
	for i := range stepUpPasswordBurst {
		if w := start(fmt.Sprintf("198.51.100.%d", 100+i)); w.Code != http.StatusOK {
			t.Fatalf("start %d from its own address: %d %s", i, w.Code, w.Body.String())
		}
	}
	w := start("198.51.100.200")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("start past the account bucket from a fresh address: %d %s, want 429 rate_limit_exceeded", w.Code, w.Body.String())
	}
}
