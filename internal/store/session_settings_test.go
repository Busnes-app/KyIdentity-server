package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// sessionURL is the test database's URL with q set.
func sessionURL(t *testing.T, q map[string]string) *url.URL {
	t.Helper()
	requirePostgres(t)
	u, err := url.Parse(testDatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	v := u.Query()
	for k, s := range q {
		v.Set(k, s)
	}
	u.RawQuery = v.Encode()
	return u
}

// sessionPool opens a pool as the store does; u's own settings win over the defaults.
func sessionPool(t *testing.T, u *url.URL, open func(string) (driver.Connector, error)) *sql.DB {
	t.Helper()
	c, err := open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	t.Cleanup(func() { db.Close() })
	return db
}

var sessionPools = map[string]func(string) (driver.Connector, error){
	"writer":   func(u string) (driver.Connector, error) { return pgdialect.NewConnector(u, false) },
	"reader":   func(u string) (driver.Connector, error) { return pgdialect.NewConnector(u, true) },
	"unlocked": pgdialect.NewUnlockedConnector,
}

// Every connection has the store's settings, and by a statement of its own: PostgreSQL names
// "client" as the source of what came with the connection's start, which PgBouncer drops.
func TestPostgresSessionSettings(t *testing.T) {
	t.Parallel()
	for name, open := range sessionPools {
		t.Run(name, func(t *testing.T) {
			u := sessionURL(t, map[string]string{"search_path": "pg_temp,some_schema", "statement_timeout": "77s"})
			want := map[string]string{"lock_timeout": "5s", "idle_in_transaction_session_timeout": "30s", "statement_timeout": "77s", "search_path": "pg_temp,some_schema"}
			if name == "reader" {
				want["default_transaction_read_only"] = "on"
			}
			// Behind a pooler (scripts/test-pgbouncer.sh) one of them must have a session used
			// before. The pooler gives it back once it has reset it, so that may take a few.
			seen, reused := map[int]bool{}, os.Getenv("KYIDENTITY_TEST_POOLED") == ""
			for i := 0; i < 3 || !reused; i++ {
				if i == 200 {
					t.Fatal("the pooler gave no session a second time")
				}
				db := sessionPool(t, u, open)
				var pid int
				if err := db.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				for setting, v := range want {
					var got, source string
					if err := db.QueryRow(`SELECT current_setting(name),source FROM pg_settings WHERE name=?`, setting).Scan(&got, &source); err != nil || got != v || source != "session" {
						t.Errorf("connection %d: %s = %q from %q, %v", i, setting, got, source, err)
					}
				}
				// CI's own URL turns synchronous_commit off; a server sends nothing else.
				var others int
				if err := db.QueryRow(`SELECT COUNT(*) FROM pg_settings WHERE source='client' AND name NOT IN ('application_name','client_encoding','synchronous_commit')`).Scan(&others); err != nil || others != 0 {
					t.Errorf("%d other startup parameters, %v", others, err)
				}
				db.Close()
				reused = reused || seen[pid]
				seen[pid] = true
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// The read pool writes on no connection, one that replaces a lost one included.
func TestPostgresReadPoolNeverWrites(t *testing.T) {
	t.Parallel()
	db := sessionPool(t, sessionURL(t, nil), sessionPools["reader"])
	db.SetMaxOpenConns(1)
	var pids [2]int
	for i := range pids {
		if err := db.QueryRow(`SELECT pg_backend_pid()`).Scan(&pids[i]); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE written(x INTEGER)`); err == nil || !strings.Contains(err.Error(), "25006") {
			t.Fatalf("connection %d: %v, want a refusal to write", i, err)
		}
		_, _ = db.Exec(`SELECT pg_terminate_backend(pg_backend_pid())`)
	}
	if pids[0] == pids[1] {
		t.Fatal("the connection was not replaced")
	}
}

// A connection that can't be set up is an error and is closed.
func TestPostgresRefusedSettingClosesTheConnection(t *testing.T) {
	t.Parallel()
	db := sessionPool(t, sessionURL(t, map[string]string{"lock_timeout": "soon", "application_name": "refused-setting"}), sessionPools["writer"])
	if err := db.Ping(); err == nil || !strings.Contains(err.Error(), "lock_timeout") {
		t.Fatalf("got %v", err)
	}
	check := sessionPool(t, sessionURL(t, nil), sessionPools["reader"])
	deadline := time.Now().Add(10 * time.Second)
	for left := -1; left != 0; time.Sleep(20 * time.Millisecond) {
		if err := check.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE application_name='refused-setting' AND query LIKE '%set_config%'`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections left open", left)
		}
	}
}

// A server that accepts the connection and then goes silent holds nobody for longer than the
// dial may take.
func TestPostgresSessionSettingsAreBounded(t *testing.T) {
	t.Parallel()
	u := sessionURL(t, map[string]string{"connect_timeout": "1"})
	server, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		go func() { _, _ = io.Copy(client, server) }()
		for b := make([]byte, 64<<10); ; {
			n, err := client.Read(b)
			if err != nil || bytes.Contains(b[:n], []byte("set_config")) {
				if err == nil {
					_, _ = io.Copy(io.Discard, client)
				}
				return
			}
			_, _ = server.Write(b[:n])
		}
	}()
	u.Host = ln.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := sessionPool(t, u, sessionPools["writer"]).PingContext(ctx); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
}
