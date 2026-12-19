package api

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// After login/start for every kind of name from an IPv4 address and from one IPv6 /64, with
// the limiter in the database as replicas run it, finished and abandoned handles and the
// sweep that records refused starts, no table login/start writes holds the address or the
// /64: decoy sources, deferred audit rows and the audit rows the sweep writes carry keyed
// hashes only.
func TestLoginStartStoresNoClientAddress(t *testing.T) {
	t.Parallel()
	srv, db, names := workFixture(t, true)
	srv.middleware.shared = true
	const v4 = "198.51.100.61"
	v6 := func(i int) string { return fmt.Sprintf("2001:db8:61:1::%x", 7+i) }
	traces := []string{v4, "2001:db8:61:1:", "2001:db8:61:1::/64", "2001:db8:61::"}
	var handles []string
	for i, n := range names {
		for _, ip := range []string{v4, v6(i)} {
			handles = append(handles, workStart(t, srv, ip, n.name))
		}
	}
	pendingHits := 0
	scan := func(stage string) (hashed int) {
		for _, table := range loginStartTables {
			for _, row := range tableRows(t, srv, table) {
				for col, v := range row {
					if strings.Contains(v, "iph_") {
						hashed++
					}
					for _, trace := range traces {
						if !strings.Contains(v, trace) {
							continue
						}
						if pendingAddressColumns[table+"."+col] {
							pendingHits++
							continue
						}
						t.Fatalf("%s: %s.%s holds the client address (%q): %v", stage, table, col, trace, row)
					}
				}
			}
		}
		return hashed
	}
	scan("before the sweep") // the refused starts' rows still ride in their handles
	for i, h := range handles {
		if i%2 == 0 {
			anonPostFrom(t, srv, v4, "/api/auth/opaque/login/finish", map[string]string{"handle": h, "ke3": opaqueB64.EncodeToString(make([]byte, 64))})
		}
	}
	// A replica on the previous binary deletes the unfinished handles outright; the trigger
	// keeps their rows in opaque_deferred_audits, which must hold no address either.
	if _, err := workDB(t, srv).Exec(`DELETE FROM opaque_logins WHERE expires_at>0`); err != nil {
		t.Fatal(err)
	}
	if len(tableRows(t, srv, "opaque_deferred_audits")) == 0 {
		t.Fatal("no kept rows after the older replica's delete")
	}
	scan("after an older replica's delete")
	srv.refreshSpray(time.Now())
	if _, _, err := db.SweepOpaqueLogins(t.Context(), time.Now().Add(2*opaqueLoginTTL), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if hashed := scan("after the sweep"); hashed == 0 {
		t.Fatal("no keyed hash was written, so the scan proves nothing")
	}
	if len(tableRows(t, srv, "login_decoys")) == 0 || refusedStartRows(t, srv, "", "user_not_found") == 0 {
		t.Fatal("no decoy or swept audit row was written, so the scan proves nothing")
	}
	if len(pendingAddressColumns) != 0 && pendingHits == 0 {
		t.Fatal("rate-limit and lockout keys are hashed now: empty pendingAddressColumns so they are scanned too")
	}
}

// pendingAddressColumns are the limiter keys and lockout sources that still hold an address
// (or IPv6 /64) on this branch; the change to rotating limiter-key hashes covers them. Once
// it is merged the test above fails until this is emptied, so every column is scanned.
var pendingAddressColumns = map[string]bool{"rate_limits.bucket": true, "login_failures.source": true}

// loginStartTables are the tables login/start, its finish and the handle sweep write.
var loginStartTables = []string{"rate_limits", "login_failures", "login_decoys", "opaque_logins", "opaque_deferred_audits", "opaque_login_failures", "audit_events"}

// tableRows reads every row of table as column -> value.
func tableRows(t *testing.T, srv *Server, table string) []map[string]string {
	t.Helper()
	rows, err := workDB(t, srv).Query(`SELECT * FROM ` + table)
	if err != nil {
		t.Fatal(table, err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out []map[string]string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(table, err)
		}
		row := map[string]string{}
		for i, v := range vals {
			if raw, ok := v.([]byte); ok {
				v = string(raw)
			}
			row[cols[i]] = fmt.Sprint(v)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(table, err)
	}
	return out
}
