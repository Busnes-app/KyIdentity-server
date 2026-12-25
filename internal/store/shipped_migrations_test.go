package store

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var updateShipped = flag.Bool("update-shipped", false, "write testdata/shipped-migrations.txt from this build; run it only on origin/master")

const shippedMigrationsFile = "testdata/shipped-migrations.txt"

// schemaText is the database's schema as text: SQLite's stored DDL, or Postgres's
// columns, constraints, indexes, views, trigger definitions and function bodies. It waits
// for the indexes built outside the migrations: a transaction open in another test process
// moves them to the background (startPostgresOnlineIndexRetry).
func schemaText(t *testing.T, s *Store) string {
	t.Helper()
	qs := []string{`SELECT type||' '||name||' '||coalesce(sql,'') FROM sqlite_schema WHERE name<>'sqlite_sequence' ORDER BY type,name`}
	if s.postgres {
		for end := time.Now().Add(2 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
			err := s.ensurePostgresOnlineIndexes()
			if err == nil {
				break
			}
			if time.Now().After(end) {
				t.Fatal("online indexes: ", err)
			}
		}
		in := `IN (SELECT oid FROM pg_class WHERE relnamespace=current_schema()::regnamespace)`
		qs = []string{
			`SELECT table_name||' '||column_name||' '||data_type||' '||is_nullable||' '||coalesce(column_default,'') FROM information_schema.columns WHERE table_schema=current_schema() ORDER BY 1`,
			// PostgreSQL 18 also lists NOT NULL here (contype n); is_nullable above has it.
			`SELECT conrelid::regclass::text||' '||conname||' '||pg_get_constraintdef(oid) FROM pg_constraint WHERE contype<>'n' AND conrelid ` + in + ` ORDER BY 1`,
			`SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() ORDER BY 1`,
			`SELECT viewname||' '||definition FROM pg_views WHERE schemaname=current_schema() ORDER BY 1`,
			`SELECT tgname||' '||pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid ` + in + ` ORDER BY 1`,
			`SELECT proname||' '||prosrc FROM pg_proc WHERE pronamespace=current_schema()::regnamespace ORDER BY 1`,
		}
	}
	var b strings.Builder
	for _, q := range qs {
		rows, err := s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			if !s.postgres && strings.HasPrefix(line, "table ") {
				line = sortedTableSQL(line)
			}
			b.WriteString(line + "\n")
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	var schema string
	if s.postgres {
		if err := s.db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(b.String(), schema+".", "")
	}
	return b.String()
}

// sortedTableSQL sorts a CREATE TABLE's top-level elements: migrateLegacy adds columns in
// map order, so their order in the stored DDL is not the schema's.
func sortedTableSQL(def string) string {
	open, end := strings.IndexByte(def, '('), strings.LastIndexByte(def, ')')
	if open < 0 || end < open {
		return def
	}
	var parts []string
	depth, quoted, start := 0, false, open+1
	for i := open + 1; i < end; i++ {
		switch c := def[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			parts = append(parts, strings.TrimSpace(def[start:i]))
			start = i + 1
		}
	}
	parts = append(parts, strings.TrimSpace(def[start:end]))
	slices.Sort(parts)
	return def[:open+1] + strings.Join(parts, ", ") + def[end:]
}

// Shipped migrations are append only (migrations.go). Each line of shippedMigrationsFile
// is the hash of the schema after one shipped version on one backend, as origin/master
// built it; every build must build the same. A version not listed has not shipped.
// After a version merges, append its line (the failure log of this test prints it).
// Every lower version must have merged by then: a version that merges later still runs earlier
// in a new database, and changes the hashes after it.
func TestShippedMigrationsUnchanged(t *testing.T) {
	backend := "sqlite"
	if testDatabaseURL() != "" {
		backend = "postgres"
	}
	want := map[int]string{}
	if data, err := os.ReadFile(shippedMigrationsFile); err == nil && !*updateShipped {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			f := strings.Fields(line)
			if len(f) != 3 {
				t.Fatalf("bad line %q", line)
			}
			if f[0] == backend {
				v, err := strconv.Atoi(f[1])
				if err != nil {
					t.Fatal(err)
				}
				want[v] = f[2]
			}
		}
	} else if !*updateShipped {
		t.Fatal(err)
	}
	if !*updateShipped && len(want) == 0 {
		t.Fatalf("%s lists no %s versions", shippedMigrationsFile, backend)
	}
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	path := filepath.Join(t.TempDir(), "shipped.db")
	var out strings.Builder
	for i, m := range saved {
		migrations = saved[:i+1]
		s, err := New(path)
		if err != nil {
			t.Fatalf("version %d: %v", m.version, err)
		}
		got := fmt.Sprintf("%x", sha256.Sum256([]byte(schemaText(t, s))))
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "%s %d %s\n", backend, m.version, got)
		switch h, ok := want[m.version]; {
		case *updateShipped:
		case !ok:
			t.Logf("version %d %s is not listed as shipped: %s %d %s", m.version, m.name, backend, m.version, got)
		case h != got:
			t.Fatalf("version %d %s builds a different %s schema from the one it shipped: restore it and change a later version instead", m.version, m.name, backend)
		}
		delete(want, m.version)
	}
	for v := range want {
		t.Errorf("shipped version %d is gone", v)
	}
	if *updateShipped {
		f, err := os.OpenFile(shippedMigrationsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(out.String()); err != nil {
			t.Fatal(err)
		}
	}
}

// Version 63 shipped before 61 and 62. A database that has it still gets them, and ends as a
// new one does. A build that knows 63 but not the others compares only the highest version, so
// it starts on the result: docs/UPGRADES-AND-RECOVERY.md says to stop every older replica first.
func TestVersions61And62FollowVersion63(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	open := func(path string, known []migration) (schema string, late int) {
		t.Helper()
		migrations = known
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return schemaText(t, s), count(t, s, `SELECT COUNT(*) FROM schema_migrations WHERE version IN (61,62)`)
	}
	dir := t.TempDir()
	latest, _ := open(filepath.Join(dir, "latest.db"), saved)
	// The builds of that time end at 63; a later version may replace what 62 made.
	then := slices.DeleteFunc(slices.Clone(saved), func(m migration) bool { return m.version > 63 })
	fresh, _ := open(filepath.Join(dir, "fresh.db"), then)
	for from := 61; from <= 62; from++ {
		between := slices.DeleteFunc(slices.Clone(then), func(m migration) bool { return m.version >= from && m.version <= 62 })
		path := filepath.Join(dir, strconv.Itoa(from)+".db")
		if _, late := open(path, between); late != from-61 {
			t.Fatalf("a build without versions %d to 62 has %d of them", from, late)
		}
		if upgraded, late := open(path, then); late != 2 || upgraded != fresh {
			t.Fatalf("versions %d to 62 after 63: %d present, same schema as a new database: %v", from, late, upgraded == fresh)
		}
		if after, _ := open(path, between); after != fresh {
			t.Fatalf("the build without versions %d to 62 changed the schema", from)
		}
		if upgraded, _ := open(path, saved); upgraded != latest {
			t.Fatalf("a database that got versions %d to 62 after 63 differs from a new one at the latest version", from)
		}
	}
}
