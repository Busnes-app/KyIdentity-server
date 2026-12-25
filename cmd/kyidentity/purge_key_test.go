package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

// purge-key new makes one key file, prints only its public half and never replaces a file;
// a multi-tenant server loads it.
func TestPurgeKeyCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "purge.keys")
	var made, read strings.Builder
	if err := runPurgeKey([]string{"new", "--id", "2", "--cell", "heuc1", "--out", path}, &made); err != nil {
		t.Fatal(err)
	}
	if err := runPurgeKey([]string{"public", "--file", path}, &read); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(made.String())
	if made.String() != read.String() || len(f) != 4 || f[0] != "2" || f[1] != "heuc1" || len(f[2]) != 64 || len(f[3]) != 96 {
		t.Errorf("printed %q, then %q", made.String(), read.String())
	}
	for _, secret := range strings.Fields(string(raw))[3:] {
		if strings.Contains(made.String(), secret) {
			t.Error("printed a private half")
		}
	}
	for _, args := range [][]string{nil, {"new"}, {"other", "--file", path}, {"public"}, {"new", "--id", "0", "--cell", "heuc1", "--out", path + "2"},
		{"new", "--id", "1", "--cell", "Not a cell", "--out", path + "2"}, {"new", "--id", "1", "--cell", "heuc1", "--out", path}} {
		if err := runPurgeKey(args, &made); err == nil {
			t.Errorf("%q did not fail", args)
		}
	}
	if again, err := os.ReadFile(path); err != nil || string(again) != string(raw) {
		t.Error("the key file changed")
	}

	t.Setenv("KYIDENTITY_DATA_DIR", t.TempDir())
	t.Setenv("KYIDENTITY_ISSUER_URL", "http://localhost:5867")
	t.Setenv(config.PurgeKeysFileEnv, path)
	if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), config.PurgeKeysFileEnv) {
		t.Errorf("a single-tenant start with purge keys: %v", err)
	}
}
