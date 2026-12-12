package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDrillPathContainment(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "scratch")
	if err := os.MkdirAll(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "data", "ok.txt")
	if err := os.WriteFile(inside, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "data", "leaf-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, filepath.Join(root, "dir-link")); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{
		"", ".", "..", "../secret.txt", "data/../../secret.txt",
		outside, "/etc/passwd", `data\ok.txt`, "data/ok\x00.txt", "data/kyidentity.db?mode=ro", "data/a#b",
		"data/leaf-link", "dir-link/secret.txt", "dir-link/nonexistent.txt",
	} {
		if got, err := drillPath(root, bad); !errors.Is(err, errRecipePathEscapes) {
			t.Errorf("drillPath(%q) = (%q, %v), want errRecipePathEscapes", bad, got, err)
		}
	}

	for _, okRel := range []string{"data/ok.txt", "data/missing.txt"} {
		got, err := drillPath(root, okRel)
		if err != nil {
			t.Errorf("drillPath(%q): unexpected error %v", okRel, err)
		}
		if filepath.Base(got) != filepath.Base(okRel) {
			t.Errorf("drillPath(%q) = %q", okRel, got)
		}
	}
}
