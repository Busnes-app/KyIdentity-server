package web

import (
	"io/fs"
	"strings"
	"testing"
)

// servedBrand checks that the embedded page names the build's product and never the other
// brand (embed_public.go: Ky; embed_hosted.go: Krotri).
func servedBrand(t *testing.T, want, foreign string) {
	t.Helper()
	dist, err := FS()
	if err != nil {
		t.Fatal(err)
	}
	page, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if body := string(page); !strings.Contains(body, "<title>"+want+" ") || strings.Contains(body, foreign) {
		t.Errorf("index.html: want %q and no %q, got:\n%s", want, foreign, body)
	}
}
