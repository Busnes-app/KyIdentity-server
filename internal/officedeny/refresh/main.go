// Command refresh writes the vendored office deny-list snapshot: one file per source in
// internal/officedeny/snapshot. Run it through scripts/refresh-office-denylist.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/officedeny"
)

func main() {
	dir := flag.String("dir", "internal/officedeny/snapshot", "snapshot directory")
	flag.Parse()
	f := officedeny.NewFetcher()
	failed := false
	for _, src := range officedeny.Sources {
		got, err := f.Fetch(context.Background(), src)
		if err != nil {
			// Keep the previous file: a failed fetch never replaces good data.
			fmt.Fprintf(os.Stderr, "%s: %v (kept the previous snapshot)\n", src.Name, err)
			failed = true
			continue
		}
		name := filepath.Join(*dir, src.Name+".txt")
		if err := os.WriteFile(name, officedeny.FormatSnapshot(got, time.Now()), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s: %d prefixes\n", src.Name, len(got.Prefixes))
	}
	if failed {
		os.Exit(2)
	}
}
