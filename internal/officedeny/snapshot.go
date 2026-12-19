package officedeny

import (
	"bufio"
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"strings"
	"time"
)

// The vendored snapshot seeds an empty deny table (spec §1.3). scripts/refresh-office-denylist
// writes it; CI refreshes it weekly. It records when it was fetched, so a database seeded
// from it is not fresh: declarations and verifications still wait for a runtime fetch.
//
//go:embed snapshot/*.txt
var snapshotFS embed.FS

const snapshotHeader = "# kyidentity office deny-list snapshot"

// Snapshot returns the vendored sources, checking each file's digest.
func Snapshot() ([]SourceData, error) {
	entries, err := fs.ReadDir(snapshotFS, "snapshot")
	if err != nil {
		return nil, err
	}
	var out []SourceData
	for _, e := range entries {
		body, err := snapshotFS.ReadFile(path.Join("snapshot", e.Name()))
		if err != nil {
			return nil, err
		}
		src, err := ParseSnapshot(body)
		if err != nil {
			return nil, fmt.Errorf("officedeny: snapshot %s: %w", e.Name(), err)
		}
		out = append(out, src)
	}
	return out, nil
}

// ParseSnapshot reads one snapshot file and checks its digest.
func ParseSnapshot(body []byte) (SourceData, error) {
	var src SourceData
	sc := bufio.NewScanner(bytes.NewReader(body))
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			if line != snapshotHeader {
				return src, fmt.Errorf("missing header")
			}
			first = false
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# "); ok {
			key, val, _ := strings.Cut(rest, " ")
			switch key {
			case "source":
				src.Name = val
			case "fetched":
				t, err := time.Parse(time.RFC3339, val)
				if err != nil {
					return src, fmt.Errorf("fetched: %w", err)
				}
				src.FetchedAt = t.UTC()
			case "digest":
				src.Digest = val
			}
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return src, fmt.Errorf("line %q: %w", line, err)
		}
		src.Prefixes = append(src.Prefixes, p)
	}
	if err := sc.Err(); err != nil {
		return src, err
	}
	if src.Name == "" || src.FetchedAt.IsZero() || len(src.Prefixes) == 0 {
		return src, fmt.Errorf("incomplete snapshot")
	}
	if got := Digest(src.Prefixes); got != src.Digest {
		return src, fmt.Errorf("digest %s does not match its prefixes (%s)", src.Digest, got)
	}
	return src, nil
}

// FormatSnapshot renders one fetched source as a snapshot file.
func FormatSnapshot(f *Fetched, at time.Time) []byte {
	var b bytes.Buffer
	b.WriteString(snapshotHeader + "\n")
	fmt.Fprintf(&b, "# source %s\n# fetched %s\n# digest %s\n", f.Source, at.UTC().Format(time.RFC3339), f.Digest)
	for _, p := range f.Prefixes {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return b.Bytes()
}
