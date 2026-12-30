package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const listAppKeysUsage = "Usage: kyidentity list-app-keys --client ID --out FILE\n\n" +
	"Writes a check list for restores: which people have a key for this app, and which have none\n" +
	"any more because they were deleted. Run it after fence-restored-database and carry-keyrings,\n" +
	"before any server starts, with the servers' full environment. It only reads the database, and\n" +
	"the list holds no key. See docs/RESTORE.md.\n\n" +
	"  --client ID  the OAuth client ID of the app\n" +
	"  --out FILE   a new file, readable by you alone\n"

// appKeyListFormat is the first field of the file. A change that a reader would misread needs
// another number.
const appKeyListFormat = "ky-app-keys/1"

// listAppKeys is a variable for the tests.
var listAppKeys = (*store.Store).ListAppKeys

func runListAppKeys(args []string, out, errOut io.Writer) (err error) {
	fs := flag.NewFlagSet("list-app-keys", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, listAppKeysUsage) }
	client := fs.String("client", "", "")
	path := fs.String("out", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if fs.NArg() != 0 || *client == "" || *path == "" {
		fs.Usage()
		return errors.New("list-app-keys needs --client and --out")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	app := "kyidentity-list-" + uuid.NewString()[:8]
	s, err := store.OpenReadOnlyStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the database: %w", err)
	}
	defer func() { _ = s.Close() }()
	if err := sameInstall(cfg, s, false); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	if n, err := otherSessions(s, app); err != nil {
		return err
	} else if n > 0 {
		return fmt.Errorf("refusing: %d other sessions use this database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n)
	}
	f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("--out: %w", closeErr)
		}
		if err != nil {
			_ = os.Remove(*path)
		}
	}()
	rows, err := writeAppKeyList(f, s, cfg.IssuerURL, *client, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no OAuth client has the ID %q", *client)
	} else if err != nil {
		return fmt.Errorf("the list isn't complete, so it was not kept: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	fmt.Fprintf(out, "Rows written: %d\n", rows)
	return nil
}

// writeAppKeyList writes the heading, one line per entry and the closing line with their number.
// A file without the closing line is not a whole list.
func writeAppKeyList(to io.Writer, s *store.Store, issuer, client string, now time.Time) (rows int, err error) {
	w := bufio.NewWriter(to)
	line := func(fields ...string) error { return tabLine(w, fields...) }
	if err := line(appKeyListFormat, issuer, client, now.UTC().Format(time.RFC3339)); err != nil {
		return 0, err
	}
	if err := listAppKeys(s, context.Background(), client, func(e store.AppKeyEntry) error {
		rows++
		return line(e.OrgID, e.UserID, strconv.FormatInt(e.Version, 10), e.State)
	}); err != nil {
		return 0, err
	}
	if err := line("end", strconv.Itoa(rows)); err != nil {
		return 0, err
	}
	return rows, w.Flush()
}

// tabLine writes one line of a list. It refuses a value that a reader would take for two.
func tabLine(w *bufio.Writer, fields ...string) error {
	for _, f := range fields {
		if f == "" || !utf8.ValidString(f) || strings.ContainsAny(f, "\t\r\n") {
			return fmt.Errorf("a value is empty or doesn't fit in a tab-separated line: %q", f)
		}
	}
	_, err := w.WriteString(strings.Join(fields, "\t") + "\n")
	return err
}
