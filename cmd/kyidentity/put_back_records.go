package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const putBackUsage = "Usage: kyidentity put-back-records --list FILE... [--without-app ID]... [--home-region REGION] [--report FILE] [--confirm HOST --reason TEXT | --check]\n\n" +
	"Adds the people and organisations created after the restore point to a restored server for\n" +
	"customers again, from lists of who the apps hold: closed, under the same IDs, so that every app\n" +
	"closes them too. Nobody who is here changes. Run it after fence-restored-database and before\n" +
	"carry-keyrings, with no server running and the servers' full environment. If the database from\n" +
	"before the restore is still there, name it with " + carryFromVariable + "[_FILE]:\n" +
	"it is only read. Without --confirm it only counts, changes nothing in the database and exits\n" +
	"with an error. See docs/RESTORE.md, also for the lists.\n\n" +
	"  --list FILE           the list of one app or of billing; one for each app\n" +
	"  --without-app ID      go on without the list of this client ID, or of billing;\n" +
	"                        also for a client that is no app of the suite\n" +
	"  --home-region REGION  for organisations whose region neither billing nor the old database tells\n" +
	"  --report FILE         write what was added, and what staff have to look at, to a new file.\n" +
	"                        What a refusal is about goes to FILE.refused\n" +
	"  --confirm HOST        the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT         why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --check               later, with new lists and running servers: count what is still open\n"

func runPutBackRecords(args []string, out, errOut io.Writer) error {
	return putBackRecords(config.Load, args, out, errOut)
}

// putBackRecords takes load for the tests: only the hosted build loads a multi-tenant configuration.
func putBackRecords(load func() (*config.Config, error), args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("put-back-records", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, putBackUsage) }
	var files, without []string
	add := func(to *[]string) func(string) error {
		return func(v string) error { *to = append(*to, v); return nil }
	}
	fs.Func("list", "", add(&files))
	fs.Func("without-app", "", add(&without))
	region := fs.String("home-region", "", "")
	reportFile := fs.String("report", "", "")
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	check := fs.Bool("check", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	if fs.NArg() != 0 || len(files) == 0 || !dryRun && !fenceReason.MatchString(*reason) || *check && (!dryRun || *reportFile != "" || *region != "") {
		fs.Usage()
		return errors.New("put-back-records: check the options; it needs --list, --confirm needs --reason, and --check goes only with the lists")
	}
	cfg, err := load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" || cfg.Tenancy != "multi" {
		return errors.New("put-back-records is only for servers with customer organisations, on PostgreSQL")
	}
	host, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return errors.New("KYIDENTITY_ISSUER_URL is not a URL")
	}
	if !dryRun && !strings.EqualFold(*confirm, host.Hostname()) {
		return fmt.Errorf("refusing: --confirm names %s, and this is %s", *confirm, host.Hostname())
	}
	lists := make([]store.AppPeople, len(files))
	for i, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return fmt.Errorf("--list: %w", err)
		}
		lists[i], err = store.ReadAppPeople(f, cfg.IssuerURL)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("--list %s: %w", name, err)
		}
		fmt.Fprintf(out, "List of %s, from %s: %d entries\n", lists[i].Client, lists[i].At.UTC().Format(time.RFC3339), len(lists[i].Rows))
	}
	app := "kyidentity-putback-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the restored database: %w", err)
	}
	defer func() { _ = s.Close() }()
	if err := sameInstall(cfg, s, false); err != nil {
		return fmt.Errorf("refusing: the restored database: %w", err)
	}
	if *check {
		return checkPutBack(s, lists, without, out)
	}
	s.SetSealKey(cfg.EncryptionKey) // for the mailbox addresses that stay unavailable
	sides := []maintained{{"restored", s}}
	opt := store.PutBackOptions{Lists: lists, Without: without, HomeRegion: *region, DryRun: dryRun}
	from, err := config.DatabaseURLFrom(carryFromVariable)
	if err != nil {
		return err
	}
	if from != "" {
		old, err := store.OpenCarrySource(from, app)
		if err != nil {
			return fmt.Errorf("failed to open the old database: %w", err)
		}
		defer func() { _ = old.Close() }()
		if err := carrySourceFits(cfg, old); err != nil {
			return fmt.Errorf("refusing: the old database: %w", err)
		}
		opt.Old, sides = old, append(sides, maintained{"old", old})
	}
	opt.Alone = func() error {
		if err := aloneOn(app, sides); err != nil {
			return err
		}
		return noStrangersOn(s, app)
	}
	if err := opt.Alone(); err != nil {
		return err
	}
	written := false
	if *reportFile != "" {
		f, openErr := newOwnerFile(*reportFile)
		if openErr != nil {
			return fmt.Errorf("--report: %w", openErr)
		}
		// Once it is whole it stays: after a commit without an answer, a second run lists nothing.
		defer func() { closeList(f, written) }()
		opt.Report = func(lines []store.PutBackLine) error {
			if err := writePutBack(f, lines); err != nil {
				return fmt.Errorf("--report: %w", err)
			}
			written = true
			return nil
		}
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.restored_records_added", TargetID: "accounts", TargetType: "system",
		Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: jsonText(map[string]any{"reason": *reason, "via": "cli"})}
	report, err := s.PutBackRecords(event, opt)
	if refused := (*store.RefusedRows)(nil); errors.As(err, &refused) {
		return nameRefused(refused, *reportFile, "--report FILE")
	} else if err != nil && written {
		return fmt.Errorf("%w. Run it again with another --report FILE: if it was saved all the same, that changes nothing, and %s is the list", err, *reportFile)
	} else if err != nil {
		return err
	}
	verb := "Added"
	if dryRun {
		verb = "To add"
	}
	fmt.Fprintf(out, "%s: %d people and %d organisations, all closed\nPeople of the lists who are here: %d\nPeople of the lists who were deleted or erased here: %d\nEntries that stay out: %d\n"+
		"Added organisations without an account holder: %d\nAdded entries that may have been erased since the restore point: %d\nAccounts only the old database has: %d\n",
		verb, report.People, report.Orgs, report.Known, report.Erased, report.NotPutBack, report.NoHolder, report.MayBeErased, report.OldOnly)
	if *reportFile == "" && report.People+report.Orgs+report.NotPutBack+report.OldOnly > 0 {
		fmt.Fprintln(out, "--report FILE names them. After the run with --confirm only the audit log does.")
	}
	if dryRun {
		return fmt.Errorf("%w. To do it, add --confirm %s --reason TEXT", errCarryTrial, host.Hostname())
	}
	if from != "" {
		fmt.Fprintln(out, "Start no server yet. Go on with `kyidentity carry-keyrings`.")
	}
	fmt.Fprintln(out, "Done. Continue in docs/RESTORE.md.")
	return nil
}

func checkPutBack(s *store.Store, lists []store.AppPeople, without []string, out io.Writer) error {
	open, err := s.CheckPutBack(lists, without)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "People and organisations of the lists that are unknown here: %d\nPeople whom an app has as active though here they are closed, deleted or without that app: %d\nOrganisations that an app has as active though here they are not, or have that app off: %d\nUpdates about closed people that no app has confirmed: %d\n",
		open.Unknown, open.StillActive, open.OrgsActive, open.Waiting)
	for _, app := range open.NotTold {
		fmt.Fprintf(out, "Staff organisation, active in the app but not told to this app, so not counted: %q\n", app)
	}
	if !open.Done() {
		return errors.New("something is still open. Look at it, make new lists and check again")
	}
	fmt.Fprintln(out, "Nothing is open.")
	return nil
}

// maintained is a database that a command works on, with its name in messages.
type maintained struct {
	name string
	s    *store.Store
}

// aloneOn refuses while anything but app uses one of the databases.
func aloneOn(app string, sides []maintained) error {
	for _, side := range sides {
		if n, err := otherSessions(side.s, app); err != nil {
			return err
		} else if n > 0 {
			return fmt.Errorf("refusing: %d other sessions use the %s database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n, side.name)
		}
	}
	return nil
}

// noStrangersOn refuses while a session of any role uses the restored database. What is added is
// signed out with the word that a restore did it, and an older server, which may have a role of
// its own, would leave that word out: fence-restored-database can have gone on beside one.
func noStrangersOn(s *store.Store, app string) error {
	sessions, err := anySessions(s, app)
	if err != nil || len(sessions) == 0 {
		return err
	}
	return fmt.Errorf("refusing: %d other sessions use the restored database. Beside them browsers of the added people could delete their keys. "+
		"Stop every KyIdentity server and close them. A connection pooler closes its own, also of the command before this one, after its idle time; SELECT pg_terminate_backend(PID) closes one at once.%s", len(sessions), nameSessions(sessions))
}

// writePutBack writes the report. A client ID in the notes is free text, so whatever could end its
// field or its line, or look like another note, is percent-encoded.
func writePutBack(f *os.File, lines []store.PutBackLine) error {
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "kind\torg_id\tuser_id\tnotes")
	for _, l := range lines {
		notes := make([]string, len(l.Notes))
		for i, n := range l.Notes {
			notes[i] = url.PathEscape(n)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", l.Kind, l.OrgID, l.UserID, strings.Join(notes, ","))
	}
	return errors.Join(w.Flush(), f.Sync())
}
