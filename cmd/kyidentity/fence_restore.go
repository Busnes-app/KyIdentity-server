package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const fenceUsage = "Usage: kyidentity fence-restored-database [--not-a-restore] [--again] [--confirm HOST --reason TEXT]\n\n" +
	"Run it once, with every server stopped and the servers' full environment, after the database\n" +
	"was restored by its own tools (docs/RESTORE.md). It ends every session and pending link, holds\n" +
	"the connectors and customer organisations, and lets the servers start. Without --confirm it\n" +
	"only shows what it would do, changes nothing and exits with an error.\n\n" +
	"  --confirm HOST    the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT     why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --not-a-restore   nothing was restored: only accept the database's new timeline\n" +
	"  --again           the database was restored once more after the last fence\n"

// otherSessions is a variable because tests share one database.
var otherSessions = (*store.Store).OtherSessions

var fenceReason = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{2,99}$`)

// errDatabaseRewound is the refused start on a database that looks restored.
var errDatabaseRewound = fmt.Errorf("%w: it runs on a new timeline, on a database server started after the last KyIdentity server used it. "+
	"Keep every server stopped. If it was restored, run `kyidentity fence-restored-database`; if not, add --not-a-restore (docs/RESTORE.md)", store.ErrDatabaseRewound)

// checkDatabaseMark refuses a start on a PostgreSQL database that was restored outside this
// program and not fenced since.
func checkDatabaseMark(s *store.Store, logf func(string, ...any)) error {
	watched, err := s.MarkDatabase()
	if errors.Is(err, store.ErrDatabaseRewound) {
		return errDatabaseRewound
	}
	if err != nil {
		return fmt.Errorf("reading the database's timeline: %w", err)
	}
	if s.Postgres() && !watched {
		logf("This PostgreSQL doesn't tell its timeline, so a restored database is not noticed at start: run `kyidentity fence-restored-database` after every restore")
	}
	return nil
}

// watchDatabaseMark is one minute's note of a running server. A server never stops itself over
// it: it opens an alert, and the next start refuses.
func watchDatabaseMark(s *store.Store, now time.Time, logf func(string, ...any)) {
	_, err := s.MarkDatabase()
	if errors.Is(err, store.ErrDatabaseRewound) {
		logf("[RESTORE] %v while this server runs: stop every server and see docs/RESTORE.md", err)
		err = s.AlertDatabaseRewound(now, "timeline", "The database looks restored",
			"The database went back in time while KyIdentity was running. Stop every KyIdentity server, then run fence-restored-database (docs/RESTORE.md). A server that is started now refuses to run.")
	}
	if err != nil {
		logf("Noting the database's timeline failed: %v", err)
	}
}

func runFenceRestoredDatabase(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("fence-restored-database", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, fenceUsage) }
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	notRestored := fs.Bool("not-a-restore", false, "")
	again := fs.Bool("again", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	if fs.NArg() != 0 || *again && *notRestored || !dryRun && !fenceReason.MatchString(*reason) {
		fs.Usage()
		return errors.New("fence-restored-database: check the options; --confirm needs --reason")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	host, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return errors.New("KYIDENTITY_ISSUER_URL is not a URL")
	}
	if !dryRun && !strings.EqualFold(*confirm, host.Hostname()) {
		return fmt.Errorf("refusing: --confirm names %s, and this is %s", *confirm, host.Hostname())
	}
	if cfg.DatabaseURL == "" && sqliteFileMissing(cfg.DBPath) {
		return errors.New("fence-restored-database requires an initialized KyIdentity database")
	}
	app := "kyidentity-fence-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the database: %w", err)
	}
	defer s.Close()
	if err := s.CheckSchemaCurrent(); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	if err := sameInstall(cfg, s); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	if n, err := otherSessions(s, app); err != nil {
		return err
	} else if n > 0 {
		return fmt.Errorf("refusing: %d other sessions use this database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n)
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Outcome: "success", CreatedAt: time.Now().UTC()}
	details := map[string]any{"reason": *reason, "via": "cli"}
	if *notRestored {
		event.Action, event.TargetID, event.TargetType = "system.database_timeline_accepted", store.DatabaseMarkSetting, "system_setting"
		event.DetailsJSON = jsonText(details)
		if err := s.AcceptDatabaseTimeline(event, dryRun); err != nil {
			return err
		}
		fmt.Fprintln(out, "Not a restore: only the database's new timeline is accepted. No session, connector or organisation changes.")
	} else {
		details["restoredAt"], details["source"] = event.CreatedAt, "database"
		event.Action, event.TargetID, event.TargetType = "system.restored", "restore", "system"
		event.DetailsJSON = jsonText(details)
		report, err := s.FenceRestoredDatabase(event, *again, dryRun)
		if errors.Is(err, store.ErrAlreadyFenced) {
			return fmt.Errorf("%w; nothing changed. If the database was restored once more since, add --again", err)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s. Customer organisations held: %d.\n", describeRestore(report), report.HeldOrgs)
	}
	if dryRun {
		return fmt.Errorf("nothing was changed: this was a trial run. To do it, add --confirm %s --reason TEXT", host.Hostname())
	}
	fmt.Fprintln(out, "Done. Start the servers and continue in docs/RESTORE.md.")
	return nil
}

func jsonText(v any) string { b, _ := json.Marshal(v); return string(b) }

// sameInstall refuses a database that belongs to another install: another tenancy mode or, on
// PostgreSQL, another recorded configuration. It writes nothing.
func sameInstall(cfg *config.Config, s *store.Store) error {
	mode, err := s.GetSetting(store.TenancySetting)
	if err != nil {
		return fmt.Errorf("reading the recorded tenancy mode: %w", err)
	}
	if mode != cfg.Tenancy {
		return fmt.Errorf("KYIDENTITY_TENANCY is %s but this database is %s-tenant", cfg.Tenancy, mode)
	}
	if !s.Postgres() {
		return nil
	}
	raw, err := s.GetSetting(config.ReplicaConfigSetting)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	keys, err := loadReplicaKeys(cfg)
	if err != nil {
		return err
	}
	current, err := config.ReplicaFingerprint(cfg, keys)
	if err != nil {
		return err
	}
	var recorded map[string]string
	if err := json.Unmarshal([]byte(raw), &recorded); err != nil {
		return errors.New("the recorded replica configuration is unreadable; run accept-replica-config first")
	}
	if diff := config.DiffFingerprint(recorded, current); len(diff) > 0 {
		return fmt.Errorf("this configuration differs from the one recorded in the database: %s. Is it the right database? If the setting was changed after the backup, run `kyidentity accept-replica-config` first", strings.Join(diff, ", "))
	}
	return nil
}
