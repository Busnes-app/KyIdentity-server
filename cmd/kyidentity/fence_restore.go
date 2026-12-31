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

const fenceUsage = "Usage: kyidentity fence-restored-database [--not-a-restore] [--again] [--allow-other-sessions] [--confirm HOST --reason TEXT]\n\n" +
	"Run it once, with every server stopped and the servers' full environment, after the database\n" +
	"was restored by its own tools (docs/RESTORE.md). It ends every session and pending link, holds\n" +
	"the connectors and customer organisations, and lets the servers start. It updates the schema\n" +
	"of an older release first: never start a server for that. Without --confirm it only shows\n" +
	"what it would do, changes nothing in the database and exits with an error.\n\n" +
	"  --confirm HOST    the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT     why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --not-a-restore   nothing was restored: only accept the database's new timeline\n" +
	"  --again           the database was restored once more after the last fence\n" +
	"  --allow-other-sessions\n" +
	"                    PostgreSQL: go on although other sessions use the database. The apps are\n" +
	"                    then not told that a restore ended the sign-ins, so browsers delete their\n" +
	"                    keys, and KyMessages messages that aren't in the key backup yet can be\n" +
	"                    lost. Not a normal step: close the sessions instead. Every KyIdentity\n" +
	"                    server has to be stopped all the same: it would go on\n" +
	"                    writing to this database\n"

// otherSessions is a variable because tests share one database.
var otherSessions = (*store.Store).OtherSessions

// anySessions counts those of every login: a server may use another one.
var anySessions = (*store.Store).AnyOtherSessions

var fenceReason = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{2,99}$`)

// errDatabaseRewound is the refused start on a database that looks restored.
var errDatabaseRewound = fmt.Errorf("%w: it runs on a new timeline, on a database server started after the last KyIdentity server used it. "+
	"Keep every server stopped. If it was restored, run `kyidentity fence-restored-database`; if not, add --not-a-restore (docs/RESTORE.md)", store.ErrDatabaseRewound)

// checkDatabaseMark refuses a start on a PostgreSQL database that was restored outside this
// program and not fenced since.
func checkDatabaseMark(s *store.Store, logf func(string, ...any)) error {
	watched, err := s.MarkDatabase()
	if errors.Is(err, store.ErrFencePending) {
		return fmt.Errorf("%w. Keep every server stopped and run it to the end (docs/RESTORE.md)", err)
	}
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
	allow := fs.Bool("allow-other-sessions", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	if fs.NArg() != 0 || (*again || *allow) && *notRestored || !dryRun && !fenceReason.MatchString(*reason) {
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
	if *notRestored && cfg.DatabaseURL == "" {
		return errors.New("--not-a-restore is for PostgreSQL only: SQLite has no timelines")
	}
	app := "kyidentity-fence-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the database: %w", err)
	}
	defer func() { _ = s.Close() }()
	older, err := s.SchemaIsOlder()
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	if err := sameInstall(cfg, s, older); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	var sessions []store.DatabaseSession
	if n, err := otherSessions(s, app); err != nil {
		return err
	} else if n > 0 && !*allow {
		if sessions, err = anySessions(s, app); err != nil {
			return err
		}
		goOn := ""
		if !*notRestored {
			goOn = " Only if one can't be closed and is no server's, --allow-other-sessions goes on all the same, but then " + unmarkedLoss + "."
		}
		return fmt.Errorf("refusing: %d other sessions use this database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time, and SELECT pg_terminate_backend(PID) closes one at once.%s Sessions of every role here:%s", n, goOn, nameSessions(sessions))
	} else if n > 0 {
		fmt.Fprintf(out, "WARNING: %d of the other sessions use the role of the servers. Every KyIdentity server has to be stopped: one that runs goes on writing to this database. If one did, stop it and restore once more.\n", n)
	}
	if !*notRestored {
		if sessions, err = anySessions(s, app); err != nil {
			return err
		}
		if len(sessions) > 0 && dryRun {
			fmt.Fprintln(out, sessionsInTheWay(sessions))
		} else if len(sessions) > 0 && !*allow {
			return errors.New("refusing: " + sessionsInTheWay(sessions))
		}
	}
	if older && dryRun {
		return fmt.Errorf("nothing was changed in the database: this was a trial run. The database has the schema of an older release, so what would end can't be counted yet. "+
			"With --confirm %s --reason TEXT the command updates the schema first. Don't start a server for that", host.Hostname())
	}
	if older {
		if s, err = migrateForFence(cfg, s, app, *again || *notRestored); err != nil {
			return err
		}
		fmt.Fprintln(out, "The schema is updated.")
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Outcome: "success", CreatedAt: time.Now().UTC()}
	details := map[string]any{"reason": *reason, "via": "cli"}
	if *notRestored {
		event.Action, event.TargetID, event.TargetType = "system.database_timeline_accepted", store.DatabaseMarkSetting, "system_setting"
		event.DetailsJSON = jsonText(details)
		if err := s.AcceptDatabaseTimeline(event, dryRun); err != nil {
			return unfinished(err, older)
		}
		fmt.Fprintln(out, "Not a restore: only the database's new timeline is accepted. No session, connector or organisation changes.")
	} else {
		details["restoredAt"], details["source"] = event.CreatedAt, store.FenceSource
		event.Action, event.TargetID, event.TargetType = "system.restored", "restore", "system"
		event.DetailsJSON = jsonText(details)
		// Only now that the schema is up to date can no older server start any more, so look again.
		// After the fence nothing brings the word to the apps back: stop while closing them helps.
		// They may be this command's own, kept by a pooler, but a server's look the same.
		if sessions, err = anySessions(s, app); err != nil {
			return unfinished(err, older)
		}
		if len(sessions) > 0 && !dryRun && !*allow {
			if !older {
				return errors.New("refusing: " + sessionsInTheWay(sessions))
			}
			return fmt.Errorf("nothing is fenced yet, only the schema is updated. %s\nThey may be this command's own that a connection pooler keeps for its idle time. "+
				"Keep every server stopped and wait 70 seconds, or longer if the pooler's idle time is over a minute. Then look again without --confirm, close the sessions it still names, and run this same command again (docs/RESTORE.md)", sessionsInTheWay(sessions))
		}
		if cfg.HostedSMTP != "" && cfg.HostedDKIM != "" {
			s.EndRestoredNotices()
		}
		report, err := s.FenceRestoredDatabase(event, *again, dryRun, len(sessions) == 0)
		if errors.Is(err, store.ErrAlreadyFenced) {
			return alreadyFenced(err)
		}
		if err != nil {
			return unfinished(err, older)
		}
		fmt.Fprintf(out, "%s. Customer organisations held: %d.\n", describeRestore(report), report.HeldOrgs)
		if !dryRun && len(sessions) > 0 {
			fmt.Fprintln(out, plainLogouts(len(sessions))+" Running this command again doesn't change that. Restoring the database once more does, if no server was started since: close the sessions, then run it with --again.")
		}
	}
	if dryRun {
		return fmt.Errorf("nothing was changed in the database: this was a trial run. To do it, add --confirm %s --reason TEXT", host.Hostname())
	}
	if cfg.Tenancy == "multi" {
		fmt.Fprintln(out, "Next, before any server starts: `kyidentity put-back-records` for who was created after the restore point.")
	}
	fmt.Fprintln(out, "Done. If you still have the database from before the restore, run `kyidentity carry-keyrings` now, before any server starts. Then start the servers and continue in docs/RESTORE.md.")
	return nil
}

// besideSessions says what a restore costs while n other sessions use the database.
func besideSessions(n int) string {
	return fmt.Sprintf("%d other sessions use this database: servers, a connection pooler's, monitoring or psql. Beside them the apps are not told that a restore ended the sign-ins, so %s.", n, unmarkedLoss)
}

const unmarkedLoss = "browsers delete their keys, and KyMessages messages that aren't in the key backup yet can be lost"

// sessionsInTheWay is why the fence stops, with the sessions to close.
func sessionsInTheWay(sessions []store.DatabaseSession) string {
	return besideSessions(len(sessions)) + " Stop every KyIdentity server and close them. Only if one can't be closed and is no server's, --allow-other-sessions goes on all the same." + nameSessions(sessions)
}

// nameSessions lists at most 20 sessions, one on a line.
func nameSessions(sessions []store.DatabaseSession) string {
	var b strings.Builder
	for i, d := range sessions {
		if i == 20 {
			fmt.Fprintf(&b, "\n  and %d more", len(sessions)-i)
			break
		}
		fmt.Fprintf(&b, "\n  %s", d)
	}
	return b.String()
}

// plainLogouts says that a restore's logouts don't carry ky_restored (restoredLogoutsVersion).
func plainLogouts(sessions int) string {
	return fmt.Sprintf("%d other sessions used the database, so the apps are not told that a restore ended these sign-ins: %s.", sessions, unmarkedLoss)
}

func jsonText(v any) string { b, _ := json.Marshal(v); return string(b) }

// migrateForFence brings a restored database of an older release up to this one's schema, as a
// start does, but never serves it: until the fence has finished every start refuses. The store
// it answers replaces s, which it closes.
func migrateForFence(cfg *config.Config, s *store.Store, app string, again bool) (*store.Store, error) {
	if err := s.BeginFence(again); err != nil {
		if errors.Is(err, store.ErrAlreadyFenced) {
			err = alreadyFenced(err)
		}
		return s, err
	}
	_ = s.Close()
	named := *cfg
	if cfg.DatabaseURL != "" { // so that none of its sessions is taken for a server's
		var err error
		if named.DatabaseURL, err = store.WithApplicationName(cfg.DatabaseURL, app); err != nil {
			return s, err
		}
	}
	migrated, err := openStore(&named)
	if err == nil {
		_ = migrated.Close()
		var fresh *store.Store
		if fresh, err = store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app); err == nil {
			return fresh, nil
		}
	}
	return s, fmt.Errorf("updating the schema: %w. Keep every server stopped and run the command again", err)
}

// unfinished says what to do when the schema was updated and the rest failed.
func unfinished(err error, migrated bool) error {
	if !migrated {
		return err
	}
	return fmt.Errorf("%w. The schema is updated, but the database isn't safe yet: keep every server stopped and run the command again", err)
}

func alreadyFenced(err error) error {
	return fmt.Errorf("%w; nothing was changed. If the database was restored once more since, add --again", err)
}

// sameInstall refuses a database that belongs to another install: another tenancy mode or, on
// PostgreSQL, another recorded configuration. It writes nothing. An older schema may be from
// before the tenancy mode was recorded, when there was only one.
func sameInstall(cfg *config.Config, s *store.Store, older bool) error {
	if err := sameTenancy(cfg, s, older); err != nil || !s.Postgres() {
		return err
	}
	diff, _, err := recordedDiff(cfg, s)
	if err != nil {
		return err
	}
	if len(diff) > 0 {
		return fmt.Errorf("this configuration differs from the one recorded in the database: %s. Is it the right database? If the setting was changed after the backup, run `kyidentity accept-replica-config` first", strings.Join(diff, ", "))
	}
	return nil
}

func sameTenancy(cfg *config.Config, s *store.Store, older bool) error {
	mode, err := s.GetSetting(store.TenancySetting)
	if older && errors.Is(err, store.ErrNotFound) {
		mode, err = "single", nil
	}
	if err != nil {
		return fmt.Errorf("reading the recorded tenancy mode: %w", err)
	}
	if mode != cfg.Tenancy {
		return fmt.Errorf("KYIDENTITY_TENANCY is %s but this database is %s-tenant", cfg.Tenancy, mode)
	}
	return nil
}

// recordedDiff names the settings that differ from the configuration recorded in the database,
// if one is recorded.
func recordedDiff(cfg *config.Config, s *store.Store) (diff []string, recorded bool, err error) {
	raw, err := s.GetSetting(config.ReplicaConfigSetting)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	keys, err := loadReplicaKeys(cfg)
	if err != nil {
		return nil, false, err
	}
	current, err := config.ReplicaFingerprint(cfg, keys)
	if err != nil {
		return nil, false, err
	}
	var stored map[string]string
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, false, errors.New("the recorded replica configuration is unreadable; run accept-replica-config first")
	}
	return config.DiffFingerprint(stored, current), true, nil
}
