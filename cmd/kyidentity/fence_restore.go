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

const fenceUsage = "Usage: kyidentity fence-restored-database [--not-a-restore] [--again] [--confirm HOST --reason TEXT]\n" +
	"       kyidentity fence-restored-database --drop-passkey-links [--confirm HOST --reason TEXT]\n" +
	"       kyidentity fence-restored-database --remove-passkey ID [--confirm HOST --reason TEXT]\n\n" +
	"Run it once, with every server stopped and the servers' full environment, after the database\n" +
	"was restored by its own tools (docs/RESTORE.md). It ends every session and pending link, holds\n" +
	"the connectors and customer organisations, and lets the servers start. It updates the schema\n" +
	"of an older release first: never start a server for that. Without --confirm it only shows\n" +
	"what it would do, changes nothing in the database and exits with an error.\n\n" +
	"  --confirm HOST    the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT     why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --not-a-restore   nothing was restored: only accept the database's new timeline\n" +
	"  --again           the database was restored once more after the last fence\n" +
	"  --drop-passkey-links\n" +
	"                    a step of its own, after the fence and after carry-keyrings: no passkey\n" +
	"                    opens its holder's data any more, all of them still sign in. For when\n" +
	"                    nobody knows which passkeys were removed since the backup, and after a\n" +
	"                    break-in. Each person confirms theirs again in Settings\n" +
	"  --remove-passkey ID\n" +
	"                    also a step of its own: removes one passkey that its holder had removed\n" +
	"                    before the restore. ID is credentialRecordId in the old activity log\n"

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
		return fmt.Errorf("%w. Keep every server stopped and run it again (docs/RESTORE.md)", err)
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
	dropLinks := fs.Bool("drop-passkey-links", false, "")
	removePasskey := fs.String("remove-passkey", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	ofItsOwn := *dropLinks || *removePasskey != "" // no fence
	if fs.NArg() != 0 || *again && *notRestored || ofItsOwn && (*again || *notRestored) || *dropLinks && *removePasskey != "" || !dryRun && !fenceReason.MatchString(*reason) {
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
	if n, err := otherSessions(s, app); err != nil {
		return err
	} else if n > 0 {
		return fmt.Errorf("refusing: %d other sessions use this database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n)
	}
	if older && ofItsOwn {
		return errors.New("refusing: the database has the schema of an older release. Run fence-restored-database without --drop-passkey-links or --remove-passkey first")
	}
	if ofItsOwn { // a server with another login could let somebody confirm a passkey for data right after
		if n, err := anySessions(s, app); err != nil {
			return err
		} else if n > 0 {
			return fmt.Errorf("refusing: %d other sessions use this database. Stop every KyIdentity server and close the others: monitoring, psql, a connection pooler's. A pooler may keep this command's own for its idle time, so wait that long, at least 70 seconds, and try again", n)
		}
	}
	if older && dryRun {
		if err := sayOtherSessions(s, app, *notRestored, out); err != nil {
			return err
		}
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
	if *removePasskey != "" {
		details["credentialRecordId"] = *removePasskey
		event.Action, event.TargetType, event.DetailsJSON = "system.passkey_removed", "user", jsonText(details)
		switch err := s.RemoveRestoredPasskey(*removePasskey, event, dryRun); {
		case errors.Is(err, store.ErrNotFound):
			return errors.New("nothing was changed: this database has no passkey with that ID. One added after the backup isn't here")
		case errors.Is(err, store.ErrOnlyPasskey):
			return errors.New("nothing was changed: this account has no password, and without this passkey no way to sign in. Disable it and leave it disabled (docs/RESTORE.md, What you reapply by hand)")
		case err != nil:
			return err
		}
		if dryRun {
			fmt.Fprintln(out, "The passkey is here and can be removed.")
			return trialRun(host.Hostname())
		}
		fmt.Fprintln(out, "The passkey is removed, with what it opened. This is not the fence.")
		return nil
	}
	if *dropLinks {
		event.Action, event.TargetID, event.TargetType = "system.passkey_links_dropped", "keyrings", "system"
		event.DetailsJSON = jsonText(details)
		n, err := s.DropPasskeyLinks(event, dryRun)
		if err != nil {
			return err
		}
		if dryRun {
			fmt.Fprintf(out, "Passkeys that would stop opening data: %d.\n", n)
			return trialRun(host.Hostname())
		}
		fmt.Fprintf(out, "Passkeys that no longer open data: %d. They still sign in; data opens with a trusted browser or the Emergency Kit.\n"+
			"Done. This is not the fence: a restored database needs the command without --drop-passkey-links as well. If you run carry-keyrings after this, run this again.\n", n)
		return nil
	}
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
		// The schema is up to date, so no older server can start from here on. One that runs may use
		// another login. No reason to refuse: it may be monitoring, or a session a pooler kept.
		sessions, err := anySessions(s, app)
		if err != nil {
			return unfinished(err, older)
		}
		// After the fence nothing brings the word to the apps back, so stop while closing them helps.
		// They may be this command's own, kept by a pooler, but a server's look the same.
		if older && sessions > 0 {
			return fmt.Errorf("nothing is fenced yet, only the schema is updated: %d other sessions use the database. They may be this command's own that a connection pooler keeps for its idle time, or a server's or monitoring's. "+
				"Keep every server stopped and wait 70 seconds, or longer if the pooler's idle time is over a minute. Then look again without --confirm, close the sessions it still names, and run this same command again (docs/RESTORE.md)", sessions)
		}
		report, err := s.FenceRestoredDatabase(event, *again, dryRun, sessions == 0)
		if errors.Is(err, store.ErrAlreadyFenced) {
			return alreadyFenced(err)
		}
		if err != nil {
			return unfinished(err, older)
		}
		fmt.Fprintf(out, "%s. Customer organisations held: %d.\n", describeRestore(report), report.HeldOrgs)
		fmt.Fprintln(out, describeUndone(report))
		if dryRun {
			err = sayOtherSessions(s, app, false, out)
		} else if sessions > 0 {
			fmt.Fprintln(out, plainLogouts(sessions)+" Running this command again doesn't change that. Restoring the database once more does, if no server was started since: close the sessions, then run it with --again.")
		}
		if err != nil {
			return err
		}
	}
	if dryRun {
		return trialRun(host.Hostname())
	}
	fmt.Fprintln(out, "Done. If you still have the database from before the restore, run `kyidentity carry-keyrings` now, before any server starts. Then start the servers and continue in docs/RESTORE.md.")
	return nil
}

func trialRun(host string) error {
	return fmt.Errorf("nothing was changed in the database: this was a trial run. To do it, add --confirm %s --reason TEXT", host)
}

// describeUndone says how far back the restore goes, and which removed passkeys that matters for.
func describeUndone(r store.RestoreReport) string {
	from := "The restored activity log holds nothing that people did"
	if !r.LastActivity.IsZero() {
		from = "The newest thing people did in the restored activity log is from " + r.LastActivity.UTC().Format(time.RFC3339)
	}
	text := fmt.Sprintf("%s. Whatever was removed after the backup is here again. Passkeys that also open data: %d.", from, r.PasskeyLinks)
	if r.PasskeyLinks > 0 {
		text += " Whoever holds one that was removed since can sign in and read that person's data. Let nobody but administrators in until those are removed again (docs/RESTORE.md, What you reapply by hand)." +
			" If the old activity log is lost, or after a break-in, stop the servers and run `kyidentity fence-restored-database --drop-passkey-links`, after carry-keyrings if you use that."
	}
	return text
}

// sayOtherSessions is the trial run's warning, while the sessions can still be closed.
func sayOtherSessions(s *store.Store, app string, notRestored bool, out io.Writer) error {
	n, err := anySessions(s, app)
	if err == nil && n > 0 && !notRestored {
		fmt.Fprintf(out, "%d other sessions use this database. Close them before you run this with --confirm: servers, a connection pooler's, monitoring, psql. Otherwise the apps are not told that a restore ended the sign-ins, and browsers may have to unlock their keys again. Running the command a second time doesn't change that.\n", n)
	}
	return err
}

// plainLogouts says that a restore's logouts don't carry ky_restored (restoredLogoutsVersion).
func plainLogouts(sessions int) string {
	return fmt.Sprintf("%d other sessions used the database, so the apps are not told that a restore ended these sign-ins: browsers may have to unlock their keys again.", sessions)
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
