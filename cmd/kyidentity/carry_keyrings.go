package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const carryFromVariable = "KYIDENTITY_CARRY_FROM_DATABASE_URL"

const carryUsage = "Usage: kyidentity carry-keyrings [--at-risk FILE] [--without-client ID]... [--confirm HOST --reason TEXT]\n\n" +
	"Run it once after fence-restored-database, before any server starts, with the servers' full\n" +
	"environment. It replaces people's keyrings in the restored PostgreSQL database with those of\n" +
	"the database from before the restore, so what their apps sealed since still opens. That\n" +
	"database is only read; " + carryFromVariable + "[_FILE] names it, and no\n" +
	"server may use it any more. Without --confirm it only counts, changes nothing in the database\n" +
	"and exits with an error. See docs/RESTORE.md.\n\n" +
	"  --confirm HOST       the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT        why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --at-risk FILE       write the app keys the restored database lacks to a new file: organisation,\n" +
	"                       user and client IDs, and what becomes of each; and the accounts that\n" +
	"                       are here again and have to be deleted again, or whose passkey for\n" +
	"                       their data the restored database lacks\n" +
	"  --without-client ID  leave out the app keys of a client the restored database doesn't have\n"

func runCarryKeyrings(args []string, out, errOut io.Writer) (err error) {
	fs := flag.NewFlagSet("carry-keyrings", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, carryUsage) }
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	atRisk := fs.String("at-risk", "", "")
	var without []string
	fs.Func("without-client", "", func(id string) error {
		without = append(without, id)
		return nil
	})
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	if fs.NArg() != 0 || !dryRun && !fenceReason.MatchString(*reason) {
		fs.Usage()
		return errors.New("carry-keyrings: check the options; --confirm needs --reason")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	from, err := config.DatabaseURLFrom(carryFromVariable)
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" || from == "" {
		return fmt.Errorf("carry-keyrings is for PostgreSQL only: KYIDENTITY_DATABASE_URL is the restored database and %s the one from before the restore", carryFromVariable)
	}
	host, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return errors.New("KYIDENTITY_ISSUER_URL is not a URL")
	}
	if !dryRun && !strings.EqualFold(*confirm, host.Hostname()) {
		return fmt.Errorf("refusing: --confirm names %s, and this is %s", *confirm, host.Hostname())
	}
	app := "kyidentity-carry-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the restored database: %w", err)
	}
	defer func() { _ = s.Close() }()
	old, err := store.OpenCarrySource(from, app)
	if err != nil {
		return fmt.Errorf("failed to open the old database: %w", err)
	}
	defer func() { _ = old.Close() }()
	if err := sameInstall(cfg, s, false); err != nil {
		return fmt.Errorf("refusing: the restored database: %w", err)
	}
	if err := carrySourceFits(cfg, old); err != nil {
		return fmt.Errorf("refusing: the old database: %w", err)
	}
	alone := func() error {
		for _, side := range []struct {
			name string
			s    *store.Store
		}{{"restored", s}, {"old", old}} {
			if n, err := otherSessions(side.s, app); err != nil {
				return err
			} else if n > 0 {
				return fmt.Errorf("refusing: %d other sessions use the %s database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n, side.name)
			}
		}
		return nil
	}
	if err := alone(); err != nil {
		return err
	}
	opt := store.KeyringCarryOptions{DryRun: dryRun, WithoutClients: without, Alone: alone}
	if *atRisk != "" {
		f, openErr := os.OpenFile(*atRisk, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return fmt.Errorf("--at-risk: %w", openErr)
		}
		defer func() {
			_ = f.Close()
			// The function's own result: the list goes with a refusal, but stays if the keyrings
			// may have been carried.
			if err != nil && !errors.Is(err, errCarryTrial) && !errors.Is(err, store.ErrCarryUncertain) && !errors.Is(err, store.ErrCarryStale) {
				_ = os.Remove(*atRisk)
			}
		}()
		opt.AtRisk = func(keys []store.KeyringAtRisk) error {
			if err := writeAtRisk(f, keys); err != nil {
				return fmt.Errorf("--at-risk: %w", err)
			}
			return nil
		}
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.keyrings_carried", TargetID: "keyrings", TargetType: "system",
		Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: jsonText(map[string]any{"reason": *reason, "via": "cli"})}
	report, err := carryKeyrings(s, old, event, opt)
	if errors.Is(err, store.ErrCarryUncertain) {
		return fmt.Errorf("%w. Start no server yet and run the same command again, with another --at-risk file: it changes nothing if they were", err)
	} else if errors.Is(err, store.ErrCarryStale) {
		return fmt.Errorf("%w. Start no server yet. Look for a server that still uses the old database, then run the same command again, with another --at-risk file", err)
	} else if err != nil {
		return err
	}
	verb := "Carried over"
	if dryRun {
		verb = "To carry over"
	}
	fmt.Fprintf(out, "People with a keyring in the old database: %d\n%s: %d\nAlready the same: %d\n"+
		"Left out, deleted since or waiting to be: %d\nLeft out, no account in the restored database: %d\nLeft out, another account with the same ID: %d\n"+
		"App keys left out with their client: %d\nPasskeys for data left out, not in the restored database: %d\nApp keys the restored database lacked: %d\nAccounts deleted since that are here again: %d\nPasskeys that open data after this: %d\n",
		report.InOld, verb, report.Carried, report.Unchanged, report.Deleted, report.NoAccount, report.OtherAccount, report.AppKeysLeft, report.PasskeysLeft, report.AtRisk, report.DeleteAgain, report.PasskeyLinks)
	if dryRun {
		return fmt.Errorf("%w. To do it, add --confirm %s --reason TEXT", errCarryTrial, host.Hostname())
	}
	if report.DeleteAgain > 0 {
		fmt.Fprintln(out, "Let nobody but administrators in until the accounts that are here again are deleted again. --at-risk lists them, also in another run before the first start.")
	}
	if report.PasskeyLinks > 0 {
		fmt.Fprintln(out, "After a break-in, or without the old activity log, run `kyidentity fence-restored-database --drop-passkey-links` before you start a server, also if you ran it before this (docs/RESTORE.md, Passkeys that open data).")
	}
	fmt.Fprintln(out, "Done. Start the servers and continue in docs/RESTORE.md.")
	return nil
}

// carryKeyrings is a variable for the tests.
var carryKeyrings = (*store.Store).CarryKeyrings

var errCarryTrial = errors.New("nothing was changed in the database: this was a trial run")

func writeAtRisk(f *os.File, keys []store.KeyringAtRisk) error {
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "org_id\tuser_id\tclient_id\tafter")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", k.OrgID, k.UserID, k.ClientID, k.After)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

// carrySourceFits refuses an old database whose sealed keyrings can't open under this
// configuration: they are bound to the issuer. Other settings may have changed since.
func carrySourceFits(cfg *config.Config, old *store.Store) error {
	if err := sameTenancy(cfg, old, false); err != nil {
		return err
	}
	diff, recorded, err := recordedDiff(cfg, old)
	if err != nil {
		return err
	}
	if !recorded {
		return fmt.Errorf("no server has recorded its configuration there. Is %s the database from before the restore?", carryFromVariable)
	}
	for _, name := range []string{config.EncryptionKeyField, "KYIDENTITY_ISSUER_URL"} {
		if slices.Contains(diff, name) {
			return fmt.Errorf("its servers ran with another %s", name)
		}
	}
	return nil
}
