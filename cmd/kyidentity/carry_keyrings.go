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

	"github.com/Busnes-app/kyidentity-server/internal/api"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const carryFromVariable = "KYIDENTITY_CARRY_FROM_DATABASE_URL"

const carryUsage = "Usage: kyidentity carry-keyrings [--at-risk FILE] [--erase-again FILE] [--without-client ID]... [--confirm HOST --reason TEXT]\n\n" +
	"Run it once after fence-restored-database, before any server starts, with the servers' full\n" +
	"environment. It replaces people's keyrings in the restored PostgreSQL database with those of\n" +
	"the database from before the restore, so what their apps sealed since still opens, and deletes\n" +
	"again who was waiting for their erasure there, with the same dates. The records by which people's\n" +
	"devices notice an older state come along too. That database is only read; " + carryFromVariable + "[_FILE] names it, and no\n" +
	"server may use it any more. Without --confirm it only counts, changes nothing in the database\n" +
	"and exits with an error. It also does if a device record was left out. See docs/RESTORE.md.\n\n" +
	"  --confirm HOST       the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT        why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n" +
	"  --at-risk FILE       write the app keys the restored database lacks to a new file: organisation,\n" +
	"                       user and client IDs, and what becomes of each; and the accounts that\n" +
	"                       are here again and have to be erased or deleted again; and the people whose\n" +
	"                       device record is not carried, with the reason\n" +
	"  --erase-again FILE   write what was erased since the restore point to a new file, for\n" +
	"                       erase-restored-accounts. What a refusal is about goes to FILE.refused\n" +
	"  --without-client ID  leave out the app keys of a client the restored database doesn't have\n"

func runCarryKeyrings(args []string, out, errOut io.Writer) (err error) {
	fs := flag.NewFlagSet("carry-keyrings", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, carryUsage) }
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	atRisk := fs.String("at-risk", "", "")
	eraseAgain := fs.String("erase-again", "", "")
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
	alone := func() error { return aloneOn(app, []maintained{{"restored", s}, {"old", old}}) }
	if err := alone(); err != nil {
		return err
	}
	opt := store.KeyringCarryOptions{DryRun: dryRun, WithoutClients: without, Alone: alone, Receipt: api.SeenReceiptCheck(cfg.EncryptionKey)}
	// The function's own result: a list goes with a refusal, but stays if the keyrings may have
	// been carried.
	kept := func() bool {
		return err == nil || errors.Is(err, errCarryTrial) || errors.Is(err, errRecordsLeft) || errors.Is(err, store.ErrCarryUncertain) || errors.Is(err, store.ErrCarryStale)
	}
	if *atRisk != "" {
		f, openErr := newOwnerFile(*atRisk)
		if openErr != nil {
			return fmt.Errorf("--at-risk: %w", openErr)
		}
		defer func() { closeList(f, kept()) }()
		opt.AtRisk = func(keys []store.KeyringAtRisk) error {
			if err := writeAtRisk(f, keys); err != nil {
				return fmt.Errorf("--at-risk: %w", err)
			}
			return nil
		}
	}
	if *eraseAgain != "" {
		f, openErr := newOwnerFile(*eraseAgain)
		if openErr != nil {
			return fmt.Errorf("--erase-again: %w", openErr)
		}
		defer func() { closeList(f, kept()) }()
		opt.EraseAgain = func(list store.EraseAgainList) error {
			if err := writeEraseAgain(f, cfg.IssuerURL, cfg.EncryptionKey, list, time.Now()); err != nil {
				return fmt.Errorf("--erase-again: %w", err)
			}
			return nil
		}
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.keyrings_carried", TargetID: "keyrings", TargetType: "system",
		Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: jsonText(map[string]any{"reason": *reason, "via": "cli"})}
	report, err := carryKeyrings(s, old, event, opt)
	if errors.Is(err, store.ErrCarryUncertain) {
		return fmt.Errorf("%w. Start no server yet and run the same command again, with other files: it changes nothing if they were", err)
	} else if errors.Is(err, store.ErrCarryStale) {
		return fmt.Errorf("%w. Start no server yet. Look for a server that still uses the old database, then run the same command again, with other files", err)
	} else if refused := (*store.RefusedRows)(nil); errors.As(err, &refused) {
		return nameRefused(refused, *eraseAgain, "--erase-again FILE")
	} else if err != nil {
		return err
	}
	verb := "Carried over"
	if dryRun {
		verb = "To carry over"
	}
	fmt.Fprintf(out, "People with a keyring in the old database: %d\n%s: %d\nAlready the same: %d\n"+
		"Left out, erased since: %d\nLeft out, no account in the restored database: %d\nLeft out, another account with the same ID: %d\n"+
		"App keys left out with their client: %d\nApp keys the restored database lacked: %d\n"+
		"Deleted again, with the date they had: %d\nErased since and here again: %d accounts and %d organisations\nNotes of other erasures to copy: %d\n"+
		"Here again without a trace in the old database: %d\nOrganisations with another date for their erasure: %d\nWaiting for an erasure that was cancelled since: %d\n",
		report.InOld, verb, report.Carried, report.Unchanged, report.Deleted, report.NoAccount, report.OtherAccount, report.AppKeysLeft, report.AtRisk,
		report.Deletions, report.EraseAgain, report.EndAgain, report.ErasedOnly, report.DeleteAgain, report.OrgsWaiting, report.CancelledSince)
	fmt.Fprintf(out, "People with a device record in the old database: %d\n%s: %d\nAlready the same: %d\nLeft out, erased since: %d\nDevice records NOT carried: %d\n",
		report.Records, verb, report.RecordsCarried, report.RecordsUnchanged, report.RecordsDeleted, report.RecordsLeft)
	if dryRun {
		return fmt.Errorf("%w. To do it, add --confirm %s --reason TEXT", errCarryTrial, host.Hostname())
	}
	if report.OrgsMissing > 0 {
		fmt.Fprintf(out, "Organisations with erased people that the restored database doesn't have: %d. --erase-again names them.\n", report.OrgsMissing)
	}
	again := "with this command and --erase-again FILE once more, and then "
	if *eraseAgain != "" {
		again = ""
	}
	if report.EraseAgain+report.EndAgain+report.ErasedOnly > 0 {
		fmt.Fprintf(out, "Start no server yet. Go on %swith `kyidentity erase-restored-accounts`.\n", again)
	}
	if report.OrgsWaiting+report.CancelledSince > 0 {
		fmt.Fprintln(out, "Somebody has to decide about the other dates and the cancelled erasures. --erase-again lists them, also in another run before the first start.")
	}
	if report.DeleteAgain > 0 {
		fmt.Fprintln(out, "Let nobody but administrators in until somebody has looked at the accounts without a trace. --at-risk lists them, also in another run before the first start.")
	}
	if report.RecordsLeft > 0 {
		return fmt.Errorf("%w: %d. Everything else is done. --at-risk FILE lists the people with the reason, also in another run before the first start. Go on under \"Device records that were not carried\" in docs/RESTORE.md", errRecordsLeft, report.RecordsLeft)
	}
	fmt.Fprintln(out, "Done. Continue in docs/RESTORE.md.")
	return nil
}

// carryKeyrings is a variable for the tests.
var carryKeyrings = (*store.Store).CarryKeyrings

var errCarryTrial = errors.New("nothing was changed in the database: this was a trial run")

// errRecordsLeft comes after the commit: what could be carried is.
var errRecordsLeft = errors.New("not complete: device records were left out")

const atRiskHeading = "org_id\tuser_id\tclient_id\tafter"

func writeAtRisk(f *os.File, keys []store.KeyringAtRisk) error {
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, atRiskHeading)
	for _, k := range keys {
		line := strings.Join([]string{k.OrgID, k.UserID, k.ClientID, k.After}, "\t")
		if strings.Count(line, "\t") != 3 || strings.ContainsAny(line, "\r\n") {
			// KyIdentity makes no such ID, and the line would name somebody else.
			return fmt.Errorf("an ID in one of the databases has a tab or a line break: %q. Somebody has changed that database", line)
		}
		fmt.Fprintln(w, line)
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
