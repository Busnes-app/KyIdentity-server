package main

import (
	"bufio"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

const eraseRestoredUsage = "Usage: kyidentity erase-restored-accounts --from FILE [--confirm HOST --reason TEXT]\n\n" +
	"Erases the accounts and organisations that were erased after the restore point and are in the\n" +
	"restored database again. FILE is what carry-keyrings --erase-again wrote for this restore. Run\n" +
	"it once after carry-keyrings, before any server starts, with the servers' full environment. It\n" +
	"does all of FILE or nothing. Nothing undoes it. Without --confirm it only checks and counts,\n" +
	"changes nothing and exits with an error. See docs/RESTORE.md.\n\n" +
	"  --from FILE     the list. What a refusal is about goes to FILE.refused\n" +
	"  --confirm HOST  the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT   why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n"

// eraseAgainFormat is the first field of the list. A change that this command would misread
// needs another number.
const eraseAgainFormat = "ky-erase-again/2"

func runEraseRestored(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("erase-restored-accounts", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, eraseRestoredUsage) }
	from := fs.String("from", "", "")
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	dryRun := *confirm == ""
	if fs.NArg() != 0 || *from == "" || !dryRun && !fenceReason.MatchString(*reason) {
		fs.Usage()
		return errors.New("erase-restored-accounts: check the options; it needs --from, and --confirm needs --reason")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" {
		return errors.New("erase-restored-accounts is for PostgreSQL only, as carry-keyrings is")
	}
	host, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return errors.New("KYIDENTITY_ISSUER_URL is not a URL")
	}
	if !dryRun && !strings.EqualFold(*confirm, host.Hostname()) {
		return fmt.Errorf("refusing: --confirm names %s, and this is %s", *confirm, host.Hostname())
	}
	f, err := os.Open(*from)
	if err != nil {
		return fmt.Errorf("--from: %w", err)
	}
	list, err := readEraseAgain(f, cfg.IssuerURL, cfg.EncryptionKey)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("--from: %w", err)
	}
	app := "kyidentity-erase-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the database: %w", err)
	}
	defer func() { _ = s.Close() }()
	if err := sameInstall(cfg, s, false); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	s.SetSealKey(cfg.EncryptionKey) // for the mailbox addresses that stay unavailable
	alone := func() error {
		if n, err := otherSessions(s, app); err != nil {
			return err
		} else if n > 0 {
			return fmt.Errorf("refusing: %d other sessions use this database as the same role. Stop every KyIdentity server first; a connection pooler closes the sessions of stopped servers after its idle time", n)
		}
		return nil
	}
	if err := alone(); err != nil {
		return err
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.restored_accounts_erased", TargetID: "accounts", TargetType: "system",
		Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: jsonText(map[string]any{"reason": *reason, "via": "cli"})}
	report, err := s.EraseRestored(list, event, store.EraseRestoredOptions{DryRun: dryRun, Alone: alone})
	if refused := (*store.RefusedRows)(nil); errors.As(err, &refused) {
		return nameRefused(refused, *from, "--from FILE")
	} else if err != nil {
		return err
	}
	verb := "Erased"
	if dryRun {
		verb = "To erase"
	}
	fmt.Fprintf(out, "%s: %d accounts and %d organisations\nOrganisations given their later account holder first: %d\nNotes of other erasures copied: %d\nDone in an earlier run: %d\n",
		verb, report.Erased, report.OrgsEnded, report.Holders, report.ErasedOnly, report.AlreadyDone)
	if report.OrgsWaiting > 0 {
		fmt.Fprintf(out, "Organisations whose date for their erasure staff have to set again: %d. The org_waits lines of FILE name them, with the date.\n", report.OrgsWaiting)
	}
	if dryRun {
		return fmt.Errorf("%w. To do it, add --confirm %s --reason TEXT", errCarryTrial, host.Hostname())
	}
	fmt.Fprintln(out, "Done. Continue in docs/RESTORE.md.")
	return nil
}

// newOwnerFile makes a file that only its owner can read, and never opens one that is there.
func newOwnerFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func closeList(f *os.File, keep bool) {
	_ = f.Close()
	if !keep {
		_ = os.Remove(f.Name())
	}
}

// nameRefused writes who a refusal is about beside the list; the error only counts them.
func nameRefused(refused *store.RefusedRows, list, option string) error {
	if list == "" {
		return fmt.Errorf("%w. Run it again with %s: the file FILE.refused then names them", refused, option)
	}
	path := list + ".refused"
	f, err := newOwnerFile(path)
	if err != nil {
		return fmt.Errorf("%w. Their names were not written: %w", refused, err)
	}
	if err := writeRefused(f, refused.Rows); err != nil {
		return fmt.Errorf("%w. Their names were not written: %w", refused, err)
	}
	return fmt.Errorf("%w. %s names them", refused, path)
}

// writeRefused closes f, and removes it unless all of it was written: a part would look like the
// whole, and be in the way of the next run.
func writeRefused(f *os.File, rows []store.RefusedRow) error {
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "reason\torg_id\tuser_id")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Reason, r.OrgID, r.UserID)
	}
	err := errors.Join(w.Flush(), f.Sync(), f.Close())
	if err != nil {
		err = errors.Join(err, os.Remove(f.Name()))
	}
	return err
}

// eraseAgainFields says which fields a kind of line has after its first two.
var eraseAgainFields = map[string]struct{ user, at bool }{
	store.AgainEndOrg:     {},
	store.AgainHolder:     {user: true},
	store.AgainErase:      {user: true},
	store.AgainErasedOnly: {user: true, at: true},
	store.AgainOrgWaits:   {at: true},
	store.AgainOrgMissing: {},
	store.AgainCancelled:  {user: true},
}

// writeEraseAgain writes the heading, one line per entry and the closing line with their number.
func writeEraseAgain(f *os.File, issuer string, key []byte, list store.EraseAgainList, now time.Time) error {
	w := bufio.NewWriter(f)
	if err := tabLine(w, eraseAgainFormat, issuer, list.Restore, strconv.FormatInt(list.OrgRevision, 10), strconv.FormatInt(list.ErasedRevision, 10), now.UTC().Format(time.RFC3339), eraseAgainKey(key)); err != nil {
		return err
	}
	for _, l := range list.Lines {
		has, known := eraseAgainFields[l.Kind]
		if !known {
			return fmt.Errorf("unknown kind of entry %q", l.Kind)
		}
		fields := []string{l.Kind, l.OrgID}
		if has.user {
			fields = append(fields, l.UserID)
		}
		if has.at {
			fields = append(fields, l.At.UTC().Format(time.RFC3339Nano))
		}
		if err := tabLine(w, fields...); err != nil {
			return err
		}
	}
	if err := tabLine(w, "end", strconv.Itoa(len(list.Lines))); err != nil {
		return err
	}
	return errors.Join(w.Flush(), f.Sync())
}

var errNotEraseAgain = errors.New("this is not a whole list from this release's carry-keyrings --erase-again. That command can write it again")

// eraseAgainKey is the check value of the encryption key in a list. carry-keyrings has compared the
// key with the old database; a restored one can't prove it, and an address retired under another key
// would be free again for the servers.
func eraseAgainKey(key []byte) string {
	return hex.EncodeToString(crypto.DeriveKey(key, "kyidentity:erase-again:key-check"))
}

// readEraseAgain reads a whole list of this server and its encryption key, or refuses it.
func readEraseAgain(from io.Reader, issuer string, key []byte) (list store.EraseAgainList, err error) {
	r := bufio.NewReader(from)
	next := func() ([]string, error) {
		text, err := r.ReadString('\n')
		if err != nil { // also a last line without its end
			return nil, errNotEraseAgain
		}
		return strings.Split(strings.TrimSuffix(text, "\n"), "\t"), nil
	}
	head, err := next()
	if err != nil {
		return list, err
	}
	if len(head) != 7 || head[0] != eraseAgainFormat {
		return list, errNotEraseAgain
	}
	if head[1] != issuer {
		return list, errors.New("the list belongs to another server")
	}
	if !hmac.Equal([]byte(head[6]), []byte(eraseAgainKey(key))) {
		return list, errors.New("the list was written with another KYIDENTITY_ENCRYPTION_KEY. Use the one that carry-keyrings had")
	}
	list.Restore = head[2]
	var bad [2]error
	list.OrgRevision, bad[0] = strconv.ParseInt(head[3], 10, 64)
	list.ErasedRevision, bad[1] = strconv.ParseInt(head[4], 10, 64)
	if errors.Join(bad[:]...) != nil || list.Restore == "" {
		return list, errNotEraseAgain
	}
	seen := map[string]bool{}
	for {
		fields, err := next()
		if err != nil {
			return list, err
		}
		if fields[0] == "end" {
			_, more := r.ReadByte()
			if len(fields) != 2 || fields[1] != strconv.Itoa(len(list.Lines)) || more != io.EOF {
				return list, errNotEraseAgain
			}
			return list, nil
		}
		has, known := eraseAgainFields[fields[0]]
		want := 2
		if has.user {
			want++
		}
		if has.at {
			want++
		}
		key := strings.Join(fields, "\t")
		if !known || len(fields) != want || fields[1] == "" || seen[key] {
			return list, errNotEraseAgain
		}
		seen[key] = true
		l := store.EraseAgainLine{Kind: fields[0], OrgID: fields[1]}
		if has.user {
			if l.UserID = fields[2]; l.UserID == "" {
				return list, errNotEraseAgain
			}
		}
		if has.at {
			if l.At, err = time.Parse(time.RFC3339Nano, fields[want-1]); err != nil {
				return list, errNotEraseAgain
			}
		}
		list.Lines = append(list.Lines, l)
	}
}
