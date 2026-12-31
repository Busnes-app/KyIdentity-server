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

const raiseUsage = "Usage: kyidentity seen-heads-raise-generation --to N (--from FILE | --user ID... | --all) [--confirm HOST --reason TEXT]\n\n" +
	"For people whose device record could not be carried over after a restore, and nobody else: raises\n" +
	"the generation of their record to N, so that a device which saw a higher one than the restored\n" +
	"database has can ask its owner again. It never lowers one and changes nothing else.\n" +
	"Run it after carry-keyrings, with every server stopped and the servers' full environment. Without\n" +
	"--confirm it only counts, changes nothing and exits with an error. See docs/RESTORE.md.\n\n" +
	"  --to N          the generation, higher than any the people's devices have seen\n" +
	"  --from FILE     the people that carry-keyrings --at-risk lists with a record_ reason\n" +
	"  --user ID       this person; may be repeated\n" +
	"  --all           everybody: only if the old database is lost or not trusted\n" +
	"  --confirm HOST  the host name of this server's KYIDENTITY_ISSUER_URL\n" +
	"  --reason TEXT   why, for the audit log: no names, 3 to 100 letters, digits and . _ : / # -\n"

func runRaiseGeneration(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("seen-heads-raise-generation", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, raiseUsage) }
	opt := store.SeenRaiseOptions{}
	fs.Int64Var(&opt.To, "to", 0, "")
	fs.BoolVar(&opt.All, "all", false, "")
	from := fs.String("from", "", "")
	confirm := fs.String("confirm", "", "")
	reason := fs.String("reason", "", "")
	fs.Func("user", "", func(id string) error {
		if id == "" {
			return errors.New("an empty ID")
		}
		opt.Users = append(opt.Users, id)
		return nil
	})
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	ways := 0
	for _, given := range []bool{*from != "", len(opt.Users) > 0, opt.All} {
		if given {
			ways++
		}
	}
	opt.DryRun = *confirm == ""
	if fs.NArg() != 0 || opt.To < 1 || ways != 1 || !opt.DryRun && !fenceReason.MatchString(*reason) {
		fs.Usage()
		return errors.New("seen-heads-raise-generation: check the options; it needs --to and one of --from, --user and --all, and --confirm needs --reason")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" {
		return errors.New("seen-heads-raise-generation is for PostgreSQL only, as carry-keyrings is")
	}
	host, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return errors.New("KYIDENTITY_ISSUER_URL is not a URL")
	}
	if !opt.DryRun && !strings.EqualFold(*confirm, host.Hostname()) {
		return fmt.Errorf("refusing: --confirm names %s, and this is %s", *confirm, host.Hostname())
	}
	if *from != "" {
		f, err := os.Open(*from)
		if err != nil {
			return fmt.Errorf("--from: %w", err)
		}
		opt.Users, err = readRecordsLeft(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("--from: %w", err)
		}
	}
	app := "kyidentity-raise-" + uuid.NewString()[:8]
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, cfg.DBPath, app)
	if err != nil {
		return fmt.Errorf("failed to open the database: %w", err)
	}
	defer func() { _ = s.Close() }()
	if err := sameInstall(cfg, s, false); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	opt.Alone = func() error { return aloneOn(app, []maintained{{"restored", s}}) }
	if err := opt.Alone(); err != nil {
		return err
	}
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.seen_heads_generation_raised", TargetID: "seen-heads", TargetType: "system",
		Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: jsonText(map[string]any{"reason": *reason, "via": "cli"})}
	report, err := s.RaiseSeenGeneration(event, opt)
	if err != nil {
		return err
	}
	verb := "Raised"
	if opt.DryRun {
		verb = "To raise"
	}
	fmt.Fprintf(out, "%s to %d: %d\nAt least there already: %d\nWithout an account in this database: %d\n", verb, opt.To, report.Raised, report.Kept, report.NoAccount)
	if opt.DryRun {
		return fmt.Errorf("%w. To do it, add --confirm %s --reason TEXT", errCarryTrial, host.Hostname())
	}
	fmt.Fprintln(out, "Done. Continue in docs/RESTORE.md.")
	return nil
}

// readRecordsLeft reads who a list of carry-keyrings --at-risk names for their device record. Who has
// no account in the restored database is passed over.
func readRecordsLeft(from io.Reader) (users []string, err error) {
	notList := errors.New("this is not a whole list from carry-keyrings --at-risk")
	r := bufio.NewReader(from)
	for first := true; ; first = false {
		line, err := r.ReadString('\n')
		if err == io.EOF && line == "" && !first {
			break
		} else if err != nil {
			return nil, notList
		}
		line = strings.TrimSuffix(line, "\n")
		if first {
			if line != atRiskHeading {
				return nil, notList
			}
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || fields[1] == "" {
			return nil, notList
		}
		switch reason := fields[3]; reason {
		case store.RecordNoAccount:
		case store.RecordOlder, store.RecordForked, store.RecordOtherKey, store.RecordNotInOld, store.RecordBroken, store.RecordOtherAccount:
			if fields[2] != "" {
				return nil, notList
			}
			users = append(users, fields[1])
		default:
			if strings.HasPrefix(reason, store.RecordPrefix) {
				return nil, notList
			}
		}
	}
	if len(users) == 0 {
		return nil, errors.New("the list names nobody whose device record was left out")
	}
	return users, nil
}
