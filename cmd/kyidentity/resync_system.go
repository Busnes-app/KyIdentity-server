package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// resyncPoll is how often --wait reads the outbox; tests shorten it.
var resyncPoll = time.Second

type resyncResult struct {
	Schema   string `json:"schema"`
	ClientID string `json:"clientId"`
	SystemID string `json:"systemId"`
	// queued (no --wait), delivered, skipped (--removed-only), failed, blocked or timeout.
	Status  string `json:"status"`
	Pending int    `json:"pending"`
	Failed  int    `json:"failed"`
	Blocked string `json:"blocked,omitempty"`
	// Accounts is how many people the resync names to the app.
	Accounts store.ResyncCounts `json:"accounts"`
}

// runResyncSystem re-sends a connector's whole desired state, removals included, from
// inside the container: installers run it after a downstream app restores a backup.
// The running server's worker delivers; --wait watches the outbox drain.
func runResyncSystem(args []string, out io.Writer) error {
	if config.HostedBuild {
		return resyncSystem(args, out, config.Load)
	}
	return resyncSystem(args, out, nil)
}

// resyncSystem runs as in a hosted build when load, its configuration, is given.
func resyncSystem(args []string, out io.Writer, load func() (*config.Config, error)) error {
	flags := flag.NewFlagSet("resync-system", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	client := flags.String("client", "", "OAuth client ID whose app owns the connector")
	wait := flags.Duration("wait", 0, "wait up to this long for delivery; 0 returns once queued")
	removedOnly := flags.Bool("removed-only", false, "only repeat removals and lost roles that are due; safe for an hourly timer")
	db := flags.String("db", "", "existing database path; default KYIDENTITY_DB_PATH or data/kyidentity.db")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !setupName.MatchString(*client) || *wait < 0 || *wait > 24*time.Hour {
		return errors.New("usage: kyidentity resync-system --client CLIENT_ID [--removed-only] [--wait DURATION (max 24h)]")
	}
	var s *store.Store
	var err error
	if load != nil {
		if !*removedOnly {
			return errors.New("this is a hosted build: resync-system is available only with --removed-only; for a full resync use Resync directory on the connector")
		}
		given := false
		flags.Visit(func(f *flag.Flag) { given = given || f.Name == "db" }) // also an empty one
		if given {
			return errors.New("this is a hosted build: resync-system takes no --db")
		}
		s, err = openHostedResync(load)
	} else {
		s, err = openResync(setupDatabasePath(*db))
	}
	if err != nil {
		return err
	}
	defer s.Close()
	systemID, err := s.SystemForClient(*client)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("resync-system refused: no connector shares an app with that client")
	}
	if err != nil {
		return errors.New("resync-system failed; nothing was queued")
	}
	facts := map[string]string{"clientId": *client, "via": "cli"}
	if *removedOnly {
		facts["removedOnly"] = "true"
	}
	details, _ := json.Marshal(facts)
	// A durable row only: an audit console copy on stdout would corrupt the JSON result.
	event := &store.AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "admin.system_resynced", TargetID: systemID, TargetType: "system", Outcome: "success", DetailsJSON: string(details), CreatedAt: time.Now().UTC()}
	var counts store.ResyncCounts
	status := "queued"
	if *removedOnly {
		run, err := s.ReplayRemovals(systemID, event)
		if err != nil {
			return errors.New("resync-system failed; part of the removals may be queued")
		}
		if counts = run.Accounts; run.Skipped {
			status = "skipped"
		} else if run.Blocked != "" {
			status = "blocked"
		}
	} else if counts, err = s.ResyncSystem(systemID, event); err != nil {
		return errors.New("resync-system failed; nothing was queued")
	}
	log.Printf("resync of system %s queued: active=%d inactive=%d deleted=%d erased=%d", systemID, counts.Active, counts.Inactive, counts.Deleted, counts.Erased)
	r := resyncResult{Schema: "kyidentity.resync-system/1", ClientID: *client, SystemID: systemID, Status: status, Accounts: counts}
	deadline := time.Now().Add(*wait)
	for {
		b, err := s.SyncBacklog(systemID)
		if err != nil {
			return errors.New("resync queued, but its delivery could not be read")
		}
		r.Pending, r.Failed, r.Blocked = b.Pending, b.Failed, b.Blocked
		switch {
		case *wait == 0 || status != "queued":
		case b.Failed > 0:
			r.Status = "failed"
		case b.Blocked != "":
			r.Status = "blocked"
		case b.Pending == 0:
			r.Status = "delivered"
		case time.Now().After(deadline):
			r.Status = "timeout"
		default:
			time.Sleep(resyncPoll)
			continue
		}
		break
	}
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return err
	}
	if r.Status != "queued" && r.Status != "delivered" && r.Status != "skipped" {
		return errors.New("resync-system: " + r.Status)
	}
	return nil
}

func openResync(path string) (*store.Store, error) {
	// Never create a database: this acts on an initialized, possibly running, product.
	if sqliteFileMissing(path) {
		return nil, errors.New("resync-system requires an initialized KyIdentity database")
	}
	s, err := store.OpenInstallerStore(path, false)
	if err != nil {
		return nil, errors.New("cannot open KyIdentity database")
	}
	return s, nil
}

// openHostedResync opens the PostgreSQL database of a hosted server's own configuration, for a
// timer that nobody watches start: it never migrates, and refuses what a start would refuse, a
// database whose servers run with other settings or keys and one restored but not fenced yet.
func openHostedResync(load func() (*config.Config, error)) (*store.Store, error) {
	cfg, err := load()
	if err != nil {
		return nil, fmt.Errorf("failed to load configuration: %w", err)
	}
	if cfg.Tenancy != "multi" || cfg.DatabaseURL == "" {
		return nil, errors.New("resync-system in a hosted build requires KYIDENTITY_TENANCY=multi and PostgreSQL")
	}
	s, err := store.OpenMaintenanceStore(cfg.DatabaseURL, "", "kyidentity-resync")
	if err != nil {
		return nil, fmt.Errorf("failed to open the database: %w", err)
	}
	if err := checkHostedResync(cfg, s); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("refusing: %w", err)
	}
	return s, nil
}

func checkHostedResync(cfg *config.Config, s *store.Store) error {
	if older, err := s.SchemaIsOlder(); err != nil {
		return err
	} else if older {
		return errors.New("the database has an older schema version than this release: start the new servers first")
	}
	if err := sameTenancy(cfg, s, false); err != nil {
		return err
	}
	// A start would record its settings; the timer must find the servers' own, or it may be at
	// another installation's database.
	if diff, recorded, err := recordedDiff(cfg, s); err != nil {
		return err
	} else if !recorded {
		return errors.New("no server has started on this database yet: start the servers first")
	} else if len(diff) > 0 {
		return fmt.Errorf("this configuration differs from the servers' recorded in the database: %s. Is it the right database? Give the timer the servers' own settings and keys", strings.Join(diff, ", "))
	}
	return checkDatabaseMark(s, func(string, ...any) {}) // the server's start says what it logs
}
