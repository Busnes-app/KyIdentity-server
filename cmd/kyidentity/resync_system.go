package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"time"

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
	flags := flag.NewFlagSet("resync-system", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	client := flags.String("client", "", "OAuth client ID whose app owns the connector")
	wait := flags.Duration("wait", 0, "wait up to this long for delivery; 0 returns once queued")
	removedOnly := flags.Bool("removed-only", false, "only repeat removals and lost roles that are due; safe for an hourly timer")
	db := flags.String("db", "", "existing database path; default KYIDENTITY_DB_PATH or data/kyidentity.db")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !setupName.MatchString(*client) || *wait < 0 || *wait > 24*time.Hour {
		return errors.New("usage: kyidentity resync-system --client CLIENT_ID [--removed-only] [--wait DURATION (max 24h)]")
	}
	path := setupDatabasePath(*db)
	// Never create a database: this acts on an initialized, possibly running, product.
	if sqliteFileMissing(path) {
		return errors.New("resync-system requires an initialized KyIdentity database")
	}
	s, err := store.OpenInstallerStore(path, false)
	if err != nil {
		return errors.New("cannot open KyIdentity database")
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
