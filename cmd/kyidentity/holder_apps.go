package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// runBackfillHolderApps is an explicit operator repair, never a startup sweep.
func runBackfillHolderApps(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("backfill-holder-apps", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	org := flags.String("org", "", "customer org UUID to repair")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errors.New("usage: kyidentity backfill-holder-apps --org UUID")
	}
	if _, err := uuid.Parse(*org); err != nil {
		return errors.New("backfill-holder-apps requires --org UUID")
	}
	cfg, err := config.Load()
	if err != nil {
		return errors.New("cannot load KyIdentity configuration")
	}
	return backfillHolderApps(cfg, *org, out)
}

func backfillHolderApps(cfg *config.Config, org string, out io.Writer) error {
	if cfg.Tenancy != "multi" {
		return errors.New("backfill-holder-apps requires KYIDENTITY_TENANCY=multi")
	}
	if cfg.DatabaseURL == "" && sqliteFileMissing(cfg.DBPath) {
		return errors.New("backfill-holder-apps requires an initialized KyIdentity database")
	}
	s, err := openStore(cfg)
	if err != nil {
		return errors.New("cannot open KyIdentity database")
	}
	defer s.Close()
	n, err := s.Platform().BackfillHostedHolderApps(org, store.PlatformCaller{TokenID: "kyidentity-cli"})
	if errors.Is(err, store.ErrOrgState) {
		return errors.New("backfill-holder-apps requires an active customer org with an active ordinary holder")
	}
	if err != nil {
		return errors.New("backfill-holder-apps failed; nothing was changed")
	}
	return json.NewEncoder(out).Encode(struct {
		Schema           string `json:"schema"`
		OrgID            string `json:"orgId"`
		AssignmentsAdded int    `json:"assignmentsAdded"`
	}{"kyidentity.backfill-holder-apps/1", org, n})
}
