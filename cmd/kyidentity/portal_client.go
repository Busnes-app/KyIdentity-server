package main

import (
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// warnPortalClient says at start that new members get no apps because the billing portal's
// client is unknown. It only warns: a first start comes before the client is registered,
// and every grant checks again.
func warnPortalClient(s *store.Store, cfg *config.Config, logf func(string, ...any)) {
	if cfg.Tenancy != "multi" {
		return
	}
	problem := "is empty"
	if cfg.PlatformPortalClientID != "" {
		known, err := s.PortalClientKnown(cfg.PlatformPortalClientID)
		if err != nil {
			logf("billing portal client check: %v", err)
			return
		}
		if known {
			return
		}
		problem = "names no registered client"
	}
	logf("WARNING: KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID %s: new organisation members get no apps automatically until it is fixed; staff must assign them", problem)
}
