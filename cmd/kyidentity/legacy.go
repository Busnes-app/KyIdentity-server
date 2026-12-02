package main

import (
	"log"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// startLegacyPasswords keys any password hash from before OPAQUE and returns the end of the
// upgrade window, or the zero time when it is closed. In reset mode, or once the deadline
// has passed, every remaining verifier is wiped and those accounts need a reset link
// (design §4.3 step 5). A deadline outside 30 to 180 days after the first keying refuses
// startup.
func startLegacyPasswords(st *store.Store, cfg *config.Config, now time.Time) (time.Time, error) {
	keyed, err := st.KeyLegacyPasswords(crypto.DeriveKey(cfg.EncryptionKey, store.LegacyKeyLabel), now)
	if err != nil {
		return time.Time{}, err
	}
	if keyed > 0 {
		log.Printf("Legacy passwords: keyed %d password hashes from before OPAQUE; no stored value now signs anyone in on its own", keyed)
	}
	since, err := st.LegacySince()
	if err != nil {
		return time.Time{}, err
	}
	until, err := cfg.LegacyWindow(since)
	if err != nil {
		return time.Time{}, err
	}
	if !until.IsZero() && now.Before(until) {
		return until, nil
	}
	wiped, err := st.WipeLegacyVerifiers()
	if err != nil {
		return time.Time{}, err
	}
	if wiped > 0 {
		log.Printf("Legacy passwords: the upgrade window is closed (%s); %d accounts that never upgraded now need a reset link", cfg.LegacyPasswords, wiped)
	}
	return time.Time{}, nil
}
