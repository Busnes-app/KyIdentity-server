package config

import (
	"errors"
	"os"

	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
)

// PurgeKeysFileEnv names the file with the keys that sign KyPost's erasures. No server ever
// makes one (`kyidentity purge-key new` does): a replica's own key would sign orders that no
// database accepts.
const PurgeKeysFileEnv = "KYIDENTITY_PURGE_KEYS_FILE"

func loadPurgeKeys(tenancy string) (*purgeorder.Signer, error) {
	path := os.Getenv(PurgeKeysFileEnv)
	if path == "" {
		return nil, nil
	}
	if tenancy != "multi" {
		return nil, errors.New(PurgeKeysFileEnv + " is for multi-tenant mode only")
	}
	keys, err := purgeorder.Load(path)
	if err != nil {
		return nil, errors.New(PurgeKeysFileEnv + ": " + err.Error())
	}
	return keys, nil
}
