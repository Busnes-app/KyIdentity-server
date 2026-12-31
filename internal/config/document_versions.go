package config

import (
	"errors"
	"os"
	"strings"
	"time"
)

// The "Last updated" dates of the documents that people in a customer organisation agree to at
// first setup. They are set by hand and never fetched.
const (
	EULAVersionEnv    = "KYIDENTITY_EULA_VERSION"
	PrivacyVersionEnv = "KYIDENTITY_PRIVACY_VERSION"
)

// ValidDocumentVersion says whether v is a date, YYYY-MM-DD.
func ValidDocumentVersion(v string) bool {
	_, err := time.Parse(time.DateOnly, v)
	return err == nil
}

func loadDocumentVersions(tenancy string) (eula, privacy string, err error) {
	eula, privacy = strings.TrimSpace(os.Getenv(EULAVersionEnv)), strings.TrimSpace(os.Getenv(PrivacyVersionEnv))
	switch {
	case eula == "" && privacy == "" && HostedBuild:
		return "", "", errors.New("this is a hosted build: " + EULAVersionEnv + " and " + PrivacyVersionEnv + " are required")
	case eula == "" && privacy == "":
		return "", "", nil
	case tenancy != "multi":
		return "", "", errors.New(EULAVersionEnv + " and " + PrivacyVersionEnv + " are for multi-tenant mode only")
	case !ValidDocumentVersion(eula) || !ValidDocumentVersion(privacy):
		return "", "", errors.New(EULAVersionEnv + " and " + PrivacyVersionEnv + " must both be a date, YYYY-MM-DD")
	}
	return eula, privacy, nil
}
