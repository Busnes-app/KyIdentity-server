package api

import (
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Product titles from web/src/ky-ui/brand-build.json and brand-build-krotri.json, by suite
// client ID (TestProductNamesMatchBrand keeps them in step). kymessages is the ID some
// installs registered KyMessages under.
var (
	kyProductNames = map[string]string{
		"kypost": "KyPost", "kydrive": "KyDrive", "kycalendar": "KyCalendar",
		"kynotes": "KyNotes", "kymessage": "KyMessages", "kymessages": "KyMessages", "kyvault": "KyVault",
	}
	krotriProductNames = map[string]string{
		"kypost": "Krotri Mail", "kydrive": "Krotri Drive", "kycalendar": "Krotri Calendar",
		"kynotes": "Krotri Notes", "kymessage": "Krotri Chat", "kymessages": "Krotri Chat", "kyvault": "Krotri Vault",
	}
)

// identityBrandName returns the user-facing display name for this identity service.
// hosted follows the build tag: "Krotri Account" in hosted builds, "KyIdentity" in self-hosted.
func identityBrandName(hosted bool) string {
	return config.ProductName(hosted)
}

// clientDisplayName is the name a client's card shows: the admin's launcher name, else its
// client name. A suite client registered with its own ID as the name (or none) shows the
// flavour's product name, so go-live needs no extra step. hosted follows the build tag.
func clientDisplayName(hosted bool, c store.OAuthClient) string {
	if c.LauncherName != "" {
		return c.LauncherName
	}
	if c.ClientName == "" || strings.EqualFold(c.ClientName, c.ID) {
		names := kyProductNames
		if hosted {
			names = krotriProductNames
		}
		if n := names[strings.ToLower(c.ID)]; n != "" {
			return n
		}
	}
	return c.ClientName
}
