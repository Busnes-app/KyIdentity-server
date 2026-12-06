package api

import "github.com/Busnes-app/kyidentity-server/internal/store"

// Direct FCM sends spend the install's own Firebase project, so they carry abuse limits in
// place of the relay's: per org per hour and per install per day, token buckets on the
// shared limiter when replicated. A push over either is skipped; the sign-in page polls.
const (
	pushesPerOrgHour    = 300
	pushesPerInstallDay = 20_000
)

// pushBudget checks the org first, so an org over its own limit spends none of the install's.
func (m *MiddlewareManager) pushBudget(org store.OrgID) bool {
	return m.allowRateLimit("push_org:"+org.String(), pushesPerOrgHour, pushesPerOrgHour/3600.0) &&
		m.allowRateLimit("push_install", pushesPerInstallDay, pushesPerInstallDay/86400.0)
}
