package api

import "github.com/Busnes-app/kyidentity-server/internal/store"

// Direct FCM sends spend the install's own Firebase project, so they carry abuse limits in
// place of the relay's: per user and per org per hour, and per install per day, token buckets
// on the shared limiter when replicated. A push over any is skipped; the sign-in page polls.
const (
	// Room for a user's capped login pushes (loginPushesPerHour) and as many step-ups, while
	// one account, whose step-ups are limited only per IP, cannot spend its org's hour.
	pushesPerUserHour   = 2 * loginPushesPerHour
	pushesPerOrgHour    = 300
	pushesPerInstallDay = 20_000
)

// pushBudget checks the narrowest bucket first, so a user over their own limit spends none
// of the org's, and an org over its limit none of the install's.
func (m *MiddlewareManager) pushBudget(org store.OrgID, userID string) bool {
	return m.allowRateLimit("push_user:"+userID, pushesPerUserHour, pushesPerUserHour/3600.0) &&
		m.allowRateLimit("push_org:"+org.String(), pushesPerOrgHour, pushesPerOrgHour/3600.0) &&
		m.allowRateLimit("push_install", pushesPerInstallDay, pushesPerInstallDay/86400.0)
}
