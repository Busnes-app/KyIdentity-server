package store

import (
	"strings"

	"github.com/Busnes-app/ky-primitives/iphash"
)

// systemActorIDs lists fixed, non-PII actor identifiers that do not correspond to rows in
// the users table. When resolving actor usernames on read, these keep their fixed label
// rather than falling back to "<deleted>", and pre-upgrade rows with empty actor_id that
// stored one of these fixed labels in actor_username preserve attribution and actor
// filtering without ever exposing or matching personal usernames.
var systemActorIDs = map[string]bool{
	"system":               true,
	"bootstrap":            true,
	"kyidentity-cli":       true,
	"kyquickstart":         true,
	"kyidentity-dc-agent":  true,
	"kyidentity-migration": true,
	"expiry":               true,
	"schedule":             true,
}

// legacySystemActorSQL matches only pre-upgrade rows whose actor_id is empty and whose
// legacy actor_username is one of the fixed non-PII labels in systemActorIDs.
const legacySystemActorSQL = `COALESCE(a.actor_id, '')='' AND a.actor_username IN ('system','bootstrap','kyidentity-cli','kyquickstart','kyidentity-dc-agent','kyidentity-migration','expiry','schedule')`

// SetIPHasher installs a process-owned iphash.Hasher on the store. The caller owns its
// lifecycle and is responsible for calling Close on shutdown. If SetIPHasher is not called,
// the store lazily creates and owns a default 24h-rotating hasher and closes it in Close.
func (s *Store) SetIPHasher(h *iphash.Hasher) {
	s.ipHasherMu.Lock()
	defer s.ipHasherMu.Unlock()
	if s.ownIPHasher && s.ipHasher != nil && s.ipHasher != h {
		s.ipHasher.Close()
	}
	s.ipHasher = h
	s.ownIPHasher = false
}

// IPHasher returns the store's iphash.Hasher, lazily creating a store-owned one if none
// was installed. Returns nil after Store.Close.
func (s *Store) IPHasher() *iphash.Hasher {
	s.ipHasherMu.Lock()
	defer s.ipHasherMu.Unlock()
	if s.ipClosed {
		return nil
	}
	if s.ipHasher == nil {
		s.ipHasher = iphash.New()
		s.ownIPHasher = true
	}
	return s.ipHasher
}

// HashIP hashes a raw client IP address using the store's ephemeral 24-hour rotating key.
// Returns "" for empty, invalid, or post-Close inputs.
func (s *Store) HashIP(raw string) string {
	h := s.IPHasher()
	if h == nil {
		return ""
	}
	return h.Hash(raw)
}

func (s *Store) closeIPHasher() {
	s.ipHasherMu.Lock()
	defer s.ipHasherMu.Unlock()
	s.ipClosed = true
	if s.ownIPHasher && s.ipHasher != nil {
		s.ipHasher.Close()
		s.ipHasher = nil
		s.ownIPHasher = false
	}
}

// IsIPHashToken reports whether v is already an ephemeral iphash token ("iph_<16 hex>").
func IsIPHashToken(v string) bool {
	if !strings.HasPrefix(v, iphash.Prefix) || len(v) != len(iphash.Prefix)+16 {
		return false
	}
	for i := len(iphash.Prefix); i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// normalizeAuditIP returns the value persisted to audit_events.ip_address: "" on success
// outcomes, and an ephemeral iphash token on failure/denied/other non-success outcomes.
// Raw IPs are never returned.
func (s *Store) normalizeAuditIP(outcome, raw string) string {
	if outcome == "" || outcome == "success" {
		return ""
	}
	return s.normalizeNonSuccessIP(raw)
}

func (s *Store) normalizeNonSuccessIP(raw string) string {
	if raw == "" {
		return ""
	}
	if IsIPHashToken(raw) {
		return raw
	}
	return s.HashIP(raw)
}

// prepareAuditForWrite enforces the no-IP / no-PII storage contract on e before any DB write:
// actor_username and user_agent are always cleared, and ip_address is "" on success or an
// ephemeral iphash token on non-success outcomes.
func (s *Store) prepareAuditForWrite(e *AuditEvent) {
	if e == nil {
		return
	}
	e.ActorUsername = ""
	e.UserAgent = ""
	e.IPAddress = s.normalizeAuditIP(e.Outcome, e.IPAddress)
}

// storedAuditIP is the last-line guard at the SQL argument boundary: even if a low-level
// helper bypassed prepareAuditForWrite, raw IPs never enter audit_events.
func storedAuditIP(outcome, ip string) string {
	if outcome == "" || outcome == "success" {
		return ""
	}
	if IsIPHashToken(ip) {
		return ip
	}
	return ""
}
