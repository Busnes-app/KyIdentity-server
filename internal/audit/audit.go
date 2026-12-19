package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type Logger struct {
	store     *store.Store
	ipHasher  *iphash.Hasher
	ownHasher bool
	stdout    *log.Logger
	stderr    *log.Logger

	mu           sync.Mutex
	lastFailure  time.Time
	failureCount uint64
	lastError    string
}

func NewLogger(s *store.Store) *Logger {
	var h *iphash.Hasher
	own := false
	if s != nil {
		h = s.IPHasher()
	} else {
		h = iphash.New()
		own = true
	}
	return &Logger{
		store:     s,
		ipHasher:  h,
		ownHasher: own,
		stdout:    log.New(os.Stdout, "", 0),
		stderr:    log.New(os.Stderr, "", 0),
	}
}

// NewLoggerWithHasher builds a Logger sharing a caller-owned iphash.Hasher.
func NewLoggerWithHasher(s *store.Store, h *iphash.Hasher) *Logger {
	return &Logger{
		store:    s,
		ipHasher: h,
		stdout:   log.New(os.Stdout, "", 0),
		stderr:   log.New(os.Stderr, "", 0),
	}
}

// SetOutputs redirects console audit mirroring to custom writers (for tests).
func (l *Logger) SetOutputs(stdout, stderr io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if stdout != nil {
		l.stdout = log.New(stdout, "", 0)
	}
	if stderr != nil {
		l.stderr = log.New(stderr, "", 0)
	}
}

// Close releases any iphash.Hasher owned directly by this Logger. Safe to call multiple times.
func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ownHasher && l.ipHasher != nil {
		l.ipHasher.Close()
		l.ipHasher = nil
		l.ownHasher = false
	}
}

func (l *Logger) hashIP(raw string) string {
	if raw == "" {
		return ""
	}
	if store.IsIPHashToken(raw) {
		return raw
	}
	if l.store != nil {
		if h := l.store.IPHasher(); h != nil {
			return h.Hash(raw)
		}
	}
	l.mu.Lock()
	h := l.ipHasher
	l.mu.Unlock()
	if h == nil {
		return ""
	}
	return h.Hash(raw)
}

// LogEntry is the console mirror of an audit event. It carries only opaque identifiers,
// action, outcome, and (on failure/denied only) an ephemeral 24-hour keyed IP hash — never
// usernames, raw client IPs, User-Agents, or unredacted details.
type LogEntry struct {
	Timestamp  string `json:"timestamp"`
	Level      string `json:"level"`
	Action     string `json:"action"`
	ActorID    string `json:"actorId,omitempty"`
	TargetID   string `json:"targetId,omitempty"`
	TargetType string `json:"targetType,omitempty"`
	IPHash     string `json:"ipHash,omitempty"`
	Outcome    string `json:"outcome"`
	// AuditPersistError is set when the durable write failed, which makes this console line
	// the only remaining copy of the event.
	AuditPersistError string `json:"auditPersistError,omitempty"`
}

// Record writes one audit event to durable storage and to the process log.
//
// It returns the storage error rather than swallowing it. An identity authority that reports
// "credential rotated" while the durable record of who rotated it silently vanished has no
// audit trail, only the appearance of one; callers performing a security-sensitive mutation
// are expected to check this and fail closed.
func (l *Logger) Record(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome string, details map[string]any) error {
	event := l.buildEvent(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome, details)

	var storeErr error
	if l.store != nil {
		storeErr = l.store.RecordAuditEvent(event)
		l.noteResult(event.CreatedAt, storeErr)
	}
	l.emit(event, storeErr)
	return storeErr
}

// Observe records an event no mutation commits with: a denial, a failure, a sign-in. Losing
// it must not change the caller's answer, so a storage failure is logged and not returned.
func (l *Logger) Observe(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome string, details map[string]any) {
	if err := l.Record(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome, details); err != nil {
		log.Printf("audit %s not persisted: %v", action, err)
	}
}

// ObserveRow is Observe for a row already built (Prepare), such as a refused sign-in start's
// row whose handle could not be stored to carry it.
func (l *Logger) ObserveRow(row *store.AuditEvent) {
	if l == nil || row == nil {
		return
	}
	var err error
	if l.store != nil {
		err = l.store.RecordAuditEvent(row)
		l.noteResult(row.CreatedAt, err)
	}
	l.emit(row, err)
	if err != nil {
		log.Printf("audit %s not persisted: %v", row.Action, err)
	}
}

// noteResult tracks whether durable audit writes are succeeding, so readiness can report a
// server that is still serving logins while quietly keeping no record of them.
func (l *Logger) noteResult(now time.Time, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil {
		l.failureCount = 0
		l.lastError = ""
		return
	}
	l.failureCount++
	l.lastFailure = now
	l.lastError = err.Error()
}

// Health reports the state of durable audit persistence. degraded is true while the most
// recent write failed.
func (l *Logger) Health() (degraded bool, failures uint64, lastError string, lastFailure time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failureCount > 0, l.failureCount, l.lastError, l.lastFailure
}

// Pending is an audit event that has been built but not yet persisted, so a caller can
// commit it inside the same transaction as the mutation it describes.
//
// Recording the event after the mutation commits cannot make the pair atomic; it only moves
// which half is lost when the second write fails. A security mutation and the record of who
// made it belong in one commit or neither.
type Pending struct {
	Row    *store.AuditEvent
	logger *Logger
}

// Prepare builds an audit event for a mutation that will persist it in its own transaction.
// Nothing is written until the caller hands Row to a transactional store method and then
// calls Committed.
func (l *Logger) Prepare(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome string, details map[string]any) *Pending {
	return &Pending{Row: l.buildEvent(action, actorID, actorUsername, targetID, targetType, ip, userAgent, outcome, details), logger: l}
}

// Committed emits the console copy of an event whose durable row committed with its
// mutation. There is no persistence error to report: the row is already there.
func (p *Pending) Committed() {
	if p == nil || p.logger == nil {
		return
	}
	p.logger.noteResult(p.Row.CreatedAt, nil)
	p.logger.emit(p.Row, nil)
}

// Committed emits the console copy of rows a store method has already written, such as
// the refused sign-in starts the OPAQUE handle sweep records.
func (l *Logger) Committed(rows ...*store.AuditEvent) {
	if l == nil {
		return
	}
	for _, row := range rows {
		l.noteResult(row.CreatedAt, nil)
		l.emit(row, nil)
	}
}

func (l *Logger) buildEvent(action, actorID, _, targetID, targetType, ip, _, outcome string, details map[string]any) *store.AuditEvent {
	var detailsJSON string
	if details != nil {
		b, err := json.Marshal(details)
		if err != nil {
			// Detail that will not serialize must not take the whole event with it, but it
			// must not disappear unremarked either.
			detailsJSON = fmt.Sprintf(`{"audit_detail_error":%q}`, err.Error())
		} else {
			detailsJSON = string(b)
		}
	}
	ipStored := ""
	if outcome != "" && outcome != "success" {
		ipStored = l.hashIP(ip)
	}
	return &store.AuditEvent{
		ID:            uuid.New().String(),
		ActorID:       actorID,
		ActorUsername: "",
		Action:        action,
		TargetID:      targetID,
		TargetType:    targetType,
		IPAddress:     ipStored,
		UserAgent:     "",
		Outcome:       outcome,
		DetailsJSON:   detailsJSON,
		CreatedAt:     time.Now().UTC(),
	}
}

// emit writes the console copy of an event. storeErr is non-nil only on the non-atomic
// path, where the console line may be the last surviving copy.
func (l *Logger) emit(event *store.AuditEvent, storeErr error) {
	entry := LogEntry{
		Timestamp:  event.CreatedAt.Format(time.RFC3339Nano),
		Level:      "INFO",
		Action:     event.Action,
		ActorID:    event.ActorID,
		TargetID:   event.TargetID,
		TargetType: event.TargetType,
		Outcome:    event.Outcome,
	}
	if event.Outcome == "failure" || event.Outcome == "denied" {
		entry.Level = "WARN"
		entry.IPHash = l.hashIP(event.IPAddress)
	}
	if storeErr != nil {
		// Escalate: the console line is now the only surviving copy of this event.
		entry.Level = "ERROR"
		entry.AuditPersistError = storeErr.Error()
	}

	l.mu.Lock()
	out, errOut := l.stdout, l.stderr
	l.mu.Unlock()

	raw, err := json.Marshal(entry)
	if err != nil {
		// Losing the console copy too would make the failure itself invisible.
		errOut.Printf(`{"level":"ERROR","action":%q,"outcome":%q,"auditLogError":%q}`, event.Action, event.Outcome, err.Error())
		return
	}
	if entry.Level == "INFO" {
		out.Println(string(raw))
	} else {
		errOut.Println(string(raw))
	}
}
