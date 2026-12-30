package mail

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Kind says what a message is for. It is all that is kept about one besides Twilio's operation
// ID, when it was sent and what became of it.
type Kind string

const (
	SignupCode    Kind = "signup_code"
	Recovery      Kind = "recovery"
	PasswordReset Kind = "password_reset"
	Invitation    Kind = "invitation"
	DeletionCode  Kind = "deletion_code"
	AccessRequest Kind = "access_request"
	Notice        Kind = "notice"
	Alert         Kind = "alert"
	Test          Kind = "test"
)

// Kinds is every kind, for the metrics.
var Kinds = []Kind{SignupCode, Recovery, PasswordReset, Invitation, DeletionCode, AccessRequest, Notice, Alert, Test}

// CodeKinds is every kind with a code or link, the ones a second try is for.
var CodeKinds = []Kind{SignupCode, Recovery, PasswordReset, Invitation, DeletionCode}

// resultRecorder keeps the operation of an accepted message, so that its result is looked up.
type resultRecorder interface {
	RecordMailResult(kind, operation string, second *store.SecondMail) error
}

var _ resultRecorder = (*store.Store)(nil)

// record never fails the send: the message is on its way.
func (s *Settings) record(kind Kind, operation string, second *store.SecondMail) {
	if s.results == nil {
		return
	}
	if err := s.results.RecordMailResult(string(kind), operation, second); err != nil {
		log.Printf("email: %s: its result won't be looked up: %v", operation, err)
	}
}

// Result is what the counters of a message to one recipient say: MailUndelivered, MailDelivered,
// or "" while Twilio doesn't know yet. Only these counters decide: the status COMPLETED and the
// counter "sent" also stand for a message that was refused. "opened" is there only with open
// tracking, so it counts just where the others say nothing.
func (o EmailOperation) Result() string {
	switch {
	case o.Stats == nil:
		return ""
	case o.Stats.Undelivered > 0 || o.Stats.Failed > 0:
		return store.MailUndelivered
	case o.Stats.Delivered > 0 || o.Stats.Opened > 0:
		return store.MailDelivered
	}
	return ""
}

// ReadError is an answer without an operation in it.
type ReadError struct {
	Status int
	// RetryAfter is how long Twilio asks to wait, 0 when it doesn't say.
	RetryAfter time.Duration
}

// retryAfter reads a Retry-After header, seconds or a date. More than MailResultWait is cut to
// that: by then no message is asked about any more, and one bad answer can't end the reads.
func retryAfter(header string) time.Duration {
	wait := store.MailResultWait
	if seconds, err := strconv.ParseInt(header, 10, 64); err == nil {
		if seconds < int64(wait/time.Second) {
			wait = time.Duration(seconds) * time.Second
		}
	} else if at, err := http.ParseTime(header); err == nil {
		wait = min(wait, time.Until(at))
	} else {
		return 0
	}
	return max(wait, 0)
}

func (e *ReadError) Error() string {
	return fmt.Sprintf("email: cannot read operation: status %d", e.Status)
}

// Refused: the key may not read operations.
func (e *ReadError) Refused() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden
}
