package mail

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/textproto"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Direct is the deployment's own SMTP server as the main way for system mail. It sends every
// message at most once at a time, says how each attempt ended, and has no other way to fall back to.
type Direct struct {
	smtp   *Settings
	origin string
}

// handovers counts for the whole process: the server and the sync engine each send on their own.
var handovers = struct {
	sync.Mutex
	n map[Handover]uint64
}{n: map[Handover]uint64{}}

// Handover is one kind of message and how handing it to the SMTP server ended.
type Handover struct {
	Kind   Kind
	Result string
}

// How handing a message over ended. Accepted says that the server took it, not that it arrived; not
// sent, that it can be tried again; refused, that it can't.
const (
	HandoverAccepted = "accepted"
	HandoverNotSent  = "not_sent"
	HandoverRefused  = "refused"
	HandoverUnknown  = "unknown"
)

// HandoverResults is every result, for the metrics.
var HandoverResults = []string{HandoverAccepted, HandoverNotSent, HandoverRefused, HandoverUnknown}

// ErrQueued: not sent yet, and tried again until it is or is of no use any more.
var ErrQueued = errors.New("not sent yet; it is tried again")

// DeploymentSMTP builds the main way from the two hosted SMTP files, or nil without a signing key:
// an unsigned KYIDENTITY_HOSTED_SMTP_FILE keeps its plain path. origin is this server's own
// address, the only one a message links to; roots is nil but in tests.
func DeploymentSMTP(smtp, dkim, origin string, roots *x509.CertPool) (*Direct, error) {
	if dkim == "" {
		return nil, nil
	}
	s, err := signedSMTP(envPair{config.HostedSMTPFileEnv, config.HostedSMTPDKIMFileEnv}, smtp, dkim, roots)
	if err != nil {
		return nil, err
	}
	return &Direct{smtp: s, origin: origin}, nil
}

// mailQueue keeps messages the server didn't take yet.
type mailQueue interface {
	QueueMail(m store.QueuedMail) error
	FinishMail(id, result string) error
	BeginNotice(id, user string) error
	NoticeNotSent(id string) error
	Links
}

// Links says whether the code or link with a hash still works.
type Links interface {
	LinkWorks(proof string) (bool, error)
}

// sealedQueue is a mailQueue and the key its messages are sealed with.
type sealedQueue struct {
	mailQueue
	key []byte
}

var _ mailQueue = (*store.Store)(nil)

// Source serves every message through d. What d can't send yet waits in q, sealed with key.
func (d *Direct) Source(q mailQueue, key []byte) Source {
	settings := *d.smtp
	settings.direct, settings.queue = d, &sealedQueue{q, key}
	return func() (*Settings, error) { return &settings, nil }
}

// Submit makes one attempt. Its error matches store.ErrMailLater when the message was not taken and
// can be tried again (with store.ErrMailRouteDown when no other message would get through either),
// ErrEmailRefused when the server will never take it, and ErrEmailUncertain when it may have been
// taken. A 5xx that begins with 5.7., a refusal by policy, can be tried again. A code or link that
// links says was replaced or used while the server was reached is refused.
// The log names the Message-ID, which is the same at every attempt, and never a contact.
func (d *Direct) Submit(ctx context.Context, links Links, id string, m Envelope) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(store.ErrMailLater, store.ErrMailRouteDown, err)
	}
	brand := kyMail
	if config.HostedBuild {
		brand = krotriMail
	}
	id = messageID(id, m)
	var at stage
	page, err := mailHTML(brand, d.origin, m.Subject, m.Body)
	if err != nil {
		err = errUnsendable
	} else {
		smtp := *d.smtp
		if m.Proof != "" {
			smtp.links, smtp.proof = links, m.Proof
		}
		at, err = smtp.transmit(id, m.To, m.Subject, m.Body, page)
	}
	err = classify(at, err)
	result := HandoverAccepted
	switch {
	case err == nil:
		log.Printf("email: delivery %s (%s) accepted", id, m.Kind)
	case errors.Is(err, ErrEmailUncertain):
		result = HandoverUnknown
		log.Printf("email: delivery %s (%s): it is not known whether it was sent: %s", id, m.Kind, SafeError(err))
	default:
		result = HandoverRefused
		if errors.Is(err, store.ErrMailLater) {
			result = HandoverNotSent
		}
		log.Printf("email: delivery %s (%s) not sent: %s", id, m.Kind, SafeError(err))
	}
	handovers.Lock()
	handovers.n[Handover{m.Kind, result}]++
	handovers.Unlock()
	return err
}

// messageID tells the server's own queue how long a message is worth a try: c- marks a code or link
// that works for an hour at most, m- anything else, invitations included. Nothing in it is about
// the person.
func messageID(id string, m Envelope) string {
	if (m.Proof != "" || m.Code != "") && m.Kind != Invitation {
		return "c-" + id
	}
	return "m-" + id
}

// Handovers counts the attempts since this process started.
func Handovers() map[Handover]uint64 {
	handovers.Lock()
	defer handovers.Unlock()
	return maps.Clone(handovers.n)
}

// sendError adds what the error of an attempt means to it.
type sendError struct {
	err   error
	means []error
}

func (e *sendError) Error() string   { return e.err.Error() }
func (e *sendError) Unwrap() []error { return append([]error{e.err}, e.means...) }

// classify says what an attempt that failed at a stage means for the message.
func classify(at stage, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errUnsendable) {
		return &sendError{err, []error{ErrEmailRefused, store.ErrMailRefused}}
	}
	var answer *textproto.Error
	answered := errors.As(err, &answer) && answer.Code >= 400 && answer.Code <= 599
	down := &sendError{err, []error{store.ErrMailLater, store.ErrMailRouteDown}}
	switch {
	case at == stageText && !answered:
		return &sendError{err, []error{ErrEmailUncertain, store.ErrMailUnknown}}
	case !answered || answer.Code == 421 || at == stageConnect:
		return down
	case answer.Code >= 500 && at != stageSender && !strings.HasPrefix(answer.Msg, "5.7."):
		return &sendError{err, []error{ErrEmailRefused, store.ErrMailRefused}}
	}
	// A refused sender, or a refusal by policy (RFC 3463, 5.7.x), is about this deployment and not
	// about the message: the server may be closed to it for now.
	return &sendError{err, []error{store.ErrMailLater}}
}

// Safe is err with only its SafeError as text, for a place that stores it. It still says whether
// to try again.
func Safe(err error) error {
	safe := &sendError{err: errors.New(SafeError(err))}
	for _, means := range []error{store.ErrMailLater, store.ErrMailRouteDown, store.ErrMailRefused, store.ErrMailUnknown} {
		if errors.Is(err, means) {
			safe.means = append(safe.means, means)
		}
	}
	return safe
}

// Outcome is what Store.FinishMail records for the error of an attempt.
func Outcome(err error) string {
	switch {
	case err == nil:
		return store.MailAccepted
	case errors.Is(err, ErrEmailUncertain):
		return store.MailUnknown
	case errors.Is(err, store.ErrMailLater):
		return store.MailLater
	}
	return store.MailRefused
}

// To is s for a notice to one account. Through Direct such a notice waits up to a day for a server
// that doesn't take it yet; every other way ignores the account.
func (s *Settings) To(user string) *Settings {
	if s == nil || s.direct == nil {
		return s
	}
	c := *s
	c.user = user
	return &c
}

// Once is s for one message of a queue that sends its own. Through Direct every attempt with it has the
// same Message-ID, and none follows one that may have sent it, even if the server stopped before it
// could say so. Every other way ignores it.
func (s *Settings) Once(from store.NoticeSource) *Settings {
	if s == nil || s.direct == nil {
		return s
	}
	c := *s
	c.source = from
	return &c
}

// noticeID is a source as a Message-ID, which only this deployment can work out.
func noticeID(key []byte, source string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("mail notice\x00" + source))
	id, _ := uuid.FromBytes(mac.Sum(nil)[:16]) // 16 bytes always are one
	return id.String()
}

func (s *Settings) sendOnce(m Envelope) error {
	id := noticeID(s.queue.key, s.source.ID)
	if err := s.queue.BeginNotice(id, s.source.User); errors.Is(err, store.ErrMailUnknown) {
		log.Printf("email: delivery %s (%s) not repeated: an earlier attempt may have sent it", messageID(id, m), m.Kind)
		return &sendError{err, []error{ErrEmailUncertain}}
	} else if err != nil {
		return &sendError{fmt.Errorf("mail queue: %w", err), []error{store.ErrMailLater}}
	}
	err := s.direct.Submit(context.Background(), s.queue, id, m)
	if errors.Is(err, store.ErrMailLater) || errors.Is(err, store.ErrMailRefused) {
		if derr := s.queue.NoticeNotSent(id); derr != nil {
			log.Printf("email: delivery %s: cannot record that it was not sent", id)
		}
	}
	return err
}

// sendDirect sends through Direct. A message with a code or link, or a notice To an account, is put
// in the queue first, as an attempt already under way: whatever happens to this process, no other
// one sends it while it may have gone out.
func (s *Settings) sendDirect(kind Kind, proof, to, subject, body string) error {
	id := uuid.NewString()
	m := Envelope{To: to, Subject: subject, Body: body, Kind: kind, Proof: proof}
	if s.source.ID != "" {
		return s.sendOnce(m)
	}
	if proof == "" && s.user == "" {
		return s.direct.Submit(context.Background(), s.queue, id, m)
	}
	sealed, err := SealEnvelope(s.queue.key, id, m)
	if err != nil {
		return err
	}
	if err := s.queue.QueueMail(store.QueuedMail{ID: id, User: s.user, Proof: proof, Sealed: sealed}); err != nil {
		return fmt.Errorf("mail queue: %w", err)
	}
	err = s.direct.Submit(context.Background(), s.queue, id, m)
	if ferr := s.queue.FinishMail(id, Outcome(err)); ferr != nil {
		log.Printf("email: delivery %s: cannot record its outcome", id)
		if errors.Is(err, store.ErrMailLater) {
			return &sendError{err, []error{ErrEmailRefused}} // nobody tries it again
		}
		return err
	}
	if errors.Is(err, store.ErrMailLater) {
		return &sendError{err, []error{ErrQueued}}
	}
	return err
}

// Envelope is a queued message before it is sealed.
type Envelope struct {
	To      string `json:"to"`
	Subject string `json:"subject,omitempty"`
	Body    string `json:"body"`
	Code    string `json:"code,omitempty"`
	ProofID string `json:"proofId,omitempty"`
	// Kind is empty in a message queued before it was added.
	Kind Kind `json:"kind,omitempty"`
	// Proof is the hash the database holds for the code or link in an email.
	Proof string `json:"proof,omitempty"`
}

const sealQueued = "recovery_message"

// SealEnvelope encrypts a message for the queue; it opens only under the same id.
func SealEnvelope(key []byte, id string, e Envelope) (string, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return crypto.Seal(key, sealQueued, id, raw)
}

// OpenEnvelope opens what SealEnvelope sealed.
func OpenEnvelope(key []byte, id, sealed string) (Envelope, error) {
	var e Envelope
	raw, err := crypto.Open(key, sealQueued, id, sealed)
	if err == nil {
		err = json.Unmarshal(raw, &e)
	}
	return e, err
}

// WriteHandovers writes how handing messages over went, for the metrics.
func WriteHandovers(w io.Writer) {
	counts := Handovers()
	for _, kind := range Kinds {
		for _, result := range HandoverResults {
			fmt.Fprintf(w, "kyidentity_mail_handovers{kind=%q,result=%q} %d\n", kind, result, counts[Handover{kind, result}])
		}
	}
}
