package mail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	netmail "net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// DeliverySender submits one caller-identified delivery. Callers must durably fence its
// ID before submission; an unknown outcome is never permission to submit it again.
type DeliverySender interface {
	Submit(context.Context, Delivery) (Submission, error)
}

type Delivery struct{ ID, To, Subject, Body string }
type Submission struct{ OperationID string }

// SMTPDelivery preserves the self-hosted TLS SMTP transport.
type SMTPDelivery struct{ Settings *Settings }

func (s SMTPDelivery) Submit(ctx context.Context, d Delivery) (Submission, error) {
	if err := ctx.Err(); err != nil {
		return Submission{}, err
	}
	return Submission{}, s.Settings.Send("", d.To, d.Subject, d.Body)
}

var ErrEmailUncertain = errors.New("email: submission outcome unknown; do not resubmit")
var ErrEmailRefused = errors.New("email: submission refused")
var emailOperationID = regexp.MustCompile(`^comms_operation_[0-7][a-hjkmnpqrstv-z0-9]{25,34}$`)
var emailDeliveryID = regexp.MustCompile(`^[a-zA-Z0-9._~-]{1,128}$`)
var emailKeyID = regexp.MustCompile(`^SK[a-fA-F0-9]{32}$`)

// submitOnce sends one message under a fresh delivery ID, the only submission it ever gets.
// The log names the delivery and the operation, never a contact.
func submitOnce(d DeliverySender, to, subject, body string) (operation string, err error) {
	id, err := crypto.GenerateRandomHex(16)
	if err != nil {
		return "", err
	}
	sub, err := d.Submit(context.Background(), Delivery{ID: id, To: to, Subject: subject, Body: body})
	if err != nil {
		log.Printf("email: delivery %s: %v", id, err)
		return "", err
	}
	log.Printf("email: delivery %s accepted as %s", id, sub.OperationID)
	return sub.OperationID, nil
}

// TwilioEmail is the native REST boundary, not SendGrid or SMTP. It has no send retry loop.
type TwilioEmail struct {
	key, secret string
	from        *netmail.Address
	origin      string
	client      *http.Client
	// fallback is the SMTP server for second tries, nil without one.
	fallback *Settings
}

// NewTwilioEmail: origin is this server's own address, the only one a message links to.
func NewTwilioEmail(key, secret, from, origin string, transport http.RoundTripper) (*TwilioEmail, error) {
	address, err := netmail.ParseAddress(from)
	if err != nil || strings.ContainsAny(from, "\r\n") || address.Name == "" || !emailKeyID.MatchString(key) || len(secret) < 16 || len(secret) > 256 || strings.ContainsAny(secret, "\r\n\x00") {
		return nil, errors.New("email: invalid deployment configuration")
	}
	return &TwilioEmail{key: key, secret: secret, from: address, origin: origin, client: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (t *TwilioEmail) Submit(ctx context.Context, d Delivery) (Submission, error) {
	to, err := netmail.ParseAddress(d.To)
	if err != nil || to.Name != "" || strings.ContainsAny(d.To+d.Subject, "\r\n") || !emailDeliveryID.MatchString(d.ID) || len(d.Body) > 256<<10 {
		return Submission{}, ErrEmailRefused
	}
	brand := kyMail
	if config.HostedBuild {
		brand = krotriMail
	}
	page, err := mailHTML(brand, t.origin, d.Subject, d.Body)
	if err != nil {
		return Submission{}, ErrEmailRefused
	}
	type address struct {
		Address   string            `json:"address"`
		Name      string            `json:"name,omitempty"`
		Variables map[string]string `json:"variables,omitempty"`
	}
	body := struct {
		From    address           `json:"from"`
		To      []address         `json:"to"`
		Content map[string]string `json:"content"`
		Tags    map[string]string `json:"tags"`
	}{
		From: address{Address: t.from.Address, Name: t.from.Name}, To: []address{{Address: to.Address, Variables: map[string]string{"ky_subject": d.Subject, "ky_text": d.Body, "ky_html": page}}}, Content: map[string]string{"subject": "{{ ky_subject | default: '' }}", "text": "{{ ky_text | default: '' }}", "html": "{{ ky_html | default: '' }}"}, Tags: map[string]string{"ky_delivery": d.ID},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Submission{}, ErrEmailRefused
	}
	response, status, _, err := t.request(ctx, http.MethodPost, "/Emails", string(raw))
	if err != nil {
		return Submission{}, ErrEmailUncertain
	}
	if status >= 400 && status < 500 && status != http.StatusRequestTimeout {
		return Submission{}, ErrEmailRefused
	}
	if status != http.StatusAccepted {
		return Submission{}, ErrEmailUncertain
	}
	var out struct {
		OperationID string `json:"operationId"`
	}
	if json.Unmarshal(response, &out) != nil || !emailOperationID.MatchString(out.OperationID) {
		return Submission{}, ErrEmailUncertain
	}
	return Submission{OperationID: out.OperationID}, nil
}

type EmailOperation struct {
	ID     string               `json:"id"`
	Status string               `json:"status"`
	Stats  *EmailOperationStats `json:"stats"`
}

type EmailOperationStats struct {
	Total       int `json:"total"`
	Recipients  int `json:"recipients"`
	Delivered   int `json:"delivered"`
	Undelivered int `json:"undelivered"`
	Failed      int `json:"failed"`
}

// Poll uses a locally retained ID and pinned host. Provider-returned URLs are never followed.
// Any other answer than the operation is a *ReadError.
func (t *TwilioEmail) Poll(ctx context.Context, id string) (EmailOperation, error) {
	if !emailOperationID.MatchString(id) {
		return EmailOperation{}, ErrEmailRefused
	}
	raw, status, header, err := t.request(ctx, http.MethodGet, "/Emails/Operations/"+id, "")
	if err != nil {
		return EmailOperation{}, errors.New("email: cannot read operation")
	}
	if status != http.StatusOK {
		wait, _ := strconv.Atoi(header.Get("Retry-After"))
		return EmailOperation{}, &ReadError{Status: status, RetryAfter: time.Duration(min(max(wait, 0), 3600)) * time.Second}
	}
	var out EmailOperation
	if json.Unmarshal(raw, &out) != nil || out.ID != id || out.Stats == nil {
		return EmailOperation{}, errors.New("email: operation attribution mismatch")
	}
	switch out.Status {
	case "SCHEDULED", "PROCESSING", "COMPLETED", "CANCELED":
	default:
		return EmailOperation{}, errors.New("email: unknown operation state")
	}
	if out.Stats.Total < 0 || out.Stats.Recipients < 0 || out.Stats.Delivered < 0 || out.Stats.Undelivered < 0 || out.Stats.Failed < 0 {
		return EmailOperation{}, errors.New("email: invalid operation counters")
	}
	return out, nil
}

func (t *TwilioEmail) request(ctx context.Context, method, path, body string) ([]byte, int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://comms.twilio.com/v1"+path, strings.NewReader(body))
	if err != nil {
		return nil, 0, nil, err
	}
	req.GetBody = nil
	req.SetBasicAuth(t.key, t.secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (32<<10)+1))
	if err != nil || len(raw) > 32<<10 {
		return nil, resp.StatusCode, nil, errors.New("email: unreadable provider response")
	}
	return raw, resp.StatusCode, resp.Header, nil
}
