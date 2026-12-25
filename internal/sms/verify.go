package sms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var twilioSID = regexp.MustCompile(`^[A-Z]{2}[a-fA-F0-9]{32}$`)

// Verification is delivery evidence, never authority to verify a contact or reset an account.
type Verification struct {
	SID     string `json:"sid"`
	Service string `json:"service_sid"`
	Status  string `json:"status"`
	Channel string `json:"channel"`
}

// Code carries the local challenge's code explicitly; Verify never parses message text.
type Code struct {
	To, Value, Channel string
}

// ErrRefused is a definite provider refusal. Other errors may follow a billed send.
var ErrRefused = errors.New("verify: request refused")
var ErrUncertain = errors.New("verify: outcome unknown")

// Verify uses only the deployment's service and credentials. Its client never retries POSTs.
type Verify struct {
	service, key, secret string
	client               *http.Client
	base                 string
	allowed              func(string) bool
}

func NewVerify(service, key, secret string, allowed func(string) bool, transports ...http.RoundTripper) (*Verify, error) {
	if !validSID(service, "VA") || !validSID(key, "SK") || len(secret) < 16 || len(secret) > 256 || strings.ContainsAny(secret, "\r\n\x00") || allowed == nil {
		return nil, errors.New("verify: invalid deployment configuration")
	}
	var transport http.RoundTripper
	if len(transports) > 0 {
		transport = transports[0]
	}
	return &Verify{service: service, key: key, secret: secret, allowed: allowed,
		base: "https://verify.twilio.com/v2/Services/", client: &http.Client{Timeout: 10 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func validSID(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && twilioSID.MatchString(id)
}

func validCode(code string) bool { return len(code) == 6 && strings.Trim(code, "0123456789") == "" }

func (v *Verify) Start(ctx context.Context, code Code) (Verification, error) {
	if !v.allowed(code.To) || !validCode(code.Value) || (code.Channel != "sms" && code.Channel != "call") {
		return Verification{}, ErrRefused
	}
	// No RiskCheck: it exists to override the service's Fraud Guard, whose default is on, and
	// a verification sent with it isn't held to the service's country list (Geo permissions).
	form := url.Values{"To": {code.To}, "Channel": {code.Channel}, "CustomCode": {code.Value}}
	result, err := v.post(ctx, "Verifications", form)
	if err == nil && (result.Status != "pending" || result.Channel != code.Channel) {
		err = ErrUncertain
	}
	return result, err
}

// Check reconciles a locally proven code with its exact delivery SID. Its result grants nothing.
func (v *Verify) Check(ctx context.Context, to, sid, code string) (Verification, error) {
	if !v.allowed(to) || !validSID(sid, "VE") || !validCode(code) {
		return Verification{}, ErrRefused
	}
	result, err := v.post(ctx, "VerificationCheck", url.Values{"VerificationSid": {sid}, "Code": {code}})
	if err == nil && result.SID != sid {
		err = ErrUncertain
	}
	if err == nil && result.Status != "approved" {
		err = ErrRefused
	}
	return result, err
}

func (v *Verify) post(ctx context.Context, resource string, form url.Values) (Verification, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.base+v.service+"/"+resource, strings.NewReader(form.Encode()))
	if err != nil {
		return Verification{}, ErrRefused
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(v.key, v.secret)
	resp, err := v.client.Do(req)
	if err != nil {
		return Verification{}, ErrUncertain
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout) {
		return Verification{}, ErrRefused
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return Verification{}, ErrUncertain
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || len(raw) > 16<<10 {
		return Verification{}, ErrUncertain
	}
	var out Verification
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF || !validSID(out.SID, "VE") || out.Service != v.service {
		return Verification{}, ErrUncertain
	}
	return out, nil
}
