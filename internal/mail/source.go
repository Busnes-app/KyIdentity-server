package mail

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Source returns the SMTP settings used for a delivery or a settings read.
type Source func() (*Settings, error)

// A non-nil email serves every message, whatever the other arguments say. The operations it answers
// with are kept in s, when s is the store.
func RuntimeSource(s store.Settings, key []byte, hosted bool, deployment string, email *TwilioEmail) Source {
	if email != nil {
		settings := &Settings{From: email.from.String(), email: email, second: email.Second(key)}
		settings.results, _ = s.(resultRecorder)
		return func() (*Settings, error) { return settings, nil }
	}
	if hosted {
		settings, err := ParseHostedSMTP(deployment)
		return func() (*Settings, error) { return settings, err }
	}
	return func() (*Settings, error) { return Load(s, key) }
}

// DeploymentEmail builds the Twilio Email sender, or nil when the deployment has none.
func DeploymentEmail(c *config.EmailConfig, issuer string) (*TwilioEmail, error) {
	if c == nil {
		return nil, nil
	}
	email, err := NewTwilioEmail(c.KeySID, c.Secret(), c.From, issuer, nil)
	if err != nil {
		return nil, err
	}
	if err := email.SetFallback(c.FallbackSMTP(), c.FallbackDKIM(), nil); err != nil {
		return nil, err
	}
	return email, nil
}

func ParseHostedSMTP(raw string) (*Settings, error) {
	if raw == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var settings Settings
	if err := dec.Decode(&settings); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one SMTP settings object")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &settings, nil
}
