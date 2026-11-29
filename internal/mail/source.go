package mail

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Source returns the SMTP settings used for a delivery or a settings read.
type Source func() (*Settings, error)

func RuntimeSource(s store.Settings, key []byte, hosted bool, deployment string) Source {
	if hosted {
		settings, err := ParseHostedSMTP(deployment)
		return func() (*Settings, error) { return settings, err }
	}
	return func() (*Settings, error) { return Load(s, key) }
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
