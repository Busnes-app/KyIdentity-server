package config

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/Busnes-app/kyidentity-server/internal/sms"
)

// The Twilio Email API key and sender, one mounted Secret file each.
const (
	EmailKeySIDFileEnv    = "KYIDENTITY_EMAIL_KEY_SID_FILE"
	EmailKeySecretFileEnv = "KYIDENTITY_EMAIL_KEY_SECRET_FILE"
	EmailFromFileEnv      = "KYIDENTITY_EMAIL_FROM_FILE"
)

// EmailConfig is the deployment's Twilio Email sender. The secret has no exported field, so
// nothing that prints or marshals a Config carries it.
type EmailConfig struct {
	KeySID, From string
	secret       string
}

func (e *EmailConfig) Secret() string { return e.secret }

// loadEmail reads all three files or none. No error names a value.
func loadEmail(tenancy string, verify *sms.Config) (*EmailConfig, error) {
	names := []string{EmailKeySIDFileEnv, EmailKeySecretFileEnv, EmailFromFileEnv}
	var values []string
	for _, name := range names {
		if path := os.Getenv(name); path != "" {
			v, err := readEmailFile(path)
			if err != nil {
				return nil, errors.New(name + ": " + err.Error())
			}
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) != len(names) || tenancy != "multi" {
		return nil, errors.New(strings.Join(names, ", ") + " are for multi-tenant mode, all three together")
	}
	if verify.SharesKey(values[0], values[1]) {
		return nil, errors.New(EmailKeySIDFileEnv + ": Twilio Email needs its own API key, never the Verify key")
	}
	return &EmailConfig{KeySID: values[0], secret: values[1], From: values[2]}, nil
}

func readEmailFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open the file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return "", errors.New("expected a regular file readable only by owner or group and writable only by owner")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 513))
	v := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 512 || v == "" {
		return "", errors.New("expected a nonempty file of at most 512 bytes")
	}
	return v, nil
}
