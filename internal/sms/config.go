package sms

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

// Config is deployment-only; never return it from an HTTP settings view.
type Config struct {
	Service    string    `json:"serviceSid"`
	Key        string    `json:"keySid"`
	SecretFile string    `json:"secretFile"`
	Countries  Countries `json:"countries"`
	// VoiceCountries is the part of Countries that may get a call. Empty means no calls:
	// Fraud Guard doesn't cover them.
	VoiceCountries Countries `json:"voiceCountries"`
	// CountryPerDay is how many texts and calls each country but the US gets a UTC day; 0 is
	// config.DefaultRecoveryCountryPerDay.
	CountryPerDay int `json:"countryPerDay"`
	secret        string
}

func LoadConfig(path string) (*Config, error) {
	raw, err := protectedFile(path, 8192)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("verify: expected one deployment settings object")
	}
	c.Countries, err = NewCountries(c.Countries)
	if err != nil {
		return nil, err
	}
	if c.VoiceCountries, err = subset("voiceCountries", c.VoiceCountries, c.Countries); err != nil {
		return nil, err
	}
	if c.CountryPerDay < 0 || c.CountryPerDay > 2000 {
		return nil, errors.New("verify: countryPerDay must be from 1 to 2000")
	}
	c.secret, err = protectedFile(c.SecretFile, 512)
	if err != nil {
		return nil, err
	}
	if _, err = c.Client(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) Client() (*Verify, error) {
	return NewVerify(c.Service, c.Key, c.secret, c.Countries.Allows)
}

// SharesKey reports whether another sender would reuse this Verify key SID or secret.
func (c *Config) SharesKey(sid, secret string) bool {
	return c != nil && (c.Key == sid || c.secret == secret)
}

// FingerprintValue stays in memory until the replica configuration HMAC is computed.
func (c *Config) FingerprintValue() string {
	if c == nil {
		return ""
	}
	v := c.Service + "|" + c.Key + "|" + c.secret + "|" + strings.Join(c.Countries, ",")
	// A file without these keeps the value recorded before they existed, so an upgrade starts.
	if len(c.VoiceCountries) > 0 || c.CountryPerDay != 0 {
		v += "|" + strings.Join(c.VoiceCountries, ",") + "|" + strconv.Itoa(c.CountryPerDay)
	}
	return v
}

func protectedFile(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("verify: cannot open protected settings or secret file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0027 != 0 {
		return "", errors.New("verify: expected a regular file readable only by owner or group and writable only by owner")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit || len(raw) == 0 {
		return "", errors.New("verify: invalid protected file size")
	}
	return strings.TrimSpace(string(raw)), nil
}
