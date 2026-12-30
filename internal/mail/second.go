package mail

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	netmail "net/mail"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Second sends a message with a code or link once more, over SMTP, when Twilio says that it did
// not arrive. A nil Second keeps nothing and sends nothing.
type Second struct {
	smtp *Settings
	key  []byte
}

// SetFallback takes the content of the files that config.EmailFallbackSMTPFileEnv and
// config.EmailFallbackDKIMFileEnv name, both "" for no second way. The server's certificate must
// name its host and come from roots, or with nil from the system's. Errors carry no value.
func (t *TwilioEmail) SetFallback(smtp, dkim string, roots *x509.CertPool) error {
	if smtp == "" && dkim == "" {
		return nil
	}
	if smtp == "" || dkim == "" {
		return errors.New(config.EmailFallbackSMTPFileEnv + " and " + config.EmailFallbackDKIMFileEnv + " must be set together")
	}
	s, err := ParseHostedSMTP(smtp)
	if err != nil {
		return errors.New(config.EmailFallbackSMTPFileEnv + ": " + err.Error())
	}
	if s.Username == "" || s.Password == "" || strings.ContainsAny(s.From, "\r\n") {
		return errors.New(config.EmailFallbackSMTPFileEnv + ": username, password and a one-line from are required")
	}
	if s.dkim, err = parseDKIM(dkim); err != nil {
		return errors.New(config.EmailFallbackDKIMFileEnv + ": " + err.Error())
	}
	from, _ := netmail.ParseAddress(s.From) // Validate parsed it
	s.domain = from.Address[strings.LastIndex(from.Address, "@")+1:]
	if s.dkim.domain != s.domain {
		return errors.New(config.EmailFallbackDKIMFileEnv + ": domain must be the one of the sender in " + config.EmailFallbackSMTPFileEnv)
	}
	s.tlsConfig = &tls.Config{ServerName: s.Host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	s.From = from.String()
	t.fallback = s
	return nil
}

// Second is the second way for this sender's mail, nil when the deployment has none.
func (t *TwilioEmail) Second(key []byte) *Second {
	if t == nil || t.fallback == nil {
		return nil
	}
	return &Second{smtp: t.fallback, key: key}
}

// kept is a message as Seal keeps it.
type kept struct {
	To, Subject, Body string
	At                time.Time
}

// Seal is the message as it is kept until its result is known. proof is the hash the database holds
// for the code or link in it; a message without one has no second try.
func (s *Second) Seal(operation, proof string, d Delivery) *store.SecondMail {
	if s == nil || proof == "" || operation == "" {
		return nil
	}
	raw, err := json.Marshal(kept{d.To, d.Subject, d.Body, time.Now().UTC()})
	if err == nil {
		var sealed string
		if sealed, err = crypto.Seal(s.key, store.SealSecondMail, operation, raw); err == nil {
			return &store.SecondMail{Proof: proof, Sealed: sealed}
		}
	}
	log.Printf("email: %s: cannot be kept for a second try", operation)
	return nil
}

// Send sends what Seal kept, once. The caller must have made sure that nobody else does.
func (s *Second) Send(operation, sealed string) error {
	raw, err := crypto.Open(s.key, store.SealSecondMail, operation, sealed)
	if err != nil {
		return err
	}
	var d kept
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	return s.smtp.Send("", d.To, d.Subject, "The first mail with this message did not arrive, so this is a second try. Any time limit below counts from "+
		d.At.Format("15:04 UTC on 2 January 2006")+".\r\n\r\n"+d.Body)
}
