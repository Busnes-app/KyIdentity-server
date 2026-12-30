// Package mail sends the few transactional messages KySignOn needs (activation and
// password reset links) over SMTP with TLS. Settings live encrypted in system_settings;
// the password is never returned to a browser.
package mail

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const settingKey = store.MailSettingKey

// Settings is the SMTP configuration an administrator enters. Password is write-only
// on the wire: it is stored here for sending and dropped by View.
type Settings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	From     string `json:"from"`
	Security string `json:"security"` // "tls" (implicit, usually 465) or "starttls" (usually 587)

	tlsConfig *tls.Config
	// email replaces SMTP for the deployment's Twilio Email sender.
	email DeliverySender
	// results keeps the operations of messages email accepted; nil keeps none.
	results resultRecorder
	// second keeps a message with a code or link for its second try; nil keeps none.
	second *Second
	// domain names this server in the greeting and in the Message-ID; empty sends neither.
	domain string
	// dkim signs the message; nil sends it unsigned.
	dkim *dkimKey
}

// View is what the browser sees: everything but the password, plus whether one is set.
type View struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	From        string `json:"from"`
	Security    string `json:"security"`
	HasPassword bool   `json:"hasPassword"`
	Configured  bool   `json:"configured"`
}

func (s *Settings) View() View {
	if s == nil {
		return View{Security: "starttls", Port: 587}
	}
	return View{Host: s.Host, Port: s.Port, Username: s.Username, From: s.From, Security: s.Security, HasPassword: s.Password != "", Configured: true}
}

// Validate rejects anything that could not send: a missing host, a port outside range,
// an unparseable sender, or a transport that is not TLS.
func (s *Settings) Validate() error {
	s.Host, s.Username, s.From = strings.TrimSpace(s.Host), strings.TrimSpace(s.Username), strings.TrimSpace(s.From)
	if s.Host == "" || strings.ContainsAny(s.Host, " /\\") {
		return store.InputError("host is required")
	}
	if s.Port < 1 || s.Port > 65535 {
		return store.InputError("port must be between 1 and 65535")
	}
	if _, err := netmail.ParseAddress(s.From); err != nil {
		return store.InputError("from must be a valid email address")
	}
	if s.Security != "tls" && s.Security != "starttls" {
		return store.InputError("security must be tls or starttls")
	}
	return nil
}

// Load reads the stored settings; nil means mail delivery is not configured.
func Load(s store.Settings, key []byte) (*Settings, error) {
	enc, err := s.GetSetting(settingKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := crypto.Open(key, store.SealMail, settingKey, enc)
	if err != nil {
		return nil, err
	}
	var out Settings
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Save stores validated settings. An empty password keeps the stored one only while the
// relay it authenticates to is unchanged; pointing the settings elsewhere requires the
// password again, so the stored credential can never be replayed to a chosen host.
func Save(s store.Settings, key []byte, in *Settings) error {
	if err := in.Validate(); err != nil {
		return err
	}
	if in.Password == "" {
		current, err := Load(s, key)
		if err != nil {
			return err
		}
		if current != nil && current.Password != "" {
			if current.Host != in.Host || current.Port != in.Port || current.Username != in.Username || current.Security != in.Security {
				return store.InputError("enter the password again when the relay, port, username or transport changes")
			}
			in.Password = current.Password
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	enc, err := crypto.Seal(key, store.SealMail, settingKey, raw)
	if err != nil {
		return err
	}
	return s.SetSetting(settingKey, enc)
}

func Clear(s store.Settings) error { return s.DeleteSetting(settingKey) }

const dialTimeout = 10 * time.Second

// For is Send for messages of one kind.
func (s *Settings) For(kind Kind) func(to, subject, body string) error {
	return func(to, subject, body string) error { return s.Send(kind, to, subject, body) }
}

// Send is SendCode for a message without a code or link.
func (s *Settings) Send(kind Kind, to, subject, body string) error {
	return s.SendCode(kind, "", to, subject, body)
}

// SendCode delivers one plain-text message. proof is the hash the database holds for the code or
// link in it, which decides whether a second try is still of use. The transport is always TLS: implicit for
// "tls", negotiated for "starttls", and a server without STARTTLS is refused rather than
// talked to in the clear.
func (s *Settings) SendCode(kind Kind, proof, to, subject, body string) error {
	if s == nil {
		return ErrNotConfigured
	}
	if s.email != nil {
		operation, err := submitOnce(s.email, to, subject, body)
		if err == nil {
			s.record(kind, operation, s.second.Seal(operation, proof, Delivery{To: to, Subject: subject, Body: body}))
		}
		return err
	}
	if _, err := netmail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
		return errors.New("invalid recipient")
	}
	if strings.ContainsAny(subject, "\r\n") {
		return errors.New("invalid subject")
	}
	tlsCfg := s.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	}
	addr := net.JoinHostPort(s.Host, fmt.Sprint(s.Port))
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if s.Security == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	extra := ""
	if s.domain != "" {
		if err := c.Hello(s.domain); err != nil {
			return err
		}
		id, err := crypto.GenerateRandomHex(16)
		if err != nil {
			return err
		}
		encoding := "8bit"
		if s.dkim != nil {
			// A server on the way may recode anything else, which would break the signature.
			encoding = "quoted-printable"
			subject = mime.QEncoding.Encode("utf-8", subject)
			var b strings.Builder
			q := quotedprintable.NewWriter(&b)
			_, _ = q.Write([]byte(body)) // a strings.Builder takes everything
			_ = q.Close()
			body = b.String()
		}
		extra = "Message-ID: <" + id + "@" + s.domain + ">\r\nContent-Transfer-Encoding: " + encoding + "\r\n"
	}
	if s.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return err
		}
	}
	// The envelope takes the bare address; the display name belongs in the header only.
	from, err := netmail.ParseAddress(s.From)
	if err != nil {
		return err
	}
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n%sContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.From, to, subject, time.Now().UTC().Format(time.RFC1123Z), extra, body))
	if s.dkim != nil {
		if msg, err = s.dkim.sign(msg); err != nil {
			return errors.New("cannot sign the message")
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server has taken the message; how the connection ends changes nothing.
	_ = c.Quit()
	return nil
}

// ErrNotConfigured: there is no relay to send with. SafeError keeps its text.
var ErrNotConfigured = errors.New("mail delivery is not configured")

// SafeError returns a PII-free classification of a mail delivery error for logs and
// audit rows. Remote SMTP reply text (*textproto.Error) often echoes recipient addresses,
// so only its numeric status code is preserved.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrNotConfigured) {
		return ErrNotConfigured.Error()
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Sprintf("smtp_%d", te.Code)
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return "smtp_certificate"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "smtp_timeout"
	}
	return "mail_delivery_failed"
}
