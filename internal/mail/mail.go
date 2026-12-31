// Package mail sends the few transactional messages KySignOn needs (activation and
// password reset links) over SMTP with TLS. Settings live encrypted in system_settings;
// the password is never returned to a browser.
package mail

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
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
	// direct replaces both for a deployment whose own SMTP server is the main way, and queue keeps
	// what that server didn't take yet.
	direct *Direct
	queue  *sealedQueue
	// user is whom a queued notice is for (To).
	user string
	// source names the message of a queue that sends its own (Once).
	source store.NoticeSource
	// With links set, a message counts as sent only if they say that proof still works once its text
	// is written: otherwise the server is never told that the message is complete, so it drops it.
	links Links
	proof string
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
	if s.direct != nil {
		return s.sendDirect(kind, proof, to, subject, body)
	}
	if s.email != nil {
		operation, err := submitOnce(s.email, to, subject, body)
		if err == nil {
			s.record(kind, operation, s.second.Seal(operation, proof, Delivery{To: to, Subject: subject, Body: body}))
		}
		return err
	}
	id, err := crypto.GenerateRandomHex(16)
	if err != nil {
		return err
	}
	_, err = s.transmit(id, to, subject, body, "")
	return err
}

// stage is how far a message got when transmit failed.
type stage int

const (
	stageConnect stage = iota // connecting, TLS, greeting or login: nothing about the message yet
	stageSender               // the sender was named, the same for every message
	stageMessage              // the recipient was named, and the server has not been given a whole message
	stageText                 // the text went out, wholly or in part, without a clear answer
)

// errUnsendable is a message no server could take.
var errUnsendable = errors.New("the message can't be sent")

// transmit hands one message to the SMTP server, once. id becomes the local part of the Message-ID
// when the settings name a domain. page is the HTML part; "" sends plain text only.
func (s *Settings) transmit(id, to, subject, body, page string) (stage, error) {
	if _, err := netmail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
		return stageConnect, fmt.Errorf("invalid recipient: %w", errUnsendable)
	}
	if strings.ContainsAny(subject, "\r\n") {
		return stageConnect, fmt.Errorf("invalid subject: %w", errUnsendable)
	}
	// The envelope takes the bare address; the display name belongs in the header only.
	from, err := netmail.ParseAddress(s.From)
	if err != nil {
		return stageConnect, err
	}
	msg, err := s.message(id, to, subject, body, page)
	if err != nil {
		return stageConnect, err
	}
	tlsCfg := s.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	}
	addr := net.JoinHostPort(s.Host, fmt.Sprint(s.Port))
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return stageConnect, err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if s.Security == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		conn.Close()
		return stageConnect, err
	}
	defer c.Close()
	if s.domain != "" {
		if err := c.Hello(s.domain); err != nil {
			return stageConnect, err
		}
	}
	if s.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return stageConnect, errors.New("server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return stageConnect, err
		}
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return stageConnect, err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return stageSender, err
	}
	if err := c.Rcpt(to); err != nil {
		return stageMessage, err
	}
	w, err := c.Data()
	if err != nil {
		return stageMessage, err
	}
	if _, err := w.Write(msg); err != nil {
		return stageText, err
	}
	// As late as it can be: the server takes nothing before the final dot, which only Close writes.
	// Going without it drops the connection, and the text with it.
	if s.links != nil {
		works, err := s.links.LinkWorks(s.proof)
		if err == nil && !works {
			err = errUnsendable
		}
		if err != nil {
			return stageMessage, err
		}
	}
	if err := w.Close(); err != nil {
		return stageText, err
	}
	// The server has taken the message; how the connection ends changes nothing.
	_ = c.Quit()
	return stageText, nil
}

// message is the message as it goes over the wire, signed when there is a key. to and subject are
// one line each (transmit), so neither can add a header or end the headers early. The body is text
// under its own content type, whoever wrote it: the client doubles a leading dot, and nothing in it
// is read as a header or an address.
func (s *Settings) message(id, to, subject, body, page string) ([]byte, error) {
	extra, kind := "", "text/plain; charset=utf-8"
	if s.domain != "" {
		extra = "Message-ID: <" + id + "@" + s.domain + ">\r\n"
		if s.dkim == nil {
			extra += "Content-Transfer-Encoding: 8bit\r\n"
		}
	}
	if s.dkim != nil {
		// A server on the way may recode anything else, which would break the signature.
		subject = mime.QEncoding.Encode("utf-8", subject)
		if page == "" {
			extra += "Content-Transfer-Encoding: quoted-printable\r\n"
			body = quotedPrintable(body)
		} else {
			var parts strings.Builder
			w := multipart.NewWriter(&parts)
			for _, p := range [][2]string{{kind, body}, {"text/html; charset=utf-8", page}} { // the last one is preferred
				part, err := w.CreatePart(textproto.MIMEHeader{"Content-Type": {p[0]}, "Content-Transfer-Encoding": {"quoted-printable"}})
				if err != nil {
					return nil, err
				}
				_, _ = io.WriteString(part, quotedPrintable(p[1])) // a strings.Builder takes everything
			}
			_ = w.Close()
			kind, body = `multipart/alternative; boundary="`+w.Boundary()+`"`, parts.String()
		}
	}
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n%sContent-Type: %s\r\n\r\n%s\r\n",
		s.From, to, subject, time.Now().UTC().Format(time.RFC1123Z), extra, kind, body))
	if s.dkim != nil {
		signed, err := s.dkim.sign(msg)
		if err != nil {
			return nil, errors.New("cannot sign the message")
		}
		msg = signed
	}
	return msg, nil
}

func quotedPrintable(text string) string {
	var b strings.Builder
	q := quotedprintable.NewWriter(&b)
	_, _ = io.WriteString(q, text) // a strings.Builder takes everything
	_ = q.Close()
	return b.String()
}

// ErrNotConfigured: there is no relay to send with. SafeError keeps its text.
var ErrNotConfigured = errors.New("mail delivery is not configured")

// SafeError returns a PII-free classification of a mail delivery error for logs and
// audit rows. Remote SMTP reply text (*textproto.Error) often echoes recipient addresses,
// so only its numeric status code is preserved. not_sent_yet_ begins one of a message that is tried
// again.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrNotConfigured) {
		return ErrNotConfigured.Error()
	}
	if errors.Is(err, ErrQueued) {
		return "not_sent_yet_" + safeCause(err)
	}
	return safeCause(err)
}

func safeCause(err error) string {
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
