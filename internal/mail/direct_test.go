package mail

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// scriptedSMTP is an SMTP server behind TLS that answers each command as the test says.
type scriptedSMTP struct {
	addr   string
	roots  *x509.CertPool
	mu     sync.Mutex
	answer map[string]string // by verb; "drop" closes the connection. TEXT is the end of the message
	atData func()            // runs before DATA is answered
	mails  []string
}

func startScripted(t *testing.T) *scriptedSMTP {
	t.Helper()
	cfg, roots := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &scriptedSMTP{addr: ln.Addr().String(), roots: roots}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *scriptedSMTP) say(answers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answers
}

func (s *scriptedSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	reply := func(verb, usual string) bool {
		s.mu.Lock()
		a, ok := s.answer[verb]
		s.mu.Unlock()
		if !ok {
			a = usual
		}
		if a == "drop" {
			return false
		}
		fmt.Fprint(c, a+"\r\n")
		return true
	}
	if !reply("CONNECT", "220 fake") {
		return
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.Fields(line + " -")[0])
		if verb == "DATA" && s.atData != nil {
			s.atData()
		}
		usual := map[string]string{"EHLO": "250-fake\r\n250 AUTH PLAIN", "AUTH": "235 ok", "DATA": "354 go"}[verb]
		if usual == "" {
			usual = "250 ok"
		}
		if !reply(verb, usual) {
			return
		}
		s.mu.Lock()
		_, refused := s.answer["DATA"]
		s.mu.Unlock()
		if verb != "DATA" || refused {
			continue
		}
		var b strings.Builder
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if l == ".\r\n" {
				break
			}
			b.WriteString(strings.TrimPrefix(l, "."))
		}
		s.mu.Lock()
		s.mails = append(s.mails, b.String())
		s.mu.Unlock()
		if !reply("TEXT", "250 queued") {
			return
		}
	}
}

func (s *scriptedSMTP) direct(t *testing.T) *Direct {
	t.Helper()
	host, port, _ := net.SplitHostPort(s.addr)
	smtp := fmt.Sprintf(`{"host":%q,"port":%s,"security":"tls","username":"relay-user","password":"relay-pass","from":"Krotri <no-reply@sender.example.test>"}`, host, port)
	d, err := DeploymentSMTP(smtp, dkimForTest(t, nil), "https://id.example.test", s.roots)
	if err != nil || d == nil {
		t.Fatalf("%v, %v", d, err)
	}
	return d
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	before := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(before) })
	return &b
}

// What every kind of failure means for the message, and that the counter and the log say it.
func TestDirectOutcomes(t *testing.T) {
	logged := captureLog(t)
	s := startScripted(t)
	d := s.direct(t)
	const later, down, refused, unknown = store.MailLater, "down", store.MailRefused, store.MailUnknown
	for _, tc := range []struct{ verb, answer, want string }{
		{"", "", store.MailAccepted},
		{"QUIT", "drop", store.MailAccepted}, // it was taken before
		{"CONNECT", "drop", down},
		{"CONNECT", "421 busy", down},
		{"CONNECT", "554 go away", down},
		{"AUTH", "535 to@example.test may not", down},
		{"MAIL", "drop", down},
		{"MAIL", "421 closing", down},
		{"MAIL", "452 later", later},
		{"MAIL", "550 not this sender", later}, // the same for every message, so it ends none of them
		{"RCPT", "drop", down},
		{"RCPT", "421 closing", down},
		{"RCPT", "452 over the hourly limit", later},
		{"RCPT", "550 to@example.test unknown", refused},
		{"RCPT", "550 5.1.1 no such user", refused},
		{"RCPT", "554 5.5.3 one recipient only, not 5.7.1", refused},
		{"RCPT", "554 5.7.1 not available", later}, // closed to this deployment: not about the message
		{"DATA", "554 5.7.1 not available", later},
		{"DATA", "451 later", later},
		{"DATA", "554 no", refused},
		{"DATA", "drop", down},
		{"TEXT", "421 closing", down},
		{"TEXT", "451 later", later},
		{"TEXT", "554 wrong Message-ID", refused},
		{"TEXT", "554 5.7.1 not available", later},
		{"TEXT", "554 5.6.0 malformed", refused},
		{"TEXT", "drop", unknown},
	} {
		t.Run(tc.verb+" "+tc.answer, func(t *testing.T) {
			s.say(map[string]string{tc.verb: tc.answer})
			logged.Reset()
			before := Handovers()
			err := d.Submit(t.Context(), &fakeQueue{}, "delivery-1", Envelope{To: "to@example.test", Subject: "Subject", Body: "Your code is 123456.\r\n", Kind: SignupCode, Code: "123456"})
			got := Outcome(err)
			if errors.Is(err, store.ErrMailRouteDown) {
				if !errors.Is(err, store.ErrMailLater) {
					t.Error("a way that is down does not say to try again")
				}
				got = down
			}
			if got != tc.want {
				t.Fatalf("%s, want %s (%v)", got, tc.want, err)
			}
			result := map[string]string{store.MailAccepted: HandoverAccepted, later: HandoverNotSent, down: HandoverNotSent, refused: HandoverRefused, unknown: HandoverUnknown}[got]
			after := Handovers()
			for _, r := range HandoverResults {
				want := uint64(0)
				if r == result {
					want = 1
				}
				if n := after[Handover{SignupCode, r}] - before[Handover{SignupCode, r}]; n != want {
					t.Errorf("counted %d %s", n, r)
				}
			}
			line := logged.String()
			if !strings.Contains(line, "c-delivery-1") {
				t.Errorf("log %q", line)
			}
			for _, private := range []string{"example.test", "123456", "Subject"} {
				if strings.Contains(line, private) {
					t.Errorf("%s is in the log: %q", private, line)
				}
			}
			// What is stored keeps the meaning and loses the server's words.
			safe := Safe(err)
			if err != nil && (errors.Is(safe, store.ErrMailLater) != errors.Is(err, store.ErrMailLater) || errors.Is(safe, store.ErrMailRouteDown) != errors.Is(err, store.ErrMailRouteDown) ||
				errors.Is(safe, store.ErrMailRefused) != errors.Is(err, store.ErrMailRefused) || strings.Contains(safe.Error(), "example.test")) {
				t.Errorf("safe error %q of %q", safe, err)
			}
		})
	}
}

// The server's log and queue go by the Message-ID: c- for a code or link that works for an hour at
// most, m- for the rest, and the same one at every attempt.
func TestDirectMessage(t *testing.T) {
	captureLog(t)
	s := startScripted(t)
	d := s.direct(t)
	for _, tc := range []struct {
		m    Envelope
		want string
	}{
		{Envelope{Kind: SignupCode, Code: "123456"}, "c"},
		{Envelope{Kind: PasswordReset, Proof: "hash"}, "c"},
		{Envelope{Kind: Recovery, Proof: "hash"}, "c"},
		{Envelope{Kind: DeletionCode, Proof: "hash"}, "c"},
		{Envelope{Kind: Invitation, Proof: "hash"}, "m"},
		{Envelope{Kind: Recovery}, "m"},
		{Envelope{Kind: Notice}, "m"},
		{Envelope{Kind: Alert}, "m"},
	} {
		s.mails = nil
		tc.m.To, tc.m.Subject = "to@example.test", "Subject"
		tc.m.Body = "Your code is 123456.\r\n\r\nhttps://id.example.test/reset#token=abc\r\n"
		for range 2 {
			if err := d.Submit(t.Context(), &fakeQueue{}, "0af1-id", tc.m); err != nil {
				t.Fatal(err)
			}
		}
		for _, raw := range s.mails {
			checkSignature(t, raw)
			got, err := netmail.ReadMessage(strings.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if ids := got.Header["Message-Id"]; !slices.Equal(ids, []string{"<" + tc.want + "-0af1-id@sender.example.test>"}) {
				t.Errorf("%s: Message-ID %q", tc.m.Kind, ids)
			}
			if to := got.Header["To"]; len(to) != 1 || !strings.Contains(to[0], "to@example.test") {
				t.Errorf("To %q", to)
			}
			_, params, _ := strings.Cut(got.Header.Get("Content-Type"), "boundary=")
			parts := multipart.NewReader(got.Body, strings.Trim(params, `"`))
			var types []string
			for {
				p, err := parts.NextRawPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				types = append(types, strings.Split(p.Header.Get("Content-Type"), ";")[0])
				text, _ := io.ReadAll(quotedprintable.NewReader(p))
				if !strings.Contains(string(text), "https://id.example.test/reset#token=abc") {
					t.Errorf("the link is changed in %s", text)
				}
			}
			if !slices.Equal(types, []string{"text/plain", "text/html"}) {
				t.Errorf("parts %q", types)
			}
		}
	}
}

// Text a person chose can't add a header, a recipient or a command, and such a message ends
// without a connection.
func TestDirectRefusesLineBreaks(t *testing.T) {
	captureLog(t)
	s := startScripted(t)
	d := s.direct(t)
	for _, m := range []Envelope{
		{To: "to@example.test\r\nBcc: other@example.test", Subject: "x"},
		{To: "to@example.test\nRCPT TO:<other@example.test>", Subject: "x"},
		{To: "to@example.test, other@example.test", Subject: "x"},
		{To: "to@example.test", Subject: "x\r\nBcc: other@example.test"},
		{To: "to@example.test", Subject: "x\nReply-To: other@example.test"},
		{To: "to@example.test", Subject: "x\rFrom: other@example.test"},
	} {
		m.Body, m.Kind = "text", Notice
		if err := d.Submit(t.Context(), &fakeQueue{}, "id", m); Outcome(err) != store.MailRefused || !errors.Is(err, store.ErrMailRefused) {
			t.Errorf("%q %q: %v", m.To, m.Subject, err)
		}
	}
	if len(s.mails) != 0 {
		t.Fatalf("sent %q", s.mails)
	}
}

// fakeQueue records what sendDirect asks of the queue.
type fakeQueue struct {
	smtp   *scriptedSMTP
	calls  []string
	sealed []store.QueuedMail
	finish error
	stale  atomic.Bool     // the link was replaced
	begun  map[string]bool // notices whose attempt is on record
}

func (q *fakeQueue) LinkWorks(string) (bool, error) { return !q.stale.Load(), nil }

func (q *fakeQueue) BeginNotice(id, user string) error {
	if q.begun[id] {
		return store.ErrMailUnknown
	}
	q.begun[id] = true
	q.calls = append(q.calls, "begin "+user+" "+id)
	return nil
}

func (q *fakeQueue) NoticeNotSent(id string) error {
	delete(q.begun, id)
	q.calls = append(q.calls, "not sent")
	return nil
}

func (q *fakeQueue) QueueMail(m store.QueuedMail) error {
	q.calls = append(q.calls, fmt.Sprintf("queue %s with %d sent", m.User+m.Proof, len(q.smtp.mails)))
	q.sealed = append(q.sealed, m)
	return nil
}

func (q *fakeQueue) FinishMail(id, outcome string) error {
	q.calls = append(q.calls, outcome)
	return q.finish
}

// A message is in the queue, sealed, before the first attempt. The caller hears whether it still
// waits.
func TestDirectQueuesBeforeItSends(t *testing.T) {
	captureLog(t)
	s := startScripted(t)
	d := s.direct(t)
	key := make([]byte, 32)
	for _, tc := range []struct {
		name, user, proof, answer string
		finish                    error
		calls                     []string
		queued, sent              bool
	}{
		{"link", "", "hash", "250 ok", nil, []string{"queue hash with 0 sent", store.MailAccepted}, false, true},
		{"link, not yet", "", "hash", "452 later", nil, []string{"queue hash with 0 sent", store.MailLater}, true, false},
		{"link, never", "", "hash", "550 no", nil, []string{"queue hash with 0 sent", store.MailRefused}, false, false},
		{"notice, not yet", "u1", "", "452 later", nil, []string{"queue u1 with 0 sent", store.MailLater}, true, false},
		{"notice to nobody we know", "", "", "452 later", nil, nil, false, false},
		{"not recorded", "", "hash", "452 later", errors.New("no database"), []string{"queue hash with 0 sent", store.MailLater}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.mails = nil
			s.say(map[string]string{"RCPT": tc.answer})
			q := &fakeQueue{smtp: s, finish: tc.finish}
			settings, err := d.Source(q, key)()
			if err != nil {
				t.Fatal(err)
			}
			err = settings.To(tc.user).SendCode(PasswordReset, tc.proof, "to@example.test", "Subject", "text")
			if (err == nil) != tc.sent || errors.Is(err, ErrQueued) != tc.queued || strings.HasPrefix(SafeError(err), "not_sent_yet_smtp_452") != tc.queued {
				t.Errorf("err %v, %s", err, SafeError(err))
			}
			if !slices.Equal(q.calls, tc.calls) {
				t.Errorf("calls %q", q.calls)
			}
			for _, m := range q.sealed {
				if strings.Contains(m.Sealed, "example") {
					t.Error("not sealed")
				}
				if e, err := OpenEnvelope(key, m.ID, m.Sealed); err != nil || e.To != "to@example.test" || e.Proof != tc.proof || e.Kind != PasswordReset {
					t.Errorf("%+v, %v", e, err)
				}
				if _, err := OpenEnvelope(key, "other", m.Sealed); err == nil {
					t.Error("opens under another id")
				}
			}
		})
	}
}

func TestDeploymentSMTPSettings(t *testing.T) {
	f, roots := startFake(t, true, false)
	if d, err := DeploymentSMTP(fallbackForTest(t, f, nil), "", "https://id.example.test", roots); d != nil || err != nil {
		t.Fatalf("without a key: %v, %v", d, err)
	}
	for name, change := range map[string]func(map[string]any){
		"no login":            func(m map[string]any) { delete(m, "username"); delete(m, "password") },
		"no TLS":              func(m map[string]any) { m["security"] = "none" },
		"sender's own domain": func(m map[string]any) { m["from"] = "Krotri <no-reply@example.test>" },
		"not an address":      func(m map[string]any) { m["from"] = "Krotri" },
		"unknown setting":     func(m map[string]any) { m["insecure"] = true },
	} {
		_, err := DeploymentSMTP(fallbackForTest(t, f, change), dkimForTest(t, nil), "https://id.example.test", roots)
		if err == nil || !strings.Contains(err.Error(), "KYIDENTITY_HOSTED_SMTP") || strings.Contains(err.Error(), "relay-pass") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := DeploymentSMTP(fallbackForTest(t, f, nil), "{}", "https://id.example.test", roots); err == nil {
		t.Error("empty key accepted")
	}
}

// A link replaced while the server was being reached stays unsent, and isn't tried again.
func TestDirectSendsNoReplacedLink(t *testing.T) {
	captureLog(t)
	s := startScripted(t)
	q := &fakeQueue{smtp: s}
	// Even once the server has said that it will take a text.
	s.atData = func() { q.stale.Store(true) }
	settings, _ := s.direct(t).Source(q, make([]byte, 32))()
	err := settings.SendCode(PasswordReset, "hash", "to@example.test", "Subject", "text")
	if len(s.mails) != 0 || Outcome(err) != store.MailRefused || errors.Is(err, ErrQueued) {
		t.Fatalf("%d sent, %v", len(s.mails), err)
	}
	if !slices.Equal(q.calls, []string{"queue hash with 0 sent", store.MailRefused}) {
		t.Errorf("calls %q", q.calls)
	}
}

// A notice of a queue that sends its own has one Message-ID at every attempt. It goes out at most
// once: not after an unknown outcome, and not when the server stopped before it kept the outcome.
func TestDirectSendsANoticeOnce(t *testing.T) {
	captureLog(t)
	s := startScripted(t)
	q := &fakeQueue{smtp: s, begun: map[string]bool{}}
	settings, _ := s.direct(t).Source(q, make([]byte, 32))()
	send := func(source, answer string) error {
		s.say(map[string]string{"RCPT": answer})
		return settings.Once(store.NoticeSource{User: "u1", ID: source}).Send(Alert, "to@example.test", "Subject", "text")
	}
	for _, answer := range []string{"452 later", "554 5.7.1 not available"} {
		if err := send("alert:1", answer); !errors.Is(err, store.ErrMailLater) || errors.Is(err, ErrQueued) {
			t.Fatal(err)
		}
	}
	if err := send("alert:1", "250 ok"); err != nil || len(s.mails) != 1 {
		t.Fatalf("%d sent, %v", len(s.mails), err)
	}
	if len(q.calls) != 5 || q.calls[0] != q.calls[2] || q.calls[2] != q.calls[4] || strings.Contains(q.calls[0], "alert") {
		t.Fatalf("calls %q", q.calls)
	}
	id := strings.TrimPrefix(q.calls[4], "begin u1 ")
	if !strings.Contains(s.mails[0], "Message-ID: <m-"+id+"@") {
		t.Fatalf("no Message-ID %s in %s", id, s.mails[0])
	}
	// The queue asks again, as after a crash between the two.
	if err := send("alert:1", "250 ok"); len(s.mails) != 1 || !errors.Is(err, ErrEmailUncertain) || !errors.Is(Safe(err), store.ErrMailUnknown) {
		t.Fatalf("%d sent, %v", len(s.mails), err)
	}
	if err := send("alert:2", "250 ok"); err != nil || len(s.mails) != 2 {
		t.Fatalf("another notice: %d sent, %v", len(s.mails), err)
	}
}
