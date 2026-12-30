package mail

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type emailTestTransport struct{ target *url.URL }

func (t emailTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "comms.twilio.com" {
		return nil, errors.New("untrusted host")
	}
	c := r.Clone(r.Context())
	u := *r.URL
	u.Scheme = t.target.Scheme
	u.Host = t.target.Host
	c.URL = &u
	return http.DefaultTransport.RoundTrip(c)
}

const operationForTest = "comms_operation_0aaaaaaaaaaaaaaaaaaaaaaaaa"

func TestTwilioEmailNativeSubmissionAndPoll(t *testing.T) {
	var posts, gets atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, secret, ok := r.BasicAuth()
		if !ok || key != "SK00000000000000000000000000000000" || secret != strings.Repeat("a", 32) {
			t.Error("missing separate Email authentication")
		}
		switch r.Method {
		case http.MethodPost:
			posts.Add(1)
			if r.URL.Path != "/v1/Emails" {
				t.Error("wrong endpoint")
			}
			var payload struct {
				From struct{ Address, Name string }
				To   []struct {
					Address   string
					Variables map[string]string
				}
				Content map[string]string
				Tags    map[string]string
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			if payload.From.Address != "system@example.test" || len(payload.To) != 1 || payload.To[0].Address != "contact@elsewhere.test" || payload.Tags["ky_delivery"] != "delivery-1" {
				t.Error("lost server-created delivery attribution")
			}
			if payload.Content["subject"] != "{{ ky_subject | default: '' }}" || payload.Content["text"] != "{{ ky_text | default: '' }}" || payload.Content["html"] != "{{ ky_html | default: '' }}" || payload.To[0].Variables["ky_text"] != "A <code> & {{customer}}" || strings.Contains(payload.To[0].Variables["ky_html"], "<code>") {
				t.Error("message content was not kept separate from templates/HTML")
			}
			w.WriteHeader(202)
			fmt.Fprintf(w, `{"operationId":%q,"operationLocation":"https://attacker.invalid/never"}`, operationForTest)
		case http.MethodGet:
			gets.Add(1)
			if r.URL.Path != "/v1/Emails/Operations/"+operationForTest {
				t.Error("poll followed a provider URL")
			}
			fmt.Fprintf(w, `{"id":%q,"status":"COMPLETED","stats":{"total":1,"recipients":1,"delivered":0,"undelivered":1,"failed":0}}`, operationForTest)
		default:
			t.Error("unexpected method")
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	var transport DeliverySender = sender
	receipt, err := transport.Submit(t.Context(), Delivery{ID: "delivery-1", To: "contact@elsewhere.test", Subject: "Recovery", Body: "A <code> & {{customer}}"})
	if err != nil || receipt.OperationID != operationForTest {
		t.Fatalf("submit: %+v %v", receipt, err)
	}
	for range 2 {
		op, err := sender.Poll(t.Context(), receipt.OperationID)
		if err != nil || op.Status != "COMPLETED" || op.Stats.Delivered != 0 || op.Stats.Undelivered != 1 {
			t.Fatalf("poll: %+v %v", op, err)
		}
	}
	if posts.Load() != 1 || gets.Load() != 2 {
		t.Fatal("polling re-submitted email")
	}
	if _, err := sender.Poll(t.Context(), "https://attacker.invalid"); !errors.Is(err, ErrEmailRefused) {
		t.Fatal("untrusted operation input accepted")
	}
}

func TestTwilioEmailAmbiguousAndRefusedSubmissionsNeverRetry(t *testing.T) {
	for _, status := range []int{202, 400, 408, 429, 503, 302} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "https://attacker.invalid")
				w.WriteHeader(status)
				fmt.Fprint(w, "sensitive provider body")
			}))
			defer server.Close()
			target, _ := url.Parse(server.URL)
			sender, _ := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
			_, err := sender.Submit(t.Context(), Delivery{ID: "d", To: "contact@elsewhere.test", Subject: "Recovery", Body: "code"})
			expected := ErrEmailUncertain
			if status == 400 || status == 429 {
				expected = ErrEmailRefused
			}
			if !errors.Is(err, expected) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("status %d: %v", status, err)
			}
			if calls.Load() != 1 {
				t.Fatal("POST was retried")
			}
		})
	}
}

// A deployment's Twilio Email serves every runtime message, whatever the stored or hosted
// SMTP settings say. Each Send is one POST; the log names no contact.
func TestRuntimeSourceSendsThroughTwilioEmail(t *testing.T) {
	var status, posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.WriteHeader(int(status.Load()))
		fmt.Fprintf(w, `{"operationId":%q}`, operationForTest)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	smtp := `{"host":"127.0.0.1","port":1,"from":"smtp@example.test","security":"tls"}`
	settings, err := RuntimeSource(nil, nil, true, smtp, sender)()
	if err != nil || settings == nil || settings.Host != "" {
		t.Fatalf("settings %+v, err %v: want the Twilio sender, not SMTP", settings, err)
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	for _, tc := range []struct {
		status int
		want   error
	}{{http.StatusAccepted, nil}, {http.StatusInternalServerError, ErrEmailUncertain}, {http.StatusBadRequest, ErrEmailRefused}} {
		status.Store(int32(tc.status))
		if err := settings.Send(Test, "contact@elsewhere.test", "subject", "body"); !errors.Is(err, tc.want) {
			t.Errorf("status %d: err %v, want %v", tc.status, err, tc.want)
		}
	}
	if posts.Load() != 3 {
		t.Fatalf("posts = %d, want one per Send", posts.Load())
	}
	if strings.Contains(logged.String(), "contact@") || !strings.Contains(logged.String(), operationForTest) {
		t.Fatalf("log %q: want operation IDs and no contact", logged.String())
	}
	if s, _ := RuntimeSource(nil, nil, true, smtp, nil)(); s == nil || s.Host != "127.0.0.1" {
		t.Fatal("without Twilio Email the hosted SMTP file must still apply")
	}
}

// Twilio Email rejects any template variable occurrence without a Liquid default filter (HTTP 400).
func TestTwilioEmailContentTemplatesHaveDefaults(t *testing.T) {
	var rawBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		rawBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"operationId":%q}`, operationForTest)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Submit(t.Context(), Delivery{
		ID:      "delivery-defaults",
		To:      "contact@elsewhere.test",
		Subject: "Code {{user_subject}}",
		Body:    "Body {{user_body}}",
	}); err != nil {
		t.Fatalf("submit: %v", err)
	}

	var payload struct {
		To []struct {
			Variables map[string]string `json:"variables"`
		} `json:"to"`
		Content map[string]string `json:"content"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		t.Fatalf("decode submitted JSON: %v", err)
	}
	for _, required := range []string{"subject", "text", "html"} {
		if payload.Content[required] == "" {
			t.Fatalf("missing content[%q] in submitted payload", required)
		}
	}

	varExpr := regexp.MustCompile(`(?s)\{\{(.*?)\}\}`)
	varName := regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\||\s*$)`)
	defaultFilter := regexp.MustCompile(`\|\s*default:\s*('[^']*'|"[^"]*")`)
	if len(payload.To) != 1 {
		t.Fatalf("len(to) = %d, want 1", len(payload.To))
	}
	for field, tmpl := range payload.Content {
		if strings.Contains(tmpl, "user_subject") || strings.Contains(tmpl, "user_body") {
			t.Errorf("content[%q] = %q leaked caller input into template", field, tmpl)
		}
		matches := varExpr.FindAllStringSubmatch(tmpl, -1)
		if len(matches) == 0 {
			t.Errorf("content[%q] = %q has no template variable", field, tmpl)
		}
		if strings.Count(tmpl, "{{") != len(matches) || strings.Count(tmpl, "}}") != len(matches) {
			t.Errorf("content[%q] = %q has unbalanced template delimiters", field, tmpl)
		}
		for _, m := range matches {
			if !defaultFilter.MatchString(m[1]) {
				t.Errorf("content[%q] template occurrence %q lacks a | default: filter", field, m[0])
			}
			if vm := varName.FindStringSubmatch(m[1]); len(vm) != 2 || payload.To[0].Variables[vm[1]] == "" {
				t.Errorf("content[%q] template occurrence %q does not reference a populated recipient variable", field, m[0])
			}
		}
	}
}

func TestOperationResultUsesOnlyTheCounters(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		// A refused message, as Twilio answers it: completed, sent, and no recipients.
		{`"status":"COMPLETED","stats":{"total":1,"recipients":0,"sent":1,"undelivered":1,"delivered":0,"failed":0,"attempts":0,"canceled":0,"opened":0,"queued":0,"scheduled":0}`, "undelivered"},
		{`"status":"COMPLETED","stats":{"total":1,"sent":1,"failed":1}`, "undelivered"},
		{`"status":"PROCESSING","stats":{"total":1,"sent":1,"delivered":1}`, "delivered"},
		{`"status":"COMPLETED","stats":{"total":1,"sent":1,"opened":1}`, "delivered"},
		{`"status":"COMPLETED","stats":{"total":1,"sent":1,"undelivered":1,"opened":1}`, "undelivered"},
		{`"status":"COMPLETED","stats":{"total":1,"canceled":1}`, ""},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"id":%q,%s}`, operationForTest, tc.answer)
		}))
		op, err := pollForTest(t, server)
		server.Close()
		if err != nil || op.Result() != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.answer, op.Result(), err, tc.want)
		}
	}
}

func pollForTest(t *testing.T, server *httptest.Server) (EmailOperation, error) {
	t.Helper()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	return sender.Poll(t.Context(), operationForTest)
}

// The date form counts from now, and the longest wait is the one the results are asked for.
func TestRetryAfterReadsADate(t *testing.T) {
	at := func(d time.Duration) time.Duration {
		return retryAfter(time.Now().Add(d).UTC().Format(http.TimeFormat))
	}
	if got := at(2 * time.Hour); got < 2*time.Hour-5*time.Second || got > 2*time.Hour {
		t.Errorf("in two hours: %v", got)
	}
	if got := at(-time.Hour); got != 0 {
		t.Errorf("an hour ago: %v", got)
	}
	if got := at(1000 * time.Hour); got != 24*time.Hour {
		t.Errorf("far away: %v", got)
	}
}

func TestPollNamesARefusedRead(t *testing.T) {
	for _, tc := range []struct {
		status  int
		after   string
		wait    time.Duration
		refused bool
	}{
		{401, "", 0, true}, {403, "", 0, true}, {404, "", 0, false}, {500, "", 0, false},
		{429, "120", 2 * time.Minute, false}, {429, "7200", 2 * time.Hour, false}, {429, "99999999999999999999", 0, false}, {429, "999999999", 24 * time.Hour, false}, {429, "-5", 0, false}, {429, "soon", 0, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", tc.after)
			w.WriteHeader(tc.status)
		}))
		_, err := pollForTest(t, server)
		server.Close()
		var read *ReadError
		if !errors.As(err, &read) || read.Status != tc.status || read.RetryAfter != tc.wait || read.Refused() != tc.refused {
			t.Errorf("%d %q: %+v", tc.status, tc.after, err)
		}
	}
}

type resultsForTest struct {
	store.Settings
	got []string
}

func (r *resultsForTest) RecordMailResult(kind, operation string, _ *store.SecondMail) error {
	r.got = append(r.got, kind+" "+operation)
	return errors.New("the store is down")
}

// Accepted mail is recorded by kind; mail that was refused, or whose fate isn't known, isn't. A
// failure to record it is no failure to send.
func TestAcceptedMailIsRecordedByKind(t *testing.T) {
	status := http.StatusAccepted
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"operationId":%q}`, operationForTest)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	rec := &resultsForTest{}
	settings, err := RuntimeSource(rec, nil, true, "", sender)()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range Kinds {
		if err := settings.For(kind)("to@elsewhere.test", "subject", "body"); err != nil {
			t.Fatal(kind, err)
		}
		if got := rec.got[len(rec.got)-1]; got != string(kind)+" "+operationForTest {
			t.Fatalf("%s recorded as %q", kind, got)
		}
	}
	for _, status = range []int{http.StatusBadRequest, http.StatusBadGateway} {
		if err := settings.Send(Notice, "to@elsewhere.test", "subject", "body"); err == nil {
			t.Fatal("sent with", status)
		}
	}
	if len(rec.got) != len(Kinds) {
		t.Fatalf("recorded %q", rec.got)
	}
}
