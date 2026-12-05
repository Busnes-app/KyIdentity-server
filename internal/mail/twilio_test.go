package mail

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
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
			if payload.Content["text"] != "{{ ky_text }}" || payload.To[0].Variables["ky_text"] != "A <code> & {{customer}}" || strings.Contains(payload.To[0].Variables["ky_html"], "<code>") {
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
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", emailTestTransport{target})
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
			sender, _ := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", emailTestTransport{target})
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
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", emailTestTransport{target})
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
		if err := settings.Send("contact@elsewhere.test", "subject", "body"); !errors.Is(err, tc.want) {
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
