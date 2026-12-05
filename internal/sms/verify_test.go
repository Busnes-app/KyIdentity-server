package sms

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const testService = "VA00000000000000000000000000000000"
const testVerification = "VE11111111111111111111111111111111"

func TestVerifyWireAndRefusals(t *testing.T) {
	var calls atomic.Int32
	status := http.StatusCreated
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		key, secret, ok := r.BasicAuth()
		if !ok || key != "SK00000000000000000000000000000000" || secret != strings.Repeat("a", 32) {
			t.Error("missing backend authentication")
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Error("wrong request encoding")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if status != http.StatusCreated {
			w.WriteHeader(status)
			fmt.Fprint(w, "sensitive provider body")
			return
		}
		channel := r.Form.Get("Channel")
		result := "pending"
		if strings.HasSuffix(r.URL.Path, "VerificationCheck") {
			if r.Form.Get("VerificationSid") != testVerification || r.Form.Get("Code") != "123456" || r.Form.Has("To") {
				t.Error("check is not SID-bound")
			}
			result, channel = "approved", "sms"
		} else {
			if r.URL.Path != "/v2/Services/"+testService+"/Verifications" || r.Form.Get("CustomCode") != "123456" || r.Form.Get("To") != "+12125550123" {
				t.Error("wrong custom-code request")
			}
			if channel == "sms" && r.Form.Get("RiskCheck") != "enable" {
				t.Error("Fraud Guard bypass")
			}
			if channel == "call" && r.Form.Has("RiskCheck") {
				t.Error("Voice pretends to have SMS Fraud Guard")
			}
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(Verification{SID: testVerification, Service: testService, Status: result, Channel: channel})
	}))
	defer server.Close()
	client, err := NewVerify(testService, "SK00000000000000000000000000000000", strings.Repeat("a", 32), func(to string) bool { return to == "+12125550123" })
	if err != nil {
		t.Fatal(err)
	}
	client.base = server.URL + "/v2/Services/"
	for _, channel := range []string{"sms", "call"} {
		got, err := client.Start(t.Context(), Code{To: "+12125550123", Value: "123456", Channel: channel})
		if err != nil || got.SID != testVerification {
			t.Fatalf("%s: %+v %v", channel, got, err)
		}
	}
	for _, code := range []Code{{To: "+33123456789", Value: "123456", Channel: "sms"}, {To: "+12125550123", Value: "123456", Channel: "whatsapp"}, {To: "+12125550123", Value: "text 123456", Channel: "sms"}} {
		if _, err := client.Start(t.Context(), code); !errors.Is(err, ErrRefused) {
			t.Fatalf("invalid input accepted: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("invalid request reached provider")
	}
	got, err := client.Check(t.Context(), "+12125550123", testVerification, "123456")
	if err != nil || got.Status != "approved" {
		t.Fatalf("check: %+v %v", got, err)
	}
	for _, s := range []int{429, 400, 503, 302} {
		status = s
		_, err := client.Start(t.Context(), Code{To: "+12125550123", Value: "123456", Channel: "sms"})
		want := ErrUncertain
		if s == 429 || s == 400 {
			want = ErrRefused
		}
		if !errors.Is(err, want) || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("status %d: %v", s, err)
		}
	}
	if calls.Load() != 7 {
		t.Fatalf("client retried a POST: %d calls", calls.Load())
	}
}

func TestVerifyMalformedAndMismatchedResults(t *testing.T) {
	for _, body := range []string{"{}", `{"sid":"` + testVerification + `","service_sid":"VA22222222222222222222222222222222"}`, strings.Repeat(" ", 17<<10), `{"sid":"` + testVerification + `","service_sid":"` + testService + `","status":"pending","channel":"sms"} {}`} {
		t.Run(fmt.Sprint(len(body)), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201); fmt.Fprint(w, body) }))
			defer server.Close()
			client, _ := NewVerify(testService, "SK00000000000000000000000000000000", strings.Repeat("a", 32), func(string) bool { return true })
			client.base = server.URL + "/"
			if _, err := client.Start(t.Context(), Code{To: "+12125550123", Value: "123456", Channel: "sms"}); !errors.Is(err, ErrUncertain) {
				t.Fatalf("bad response accepted: %v", err)
			}
		})
	}
}
