package sync

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

type twilioFake struct{ target *url.URL }

func (f twilioFake) RoundTrip(r *http.Request) (*http.Response, error) {
	u := *r.URL
	u.Scheme, u.Host = f.target.Scheme, f.target.Host
	c := r.Clone(r.Context())
	c.URL = &u
	return http.DefaultTransport.RoundTrip(c)
}

// An erase notice whose Twilio Email outcome is unknown counts as sent, so the retry loop
// never posts it again; a refusal stays owed.
func TestEraseNoticeUncertainEmailIsNotRetried(t *testing.T) {
	status := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, `{"operationId":"comms_operation_0aaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	email, err := mail.NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", twilioFake{target})
	if err != nil {
		t.Fatal(err)
	}
	settings, _ := mail.RuntimeSource(nil, nil, true, "", email)()
	n := store.EraseNotice{Email: "member@elsewhere.test", Name: "Member", DeleteAfter: time.Now()}
	for code, owed := range map[int]bool{http.StatusAccepted: false, http.StatusInternalServerError: false, http.StatusBadRequest: true} {
		status = code
		if err := sendEraseNotice(settings, "https://id.example.test", n); (err != nil) != owed {
			t.Errorf("status %d: err %v, owed %v", code, err, owed)
		}
	}
}
