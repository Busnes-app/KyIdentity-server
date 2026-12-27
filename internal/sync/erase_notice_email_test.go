package sync

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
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

// The mail names the reason and the date, and goes to the recovery email where the store says so.
func TestEraseNoticeMail(t *testing.T) {
	at := time.Unix(1800000000, 0)
	for _, c := range []struct {
		n             store.EraseNotice
		subject, says string
	}{
		{store.EraseNotice{Reason: store.EndReasonHolder}, "Your organisation is being deleted", "asked for everything in it to be deleted"},
		{store.EraseNotice{Reason: store.EndReasonPlan}, "Your plan has ended: export your data until 15 January 2027", "Until then you can"},
		{store.EraseNotice{Reason: store.EndReasonPayment}, "Your plan has ended: export your data until 15 January 2027", "plan has ended"},
		{store.EraseNotice{Reason: store.EndReasonTrial}, "Your free trial has ended: export your data until 15 January 2027", "free trial has ended without a plan"},
		{store.EraseNotice{}, "Your organisation is being deleted: export your data until 15 January 2027", "Your organisation is being deleted."},
		{store.EraseNotice{Reason: store.EndReasonPlan, AccessEnds: at.AddDate(0, 0, -5)}, "Your plan has ended: export your data until 10 January 2027", "Until 10 January 2027, when your own account ends, you can"},
		{store.EraseNotice{Reason: store.EndReasonPlan, Reminder: true}, "Your data will be deleted on 15 January 2027", "This is a reminder. Your organisation's plan has ended."},
		{store.EraseNotice{Reason: store.EndReasonPayment, Reminder: true}, "Your data will be deleted on 15 January 2027", "This is a reminder. Your organisation's plan has ended."},
		{store.EraseNotice{Reason: store.EndReasonTrial, Reminder: true}, "Your data will be deleted on 15 January 2027", "This is a reminder. Your organisation's free trial has ended"},
		{store.EraseNotice{Reason: store.EndReasonHolder, Reminder: true}, "Your data will be deleted on 15 January 2027", "This is a reminder. The account holder of your organisation asked"},
		{store.EraseNotice{Reminder: true}, "Your data will be deleted on 15 January 2027", "This is a reminder. Your organisation is being deleted."},
	} {
		c.n.Name, c.n.DeleteAfter = "Member", at
		subject, body := eraseNoticeMail("https://id.example.test", c.n)
		if subject != c.subject || !strings.Contains(body, c.says) || !strings.Contains(body, "will be deleted on 15 January 2027") ||
			!strings.Contains(body, "sign in at https://id.example.test and export your data") {
			t.Errorf("%q\n%s", subject, body)
		}
	}

	key := []byte(strings.Repeat("k", 32))
	sealed, err := crypto.Seal(key, "recovery_contact", "contact", []byte("reach@elsewhere.test"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{encryptionKey: key}
	for want, n := range map[string]store.EraseNotice{
		"member@elsewhere.test": {Email: "member@elsewhere.test"},
		"reach@elsewhere.test":  {Email: "member@here.test", RecoveryID: "contact", RecoverySealed: sealed},
	} {
		if to, err := e.noticeAddress(n); err != nil || to != want {
			t.Errorf("mailed to %q, %v, want %q", to, err, want)
		}
	}
	if to, err := e.noticeAddress(store.EraseNotice{Email: "member@here.test", RecoveryID: "other", RecoverySealed: sealed}); err == nil {
		t.Errorf("a contact that doesn't open is mailed at %q", to)
	}
}
