package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func TestRecoveryNoticesUseEmailOnlyAndDoNotRequireIt(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	var contacts []store.RecoveryContact
	for kind, to := range map[string]string{"sms": "+33612345678", "email": "verified@elsewhere.test"} {
		sealed, err := crypto.Seal(ps.srv.cfg.EncryptionKey, "recovery_contact", kind, []byte(to))
		if err != nil {
			t.Fatal(err)
		}
		contacts = append(contacts, store.RecoveryContact{ID: kind, Kind: kind, Sealed: sealed})
	}
	messages, err := ps.srv.recoveryResetNotices(contacts)
	if err != nil || len(messages) != 1 || messages[0].Channel != "email" {
		t.Fatalf("eligible notices: %+v %v", messages, err)
	}
	for _, c := range contacts {
		if c.Kind == "sms" {
			messages, err = ps.srv.recoveryResetNotices([]store.RecoveryContact{c})
			if err != nil || len(messages) != 0 {
				t.Fatalf("phone-only contact required email or got a notice: %+v %v", messages, err)
			}
		}
	}
}

type verifyTestTransport struct{ to *url.URL }

func (v verifyTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "verify.twilio.com" {
		return nil, fmt.Errorf("untrusted provider host")
	}
	c := r.Clone(r.Context())
	u := *r.URL
	u.Scheme = v.to.Scheme
	u.Host = v.to.Host
	c.URL = &u
	return http.DefaultTransport.RoundTrip(c)
}

func TestVerifyRecoveryUsesOnlyLocalProofAuthority(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	var calls, checks atomic.Int32
	codes := make(chan string, 10)
	service := "VA00000000000000000000000000000000"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		result := "pending"
		channel := r.Form.Get("Channel")
		if strings.HasSuffix(r.URL.Path, "VerificationCheck") {
			checks.Add(1)
			result = "approved"
			channel = "sms"
		} else {
			calls.Add(1)
			codes <- r.Form.Get("CustomCode")
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(sms.Verification{SID: "VE11111111111111111111111111111111", Service: service, Status: result, Channel: channel})
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	countries, _ := sms.NewCountries([]string{"US", "DE", "FR"})
	client, err := sms.NewVerify(service, "SK00000000000000000000000000000000", strings.Repeat("a", 32), countries.Allows, verifyTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	ps.srv.cfg.Verify = &sms.Config{Countries: countries}
	ps.srv.sms = nil
	ps.srv.verify = client
	b := startGuided(t, ps, "verify")
	for _, phone := range []string{"+14165550123", "+32470123456", "+18005550123"} {
		if w := b.post("recovery/start", map[string]string{"kind": "sms", "contact": phone}); w.Code != 400 {
			t.Fatalf("country refusal: %d", w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("refused country reached provider")
	}
	// An SMS notice queued before the email-only policy is retired without a provider call.
	old, err := ps.srv.recoveryMessage(mail.Notice, "sms", "+4915123456789", "", "old notice", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB(t, ps).Exec(`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,queued_at)
 VALUES(?,'sms',(SELECT id FROM users ORDER BY id LIMIT 1),?,TRUE,?,?,0,0)`, old.ID, old.Dest, old.Sealed, old.Expires.Unix()); err != nil {
		t.Fatal(err)
	}
	ps.srv.deliverRecovery(t.Context())
	if count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE notice`) != 0 || calls.Load() != 0 {
		t.Fatal("an SMS notice stayed queued or reached Verify")
	}
	b.must("recovery/start", map[string]string{"kind": "sms", "contact": "+4915123456789"})
	ps.srv.deliverRecovery(t.Context())
	var code string
	select {
	case code = <-codes:
	case <-time.After(10 * time.Second):
		t.Fatal("no fake Verify request")
	}
	until := time.Now().Add(10 * time.Second)
	for count(t, ps, `SELECT COUNT(*) FROM recovery_sends WHERE outcome='accepted'`) == 0 {
		if time.Now().After(until) {
			t.Fatal("provider receipt missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w := b.post("recovery/verify", map[string]string{"code": fmt.Sprintf("%06d", (atoi(code)+1)%1000000)}); w.Code != 400 {
		t.Fatal("wrong local code accepted")
	}
	if checks.Load() != 0 {
		t.Fatal("provider check was used as a proof oracle")
	}
	// Remove the country after delivery: neither the right code nor provider approval admits it.
	ps.srv.cfg.Verify.Countries, _ = sms.NewCountries([]string{"US"})
	if w := b.post("recovery/verify", map[string]string{"code": code}); w.Code != 400 {
		t.Fatal("removed country verified")
	}
	ps.srv.cfg.Verify.Countries = countries
	b.must("recovery/verify", map[string]string{"code": code})
	if w := b.post("recovery/verify", map[string]string{"code": code}); w.Code != http.StatusConflict {
		t.Fatal("consumed proof replayed")
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_contacts WHERE kind='sms'`); n != 1 {
		t.Fatalf("verified contacts: %d", n)
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_proofs WHERE purpose='ticket'`); n != 0 {
		t.Fatal("contact verification minted a reset ticket")
	}
}

func mustCountries(t *testing.T, codes ...string) sms.Countries {
	t.Helper()
	c, err := sms.NewCountries(codes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A code fenced just before midnight UTC and sent just after it takes a place of the new day,
// and isn't sent when that day has none.
func TestVerifySendAfterMidnightNeedsAPlaceInTheNewDay(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		midnight         bool
		limit, wantCalls int
		call             bool
		voice            sms.Countries
	}{
		{"same day", false, 1, 1, false, nil},
		{"new day with room", true, 2, 1, false, nil},
		{"new day full", true, 1, 0, false, nil},
		{"a call", false, 1, 1, true, sms.Countries{"DE"}},
		{"a call queued before its country lost calls", false, 1, 0, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ps, _ := newGuidedSuite(t)
			var calls atomic.Int32
			service := "VA00000000000000000000000000000000"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(201)
				_ = json.NewEncoder(w).Encode(sms.Verification{SID: "VE11111111111111111111111111111111", Service: service, Status: "pending", Channel: r.FormValue("Channel")})
			}))
			defer server.Close()
			target, _ := url.Parse(server.URL)
			countries := mustCountries(t, "DE")
			client, err := sms.NewVerify(service, "SK00000000000000000000000000000000", strings.Repeat("a", 32), countries.Allows, verifyTestTransport{target})
			if err != nil {
				t.Fatal(err)
			}
			ps.srv.cfg.Verify, ps.srv.sms, ps.srv.verify = &sms.Config{Countries: countries, VoiceCountries: tc.voice}, nil, client
			holder := startGuided(t, ps, "midnight").holder()
			env := recoveryEnvelope{To: "+4915123456789", Code: "123456", ProofID: "proof"}
			m, err := ps.srv.sealRecoveryMessage("sms", env, time.Now().Add(5*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			// A code queued today, and somebody else's text of today.
			at := time.Now().Unix()
			for _, row := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,sealed,proof,expires_at,created_at) VALUES('proof',?,?,'verify','sms','','x',?,?)`, []any{holder.Org().String(), holder.ID, m.Expires.Unix(), at}},
				{`INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,expires_at,next_at,queued_at,proof_id,voice) VALUES(?,'sms',?,?,FALSE,?,?,0,?,'proof',?)`, []any{m.ID, holder.ID, m.Dest, m.Sealed, m.Expires.Unix(), at, tc.call}},
				{`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,proof_id) VALUES(?,'sms',?,?,'','',FALSE,?,'proof')`, []any{m.ID, holder.ID, m.Dest, at}},
				{`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at) VALUES('today','sms','someone','elsewhere','','',FALSE,?)`, []any{at}},
			} {
				if _, err := rawDB(t, ps).Exec(row.sql, row.args...); err != nil {
					t.Fatal(err)
				}
			}
			ps.srv.store.SetRecoveryTextLimit(tc.limit)
			if tc.midnight {
				first := true
				ps.srv.middleware.now = func() time.Time {
					if first {
						first = false
						return time.Now().Add(-24 * time.Hour)
					}
					return time.Now()
				}
			}
			ps.srv.deliverRecoveryChannel(t.Context(), "sms")
			if int(calls.Load()) != tc.wantCalls {
				t.Fatalf("%d provider calls, want %d", calls.Load(), tc.wantCalls)
			}
			if n := count(t, ps, `SELECT COUNT(*) FROM recovery_outbox WHERE channel='sms'`); n != 1-tc.wantCalls {
				t.Fatalf("%d texts still queued", n)
			}
		})
	}
}

// The page is told what a number's country allows: nothing, texts only, or texts and calls.
func TestRecoveryCountriesAndCalls(t *testing.T) {
	t.Parallel()
	ps, _ := newGuidedSuite(t)
	service := "VA00000000000000000000000000000000"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(sms.Verification{SID: "VE11111111111111111111111111111111", Service: service, Status: "pending", Channel: r.FormValue("Channel")})
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	countries, voice := mustCountries(t, "DE", "GL"), mustCountries(t, "DE")
	client, err := sms.NewVerify(service, "SK00000000000000000000000000000000", strings.Repeat("a", 32), countries.Allows, verifyTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	ps.srv.cfg.Verify, ps.srv.sms, ps.srv.verify = &sms.Config{Countries: countries, VoiceCountries: voice}, nil, client
	b := startGuided(t, ps, "countries")
	for _, tc := range []struct{ phone, delivery, code string }{
		{"+32470123456", "sms", "country_unsupported"},
		{"+18762101234", "sms", "country_unsupported"},
		{"+12125550123", "call", "country_unsupported"},
		{"+4930123456", "sms", "invalid_contact"},
		{"+499001234567", "sms", "invalid_contact"},
		{"12", "sms", "invalid_contact"},
		{"+299221234", "call", "call_unsupported"},
	} {
		w := b.post("recovery/start", map[string]string{"kind": "sms", "contact": tc.phone, "delivery": tc.delivery})
		if w.Code != 400 || !strings.Contains(w.Body.String(), `"`+tc.code+`"`) {
			t.Errorf("%s by %s: %d %s, want %s", tc.phone, tc.delivery, w.Code, w.Body, tc.code)
		}
	}
	if n := count(t, ps, `SELECT COUNT(*) FROM recovery_sends`); n != 0 {
		t.Fatalf("%d refused numbers spent a place", n)
	}
	for phone, call := range map[string]bool{"+299221234": false, "+4915123456789": true} {
		w := b.post("recovery/start", map[string]string{"kind": "sms", "contact": phone})
		if w.Code != 200 || !strings.Contains(w.Body.String(), fmt.Sprintf(`"call":%v`, call)) {
			t.Errorf("%s: %d %s, want call %v", phone, w.Code, w.Body, call)
		}
	}
	if n := count(t, ps, `SELECT COUNT(DISTINCT country) FROM recovery_sends WHERE country IN ('DE','GL')`); n != 2 {
		t.Fatalf("the sends name %d countries", n)
	}
	// A reset request doesn't say which of these it was.
	cooldown(t, ps)
	if _, err := rawDB(t, ps).Exec(`INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,country)
 WITH RECURSIVE f(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM f WHERE n<100) SELECT 'fill-'||n,'sms','fill','fill','fill','',FALSE,?,'DE' FROM f`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	for i, tc := range [][2]string{{"+32470123456", "sms"}, {"+299221234", "call"}, {"+4915123456789", "sms"}} {
		w := anonPostFrom(t, ps.srv, fmt.Sprintf("192.0.2.%d", 80+i), "/api/auth/recovery/start", map[string]string{"address": b.address, "kind": "sms", "contact": tc[0], "delivery": tc[1]})
		ps.srv.onboarding.background.Wait() // before the configuration changes below
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != recoveryStartAnswer {
			t.Errorf("reset to %s by %s: %d %s", tc[0], tc[1], w.Code, w.Body)
		}
	}
	ps.srv.cfg.Verify = nil
	if ps.srv.recoveryCallAllowed("+4915123456789") {
		t.Fatal("a call without Verify")
	}
}
