package mail

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

func fallbackForTest(t *testing.T, f *fakeSMTP, change func(map[string]any)) string {
	t.Helper()
	host, port, _ := net.SplitHostPort(f.ln.Addr().String())
	n, _ := strconv.Atoi(port)
	in := map[string]any{"host": host, "port": n, "security": "starttls", "username": "relay-user", "password": "relay-pass", "from": "Krotri <no-reply@sender.example.test>"}
	if change != nil {
		change(in)
	}
	return string(mustJSON(t, in))
}

var dkimTestKey = sync.OnceValues(func() (*rsa.PrivateKey, string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
})

func dkimForTest(t *testing.T, change func(map[string]any)) string {
	t.Helper()
	_, key := dkimTestKey()
	in := map[string]any{"domain": "sender.example.test", "selector": "ky1", "private_key": key}
	if change != nil {
		change(in)
	}
	return string(mustJSON(t, in))
}

func senderForTest(t *testing.T) *TwilioEmail {
	t.Helper()
	e, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Krotri <system@example.test>", "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSecondTryOverSMTP(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	message := Delivery{To: "to@elsewhere.test", Subject: "Your verification code", Body: "Your verification code is 123456.\r\n.\r\nGrüße, " + strings.Repeat("a long line ", 100)}
	for _, security := range []string{"tls", "starttls"} {
		f, pool := startFake(t, security == "tls", security == "starttls")
		e := senderForTest(t)
		if err := e.SetFallback(fallbackForTest(t, f, func(m map[string]any) { m["security"] = security }), dkimForTest(t, nil), pool); err != nil {
			t.Fatal(err)
		}
		second := e.Second(key)
		kept := second.Seal("op", "proof", message)
		if kept == nil || kept.Proof != "proof" || strings.Contains(kept.Sealed, "elsewhere") {
			t.Fatalf("%s: kept %+v", security, kept)
		}
		if second.Seal("op", "", message) != nil {
			t.Error("a message without a code or link is kept")
		}
		if err := second.Send("another", kept.Sealed); err == nil {
			t.Error("the message of another operation was opened")
		}
		if err := second.Send("op", kept.Sealed); err != nil {
			t.Fatalf("%s: %v", security, err)
		}
		f.mu.Lock()
		if !strings.EqualFold(f.hello, "EHLO sender.example.test") || !strings.HasPrefix(f.from, "MAIL FROM:<no-reply@sender.example.test>") || f.to != "RCPT TO:<to@elsewhere.test>" || f.auth == "" {
			t.Errorf("%s: %q %q %q auth %v", security, f.hello, f.from, f.to, f.auth != "")
		}
		for _, want := range []string{"From: \"Krotri\" <no-reply@sender.example.test>\r\n", "Subject: Your verification code\r\n", "@sender.example.test>\r\n", "Message-ID: <", "did not arrive", "gets no extra time", "code is 123456."} {
			if !strings.Contains(f.data, want) {
				t.Errorf("%s: no %q in %q", security, want, f.data)
			}
		}
		// The fake keeps the dot that SMTP doubles at the start of a line.
		checkSignature(t, strings.ReplaceAll(f.data, "\r\n..", "\r\n."))
		f.mu.Unlock()
	}
}

// checkSignature: the message verifies with the published key, and with nothing changed or added.
func checkSignature(t *testing.T, data string) {
	t.Helper()
	key, _ := dkimTestKey()
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(data string) error {
		got, err := dkim.VerifyWithOptions(strings.NewReader(data), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
			if name != "ky1._domainkey.sender.example.test" {
				t.Errorf("asked for %s", name)
			}
			return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}, nil
		}})
		if err != nil {
			return err
		}
		if len(got) != 1 || got[0].Domain != "sender.example.test" {
			t.Fatalf("signatures: %+v", got)
		}
		return got[0].Err
	}
	if err := verify(data); err != nil {
		t.Errorf("signature: %v in %q", err, data)
	}
	for _, c := range data {
		if c > 126 {
			t.Fatal("the message is not plain ASCII")
		}
	}
	for name, changed := range map[string]string{
		"body":       strings.Replace(data, "123456", "654321", 1),
		"recipient":  strings.Replace(data, "To: to@", "To: other@", 1),
		"added From": strings.Replace(data, "From: ", "From: other@example.test\r\nFrom: ", 1),
		"reply-to":   strings.Replace(data, "Subject: ", "Reply-To: other@example.test\r\nSubject: ", 1),
	} {
		if changed == data || verify(changed) == nil {
			t.Errorf("%s changed and the signature still holds", name)
		}
	}
}

// The certificate must carry the configured name and come from a trusted issuer, and a server
// without TLS never sees the password.
func TestSecondTryChecksTheCertificate(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	for name, tc := range map[string]struct {
		starttls, trusted bool
		host, want        string
	}{
		"another name":     {true, true, "localhost", "smtp_certificate"},
		"untrusted issuer": {true, false, "", "smtp_certificate"},
		"no STARTTLS":      {false, true, "", "mail_delivery_failed"},
	} {
		f, pool := startFake(t, false, tc.starttls)
		if !tc.trusted {
			_, pool = selfSigned(t)
		}
		e := senderForTest(t)
		err := e.SetFallback(fallbackForTest(t, f, func(m map[string]any) {
			if tc.host != "" {
				m["host"] = tc.host
			}
		}), dkimForTest(t, nil), pool)
		if err != nil {
			t.Fatal(err)
		}
		second := e.Second(key)
		err = second.Send("op", second.Seal("op", "proof", Delivery{To: "to@elsewhere.test", Subject: "s", Body: "b"}).Sealed)
		if err == nil || SafeError(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
		f.mu.Lock()
		if f.auth != "" || f.data != "" {
			t.Errorf("%s: the server got the password or the message", name)
		}
		f.mu.Unlock()
	}
}

func TestFallbackSettings(t *testing.T) {
	f, _ := startFake(t, false, true)
	if e := senderForTest(t); e.SetFallback("", "", nil) != nil || e.Second(nil) != nil {
		t.Error("a second way without settings")
	}
	if (*Second)(nil).Seal("op", "proof", Delivery{}) != nil {
		t.Error("a message is kept without a second way")
	}
	for name, change := range map[string]func(map[string]any){
		"no password":   func(m map[string]any) { delete(m, "password") },
		"no username":   func(m map[string]any) { delete(m, "username") },
		"no host":       func(m map[string]any) { delete(m, "host") },
		"no TLS":        func(m map[string]any) { m["security"] = "none" },
		"no sender":     func(m map[string]any) { m["from"] = "relay-pass" },
		"no address":    func(m map[string]any) { m["from"] = "Krotri" },
		"unknown field": func(m map[string]any) { m["passwort"] = "relay-pass" },
	} {
		e := senderForTest(t)
		err := e.SetFallback(fallbackForTest(t, f, change), dkimForTest(t, nil), nil)
		if err == nil || e.Second(nil) != nil || strings.Contains(err.Error(), "relay-pass") || !strings.Contains(err.Error(), config.EmailFallbackSMTPFileEnv) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := senderForTest(t).SetFallback(fallbackForTest(t, f, nil)+"{}", dkimForTest(t, nil), nil); err == nil {
		t.Error("two objects were accepted")
	}
	for name, files := range map[string][2]string{"no DKIM": {fallbackForTest(t, f, nil), ""}, "no SMTP": {"", dkimForTest(t, nil)}} {
		if e := senderForTest(t); e.SetFallback(files[0], files[1], nil) == nil || e.Second(nil) != nil {
			t.Errorf("%s: half a second way was accepted", name)
		}
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(small)
	short := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	for name, change := range map[string]func(map[string]any){
		"another domain": func(m map[string]any) { m["domain"] = "example.test" },
		"no domain":      func(m map[string]any) { delete(m, "domain") },
		"no selector":    func(m map[string]any) { delete(m, "selector") },
		"bad selector":   func(m map[string]any) { m["selector"] = "ky1; x" },
		"no key":         func(m map[string]any) { delete(m, "private_key") },
		"broken key":     func(m map[string]any) { m["private_key"] = "relay-pass" },
		"short key":      func(m map[string]any) { m["private_key"] = short },
		"unknown field":  func(m map[string]any) { m["key"] = "relay-pass" },
	} {
		e := senderForTest(t)
		err := e.SetFallback(fallbackForTest(t, f, nil), dkimForTest(t, change), nil)
		if err == nil || e.Second(nil) != nil || strings.Contains(err.Error(), "relay-pass") || strings.Contains(err.Error(), "BEGIN") || !strings.Contains(err.Error(), config.EmailFallbackDKIMFileEnv) {
			t.Errorf("DKIM, %s: %v", name, err)
		}
	}
}
