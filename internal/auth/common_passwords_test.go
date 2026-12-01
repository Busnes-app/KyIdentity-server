package auth

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestCommonPasswordsAreRefused(t *testing.T) {
	if n := len(commonPasswords()); n < 95_000 { // 99,840 lines, fewer once case and substitutions fold
		t.Fatalf("bundled list has %d entries", n)
	}
	for _, pw := range []string{
		"qwertyuiopasdfghjkl", // on the list as is
		"QWERTYUIOPASDFGHJKL", // case
		"P@ssw0rd1234",        // leetspeak, then a suffix
		"Summer2024!!!",       // a listed word with digits and symbols around it
		"!!2024dragon2024!!",
		"1etmein123456", // "1" for "l"
	} {
		if err := CheckPolicy(pw); !errors.Is(err, ErrGuessable) {
			t.Errorf("%q: %v", pw, err)
		}
	}
	for _, pw := range []string{"violet-tractor-lagoon", "correct horse battery staple", "kyidentity-timing-equaliser-not-a-real-password"} {
		if err := CheckPolicy(pw); err != nil {
			t.Errorf("%q refused: %v", pw, err)
		}
	}
}

func TestNewPasswordsRefuseContextWords(t *testing.T) {
	for _, c := range []struct {
		pw      string
		account []string
	}{
		{"MyKyIdentity-99", nil},
		{"zentri-rocks-42", nil},
		{"Zentr1-r0cks-42", nil},
		{"John.Smith-2024!", []string{"john.smith", "js@example.test"}},
		{"johnsmith2024!!", []string{"john.smith"}},
		{"xx-JS.Home-mail-xx", []string{"someone", "js.home@example.test"}},
	} {
		if err := CheckNewPassword(c.pw, c.account...); !errors.Is(err, ErrGuessable) {
			t.Errorf("%q with %v: %v", c.pw, c.account, err)
		}
	}
	// The domain is everyone's, short names are not words, and a strong password passes.
	if err := CheckNewPassword("example-violet-tractor", "bob", "bob@example.test"); err != nil {
		t.Errorf("refused a password sharing only the email domain or a short name: %v", err)
	}
}

// Checking a password never touches the network: the list is bundled.
func TestPasswordCheckMakesNoNetworkCall(t *testing.T) {
	commonPasswords() // force the load under the guards below too
	calls := 0
	oldTransport, oldResolver := http.DefaultTransport, net.DefaultResolver
	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = oldTransport, oldResolver })
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("no network") })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("no network")
	}}
	for _, pw := range []string{"P@ssw0rd1234", "violet-tractor-lagoon"} {
		_ = CheckNewPassword(pw, "someone", "someone@example.test")
	}
	if calls != 0 {
		t.Fatalf("%d network calls", calls)
	}
	// And the check's source cannot reach the network at all.
	f, err := parser.ParseFile(token.NewFileSet(), "common_passwords.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range f.Imports {
		if p := strings.Trim(imp.Path.Value, `"`); strings.HasPrefix(p, "net") || strings.Contains(p, "http") || p == "os/exec" {
			t.Fatalf("common_passwords.go imports %s", p)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
