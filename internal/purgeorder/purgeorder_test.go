package purgeorder

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var updateVector = flag.Bool("update-vector", false, "sign testdata/order.json again; copy it to KyPost afterwards")

func newKey(t *testing.T, cell string) (string, *Signer) {
	t.Helper()
	line, _, err := NewKey(7, cell)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return line, s
}

// NIST's own test vectors (ACVP-Server, SLH-DSA sigGen-FIPS205 and sigVer-FIPS205, parameter
// set SHA2-192s, external interface, pure): the two signatures with an empty context, as
// orders have, and every verification, valid or not.
func TestNISTVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/slhdsa_sha2_192s.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Sign, Verify []struct {
			ID         int    `json:"tcId"`
			SK         string `json:"sk"`
			PK         string `json:"pk"`
			Message    string `json:"message"`
			Context    string `json:"context"`
			Randomness string `json:"additionalRandomness"`
			Signature  string `json:"signature"`
			Passed     bool   `json:"testPassed"`
		}
	}
	if err := json.NewDecoder(gz).Decode(&v); err != nil || len(v.Sign) != 2 || len(v.Verify) != 14 {
		t.Fatalf("%d, %d vectors, %v", len(v.Sign), len(v.Verify), err)
	}
	bin := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range v.Sign {
		sk := slhdsa.PrivateKey{ID: scheme}
		if err := sk.UnmarshalBinary(bin(c.SK)); err != nil {
			t.Fatal(err)
		}
		msg := slhdsa.NewMessage(bin(c.Message))
		sig, err := slhdsa.SignDeterministic(&sk, msg, nil)
		if c.Randomness != "" {
			sig, err = slhdsa.SignRandomized(&sk, bytes.NewReader(bin(c.Randomness)), msg, nil)
		}
		if err != nil || !bytes.Equal(sig, bin(c.Signature)) {
			t.Errorf("signature %d differs: %v", c.ID, err)
		}
	}
	passed := 0
	for _, c := range v.Verify {
		pk := slhdsa.PublicKey{ID: scheme}
		if err := pk.UnmarshalBinary(bin(c.PK)); err != nil {
			t.Fatal(err)
		}
		if got := slhdsa.Verify(&pk, slhdsa.NewMessage(bin(c.Message)), bin(c.Signature), bin(c.Context)); got != c.Passed {
			t.Errorf("verification %d is %v", c.ID, got)
		} else if got {
			passed++
		}
	}
	if passed == 0 {
		t.Error("no valid vector")
	}
}

// vector is one signed order and the list it covers. KyPost has the same file and has its
// database check it, so a change of the format on one side fails here or there.
type vector struct {
	Public string `json:"public"` // the line that KyPost's database pins
	List   string `json:"list"`
	Fields Order  `json:"fields"`
	Signed Signed `json:"signed"`
}

func TestSharedVector(t *testing.T) {
	const path = "testdata/order.json"
	var v vector
	if *updateVector {
		_, s := newKey(t, "testcell")
		v.Public, v.List = s.Public()[0].Line(), "mailbox\t\tmbxA\nsubject\tiss\tsubjectA\nuser\t\tuserA\n"
		l, err := ParseList([]byte(v.List))
		if err != nil {
			t.Fatal(err)
		}
		v.Fields = Order{Kind: "member", OrgID: "orgA", Issuer: "iss", Subject: "subjectA", Database: strings.Repeat("0a", 16), Cell: "testcell",
			ListSHA256: l.SHA256, ListCount: l.Count}
		if v.Signed, err = s.Sign(t.Context(), v.Fields); err != nil {
			t.Fatal(err)
		}
		_, body, _ := bytes.Cut(v.Signed.Order, []byte("\n"))
		if err := json.Unmarshal(body, &v.Fields); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.MarshalIndent(v, "", " ")
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if b, err := v.Fields.Bytes(); err != nil || !bytes.Equal(b, v.Signed.Order) {
		t.Errorf("the format changed: %q", b)
	}
	l, err := ParseList([]byte(v.List))
	if err != nil || l.SHA256 != "cfb7bab388271dbc031dbeb264a53a0a63583a4359900b3bba9a03853be82be1" || l.SHA256 != v.Fields.ListSHA256 || l.Count != v.Fields.ListCount {
		t.Errorf("the list: %+v, %v", l, err)
	}
	f := strings.Fields(v.Public)
	ed, err1 := hex.DecodeString(f[2])
	slh, err2 := hex.DecodeString(f[3])
	if errors.Join(err1, err2) != nil || !v.Signed.Verify(PublicKey{Ed25519: ed, SLHDSA: slh}) {
		t.Error("the signed order does not verify")
	}
}

func TestSign(t *testing.T) {
	line, s := newKey(t, "heuc1")
	order := Order{Kind: "org", OrgID: "o1", Database: strings.Repeat("0a", 16), Cell: "heuc1", ListSHA256: strings.Repeat("00", 32)}
	one, err := s.Sign(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.Public()[0]
	if !one.Verify(pub) || one.KeyID != 7 || !strings.HasPrefix(string(one.Order), "kypost-purge-order/2\n{\"kind\":\"org\"") {
		t.Errorf("%d %q", one.KeyID, one.Order)
	}
	// Both signatures count, over these bytes, under these keys.
	_, other := newKey(t, "heuc1")
	swapped, half := one, one
	swapped.Ed25519, half.SLHDSA = nil, one.SLHDSA[:len(one.SLHDSA)-1]
	changed := one
	changed.Order = append(bytes.Clone(one.Order), ' ')
	mixed := pub
	mixed.SLHDSA = other.Public()[0].SLHDSA
	for name, ok := range map[string]bool{"one half": swapped.Verify(pub), "a short half": half.Verify(pub), "other bytes": changed.Verify(pub),
		"another key": one.Verify(other.Public()[0]), "one key swapped": one.Verify(mixed)} {
		if ok {
			t.Errorf("%s verifies", name)
		}
	}
	order.Cell = "elsewhere"
	if _, err := s.Sign(t.Context(), order); !errors.Is(err, ErrNoKey) {
		t.Errorf("a cell without a key: %v", err)
	}
	if _, err := (*Signer)(nil).Sign(t.Context(), order); !errors.Is(err, ErrNoKey) {
		t.Errorf("no keys at all: %v", err)
	}
	// One at a time: who waits gives up with its request.
	s.busy <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	order.Cell = "heuc1"
	if _, err := s.Sign(ctx, order); !errors.Is(err, context.Canceled) {
		t.Errorf("a second signature: %v", err)
	}
	if strings.Contains(line, "\n\n") || strings.Count(line, "\n") != 1 {
		t.Errorf("a key is one line")
	}
}

func TestKeyFile(t *testing.T) {
	line, _ := newKey(t, "heuc1")
	path := filepath.Join(t.TempDir(), "purge.keys")
	if err := os.WriteFile(path, []byte("# production\n"+line), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || !s.Has("heuc1") || s.Has("ushil1") {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o604, 0o620, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("a key file with mode %o", mode)
		}
	}
	f := strings.Fields(line)
	for name, bad := range map[string]string{
		"empty":           "# none\n",
		"another purpose": strings.Replace(line, keyLine, "kypost-other-key/1", 1),
		"no ID":           strings.Join([]string{f[0], "0", f[2], f[3], f[4]}, " "),
		"a cell twice":    line + line,
		"a short seed":    strings.Join([]string{f[0], f[1], f[2], "AAAA", f[4]}, " "),
		"a short key":     strings.Join([]string{f[0], f[1], f[2], f[3], f[3]}, " "),
		"one half only":   strings.Join(f[:4], " "),
	} {
		_, err := Parse([]byte(bad))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), f[3]) || strings.Contains(err.Error(), f[4]) {
			t.Errorf("%s: the error has key material", name)
		}
	}
}

func TestParseList(t *testing.T) {
	l, err := ParseList([]byte("mailbox\t\ta\nmailbox\t\tb\nsubject\thttps://id\ts1\nsubject\thttps://id\ts2\nuser\t\tu\n"))
	if err != nil || l.Count != 5 || l.Mailboxes != 2 || l.Users != 1 || strings.Join(l.Subjects, ",") != "s1,s2" || strings.Join(l.Issuers, ",") != "https://id" {
		t.Errorf("%+v, %v", l, err)
	}
	if l, err := ParseList(nil); err != nil || l.Count != 0 {
		t.Errorf("an org without anything: %+v, %v", l, err)
	}
	for _, bad := range []string{"user\t\tu", "user\t\tu\nuser\t\tu\n", "user\t\tu\nmailbox\t\ta\n", "\n", "user\tiss\tu\n", "mailbox\tiss\ta\n",
		"subject\t\ts\n", "user\t\t\n", "user\tu\n", "user\t\tu\tv\n", "other\t\tu\n", "user\t\tu\r\n", "user\t\t\xff\n", "user\t\tu\n\n"} {
		if _, err := ParseList([]byte(bad)); err == nil {
			t.Errorf("%q is a list", bad)
		}
	}
}
