package opaque

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	bopaque "github.com/bytemare/opaque"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// ksfOptions is the client's Version 1 KSF: Argon2id 64 MiB, t=3, p=4, zero salt, 64 bytes.
func ksfOptions() *bopaque.ClientOptions {
	return &bopaque.ClientOptions{
		KSFParameters: []uint64{uint64(KSF.Time), uint64(KSF.MemoryKiB), uint64(KSF.Threads)},
		KSFSalt:       make([]byte, 16),
		KSFLength:     64,
	}
}

// wire records every byte a client sends to the server in one exchange.
type wire [][]byte

func (w *wire) send(b []byte) []byte { *w = append(*w, append([]byte(nil), b...)); return b }

func register(t *testing.T, s *Server, w *wire, id, password []byte) (record, exportKey []byte) {
	t.Helper()
	c, err := Config().Client()
	if err != nil {
		t.Fatal(err)
	}
	req, err := c.RegistrationInit(password)
	if err != nil {
		t.Fatal(err)
	}
	respB, err := s.RegistrationResponse(id, w.send(req.Serialize()))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Deserialize.RegistrationResponse(respB)
	if err != nil {
		t.Fatal(err)
	}
	rec, exp, err := c.RegistrationFinalize(resp, nil, nil, ksfOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckRecord(w.send(rec.Serialize())); err != nil {
		t.Fatal(err)
	}
	return rec.Serialize(), exp
}

// login runs a sign-in; ok reports whether the client could open its envelope.
func login(t *testing.T, s *Server, w *wire, id, record, password []byte) (ok bool, clientKey, serverKey, exportKey []byte) {
	t.Helper()
	c, _ := Config().Client()
	ke1, err := c.GenerateKE1(password)
	if err != nil {
		t.Fatal(err)
	}
	ke2B, state, err := s.LoginStart(id, record, w.send(ke1.Serialize()))
	if err != nil {
		t.Fatal(err)
	}
	ke2, err := c.Deserialize.KE2(ke2B)
	if err != nil {
		t.Fatal(err)
	}
	ke3, sk, exp, err := c.GenerateKE3(ke2, nil, nil, ksfOptions())
	if err != nil {
		return false, nil, nil, nil
	}
	serverKey, err = s.LoginFinish(state, w.send(ke3.Serialize()))
	if err != nil {
		t.Fatalf("server refused a valid KE3: %v", err)
	}
	return true, sk, serverKey, exp
}

func TestRegisterAndLogin(t *testing.T) {
	s, err := NewServer(testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	var w wire
	id := []byte("user-1")
	rec, exp := register(t, s, &w, id, []byte("correct horse battery"))

	ok, ck, sk, exp2 := login(t, s, &w, id, rec, []byte("correct horse battery"))
	if !ok || !bytes.Equal(ck, sk) || len(sk) != 64 {
		t.Fatalf("login failed or session keys differ: ok=%v", ok)
	}
	if !bytes.Equal(exp, exp2) {
		t.Fatal("export key changed between registration and login")
	}

	if ok, _, _, _ := login(t, s, &w, id, rec, []byte("wrong horse battery")); ok {
		t.Fatal("wrong password opened the envelope")
	}
	// A different credential ID is a different OPRF key, so the record doesn't open.
	if ok, _, _, _ := login(t, s, &w, []byte("user-2"), rec, []byte("correct horse battery")); ok {
		t.Fatal("record opened under another credential ID")
	}
}

func TestUnknownAccountUsesFakeRecord(t *testing.T) {
	s, _ := NewServer(testKey(1))
	var w wire
	id := []byte("user-1")
	rec, _ := register(t, s, &w, id, []byte("correct horse battery"))

	c, _ := Config().Client()
	ke1, _ := c.GenerateKE1([]byte("correct horse battery"))
	real, _, err := s.LoginStart(id, rec, ke1.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	fake, state, err := s.LoginStart(s.FakeCredentialID("Nobody"), nil, ke1.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	if len(real) != len(fake) {
		t.Fatalf("fake KE2 is %d bytes, real is %d", len(fake), len(real))
	}
	if !bytes.Equal(s.FakeCredentialID("Nobody"), s.FakeCredentialID("nobody")) {
		t.Fatal("fake credential ID depends on case")
	}
	ke2, _ := c.Deserialize.KE2(fake)
	if _, _, _, err := c.GenerateKE3(ke2, nil, nil, ksfOptions()); err == nil {
		t.Fatal("client opened the fake record")
	}
	// A forged KE3 against fake state fails like a wrong password.
	if _, err := s.LoginFinish(state, bytes.Repeat([]byte{1}, 64)); !errors.Is(err, ErrAuth) {
		t.Fatalf("forged KE3: %v", err)
	}
}

func TestKeysDerivedFromEncryptionKey(t *testing.T) {
	a, _ := NewServer(testKey(1))
	b, _ := NewServer(testKey(1))
	c, _ := NewServer(testKey(2))
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) || bytes.Equal(a.PublicKey(), c.PublicKey()) {
		t.Fatal("server key isn't a function of the encryption key")
	}
	if bytes.Equal(a.FakeCredentialID("x"), c.FakeCredentialID("x")) {
		t.Fatal("fake credential ID isn't keyed")
	}
	// A record registered under one install key doesn't open under another.
	var w wire
	rec, _ := register(t, a, &w, []byte("u"), []byte("correct horse battery"))
	if ok, _, _, _ := login(t, c, &w, []byte("u"), rec, []byte("correct horse battery")); ok {
		t.Fatal("record opened under a different install key")
	}
	if _, err := NewServer(make([]byte, 16)); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestMalformedInput(t *testing.T) {
	s, _ := NewServer(testKey(1))
	if _, err := s.RegistrationResponse([]byte("u"), []byte("junk")); !errors.Is(err, ErrInput) {
		t.Fatalf("registration request: %v", err)
	}
	if err := s.CheckRecord(make([]byte, 192)); !errors.Is(err, ErrInput) {
		t.Fatalf("all-zero record: %v", err)
	}
	if _, _, err := s.LoginStart([]byte("u"), nil, []byte("junk")); !errors.Is(err, ErrInput) {
		t.Fatalf("KE1: %v", err)
	}
	if _, err := s.LoginFinish([]byte("short"), make([]byte, 64)); !errors.Is(err, ErrInput) {
		t.Fatalf("state: %v", err)
	}
}

// TestPasswordNeverCrossesToServer checks every byte a client sends in registration and
// sign-in (including a failed one) for the password in the encodings a careless client
// might use, and for its unsalted SHA-256. OPAQUE only ever sends blinded group
// elements, a public key, a masked envelope and a MAC.
func TestPasswordNeverCrossesToServer(t *testing.T) {
	const pw = "Sentinel-Pa55word-7f3a"
	s, _ := NewServer(testKey(1))
	var w wire
	rec, _ := register(t, s, &w, []byte("u"), []byte(pw))
	login(t, s, &w, []byte("u"), rec, []byte(pw))
	login(t, s, &w, []byte("u"), rec, []byte(pw+"x"))

	h := sha256.Sum256([]byte(pw))
	needles := [][]byte{
		[]byte(pw), []byte(strings.ToLower(pw)),
		[]byte(hex.EncodeToString([]byte(pw))),
		[]byte(base64.StdEncoding.EncodeToString([]byte(pw))),
		[]byte(base64.RawURLEncoding.EncodeToString([]byte(pw))),
		h[:8],
	}
	if len(w) < 5 { // register 2, login 2, failed login 1 (KE1 only)
		t.Fatalf("captured only %d messages", len(w))
	}
	for i, msg := range w {
		for _, n := range needles {
			if bytes.Contains(msg, n) {
				t.Fatalf("message %d carries the password (%q)", i, n)
			}
		}
	}
}

// TestRFC9807Vectors runs RFC 9807 Appendix C's ristretto255 vectors (C.1 real, C.2
// fake) against the pinned library. testdata/rfc9807-vectors.json is
// cfrg/draft-irtf-cfrg-opaque poc/vectors/vectors.json at commit 78597fc8.
func TestRFC9807Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9807-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "d87a1d0e770e24b14050e6c19c4ac463a6eee576fbd263f5cf20da4d6acb05be" {
		t.Fatal("vector file changed")
	}
	var vs []struct {
		Config  map[string]string `json:"config"`
		Inputs  map[string]hexB   `json:"inputs"`
		Outputs map[string]hexB   `json:"outputs"`
	}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	real, fake := 0, 0
	for _, v := range vs {
		if v.Config["Group"] != "ristretto255" {
			continue
		}
		if v.Config["Fake"] == "True" {
			fake++
		} else {
			real++
		}
		runVector(t, v.Config["Fake"] == "True", v.Inputs, v.Outputs, v.Config["Context"])
	}
	if real != 2 || fake != 1 {
		t.Fatalf("ran %d real and %d fake vectors, want 2 and 1", real, fake)
	}
}

type hexB []byte

func (h *hexB) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

func runVector(t *testing.T, fake bool, in, out map[string]hexB, context string) {
	t.Helper()
	ctx, _ := hex.DecodeString(context)
	conf := bopaque.DefaultConfiguration()
	conf.KSF = 0 // the vectors use the Identity KSF
	conf.Context = ctx
	g := conf.OPRF.Group()
	check := func(name string, want, got []byte) {
		t.Helper()
		if !bytes.Equal(want, got) {
			t.Fatalf("%s mismatch\nwant %x\ngot  %x", name, want, got)
		}
	}

	srv, _ := conf.Server()
	sk, err := srv.Deserialize.DecodePrivateKey(in["server_private_key"])
	if err != nil {
		t.Fatal(err)
	}
	skm := &bopaque.ServerKeyMaterial{Identity: in["server_identity"], PrivateKey: sk,
		PublicKeyBytes: in["server_public_key"], OPRFGlobalSeed: in["oprf_seed"]}
	if err := srv.SetKeyMaterial(skm); err != nil {
		t.Fatal(err)
	}

	var record []byte
	c, _ := conf.Client()
	ke1B := in["KE1"]
	if !fake {
		bl := g.NewScalar()
		if err := bl.Decode(in["blind_registration"]); err != nil {
			t.Fatal(err)
		}
		req, err := c.RegistrationInit(in["password"], &bopaque.ClientOptions{OPRFBlind: bl})
		if err != nil {
			t.Fatal(err)
		}
		check("registration_request", out["registration_request"], req.Serialize())
		resp, err := srv.RegistrationResponse(req, in["credential_identifier"], nil)
		if err != nil {
			t.Fatal(err)
		}
		check("registration_response", out["registration_response"], resp.Serialize())
		rec, exp, err := c.RegistrationFinalize(resp, in["client_identity"], in["server_identity"],
			&bopaque.ClientOptions{RegistrationEnvelopeNonce: in["envelope_nonce"]})
		if err != nil {
			t.Fatal(err)
		}
		check("registration_upload", out["registration_upload"], rec.Serialize())
		check("export_key (registration)", out["export_key"], exp)
		record = rec.Serialize()

		c, _ = conf.Client()
		bl = g.NewScalar()
		if err := bl.Decode(in["blind_login"]); err != nil {
			t.Fatal(err)
		}
		ke1, err := c.GenerateKE1(in["password"], &bopaque.ClientOptions{OPRFBlind: bl,
			AKE: &bopaque.AKEOptions{SecretKeyShareSeed: in["client_keyshare_seed"], Nonce: in["client_nonce"]}})
		if err != nil {
			t.Fatal(err)
		}
		check("KE1", out["KE1"], ke1.Serialize())
		ke1B = ke1.Serialize()
	} else {
		record = append(append(append([]byte(nil), in["client_public_key"]...), in["masking_key"]...), make([]byte, 96)...)
	}

	recM, err := srv.Deserialize.RegistrationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	ke1, err := srv.Deserialize.KE1(ke1B)
	if err != nil {
		t.Fatal(err)
	}
	ke2, sOut, err := srv.GenerateKE2(ke1, &bopaque.ClientRecord{RegistrationRecord: recM,
		CredentialIdentifier: in["credential_identifier"], ClientIdentity: in["client_identity"]},
		&bopaque.ServerOptions{MaskingNonce: in["masking_nonce"],
			AKE: &bopaque.AKEOptions{SecretKeyShareSeed: in["server_keyshare_seed"], Nonce: in["server_nonce"]}})
	if err != nil {
		t.Fatal(err)
	}
	check("KE2", out["KE2"], ke2.Serialize())
	if fake {
		return
	}
	ke3, sessionKey, exp, err := c.GenerateKE3(ke2, in["client_identity"], in["server_identity"])
	if err != nil {
		t.Fatal(err)
	}
	check("KE3", out["KE3"], ke3.Serialize())
	check("session_key (client)", out["session_key"], sessionKey)
	check("export_key (login)", out["export_key"], exp)
	if err := srv.LoginFinish(ke3, sOut.ClientMAC); err != nil {
		t.Fatal(err)
	}
	check("session_key (server)", out["session_key"], sOut.SessionSecret)
}
