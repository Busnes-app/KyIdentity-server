package opaque

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestInteropSerenityKit runs the browser library, @serenity-kit/opaque (opaque-ke in
// WASM), against this server: register, sign in, wrong password, unknown account. CI's
// web job sets KYIDENTITY_OPAQUE_INTEROP=1 after npm ci; there a missing node or module
// fails the test instead of skipping it.
func TestInteropSerenityKit(t *testing.T) {
	if os.Getenv("KYIDENTITY_OPAQUE_INTEROP") != "1" {
		t.Skip("set KYIDENTITY_OPAQUE_INTEROP=1 with web/node_modules installed")
	}
	script, _ := filepath.Abs("../../web/opaque-interop.mjs")
	cmd := exec.Command("node", script)
	cmd.Dir = filepath.Dir(script)
	in, _ := cmd.StdinPipe()
	outPipe, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	out := bufio.NewScanner(outPipe)
	out.Buffer(nil, 1<<20)
	call := func(req map[string]string) map[string]string {
		t.Helper()
		b, _ := json.Marshal(req)
		if _, err := in.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		if !out.Scan() {
			t.Fatalf("client exited: %v\n%s", out.Err(), stderr.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		r := map[string]string{}
		for k, v := range resp {
			if s, ok := v.(string); ok {
				r[k] = s
			} else {
				r[k] = "true"
			}
		}
		if r["error"] != "" {
			t.Fatalf("client error on %s: %s", req["op"], r["error"])
		}
		return r
	}
	enc, dec := base64.RawURLEncoding.EncodeToString, func(s string) []byte {
		t.Helper()
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("not base64url: %q", s)
		}
		return b
	}

	s, err := NewServer(testKey(7))
	if err != nil {
		t.Fatal(err)
	}
	const pw = "interop correct horse"
	id := []byte("user-interop")

	r := call(map[string]string{"op": "regStart", "password": pw})
	resp, err := s.RegistrationResponse(id, dec(r["registrationRequest"]))
	if err != nil {
		t.Fatal(err)
	}
	r = call(map[string]string{"op": "regFinish", "password": pw, "registrationResponse": enc(resp)})
	record := dec(r["registrationRecord"])
	if err := s.CheckRecord(record); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec(r["serverStaticPublicKey"]), s.PublicKey()) {
		t.Fatal("client saw a different server key")
	}
	regExport := r["exportKey"]

	signIn := func(id, record []byte, pw string) (map[string]string, []byte) {
		r := call(map[string]string{"op": "loginStart", "password": pw})
		ke2, state, err := s.LoginStart(id, record, dec(r["startLoginRequest"]))
		if err != nil {
			t.Fatal(err)
		}
		return call(map[string]string{"op": "loginFinish", "password": pw, "loginResponse": enc(ke2)}), state
	}

	r, state := signIn(id, record, pw)
	if r["failed"] != "" {
		t.Fatal("opaque-ke client couldn't sign in to the Go server")
	}
	key, err := s.LoginFinish(state, dec(r["finishLoginRequest"]))
	if err != nil {
		t.Fatalf("Go server refused opaque-ke's KE3: %v", err)
	}
	if !bytes.Equal(key, dec(r["sessionKey"])) {
		t.Fatal("session keys differ")
	}
	if r["exportKey"] != regExport {
		t.Fatal("export key differs between registration and sign-in")
	}

	// Replaying the KE3 against a fresh exchange fails.
	_, state2 := signIn(id, record, pw)
	if _, err := s.LoginFinish(state2, dec(r["finishLoginRequest"])); !errors.Is(err, ErrAuth) {
		t.Fatalf("replayed KE3: %v", err)
	}
	if r, _ := signIn(id, record, pw+"!"); r["failed"] == "" {
		t.Fatal("wrong password signed in")
	}
	if r, _ := signIn(s.FakeCredentialID("nobody"), nil, pw); r["failed"] == "" {
		t.Fatal("unknown account signed in")
	}

	// A record the Go client (the future harness client) registers opens in the
	// browser library, so both stretch the password identically (spec §2.1 KSF).
	var w wire
	goRecord, goExport := register(t, s, &w, []byte("user-go"), []byte(pw))
	r, state = signIn([]byte("user-go"), goRecord, pw)
	if r["failed"] != "" {
		t.Fatal("browser library couldn't open a Go-registered record: KSF settings differ")
	}
	if _, err := s.LoginFinish(state, dec(r["finishLoginRequest"])); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec(r["exportKey"]), goExport) {
		t.Fatal("export keys differ between the Go and browser clients")
	}
}
