package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// pairingCode is one issued code and how a request presents it.
type pairingCode struct{ mode, token, pin, userID string }

var pairingModes = []string{"proof", "token", "pin"}

func newPairingCode(t *testing.T, e *mfa.Engine, mode, userID string) pairingCode {
	t.Helper()
	token, pin, _, err := e.GenerateDevicePairingToken(userID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pairingCode{mode, token, pin, userID}
}

// register sends the registration from its own address, so only the test of the limit meets it.
func (c pairingCode) register(t *testing.T, server *Server, key, identifier, push, addr string) *httptest.ResponseRecorder {
	t.Helper()
	in := mfa.NativeDeviceRegisterRequest{UserID: c.userID, DeviceName: "phone", DeviceIdentifier: identifier, PublicKey: key, PushToken: push}
	switch c.mode {
	case "token":
		in.PairingToken = c.token
	case "pin":
		in.PINCode = c.pin
	}
	body := registerBody(t, in)
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", strings.NewReader(body))
	req.RemoteAddr = addr + ":1234"
	if c.mode == "proof" {
		req.Header.Set(mfa.PairingProofHeader, proofFor(c.token, testIssuerOrigin, body))
	}
	rec := httptest.NewRecorder()
	server.httpServer.Handler.ServeHTTP(rec, req)
	if c.mode == "proof" && rec.Code == http.StatusOK {
		if got, want := rec.Header().Get(mfa.PairingProofHeader), replyFor(c.token, testIssuerOrigin, body, rec.Body.String()); got != want {
			t.Errorf("reply proof %q, want %q", got, want)
		}
	}
	return rec
}

// answer decodes a registration reply with its times cut to what both databases store.
func answer(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	dev := out["device"].(map[string]any)
	for _, k := range []string{"createdAt", "lastSeenAt"} {
		at, err := time.Parse(time.RFC3339Nano, dev[k].(string))
		if err != nil {
			t.Fatal(err)
		}
		dev[k] = at.UTC().Truncate(time.Millisecond).String()
	}
	return out
}

func registeredAudits(t *testing.T, db *store.Store) int {
	t.Helper()
	_, n, err := db.DefaultOrg().SearchAuditEvents(store.AuditFilter{Action: "device.registered", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRepeatedRegistrationGetsTheSameAnswer(t *testing.T) {
	t.Parallel()
	for _, mode := range pairingModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			server, db, _, engine, _, cleanup := setupTestServer(t)
			defer cleanup()
			user := newUser(t, db, "user")
			code, key := newPairingCode(t, engine, mode, user.ID), testSPKI(t)

			first := answer(t, code.register(t, server, key, "phone-1", "push-1", "198.51.100.1"))
			if again := answer(t, code.register(t, server, key, "phone-1", "push-1", "198.51.100.1")); !reflect.DeepEqual(first, again) {
				t.Fatalf("first answer\n%v\nrepeated\n%v", first, again)
			}

			// Neither a push address the phone has sent since nor when is in the answer.
			devices, err := db.ListUserNativeDevices(user.ID)
			if err != nil || len(devices) != 1 {
				t.Fatalf("devices %v, %v", devices, err)
			}
			now := time.Now().UTC()
			if ok, err := db.UpdateNativeDevicePushToken(devices[0].ID, "fcm", "push-2", "", "", now.UnixMilli(), now.Add(time.Minute), nil); err != nil || !ok {
				t.Fatal(ok, err)
			}
			rec := code.register(t, server, key, "phone-1", "push-1", "198.51.100.1")
			delete(first["device"].(map[string]any), "pushToken")
			if later := answer(t, rec); !reflect.DeepEqual(first, later) {
				t.Fatalf("after a push refresh\n%v\nwant the first answer without its push address\n%v", later, first)
			}
			if got, _ := db.GetNativeDevice(devices[0].ID); got.PushToken != "push-2" {
				t.Fatalf("the repeat replaced the push address with %q", got.PushToken)
			}
			if n := registeredAudits(t, db); n != 1 {
				t.Fatalf("%d device.registered rows, want 1", n)
			}
		})
	}
}

// hybridKeys returns a hybrid key and two that share only one half with it.
func hybridKeys(t *testing.T) (key string, others []string) {
	t.Helper()
	var raw [2][]byte
	for i := range raw {
		priv, err := hybridsig.Generate()
		if err != nil {
			t.Fatal(err)
		}
		raw[i] = priv.Public().Bytes()
	}
	cut := len(raw[0]) - 32 // the Ed25519 half is last
	enc := base64.StdEncoding.EncodeToString
	return enc(raw[0]), []string{enc(slices.Concat(raw[0][:cut], raw[1][cut:])), enc(slices.Concat(raw[1][:cut], raw[0][cut:]))}
}

func TestRepeatedRegistrationRefusals(t *testing.T) {
	t.Parallel()
	hybrid, halves := hybridKeys(t)
	key := testSPKI(t)
	type env struct {
		db     *store.Store
		engine *mfa.Engine
		server *Server
		user   *store.User
		device string
		exec   func(q string, args ...any)
	}
	cases := map[string]struct {
		first, again, identifier string
		change                   func(*testing.T, env)
	}{
		"another key":               {first: key, again: testSPKI(t)},
		"another Ed25519 half":      {first: hybrid, again: halves[0]},
		"another ML-DSA half":       {first: hybrid, again: halves[1]},
		"another identifier":        {first: key, again: key, identifier: "phone-2"},
		"after the code's lifetime": {first: key, again: key, change: func(t *testing.T, e env) { _ = e.db.ExpireDevicePairingTokens(e.user.ID, time.Now().UTC()) }},
		"device removed": {first: key, again: key, change: func(t *testing.T, e env) {
			if err := e.db.DeleteNativeDevice(e.device, e.user.ID, nil); err != nil {
				t.Fatal(err)
			}
		}},
		"paired anew with another key": {first: key, again: key, change: func(t *testing.T, e env) {
			answer(t, newPairingCode(t, e.engine, "token", e.user.ID).register(t, e.server, testSPKI(t), "phone-1", "push-1", "198.51.100.9"))
		}},
		"paired anew with the same key": {first: key, again: key, change: func(t *testing.T, e env) {
			answer(t, newPairingCode(t, e.engine, "token", e.user.ID).register(t, e.server, key, "phone-1", "push-1", "198.51.100.9"))
		}},
		"factors reset": {first: key, again: key, change: func(t *testing.T, e env) {
			if err := e.db.DefaultOrg().ResetUserMFA(e.user.ID, nil); err != nil {
				t.Fatal(err)
			}
		}},
		"no longer an approver": {first: key, again: key, change: func(t *testing.T, e env) {
			e.exec(`UPDATE native_devices SET is_mfa_approver=FALSE WHERE id=?`, e.device)
		}},
		"account disabled": {first: key, again: key, change: func(t *testing.T, e env) {
			e.exec(`UPDATE users SET status='disabled' WHERE id=?`, e.user.ID)
		}},
		"account ended": {first: key, again: key, change: func(t *testing.T, e env) {
			e.exec(`UPDATE users SET ends_at=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), e.user.ID)
		}},
		"organisation suspended": {first: key, again: key, change: func(t *testing.T, e env) {
			e.exec(`UPDATE orgs SET status='suspended' WHERE id=(SELECT org_id FROM users WHERE id=?)`, e.user.ID)
		}},
		"spent before the upgrade": {first: key, again: key, change: func(t *testing.T, e env) {
			e.exec(`UPDATE device_pairing_tokens SET device_id='' WHERE user_id=?`, e.user.ID)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, db, _, engine, _, cleanup := setupTestServer(t)
			defer cleanup()
			raw, err := store.OpenRawForTest(server.cfg.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			for i, mode := range pairingModes {
				user := newUser(t, db, "user")
				code := newPairingCode(t, engine, mode, user.ID)
				addr := fmt.Sprintf("198.51.100.%d", 20+i)
				first := answer(t, code.register(t, server, tc.first, "phone-1", "push-1", addr))
				e := env{db, engine, server, user, first["deviceId"].(string), func(q string, args ...any) {
					t.Helper()
					if _, err := raw.Exec(q, args...); err != nil {
						t.Fatal(err)
					}
				}}
				identifier := "phone-1"
				if tc.identifier != "" {
					identifier = tc.identifier
				}
				if tc.change != nil {
					tc.change(t, e)
				}
				before, _ := db.ListUserNativeDevices(user.ID)
				got := code.register(t, server, tc.again, identifier, "push-1", addr)
				unknown := pairingCode{mode, "unknown", "no-pin", user.ID}.register(t, server, tc.again, identifier, "push-1", addr)
				if got.Code != http.StatusBadRequest || got.Body.String() != unknown.Body.String() || !reflect.DeepEqual(got.Header(), unknown.Header()) {
					t.Errorf("%s: %d %s, an unknown code gets %d %s", mode, got.Code, got.Body, unknown.Code, unknown.Body)
				}
				if after, _ := db.ListUserNativeDevices(user.ID); !reflect.DeepEqual(before, after) {
					t.Errorf("%s: a refused repeat changed the devices", mode)
				}
				if tc.change != nil {
					raw.Exec(`UPDATE orgs SET status='active'`)
				}
			}
		})
	}
}

// A registration that arrives after a later code paired the same phone would bring back a key
// the phone has dropped. It is refused like an unknown code, and the earlier code still pairs
// another phone.
func TestAnOvertakenRegistrationKeepsTheLaterPairing(t *testing.T) {
	t.Parallel()
	for _, mode := range pairingModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			server, db, _, engine, _, cleanup := setupTestServer(t)
			defer cleanup()
			user, other := newUser(t, db, "user"), newUser(t, db, "user")
			register := func(c pairingCode, key, identifier string) *httptest.ResponseRecorder {
				return c.register(t, server, key, identifier, "push-1", "198.51.100.1")
			}
			answer(t, register(newPairingCode(t, engine, mode, user.ID), testSPKI(t), "phone-2"))
			othersEarlier := newPairingCode(t, engine, mode, other.ID)
			earlier, later, key := newPairingCode(t, engine, mode, user.ID), newPairingCode(t, engine, mode, user.ID), testSPKI(t)
			first := answer(t, register(later, key, "phone-1"))
			before, err := db.ListUserNativeDevices(user.ID)
			if err != nil || len(before) != 2 {
				t.Fatalf("devices %v, %v", before, err)
			}

			got := register(earlier, testSPKI(t), "phone-1")
			unknown := register(pairingCode{mode, "unknown", "no-pin", user.ID}, testSPKI(t), "phone-1")
			if got.Code != http.StatusBadRequest || got.Body.String() != unknown.Body.String() || !reflect.DeepEqual(got.Header(), unknown.Header()) {
				t.Errorf("%d %s, an unknown code gets %d %s", got.Code, got.Body, unknown.Code, unknown.Body)
			}
			if after, _ := db.ListUserNativeDevices(user.ID); !reflect.DeepEqual(before, after) {
				t.Error("the overtaken registration changed the devices")
			}
			if n := registeredAudits(t, db); n != 2 {
				t.Errorf("%d device.registered rows, want 2", n)
			}
			if again := answer(t, register(later, key, "phone-1")); !reflect.DeepEqual(first, again) {
				t.Errorf("first answer\n%v\nrepeated\n%v", first, again)
			}
			answer(t, register(earlier, testSPKI(t), "phone-3"))
			answer(t, register(othersEarlier, testSPKI(t), "phone-1")) // the same phone, another person
		})
	}
}

// Presenting a code still needs its own proof: knowing the paired key is not enough.
func TestRepeatedRegistrationNeedsTheCode(t *testing.T) {
	t.Parallel()
	server, db, _, engine, _, cleanup := setupTestServer(t)
	defer cleanup()
	user := newUser(t, db, "user")
	code, key := newPairingCode(t, engine, "proof", user.ID), testSPKI(t)
	answer(t, code.register(t, server, key, "phone-1", "push-1", "198.51.100.1"))
	for _, mode := range pairingModes {
		wrong := pairingCode{mode, "wrong", "no-pin", user.ID}
		if rec := wrong.register(t, server, key, "phone-1", "push-1", "198.51.100.2"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: a wrong code got %d %s", mode, rec.Code, rec.Body)
		}
	}
}

// Only the full match of PIN, key and identifier is free; a spent PIN with anything else
// counts against the account's live codes like any wrong PIN.
func TestRepeatedPINCountsUnlessItIsTheSamePhone(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		same      bool
		wantAlive bool
	}{"the same phone": {true, true}, "another phone": {false, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, db, _, engine, _, cleanup := setupTestServer(t)
			defer cleanup()
			user := newUser(t, db, "user")
			code, key := newPairingCode(t, engine, "pin", user.ID), testSPKI(t)
			answer(t, code.register(t, server, key, "phone-1", "push-1", "198.51.100.1"))
			live := newPairingCode(t, engine, "pin", user.ID)
			for live.pin == code.pin {
				live = newPairingCode(t, engine, "pin", user.ID)
			}
			if !tc.same {
				key = testSPKI(t)
			}
			for range store.PairingPINBudget {
				if rec := code.register(t, server, key, "phone-1", "push-1", "198.51.100.1"); (rec.Code == http.StatusOK) != tc.same {
					t.Fatalf("status %d: %s", rec.Code, rec.Body)
				}
			}
			if rec := live.register(t, server, testSPKI(t), "phone-3", "push-3", "198.51.100.2"); (rec.Code == http.StatusOK) != tc.wantAlive {
				t.Fatalf("the live PIN answers %d after %d repeats", rec.Code, store.PairingPINBudget)
			}
			if !tc.wantAlive { // the QR code of the same pairing still works
				live.mode = "proof"
				answer(t, live.register(t, server, testSPKI(t), "phone-3", "push-3", "198.51.100.2"))
			}
		})
	}
}

// Knowing the paired key and identifier leaves PairingPINBudget guesses at a spent PIN, from
// however many addresses. The code's other forms and later codes don't pay for them.
func TestRepeatedPINHasABudget(t *testing.T) {
	t.Parallel()
	server, db, _, engine, _, cleanup := setupTestServer(t)
	defer cleanup()
	user := newUser(t, db, "user")
	key := testSPKI(t)
	calls := 0
	register := func(c pairingCode, key, identifier string) *httptest.ResponseRecorder {
		calls++
		return c.register(t, server, key, identifier, "push-1", fmt.Sprintf("198.51.%d.1", calls))
	}
	code := newPairingCode(t, engine, "pin", user.ID)
	answer(t, register(code, key, "phone-1"))
	others, othersKey := newPairingCode(t, engine, "pin", newUser(t, db, "user").ID), testSPKI(t)
	answer(t, register(others, othersKey, "phone-1"))
	wrong := pairingCode{"pin", "", "no-pin", user.ID}
	guess := func() *httptest.ResponseRecorder {
		t.Helper()
		rec := register(wrong, key, "phone-1")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("a wrong PIN got %d %s", rec.Code, rec.Body)
		}
		return rec
	}
	for range store.PairingPINBudget - 1 {
		guess()
	}
	for range 2 * store.PairingPINBudget { // the right one stays free
		answer(t, register(code, key, "phone-1"))
	}
	later := newPairingCode(t, engine, "pin", user.ID)
	refusal := guess()
	if rec := register(code, key, "phone-1"); rec.Code != refusal.Code || rec.Body.String() != refusal.Body.String() {
		t.Fatalf("after %d wrong PINs the right one got %d %s", store.PairingPINBudget, rec.Code, rec.Body)
	}
	for _, mode := range []string{"proof", "token"} {
		same := code
		same.mode = mode
		answer(t, register(same, key, "phone-1"))
	}
	answer(t, register(later, testSPKI(t), "phone-2"))
	answer(t, register(others, othersKey, "phone-1")) // one person's misses cost nobody else
}

// An answer always shows a device that still may approve: what it says was read with the check.
func TestRepeatedRegistrationWhileFactorsAreReset(t *testing.T) {
	t.Parallel()
	server, db, _, engine, _, cleanup := setupTestServer(t)
	defer cleanup()
	for round := range 5 {
		user := newUser(t, db, "user")
		code, key := newPairingCode(t, engine, "token", user.ID), testSPKI(t)
		answer(t, code.register(t, server, key, "phone-1", "push-1", fmt.Sprintf("198.51.%d.1", round)))
		atOnce(5, func(i int) {
			if i == 0 {
				if err := db.DefaultOrg().ResetUserMFA(user.ID, nil); err != nil {
					t.Error(err)
				}
				return
			}
			rec := code.register(t, server, key, "phone-1", "push-1", fmt.Sprintf("198.51.%d.%d", round, 10+i))
			var out struct {
				Device struct{ IsMFAApprover, CanSignOn bool }
			}
			if _ = json.Unmarshal(rec.Body.Bytes(), &out); rec.Code == http.StatusOK && !(out.Device.IsMFAApprover && out.Device.CanSignOn) {
				t.Errorf("answered with a device that may not approve: %s", rec.Body)
			}
		})
	}
}

func TestRepeatedRegistrationSharesTheAddressLimit(t *testing.T) {
	t.Parallel()
	server, db, _, engine, _, cleanup := setupTestServer(t)
	defer cleanup()
	user := newUser(t, db, "user")
	code, key := newPairingCode(t, engine, "token", user.ID), testSPKI(t)
	limited := false
	for range 13 { // burst 10, 0.2/s
		limited = code.register(t, server, key, "phone-1", "push-1", "198.51.100.1").Code == http.StatusTooManyRequests || limited
	}
	if !limited {
		t.Fatal("repeats are not limited")
	}
	if rec := newPairingCode(t, engine, "token", user.ID).register(t, server, testSPKI(t), "phone-2", "push-1", "198.51.100.1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a first registration after them got %d", rec.Code)
	}
}

func TestSimultaneousRegistrationsPairOnce(t *testing.T) {
	t.Parallel()
	for _, mode := range pairingModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			server, db, _, engine, _, cleanup := setupTestServer(t)
			defer cleanup()
			user := newUser(t, db, "user")
			for round := range 4 {
				code, key, identifier := newPairingCode(t, engine, mode, user.ID), testSPKI(t), fmt.Sprint("phone-", round)
				// First and repeat together, then two repeats together.
				var ids [4]any
				for pair := range 2 {
					start := make(chan struct{})
					var wg sync.WaitGroup
					for i := range 2 {
						wg.Go(func() {
							<-start
							rec := code.register(t, server, key, identifier, "push-1", fmt.Sprintf("198.51.100.%d", 10*round+i+1))
							var out map[string]any
							_ = json.Unmarshal(rec.Body.Bytes(), &out)
							if ids[2*pair+i] = out["deviceId"]; rec.Code != http.StatusOK {
								t.Errorf("status %d: %s", rec.Code, rec.Body)
							}
						})
					}
					close(start)
					wg.Wait()
				}
				for _, id := range ids {
					if id == nil || id != ids[0] {
						t.Fatalf("answers name %v", ids)
					}
				}
				if devices, err := db.ListUserNativeDevices(user.ID); err != nil || len(devices) != round+1 {
					t.Fatalf("%d devices after round %d, %v", len(devices), round, err)
				}
				if n := registeredAudits(t, db); n != round+1 {
					t.Fatalf("%d device.registered rows after round %d", n, round)
				}
			}
		})
	}
}
