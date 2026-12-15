package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// kyt3HTTP is one account with a keyring, a trusted device capability, and helpers to
// call the transfer routes as any of its sessions.
type kyt3HTTP struct {
	t          *testing.T
	f          *stepUpFixture
	ring       string
	capability string
	requester  string // session tokens
	approver   string
	other      string
	skew       atomic.Int64
}

func newKYT3HTTP(t *testing.T) *kyt3HTTP {
	t.Helper()
	f, cleanup := newStepUpFixture(t)
	t.Cleanup(cleanup)
	h := &kyt3HTTP{t: t, f: f, ring: uuid.NewString(), capability: b64([]byte(strings.Repeat("c", 32)))}
	f.srv.middleware.now = func() time.Time { return time.Now().Add(time.Duration(h.skew.Load())) }
	wrapped := b64([]byte(strings.Repeat("w", 60)))
	h.call(204, "POST", keyringPath, f.cookie.Value, f.grant(t, "POST "+keyringPath), map[string]any{
		"keyring_version": h.ring, "org_id": f.store.DefaultOrg().ID().String(), "user_id": f.user.ID,
		"device":   map[string]string{"id": uuid.NewString(), "kind": "device", "sealed": wrapped, "device_hash": crypto.HashSHA256(h.capability)},
		"recovery": map[string]string{"id": uuid.NewString(), "kind": "recovery", "sealed": wrapped},
	})
	h.approver = f.cookie.Value
	h.requester = newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
	h.other = newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
	return h
}

func (h *kyt3HTTP) call(want int, method, path, cookie, grant string, body any, headers ...[2]string) string {
	h.t.Helper()
	var raw string
	switch b := body.(type) {
	case nil:
	case string:
		raw = b
	default:
		out, _ := json.Marshal(b)
		raw = string(out)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	csrf := h.f.srv.middleware.IssueCSRFToken(cookie)
	req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Content-Type", "application/json")
	if grant != "" {
		req.Header.Set(StepUpHeader, grant)
	}
	for _, hd := range headers {
		req.Header.Set(hd[0], hd[1])
	}
	// Each call moves the rate limiter's clock on a minute, so a long test never meets
	// the per-account keyring buckets.
	h.skew.Add(int64(time.Minute))
	w := httptest.NewRecorder()
	h.f.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		h.t.Fatalf("%s %s: %d (want %d) body=%s", method, path, w.Code, want, w.Body.String())
	}
	return strings.TrimSpace(w.Body.String())
}

func (h *kyt3HTTP) device() [2]string { return [2]string{"X-Ky-Keyring-Device", h.capability} }

// approveGrant mints a step-up grant for a session other than the fixture's own.
func (h *kyt3HTTP) approveGrant(cookie, path string) string {
	h.t.Helper()
	sess, err := h.f.store.GetSessionByTokenHash(crypto.HashSHA256(cookie), time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	raw := uuid.NewString()
	if err := h.f.store.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: h.f.user.ID, SessionID: sess.ID,
		TokenHash: crypto.HashSHA256(raw), Operation: "PUT " + path, ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *kyt3HTTP) request(recipient string) string {
	h.t.Helper()
	id := uuid.NewString()
	h.call(200, "POST", keyringPath+"/transfers", h.requester, "", map[string]string{
		"keyring_version": h.ring, "id": id, "recipient_key": recipient, "commit": b64(make([]byte, 32))})
	return id
}

func kyt3Recipient(t *testing.T) (xwing.PrivateKey, string) {
	t.Helper()
	key, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return key, b64(key.Public().Bytes())
}

func TestKeyringTransferHTTPFlowAndBinding(t *testing.T) {
	t.Parallel()
	h := newKYT3HTTP(t)
	key, recipient := kyt3Recipient(t)
	transfers := keyringPath + "/transfers"
	id := h.request(recipient)
	path := transfers + "/" + id
	h.call(403, "GET", transfers, h.approver, "", nil)
	if got := h.call(200, "GET", transfers, h.requester, "", nil, h.device()); got != `{"transfers":[]}` {
		t.Fatalf("the requester's own session listed: %s", got)
	}
	var list struct {
		Transfers []map[string]any `json:"transfers"`
	}
	if err := json.Unmarshal([]byte(h.call(200, "GET", transfers, h.approver, "", nil, h.device())), &list); err != nil || len(list.Transfers) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	entry := list.Transfers[0]
	if len(entry) != 5 || entry["id"] != id || entry["recipient_key"] != recipient || entry["commit"] != b64(make([]byte, 32)) ||
		entry["signed_in_at"].(float64) <= 0 || entry["expires_at"].(float64) <= float64(time.Now().Unix()) {
		t.Fatalf("list entry %v", entry)
	}
	h.call(404, "GET", path, h.approver, "", nil)
	if got := h.call(200, "GET", path, h.requester, "", nil); got != `{"state":"pending"}` {
		t.Fatalf("pending status %s", got)
	}
	nA, nN, vkA := b64([]byte(strings.Repeat("a", 32))), b64([]byte(strings.Repeat("n", 32))), b64([]byte(strings.Repeat("k", 32)))
	h.call(403, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": nA, "vk_a": vkA})
	h.call(409, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": nN})
	h.call(204, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": nA, "vk_a": vkA}, h.device())
	h.call(409, "PUT", path+"/nonce", h.other, "", map[string]string{"n_a": nN, "vk_a": nN}, h.device())
	if got := h.call(200, "GET", path, h.requester, "", nil); got != `{"state":"nonce_set","n_a":"`+nA+`","vk_a":"`+vkA+`"}` {
		t.Fatalf("nonce status %s", got)
	}
	h.call(409, "GET", path+"/reveal", h.approver, "", nil, h.device())
	h.call(204, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": nN})
	h.call(409, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": nA})
	h.call(404, "GET", path+"/reveal", h.other, "", nil, h.device())
	h.call(403, "GET", path+"/reveal", h.approver, "", nil)
	if got := h.call(200, "GET", path+"/reveal", h.approver, "", nil, h.device()); got != `{"n_n":"`+nN+`"}` {
		t.Fatalf("reveal read carries more than n_n: %s", got)
	}
	packet, err := xwing.Seal(key.Public(), []byte("info"), nil, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	approval := map[string]string{"sender_key": keyringXwingMarker, "sealed": b64(packet), "signature": b64(make([]byte, 64))}
	h.call(403, "PUT", path+"/approve", h.approver, "", approval, h.device())
	h.call(409, "PUT", path+"/approve", h.other, h.approveGrant(h.other, path+"/approve"), approval, h.device())
	h.call(409, "DELETE", path, h.other, "", nil, h.device())
	h.call(204, "PUT", path+"/approve", h.approver, h.approveGrant(h.approver, path+"/approve"), approval, h.device())
	h.call(409, "DELETE", path, h.approver, "", nil, h.device())
	h.call(409, "POST", path+"/claim", h.approver, "", nil)
	if got := h.call(200, "POST", path+"/claim", h.requester, "", nil); got != `{"sealed":"`+approval["sealed"]+`","sender_key":"xwing:1","signature":"`+approval["signature"]+`"}` {
		t.Fatalf("claim %s", got)
	}
	h.call(409, "POST", path+"/claim", h.requester, "", nil)
	// A claimed transfer is gone; the requester's cancel of an approved one is in the store tests.
	h.call(409, "DELETE", path, h.requester, "", nil)
	h.call(404, "GET", path, h.requester, "", nil)

	// Tombstones: denied reads as denied and cancelled as cancelled, to the requester only.
	id = h.request(recipient)
	h.call(204, "DELETE", transfers+"/"+id, h.other, "", nil, h.device())
	if got := h.call(200, "GET", transfers+"/"+id, h.requester, "", nil); got != `{"state":"denied"}` {
		t.Fatalf("denied status %s", got)
	}
	h.call(404, "GET", transfers+"/"+id, h.other, "", nil)
	id = h.request(recipient)
	h.call(204, "DELETE", transfers+"/"+id, h.requester, "", nil)
	if got := h.call(200, "GET", transfers+"/"+id, h.requester, "", nil); got != `{"state":"cancelled"}` {
		t.Fatalf("cancelled status %s", got)
	}
	h.call(403, "DELETE", transfers+"/"+h.request(recipient), h.other, "", nil)
	h.call(404, "GET", transfers+"/"+uuid.NewString(), h.requester, "", nil)
}

// Every endpoint refuses wrong lengths, padding, noncanonical base64url, unknown fields
// and a KYT2-shaped request.
func TestKeyringTransferHTTPWireRules(t *testing.T) {
	t.Parallel()
	h := newKYT3HTTP(t)
	_, recipient := kyt3Recipient(t)
	transfers := keyringPath + "/transfers"
	good := b64(make([]byte, 32))
	// 43 characters carry 2 spare bits: "B" sets one, so it decodes to the same bytes but
	// is not the canonical encoding.
	noncanonical := good[:42] + "B"
	bad := []string{"", good[:42], good + "A", good + "=", strings.Replace(good, "A", "+", 1), strings.Replace(good, "A", "/", 1),
		noncanonical, " " + good, good[:21] + "\n" + good[21:], b64(make([]byte, 31)), b64(make([]byte, 33)), base64.StdEncoding.EncodeToString(make([]byte, 32))}
	request := func(fields map[string]string) map[string]string {
		out := map[string]string{"keyring_version": h.ring, "id": uuid.NewString(), "recipient_key": recipient, "commit": good}
		for k, v := range fields {
			out[k] = v
		}
		return out
	}
	for _, v := range bad {
		h.call(400, "POST", transfers, h.requester, "", request(map[string]string{"commit": v}))
	}
	h.call(400, "POST", transfers, h.requester, "", request(map[string]string{"recipient_key": recipient + "A"}))
	h.call(400, "POST", transfers, h.requester, "", request(map[string]string{"extra": "x"}))
	// KYT2: a request_mac, with or without a commitment, is refused.
	kyt2 := request(map[string]string{"request_mac": good})
	h.call(400, "POST", transfers, h.requester, "", kyt2)
	delete(kyt2, "commit")
	h.call(400, "POST", transfers, h.requester, "", kyt2)
	h.call(400, "POST", transfers, h.requester, "", `{"keyring_version":"`+h.ring+`","id":"`+uuid.NewString()+`","recipient_key":"`+recipient+`","commit":"`+good+`"}{}`)

	id := h.request(recipient)
	path := transfers + "/" + id
	for _, v := range bad {
		h.call(400, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": v, "vk_a": good}, h.device())
		h.call(400, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": good, "vk_a": v}, h.device())
	}
	h.call(400, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": good}, h.device())
	h.call(400, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": good, "vk_a": good, "n_n": good}, h.device())
	h.call(204, "PUT", path+"/nonce", h.approver, "", map[string]string{"n_a": good, "vk_a": good}, h.device())
	for _, v := range bad {
		h.call(400, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": v})
	}
	h.call(400, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": good, "commit": good})
	h.call(204, "POST", path+"/reveal", h.requester, "", map[string]string{"n_n": good})
	approve := path + "/approve"
	packet := b64(append([]byte{xwing.Version}, make([]byte, xwing.Overhead+31)...))
	signature := b64(make([]byte, 64))
	for _, body := range []map[string]string{
		{"sender_key": keyringXwingMarker, "sealed": packet + "A", "signature": signature},
		{"sender_key": "p256", "sealed": packet, "signature": signature},
		{"sender_key": keyringXwingMarker, "sealed": packet, "signature": signature, "device_id": uuid.NewString()},
		{"sender_key": keyringXwingMarker, "sealed": packet},
		{"sender_key": keyringXwingMarker, "sealed": packet, "signature": b64(make([]byte, 63))},
		{"sender_key": keyringXwingMarker, "sealed": packet, "signature": signature + "A"},
	} {
		h.call(400, "PUT", approve, h.approver, h.approveGrant(h.approver, approve), body, h.device())
	}
	h.call(400, "GET", transfers+"/not-a-uuid", h.requester, "", nil)
}

// Claim and DELETE take no input: any body, even "{}" or whitespace, is refused before
// the store is touched.
func TestKeyringTransferHTTPEmptyBodies(t *testing.T) {
	t.Parallel()
	h := newKYT3HTTP(t)
	_, recipient := kyt3Recipient(t)
	id := h.request(recipient)
	path := keyringPath + "/transfers/" + id
	for _, body := range []string{"{}", " ", "null", `{"id":"` + id + `"}`, "{}{}"} {
		h.call(400, "POST", path+"/claim", h.requester, "", body)
		h.call(400, "DELETE", path, h.requester, "", body)
		h.call(400, "DELETE", path, h.approver, "", body, h.device())
	}
	if got := h.call(200, "GET", path, h.requester, "", nil); got != `{"state":"pending"}` {
		t.Fatalf("a refused body changed the transfer: %s", got)
	}
	h.call(204, "DELETE", path, h.requester, "", nil)
	h.call(409, "POST", path+"/claim", h.requester, "", nil)
}
