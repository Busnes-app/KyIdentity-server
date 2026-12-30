package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type seenDevice struct {
	key  string
	sign func(msg []byte) string
}

func p256Device(t *testing.T) *seenDevice {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return &seenDevice{key: base64.StdEncoding.EncodeToString(der), sign: func(msg []byte) string {
		d := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}}
}

func hybridDevice(t *testing.T) *seenDevice {
	t.Helper()
	k, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return &seenDevice{key: base64.StdEncoding.EncodeToString(k.Public().Bytes()), sign: func(msg []byte) string {
		sig, err := k.Sign(SeenHeadsRequestLabel, msg)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}}
}

type seenHTTP struct {
	t     *testing.T
	srv   *Server
	jti   string
	token string
	sub   string
}

// newSeenHTTP is an ordinary user with an access token for client, issued and recorded.
func newSeenHTTP(t *testing.T, srv *Server, db *store.Store, client string) *seenHTTP {
	t.Helper()
	return seenHTTPFor(t, srv, db, newUser(t, db, "user"), client)
}

// seenHTTPFor issues an existing user a new access token for client.
func seenHTTPFor(t *testing.T, srv *Server, db *store.Store, u *store.User, client string) *seenHTTP {
	t.Helper()
	expires := time.Now().UTC().Add(time.Hour)
	session := uuid.NewString()
	if err := db.CreateSession(&store.Session{ID: session, UserID: u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	jti := uuid.NewString()
	if err := db.RecordIssuedToken(&store.IssuedToken{JTI: jti, UserID: u.ID, ClientID: client, SessionID: session, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	jwt, err := srv.keyManager.SignJWT(map[string]any{"iss": srv.cfg.IssuerURL, "sub": u.ID, "aud": client,
		"exp": expires.Unix(), "jti": jti, "token_use": "access_token"})
	if err != nil {
		t.Fatal(err)
	}
	return &seenHTTP{t: t, srv: srv, jti: jti, token: jwt, sub: u.ID}
}

// seenOpt edits the request after signing inputs are chosen (date, nonce) or after the
// headers are set (r), to forge one part of a request.
type seenOpt func(r *http.Request, date, nonce *string, after bool)

// do sends a request signed by dev (nil sends no proof) and returns the recorder.
func (c *seenHTTP) do(dev *seenDevice, method, target, ifMatch string, body []byte, opts ...seenOpt) *httptest.ResponseRecorder {
	c.t.Helper()
	req := c.request(dev, method, target, ifMatch, body, opts...)
	w := httptest.NewRecorder()
	c.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Header().Get("Cache-Control") != "no-store" {
		c.t.Fatalf("%s %s: no Cache-Control: no-store", method, target)
	}
	return w
}

// request is the request that do sends.
func (c *seenHTTP) request(dev *seenDevice, method, target, ifMatch string, body []byte, opts ...seenOpt) *http.Request {
	c.t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.token)
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	if dev != nil {
		date := strconv.FormatInt(time.Now().UnixMilli(), 10)
		nonce := base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString())[:16])
		for _, o := range opts {
			o(req, &date, &nonce, false)
		}
		im := ifMatch
		if im == "" {
			im = "-"
		}
		msg, ok := SeenHeadsRequestMessage(seenHeadsOrigin(c.srv.cfg.IssuerURL), method, req.RequestURI, date, nonce, im, body, c.token)
		if !ok {
			c.t.Fatal("unsignable request")
		}
		req.Header.Set("KyIdentity-Device-Key", dev.key)
		req.Header.Set("KyIdentity-Date", date)
		req.Header.Set("KyIdentity-Nonce", nonce)
		req.Header.Set("KyIdentity-Signature", dev.sign([]byte(msg)))
	}
	for _, o := range opts {
		o(req, nil, nil, true)
	}
	return req
}

func (c *seenHTTP) want(w *httptest.ResponseRecorder, code int) string {
	c.t.Helper()
	if w.Code != code {
		c.t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body.String())
	}
	return w.Body.String()
}

// opSig is a record-key signature over one seen-heads operation.
func (c *seenHTTP) opSig(key *hybridsig.PrivateKey, generation int64, op string, fields ...string) string {
	c.t.Helper()
	sig, err := key.Sign(SeenHeadsOpDomain, SeenOpMessage(op, seenHeadsOrigin(c.srv.cfg.IssuerURL), c.sub, generation, fields...))
	if err != nil {
		c.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// appendBody is a PUT body signed by key; genesis also offers key as the record key.
func (c *seenHTTP) appendBody(key *hybridsig.PrivateKey, generation int64, genesis bool, logIndex int64, link store.SeenLink, sealed []byte) []byte {
	prev := link.Previous
	if prev == "" {
		prev = "-"
	}
	body := map[string]any{"log_index": logIndex, "link": link, "sealed": base64.StdEncoding.EncodeToString(sealed),
		"signature": c.opSig(key, generation, "append", i64(logIndex), i64(link.Sequence), prev, link.Record)}
	if genesis {
		body["record_key"] = base64.StdEncoding.EncodeToString(key.Public().Bytes())
	}
	b, _ := json.Marshal(body)
	return b
}

const seenTestDevice = "00112233445566778899aabbccddeeff"

func seenLink(seq int64, prev string, sealed []byte) store.SeenLink {
	return store.SeenLink{Sequence: seq, Previous: prev, Record: hexSHA256(sealed)}
}

func TestSeenHeadsHTTPAppendReadAndReceipts(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c := newSeenHTTP(t, srv, db, "kydrive")
	dev := p256Device(t)

	var pk struct {
		PublisherKey string `json:"publisher_key"`
	}
	_ = json.Unmarshal([]byte(c.want(c.do(nil, "GET", seenHeadsPublisherPath, "", nil), 200)), &pk)
	raw, _ := base64.StdEncoding.DecodeString(pk.PublisherKey)
	publisher, err := hybridsig.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}

	if got := c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=0", "", nil), 200); !strings.Contains(got, `"head":null`) {
		t.Fatalf("empty record: %s", got)
	}
	account, _ := hybridsig.Generate()
	thief, _ := hybridsig.Generate()
	sealed1 := bytes.Repeat([]byte{1}, 4096)
	l1 := seenLink(1, "", sealed1)
	c.want(c.do(dev, "PUT", seenHeadsPath, "", c.appendBody(account, 0, true, 0, l1, sealed1)), 428)
	// A genesis append whose signature is not by the offered key is refused.
	forged, _ := json.Marshal(map[string]any{"log_index": 0, "link": l1, "sealed": base64.StdEncoding.EncodeToString(sealed1),
		"record_key": base64.StdEncoding.EncodeToString(account.Public().Bytes()), "signature": c.opSig(thief, 0, "append", "0", "1", "-", l1.Record)})
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, forged), 403)
	var put struct {
		Receipt SeenReceipt    `json:"receipt"`
		Head    store.SeenHead `json:"head"`
	}
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, c.appendBody(account, 0, true, 0, l1, sealed1)), 200)), &put); err != nil {
		t.Fatal(err)
	}
	if put.Receipt.Log != l1.Hash() || put.Receipt.Link != l1 || put.Head.Hash != l1.Hash() ||
		publisher.Verify(seenHeadsReceiptDomain, SeenReceiptMessage(put.Receipt.Log, put.Receipt.Link), put.Receipt.Signature) != nil {
		t.Fatalf("receipt does not verify as a KyDrive vault receipt: %+v", put)
	}
	// A record that does not commit to the sealed bytes is refused.
	sealed2 := bytes.Repeat([]byte{2}, 4096)
	l2 := seenLink(2, l1.Hash(), sealed2)
	bad := l2
	bad.Record = hexSHA256(sealed1)
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), c.appendBody(account, 0, false, 0, bad, sealed2)), 400)
	// Three stale writers in a row each get 412.
	for range 3 {
		c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, c.appendBody(account, 0, false, 0, l2, sealed2)), 412)
	}
	// Council round 1, finding 1: a token holder with its own key cannot append, pin or unlink.
	c.want(c.do(p256Device(t), "PUT", seenHeadsPath, l1.Hash(), c.appendBody(thief, 0, true, 0, l2, sealed2)), 403)
	thiefPin, _ := json.Marshal(map[string]any{"counter": 1, "log_index": 0, "sequence": 1, "signature": c.opSig(thief, 0, "pin", seenTestDevice, "1", "0", "1")})
	c.want(c.do(p256Device(t), "PUT", seenHeadsPath+"/pins/"+seenTestDevice, "", thiefPin), 403)
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), c.appendBody(account, 0, false, 0, l2, sealed2)), 200)
	// A lost response: the retry is 412, and a re-read shows the entry with its receipt.
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), c.appendBody(account, 0, false, 0, l2, sealed2)), 412)
	var page store.SeenPage
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=1", "", nil), 200)), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Link != l2 || page.Head.Hash != l2.Hash() || page.Log != l1.Hash() {
		t.Fatalf("re-read: %+v", page)
	}
	sig, _ := base64.StdEncoding.DecodeString(page.Entries[0].Receipt)
	if publisher.Verify(seenHeadsReceiptDomain, SeenReceiptMessage(page.Log, l2), sig) != nil {
		t.Fatal("stored receipt does not verify")
	}
	c.want(c.do(dev, "GET", seenHeadsPath+"?log=1&after=0", "", nil), 404)
	c.want(c.do(dev, "GET", seenHeadsPath+"?log=0", "", nil), 400)
	c.want(c.do(dev, "GET", seenHeadsPath+"?log=-1&after=0", "", nil), 400)
	// The account key pins and unlinks a device; a replayed pin is refused.
	pin, _ := json.Marshal(map[string]any{"counter": 1, "log_index": 0, "sequence": 2, "signature": c.opSig(account, 0, "pin", seenTestDevice, "1", "0", "2")})
	c.want(c.do(dev, "PUT", seenHeadsPath+"/pins/"+seenTestDevice, "", pin), 204)
	c.want(c.do(dev, "PUT", seenHeadsPath+"/pins/"+seenTestDevice, "", pin), 412)
	unlink, _ := json.Marshal(map[string]any{"counter": 2, "signature": c.opSig(account, 0, "unlink", seenTestDevice, "2")})
	c.want(c.do(dev, "DELETE", seenHeadsPath+"/pins/"+seenTestDevice, "", unlink), 204)
	// Rotation: both keys sign; afterwards only the new key appends, at generation 1.
	next, _ := hybridsig.Generate()
	oldFP, newFP := hexSHA256(account.Public().Bytes()), hexSHA256(next.Public().Bytes())
	rotate, _ := json.Marshal(map[string]any{"new_key": base64.StdEncoding.EncodeToString(next.Public().Bytes()),
		"signature": c.opSig(account, 0, "rotate", oldFP, newFP), "new_signature": c.opSig(next, 0, "rotate", oldFP, newFP)})
	c.want(c.do(dev, "POST", seenHeadsPath+"/record-key", "", rotate), 204)
	sealed3 := []byte("third")
	l3 := seenLink(3, l2.Hash(), sealed3)
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), c.appendBody(account, 1, false, 0, l3, sealed3)), 403)
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), c.appendBody(next, 1, false, 0, l3, sealed3)), 200)
	// A hybrid device key works the same way.
	c.want(c.do(hybridDevice(t), "GET", seenHeadsPath+"?log=0&after=0", "", nil), 200)
}

// A sealed entry may have its full 2 MiB, with the record key beside it. Every other request
// keeps the ordinary limit, and no request may carry a password.
func TestSeenHeadsBodyLimit(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c := newSeenHTTP(t, srv, db, "kydrive")
	dev := p256Device(t)
	account, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}

	full := bytes.Repeat([]byte{1}, store.SeenHeadsMaxSealed/4*3)
	l1 := seenLink(1, "", full)
	first := c.appendBody(account, 0, true, 0, l1, full)
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, first), 200)
	usual := bytes.Repeat([]byte{2}, 338<<10) // 451 KiB as text
	l2 := seenLink(2, l1.Hash(), usual)
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), c.appendBody(account, 0, false, 0, l2, usual)), 200)

	bearer := "Bearer " + c.token
	send := func(method, path, authorization string, body io.Reader) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Authorization", authorization)
		srv.httpServer.Handler.ServeHTTP(w, req)
		return w
	}
	c.want(send("PUT", seenHeadsPath, bearer, bytes.NewReader(bytes.Repeat([]byte(" "), seenHeadsMaxBody+1))), http.StatusRequestEntityTooLarge)
	last := append(first[:len(first)-1:len(first)-1], `,"password":"x"}`...)
	if got := c.want(send("PUT", seenHeadsPath, bearer, bytes.NewReader(last)), 400); !strings.Contains(got, "password_not_accepted") {
		t.Fatalf("a password field: %s", got)
	}
	// Nobody else's is read at all.
	newClient(t, db, "other", []string{"https://other.example/cb"}, []string{"openid"})
	for name, a := range map[string]struct {
		authorization string
		code          int
	}{"none": {"", 401}, "invalid": {"Bearer x", 401}, "another app's": {"Bearer " + newSeenHTTP(t, srv, db, "other").token, 403}} {
		body := &countingReader{Reader: bytes.NewReader(last)}
		if w := send("PUT", seenHeadsPath, a.authorization, body); w.Code != a.code || body.n != 0 {
			t.Errorf("token %s: %d after %d bytes, want %d after none", name, w.Code, body.n, a.code)
		}
	}

	big := bytes.Repeat([]byte(" "), maxRequestBody+1)
	for _, r := range [][2]string{
		{"POST", seenHeadsPath}, {"DELETE", seenHeadsPath}, {"PUT", seenHeadsPath + "/"},
		{"PUT", seenHeadsPath + "/pins/" + seenTestDevice}, {"POST", seenHeadsPath + "/record-key"}, {"PUT", "/api/user/profile"},
	} {
		if w := send(r[0], r[1], "", bytes.NewReader(big)); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s %s takes %d bytes: %d", r[0], r[1], len(big), w.Code)
		}
	}
}

type countingReader struct {
	io.Reader
	n int
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += n
	return n, err
}

// The cancellation reserve tier is signed as the append's fifth field, as KyDrive's
// seenOp signs it: a claim signed without it, or a tier added to an ordinary signature, is
// refused, and an unknown tier is a 400.
func TestSeenHeadsHTTPReserveClaimIsSigned(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c := newSeenHTTP(t, srv, db, "kydrive")
	dev := p256Device(t)
	account, _ := hybridsig.Generate()
	sealed1 := []byte("first")
	l1 := seenLink(1, "", sealed1)
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, c.appendBody(account, 0, true, 0, l1, sealed1)), 200)

	sealed2 := []byte("second")
	l2 := seenLink(2, l1.Hash(), sealed2)
	claim := func(reserve string, fields ...string) []byte {
		b, _ := json.Marshal(map[string]any{"log_index": 0, "link": l2, "sealed": base64.StdEncoding.EncodeToString(sealed2),
			"reserve": reserve, "signature": c.opSig(account, 0, "append", fields...)})
		return b
	}
	four := []string{"0", "2", l1.Hash(), l2.Record}
	refusal := func(w *httptest.ResponseRecorder, code int, want string) {
		t.Helper()
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(c.want(w, code)), &body); err != nil || body.Error != want {
			t.Fatalf("refusal %q, want %q (%v)", body.Error, want, err)
		}
	}
	// A claim signed over the four ordinary fields is refused.
	refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), claim("evidence", four...)), 403, "record_key_refused")
	// A signature over a tier does not cover another tier or an ordinary append.
	refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), claim("hold", append(four, "evidence")...)), 403, "record_key_refused")
	ordinary, _ := json.Marshal(map[string]any{"log_index": 0, "link": l2, "sealed": base64.StdEncoding.EncodeToString(sealed2),
		"signature": c.opSig(account, 0, "append", append(four, "hold")...)})
	refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), ordinary), 403, "record_key_refused")
	// An unknown tier is a 400, signed or not.
	refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), claim("everything", append(four, "everything")...)), 400, "invalid_request")
	refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), claim("Evidence", append(four, "Evidence")...)), 400, "invalid_request")
	// A claim cannot name a device or a pin: an append adds neither, so it never needs a slot.
	for _, field := range []string{"device", "pin"} {
		var body map[string]any
		_ = json.Unmarshal(claim("evidence", append(four, "evidence")...), &body)
		body[field] = seenTestDevice
		extra, _ := json.Marshal(body)
		refusal(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), extra), 400, "invalid_request")
	}
	// A claim signed with its tier as the fifth field appends.
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), claim("evidence", append(four, "evidence")...)), 200)
	sealed3 := []byte("third")
	l3 := seenLink(3, l2.Hash(), sealed3)
	hold, _ := json.Marshal(map[string]any{"log_index": 0, "link": l3, "sealed": base64.StdEncoding.EncodeToString(sealed3),
		"reserve": "hold", "signature": c.opSig(account, 0, "append", "0", "3", l2.Hash(), l3.Record, "hold")})
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), hold), 200)
	// Every read names the tiers, the capability KyDrive checks before it opens a workspace.
	var page struct {
		Reserve []string `json:"reserve"`
	}
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=0", "", nil), 200)), &page); err != nil ||
		strings.Join(page.Reserve, ",") != "evidence,hold" {
		t.Fatalf("read names reserve %v (%v)", page.Reserve, err)
	}
}

// A full record answers 409 seen_heads_full with the account scope KyDrive reads.
func TestSeenHeadsFullNamesTheAccountScope(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	seenHeadsFail(w, store.ErrSeenHeadsFull)
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusConflict || body["error"] != "seen_heads_full" || body["scope"] != "account" {
		t.Fatalf("%d %s (%v)", w.Code, w.Body.String(), err)
	}
}

func TestSeenHeadsHTTPDeviceProofAndAccount(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	newClient(t, db, "kypost", []string{"https://mail.example/cb"}, []string{"openid"})
	c := newSeenHTTP(t, srv, db, "kydrive")
	dev := p256Device(t)
	get := seenHeadsPath + "?log=0&after=0"

	c.want(c.do(nil, "GET", get, "", nil), 401)
	c.want(c.do(dev, "GET", get, "", nil, func(_ *http.Request, date, _ *string, after bool) {
		if !after {
			*date = strconv.FormatInt(time.Now().Add(-6*time.Minute).UnixMilli(), 10)
		}
	}), 401)
	// A proof signed for another URI.
	c.want(c.do(dev, "GET", get, "", nil, func(r *http.Request, _, _ *string, after bool) {
		if after {
			r.RequestURI = seenHeadsPath + "?log=1&after=0"
		}
	}), 401)
	// A replayed nonce.
	fixed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	same := func(_ *http.Request, _, nonce *string, after bool) {
		if !after {
			*nonce = fixed
		}
	}
	c.want(c.do(dev, "GET", get, "", nil, same), 200)
	c.want(c.do(dev, "GET", get, "", nil, same), 401)
	// The proof binds the token: one made for this token fails when sent with another.
	other := newSeenHTTP(t, srv, db, "kydrive")
	c.want(c.do(dev, "GET", get, "", nil, func(r *http.Request, _, _ *string, after bool) {
		if after {
			r.Header.Set("Authorization", "Bearer "+other.token)
		}
	}), 401)
	// The device key header sent twice is refused.
	c.want(c.do(dev, "GET", get, "", nil, func(r *http.Request, _, _ *string, after bool) {
		if after {
			r.Header.Add("KyIdentity-Device-Key", dev.key)
		}
	}), 401)
	// Another app's token is refused even with a good device proof.
	mail := newSeenHTTP(t, srv, db, "kypost")
	mail.want(mail.do(dev, "GET", get, "", nil), 403)
	// A revoked token is refused.
	other.want(other.do(dev, "GET", get, "", nil), 200)
	if err := db.RevokeToken(other.jti); err != nil {
		t.Fatal(err)
	}
	other.want(other.do(dev, "GET", get, "", nil), 401)
}

// An export-only sign-in reads the record, which the export of encrypted folders needs, and
// changes nothing in it, whether its token names the exception or not.
func TestSeenHeadsExportOnlyReads(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c := newSeenHTTP(t, srv, db, "kydrive")
	dev := p256Device(t)
	get := seenHeadsPath + "?log=0&after=0"
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	set := func(q string) {
		t.Helper()
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE orgs SET status='suspended',status_reason='payment'`)
	c.want(c.do(dev, "GET", get, "", nil), 401) // a full session's token died with the pause
	set(`UPDATE sessions SET export_only=TRUE`)
	export := *c
	if export.token, err = srv.keyManager.SignJWT(map[string]any{"iss": srv.cfg.IssuerURL, "sub": c.sub, "aud": "kydrive", "export_only": true,
		"exp": time.Now().Add(time.Hour).Unix(), "jti": c.jti, "token_use": "access_token"}); err != nil {
		t.Fatal(err)
	}
	export.want(export.do(dev, "GET", get, "", nil), 200)
	// KyDrive sends the device's generation floor along with a read.
	export.want(export.do(dev, "GET", get, "", nil, func(r *http.Request, _, _ *string, _ bool) {
		r.Header.Set("KyDrive-Seen-Generation-Floor", "17")
	}), 200)
	c.want(c.do(dev, "GET", get, "", nil), 200)
	key, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{1}, 4096)
	body := c.appendBody(key, 0, true, 0, seenLink(1, "", sealed), sealed)
	for _, w := range []struct{ method, target, ifMatch string }{
		{"PUT", seenHeadsPath, store.SeenHeadsZero}, {"PUT", seenHeadsPinsPath, ""}, {"DELETE", seenHeadsPinsPath, ""}, {"POST", seenHeadsKeyPath, ""},
	} {
		export.want(export.do(dev, w.method, w.target, w.ifMatch, body), 401)
	}
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, body), 403)
	// An export's reads are KyDrive's own calls: they use up nothing that a new token needs.
	for range 100 {
		export.want(export.do(dev, "GET", get, "", nil), 200)
	}
	set(`UPDATE orgs SET status_reason='abuse'`)
	export.want(export.do(dev, "GET", get, "", nil), 401)
	// The refused append was a good one: an ordinary session of the active plan makes it.
	// The one that began as an export is ordinary now, and its export goes on reading.
	set(`UPDATE orgs SET status='active',status_reason=''`)
	export.want(export.do(dev, "GET", get, "", nil), 200)
	export.want(export.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, body), 401)
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, body), 200)
	fresh := newSeenHTTP(t, srv, db, "kydrive")
	fresh.want(fresh.do(dev, "GET", get, "", nil), 200)
}

func TestSeenHeadsCORSOnlyForKyDrive(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	for origin, allowed := range map[string]bool{"https://drive.example": true, "https://evil.example": false} {
		req := httptest.NewRequest("OPTIONS", seenHeadsPath, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "PUT")
		w := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(w, req)
		if got := w.Header().Get("Access-Control-Allow-Origin"); (got == origin) != allowed || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%s: Allow-Origin %q", origin, got)
		}
	}
}

// The record key is replaced only from a KyIdentity session with step-up, never with a
// KyDrive token. The reset pins the owner's new key in the same transaction and revokes
// the account's KyDrive tokens, so a thief's token cannot win the record back.
func TestSeenHeadsRecordKeyResetNeedsStepUp(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	newClient(t, f.store, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	resetPath := keyringPath + "/seen-heads/record-key"
	// The thief holds the account's KyDrive token and won the empty-record race.
	thiefToken := seenHTTPFor(t, f.srv, f.store, f.user, "kydrive")
	thief, _ := hybridsig.Generate()
	dev := p256Device(t)
	sealed := []byte("thief")
	l1 := seenLink(1, "", sealed)
	thiefToken.want(thiefToken.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, thiefToken.appendBody(thief, 0, true, 0, l1, sealed)), 200)

	owner, _ := hybridsig.Generate()
	resetBody := func(key *hybridsig.PrivateKey, signer *hybridsig.PrivateKey, generation int64) []byte {
		pub := key.Public().Bytes()
		sig, err := signer.Sign(SeenHeadsOpDomain, SeenOpMessage("reset", seenHeadsOrigin(f.srv.cfg.IssuerURL), f.user.ID, generation, hexSHA256(pub)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"new_key": base64.StdEncoding.EncodeToString(pub), "signature": base64.StdEncoding.EncodeToString(sig)})
		return b
	}
	call := func(grant string, body []byte, want int) {
		t.Helper()
		req := httptest.NewRequest("DELETE", resetPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		csrf := f.srv.middleware.IssueCSRFToken(f.cookie.Value)
		req.AddCookie(f.cookie)
		req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
		if grant != "" {
			req.Header.Set(StepUpHeader, grant)
		}
		w := httptest.NewRecorder()
		f.srv.httpServer.Handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("reset: %d, want %d: %s", w.Code, want, w.Body.String())
		}
	}
	call("", resetBody(owner, owner, 1), http.StatusForbidden)
	call(f.grant(t, "DELETE "+resetPath), resetBody(owner, thief, 1), http.StatusBadRequest) // no proof for the new key
	call(f.grant(t, "DELETE "+resetPath), resetBody(owner, owner, 1), http.StatusNoContent)

	// Right after the reset the thief's token is dead: it can neither append nor pin.
	sealed2 := []byte("thief again")
	thiefToken.want(thiefToken.do(p256Device(t), "PUT", seenHeadsPath, l1.Hash(), thiefToken.appendBody(thief, 1, true, 1, seenLink(1, "", sealed2), sealed2)), 401)
	thiefPin, _ := json.Marshal(map[string]any{"counter": 1, "log_index": 0, "sequence": 1, "signature": thiefToken.opSig(thief, 1, "pin", seenTestDevice, "1", "0", "1")})
	thiefToken.want(thiefToken.do(p256Device(t), "PUT", seenHeadsPath+"/pins/"+seenTestDevice, "", thiefPin), 401)
	// The owner signs in to KyDrive again and its devices work with the new key.
	ownerToken := seenHTTPFor(t, f.srv, f.store, f.user, "kydrive")
	thiefTwo := seenHTTPFor(t, f.srv, f.store, f.user, "kydrive") // even a fresh token without the key fails
	thiefTwo.want(thiefTwo.do(dev, "PUT", seenHeadsPath, l1.Hash(), thiefTwo.appendBody(thief, 1, true, 1, seenLink(1, "", sealed2), sealed2)), 403)
	ownerSealed := []byte("owner")
	ol := seenLink(1, "", ownerSealed)
	ownerToken.want(ownerToken.do(dev, "PUT", seenHeadsPath, l1.Hash(), ownerToken.appendBody(owner, 1, false, 1, ol, ownerSealed)), 200)
	pin, _ := json.Marshal(map[string]any{"counter": 1, "log_index": 1, "sequence": 1, "signature": ownerToken.opSig(owner, 1, "pin", seenTestDevice, "1", "1", "1")})
	ownerToken.want(ownerToken.do(dev, "PUT", seenHeadsPath+"/pins/"+seenTestDevice, "", pin), 204)

	// Council round 2, finding 3: the persisted reset audit row holds opaque IDs only.
	raw, err := store.OpenRawForTest(f.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var actor, username, target, ip, agent string
	if err := raw.QueryRow(`SELECT actor_id, COALESCE(actor_username,''), target_id, COALESCE(ip_address,''), COALESCE(user_agent,'') FROM audit_events WHERE action='keyring.seen_heads_key_reset'`).
		Scan(&actor, &username, &target, &ip, &agent); err != nil {
		t.Fatalf("reset audit row: %v", err)
	}
	if actor != f.user.ID || target != f.user.ID || username != "" || ip != "" || agent != "" {
		t.Fatalf("reset audit row carries more than opaque IDs: %q %q %q %q %q", actor, username, target, ip, agent)
	}
}

// S1 (backup-stream spec §7.3, §7.5): after an owner reset (here with the same key, the
// record reset for KyDrive's lifetime evidence cap), every log answers 410 and a missing one
// 404, each carrying the head, the record key and the restore marker as a 200 would, and no
// entries. A device with no pin then starts the next log at its sequence 1 on that head; a
// replay into the old log is refused.
func TestSeenHeadsGapBodyCarriesHead(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	newClient(t, f.store, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c := seenHTTPFor(t, f.srv, f.store, f.user, "kydrive")
	key, _ := hybridsig.Generate()
	dev := p256Device(t)
	s1, s2 := []byte("anchor"), []byte("first entry")
	l1 := seenLink(1, "", s1)
	l2 := seenLink(2, l1.Hash(), s2)
	c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, c.appendBody(key, 0, true, 0, l1, s1)), 200)
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), c.appendBody(key, 0, false, 0, l2, s2)), 200)
	// Before any reset, a missing log's 404 carries the live head too.
	type gapBody struct {
		Error     string          `json:"error"`
		Head      *store.SeenHead `json:"head"`
		RecordKey store.SeenKey   `json:"record_key"`
		Restore   json.RawMessage `json:"restore"`
		Entries   json.RawMessage `json:"entries"`
	}
	read := func(c *seenHTTP, target string, status int) gapBody {
		t.Helper()
		var b gapBody
		if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", target, "", nil), status)), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	fp := hexSHA256(key.Public().Bytes())
	if b := read(c, seenHeadsPath+"?log=3&after=1", 404); b.Error != "log_not_found" || b.Head == nil || b.Head.Hash != l2.Hash() ||
		b.RecordKey != (store.SeenKey{Fingerprint: fp}) || string(b.Restore) != "null" || b.Entries != nil {
		t.Fatalf("404 body: %+v", b)
	}

	// The owner resets the record with the same key: a new generation, every log compacted.
	sig, _ := key.Sign(SeenHeadsOpDomain, SeenOpMessage("reset", seenHeadsOrigin(f.srv.cfg.IssuerURL), f.user.ID, 1, fp))
	body, _ := json.Marshal(map[string]string{"new_key": base64.StdEncoding.EncodeToString(key.Public().Bytes()), "signature": base64.StdEncoding.EncodeToString(sig)})
	req := httptest.NewRequest("DELETE", keyringPath+"/seen-heads/record-key", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	csrf := f.srv.middleware.IssueCSRFToken(f.cookie.Value)
	req.AddCookie(f.cookie)
	req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set(StepUpHeader, f.grant(t, "DELETE "+keyringPath+"/seen-heads/record-key"))
	w := httptest.NewRecorder()
	f.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}

	c = seenHTTPFor(t, f.srv, f.store, f.user, "kydrive") // the reset revoked the old token
	want := store.SeenKey{Fingerprint: fp, Generation: 1, NewLogRequired: true}
	for _, at := range []string{"?log=0&after=1", "?log=0&after=0"} {
		if b := read(c, seenHeadsPath+at, 410); b.Error != "seen_heads_gap" || b.Head == nil || *b.Head != (store.SeenHead{LogIndex: 0, Log: l1.Hash(), Sequence: 2, Hash: l2.Hash()}) ||
			b.RecordKey != want || string(b.Restore) != "null" || b.Entries != nil {
			t.Fatalf("410 body after the reset: %+v", b)
		}
	}
	if b := read(c, seenHeadsPath+"?log=1&after=1", 404); b.Head == nil || b.Head.Hash != l2.Hash() || b.RecordKey != want {
		t.Fatalf("404 body after the reset: %+v", b)
	}
	// A replay of the old log's next entry, signed before the reset, is refused.
	s3 := []byte("old log")
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), c.appendBody(key, 0, false, 0, seenLink(3, l2.Hash(), s3), s3)), 403)
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), c.appendBody(key, 1, false, 0, seenLink(3, l2.Hash(), s3), s3)), 412)
	// The next log starts at sequence 1 on the served head, at the served generation.
	n1, n2 := []byte("next anchor"), []byte("next first")
	m1 := seenLink(1, "", n1)
	c.want(c.do(dev, "PUT", seenHeadsPath, l2.Hash(), c.appendBody(key, 1, false, 1, m1, n1)), 200)
	c.want(c.do(dev, "PUT", seenHeadsPath, m1.Hash(), c.appendBody(key, 1, false, 1, seenLink(2, m1.Hash(), n2), n2)), 200)
	var page store.SeenPage
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", seenHeadsPath+"?log=1&after=1", "", nil), 200)), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Log != m1.Hash() || page.RecordKey != (store.SeenKey{Fingerprint: fp, Generation: 1}) || page.Restore != nil {
		t.Fatalf("the new log: %+v", page)
	}
	read(c, seenHeadsPath+"?log=0&after=1", 410)
}

// The owner's account-cap recovery end to end, as KyDrive's vault page and KyIdentity's
// /seen-heads-reset page run it (kydrive-server docs/VAULT-INTEGRATION.md, "Recovering from the
// account cap"; backup-stream spec §7.5 "Reset by the owner"). The record holds a full log whose
// last entry is the held cancellation. KyDrive's browser signs the record reset that keeps its key
// (kydrive-server vaultclient.SeenResetOp); the page submits it with keep_key under the owner's
// own session and step-up. A KyDrive token cannot, a reset with keep_key cannot pin another key
// (a link someone else made), and a refusal leaves the grant unspent. Afterwards the old token is
// dead, a device starts the next log at the served head and writes work there, and every replay
// into the old log is refused.
func TestSeenHeadsRecordResetFromKyDrivePage(t *testing.T) {
	t.Parallel()
	f, cleanup := newStepUpFixture(t)
	defer cleanup()
	newClient(t, f.store, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	resetPath := keyringPath + "/seen-heads/record-key"
	c := seenHTTPFor(t, f.srv, f.store, f.user, "kydrive")
	key, _ := hybridsig.Generate()
	dev := p256Device(t)
	// The record before the reset: the anchor and entries up to the held one.
	links := []store.SeenLink{}
	prev, head := "", store.SeenHeadsZero
	for i := int64(1); i <= 4; i++ {
		sealed := []byte("entry " + i64(i))
		l := seenLink(i, prev, sealed)
		c.want(c.do(dev, "PUT", seenHeadsPath, head, c.appendBody(key, 0, i == 1, 0, l, sealed)), 200)
		links, prev, head = append(links, l), l.Hash(), l.Hash()
	}
	held := links[len(links)-1]

	origin := seenHeadsOrigin(f.srv.cfg.IssuerURL)
	op := func(k *hybridsig.PrivateKey, generation int64, keep bool) []byte {
		pub := k.Public().Bytes()
		sig, err := k.Sign(SeenHeadsOpDomain, SeenOpMessage("reset", origin, f.user.ID, generation, hexSHA256(pub)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]any{"new_key": base64.StdEncoding.EncodeToString(pub), "signature": base64.StdEncoding.EncodeToString(sig), "keep_key": keep})
		return b
	}
	page := func(grant string, body []byte, want int) {
		t.Helper()
		req := httptest.NewRequest("DELETE", resetPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		csrf := f.srv.middleware.IssueCSRFToken(f.cookie.Value)
		req.AddCookie(f.cookie)
		req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
		if grant != "" {
			req.Header.Set(StepUpHeader, grant)
		}
		w := httptest.NewRecorder()
		f.srv.httpServer.Handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("reset: %d, want %d: %s", w.Code, want, w.Body.String())
		}
	}
	// A KyDrive token reaches no reset, signed or not: a bearer request carries no session.
	c.want(c.do(dev, "DELETE", resetPath, "", op(key, 1, true)), 403)
	// The owner's session alone is not enough.
	page("", op(key, 1, true), http.StatusForbidden)
	// A reset someone else signed with their own key, handed over by a link, is refused with
	// keep_key, and the grant stays usable for the owner's own reset.
	grant := f.grant(t, "DELETE "+resetPath)
	other, _ := hybridsig.Generate()
	page(grant, op(other, 1, true), http.StatusBadRequest)
	// A reset signed for a generation already served is refused the same way.
	page(grant, op(key, 0, true), http.StatusBadRequest)
	page(grant, op(key, 1, true), http.StatusNoContent)
	// The grant is spent: the same page cannot reset again with it.
	page(grant, op(key, 2, true), http.StatusForbidden)

	// The reset ended the old sign-in: its token can neither read nor write.
	c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=0", "", nil), 401)
	// The owner signs in to KyDrive again. The device that re-checked has no pin: the old log
	// answers 410 naming the head, the same key and a new log required at generation 1.
	c = seenHTTPFor(t, f.srv, f.store, f.user, "kydrive")
	var gap struct {
		Head      *store.SeenHead `json:"head"`
		RecordKey store.SeenKey   `json:"record_key"`
	}
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=0", "", nil), 410)), &gap); err != nil {
		t.Fatal(err)
	}
	fp := hexSHA256(key.Public().Bytes())
	if gap.Head == nil || gap.Head.Hash != held.Hash() || gap.RecordKey != (store.SeenKey{Fingerprint: fp, Generation: 1, NewLogRequired: true}) {
		t.Fatalf("410 after the reset: %+v", gap)
	}
	// Replays into the old log: an entry signed before the reset, the held entry itself, and a
	// new entry there at the new generation, are all refused.
	s5 := []byte("old log, after the hold")
	c.want(c.do(dev, "PUT", seenHeadsPath, held.Hash(), c.appendBody(key, 0, false, 0, seenLink(5, held.Hash(), s5), s5)), 403)
	c.want(c.do(dev, "PUT", seenHeadsPath, links[2].Hash(), c.appendBody(key, 1, false, 0, held, []byte("entry 4"))), 412)
	c.want(c.do(dev, "PUT", seenHeadsPath, held.Hash(), c.appendBody(key, 1, false, 0, seenLink(5, held.Hash(), s5), s5)), 412)
	// The device starts the next log on the served head, and writes work there.
	n1, n2, n3 := []byte("next anchor"), []byte("first, no continuity"), []byte("the held cancellation, recorded")
	m1 := seenLink(1, "", n1)
	m2 := seenLink(2, m1.Hash(), n2)
	c.want(c.do(dev, "PUT", seenHeadsPath, held.Hash(), c.appendBody(key, 1, false, 1, m1, n1)), 200)
	c.want(c.do(dev, "PUT", seenHeadsPath, m1.Hash(), c.appendBody(key, 1, false, 1, m2, n2)), 200)
	c.want(c.do(dev, "PUT", seenHeadsPath, m2.Hash(), c.appendBody(key, 1, false, 1, seenLink(3, m2.Hash(), n3), n3)), 200)
	var newLog store.SeenPage
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "GET", seenHeadsPath+"?log=1&after=0", "", nil), 200)), &newLog); err != nil {
		t.Fatal(err)
	}
	if len(newLog.Entries) != 3 || newLog.RecordKey != (store.SeenKey{Fingerprint: fp, Generation: 1}) {
		t.Fatalf("the new log: %d entries, key %+v", len(newLog.Entries), newLog.RecordKey)
	}
	// The old log stays compacted: no replay can bring it back.
	c.want(c.do(dev, "GET", seenHeadsPath+"?log=0&after=0", "", nil), 410)
}

// TestKyDriveSeenResetOpVerifies checks kydrive-server's reset signer against KyIdentity's own
// verifier: testdata/seen-reset-op.json is kydrive-server pkg/vaultclient/testdata/seen-reset-op.json,
// a reset SeenResetOp signed (its TestSeenResetOpVector checks the same file), so neither side can
// change the message or domain alone.
func TestKyDriveSeenResetOpVerifies(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/seen-reset-op.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Origin     string `json:"origin"`
		Sub        string `json:"sub"`
		Generation int64  `json:"generation"`
		Key        string `json:"new_key"`
		Message    string `json:"message"`
		Signature  string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(v.Signature)
	if err != nil {
		t.Fatal(err)
	}
	msg := SeenOpMessage("reset", v.Origin, v.Sub, v.Generation, hexSHA256(key))
	if string(msg) != v.Message {
		t.Fatalf("KyIdentity's reset message %q, KyDrive's %q", msg, v.Message)
	}
	pub, err := hybridsig.ParsePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(SeenHeadsOpDomain, msg, sig); err != nil {
		t.Fatalf("KyDrive's reset does not verify under KyIdentity's domain: %v", err)
	}
	if pub.Verify(SeenHeadsOpDomain, SeenOpMessage("reset", v.Origin, v.Sub, v.Generation+1, hexSHA256(key)), sig) == nil {
		t.Fatal("KyDrive's reset verifies at another generation")
	}
}

// KyDrive's servers send everybody's calls from one address. Each person has their own limit
// there and the app one of its own, which a request that fails the device proof never spends.
// Without a token of a confidential client the address is limited.
func TestSeenHeadsAreLimitedPerPersonAndApp(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kydrive", ClientName: "Drive", ClientType: "confidential", ClientSecretHash: hexSHA256([]byte("s")),
		RedirectURIsJSON: `["https://drive.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, "kydrive")
	if err := db.CreateOAuthClient(&store.OAuthClient{ID: "kynotes", ClientName: "Notes", ClientType: "confidential", ClientSecretHash: hexSHA256([]byte("n")),
		RedirectURIsJSON: `["https://notes.example/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	allowTestAppAccess(t, db, "kynotes")
	newClient(t, db, "drive-phone", []string{"https://phone.example/cb"}, []string{"openid"})
	const read = seenHeadsPath + "?log=0&after=0"
	at := func(ip string) seenOpt {
		return func(r *http.Request, _, _ *string, _ bool) { r.RemoteAddr = ip + ":41000" }
	}
	node, other := at("10.42.0.7"), at("10.42.0.8")
	dev, served := p256Device(t), 0
	get := func(c *seenHTTP, from seenOpt) int {
		code := c.do(dev, "GET", read, "", nil, from).Code
		if code == http.StatusOK {
			served++
		}
		return code
	}

	// Many people through one node, far past what one address may do.
	for i := range 50 {
		c := newSeenHTTP(t, srv, db, "kydrive")
		for range 3 {
			if code := get(c, node); code != http.StatusOK {
				t.Fatalf("person %d behind the node got %d", i+1, code)
			}
		}
	}
	// One person past their own limit is refused; the next is not.
	busy, calm := newSeenHTTP(t, srv, db, "kydrive"), newSeenHTTP(t, srv, db, "kydrive")
	for i := range 120 {
		if code := get(busy, node); code != http.StatusOK {
			t.Fatalf("read %d within the person's limit got %d", i+1, code)
		}
	}
	if code := get(busy, node); code != http.StatusTooManyRequests {
		t.Fatalf("a person past their limit got %d", code)
	}
	// Requests without the device's proof use up that person's budget and nobody else's.
	broken := newSeenHTTP(t, srv, db, "kydrive")
	for i := range 120 {
		if code := broken.do(nil, "GET", read, "", nil, node).Code; code != http.StatusUnauthorized {
			t.Fatalf("unproven read %d got %d", i+1, code)
		}
	}
	if code := broken.do(nil, "GET", read, "", nil, node).Code; code != http.StatusTooManyRequests {
		t.Fatalf("unproven reads past the budget got %d", code)
	}
	// A person may send more writes at once than an address.
	for i := range 120 {
		if code := broken.do(nil, "PUT", seenHeadsPath, "{}", nil, node).Code; code != http.StatusUnauthorized {
			t.Fatalf("unproven write %d got %d", i+1, code)
		}
	}
	if code := get(calm, node); code != http.StatusOK {
		t.Fatalf("somebody else behind the node got %d", code)
	}

	// A revoked token counts against its own account too.
	revoked := newSeenHTTP(t, srv, db, "kydrive")
	if err := db.RevokeToken(revoked.jti); err != nil {
		t.Fatal(err)
	}
	for i := range 120 {
		if code := revoked.do(dev, "GET", read, "", nil, node).Code; code != http.StatusUnauthorized {
			t.Fatalf("read %d with a revoked token got %d", i+1, code)
		}
	}
	if code := revoked.do(dev, "GET", read, "", nil, other).Code; code != http.StatusTooManyRequests {
		t.Fatalf("a revoked token past the person's limit, at another address, got %d", code)
	}
	if code := get(calm, node); code != http.StatusOK {
		t.Fatalf("somebody else after a revoked token got %d", code)
	}

	// Without a valid token, or with another client's, the address is limited.
	forged, phone := *calm, newSeenHTTP(t, srv, db, "drive-phone")
	forged.token += "x"
	notes := newSeenHTTP(t, srv, db, "kynotes")
	none := *calm
	none.token = ""
	for i := range 118 {
		c := &none
		if i < 20 {
			c = &forged
		}
		if code := c.do(nil, "GET", read, "", nil, other).Code; code != http.StatusUnauthorized {
			t.Fatalf("read %d without a valid token got %d", i+1, code)
		}
	}
	for name, c := range map[string]*seenHTTP{"public": phone, "confidential": notes} {
		if code := c.do(dev, "GET", read, "", nil, other).Code; code == http.StatusTooManyRequests {
			t.Fatalf("another %s client's first call was refused", name)
		}
	}
	for name, c := range map[string]*seenHTTP{"public": phone, "confidential": notes} {
		if code := c.do(dev, "GET", read, "", nil, other).Code; code != http.StatusTooManyRequests {
			t.Fatalf("another %s client's token past the address's limit got %d", name, code)
		}
	}
	if code := forged.do(dev, "GET", read, "", nil, other).Code; code != http.StatusTooManyRequests {
		t.Fatalf("a forged token past the address's limit got %d", code)
	}
	if code := get(calm, other); code != http.StatusOK {
		t.Fatalf("KyDrive at a used-up address got %d", code)
	}

	// The app's cap counts only what passed, and is apart from its sign-ins and from writes.
	h, spent := &seenHeadsHandler{s: srv}, 0
	for i := 0; h.allowPerson("GET", fmt.Sprintf("person-%d", i/100), "kydrive"); i++ {
		spent++
	}
	if want := int(seenApp.burst) - served; spent != want {
		t.Fatalf("the app had %d reads left, want %d", spent, want)
	}
	if !h.allowPerson("PUT", "writer", "kydrive") || !srv.middleware.allowApp("kydrive") || !h.allowPerson("GET", "reader", "drive-phone") {
		t.Fatal("the app's read cap limited something else")
	}
	// A person's own limit holds whatever the address, and for each kind of request.
	for _, method := range []string{"GET", "PUT"} {
		for i := range 120 {
			if !h.allowPerson(method, "roaming", "drive-phone") {
				t.Fatalf("%s %d within the person's limit was refused", method, i+1)
			}
		}
		if h.allowPerson(method, "roaming", "drive-phone") {
			t.Fatalf("%s past the person's limit passed", method)
		}
	}
}

// What another app sends with a person's token, device proof included, leaves that person's
// KyDrive budget alone.
func TestSeenHeadsAnotherAppLeavesTheBudget(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	newClient(t, db, "kynotes", []string{"https://notes.example/cb"}, []string{"openid"})
	u, dev := newUser(t, db, "user"), p256Device(t)
	drive, notes := seenHTTPFor(t, srv, db, u, "kydrive"), seenHTTPFor(t, srv, db, u, "kynotes")
	for n, method := range []string{"GET", "PUT"} {
		target := seenHeadsPath
		if method == "GET" {
			target += "?log=0&after=0"
		}
		// Five addresses for each, so that none reaches its own limits.
		for i := range 121 {
			from := func(r *http.Request, _, _ *string, _ bool) { r.RemoteAddr = fmt.Sprintf("10.42.%d.%d:41000", n, i%5) }
			if code := notes.do(dev, method, target, "", nil, from).Code; code != http.StatusForbidden {
				t.Fatalf("%s %d with another app's token got %d", method, i+1, code)
			}
		}
		if code := drive.do(dev, method, target, "", nil).Code; code == http.StatusTooManyRequests {
			t.Fatalf("the person's own %s was refused", method)
		}
	}
}

// One person may add 200 files at once: 1,000 reads and 1,000 writes.
func TestSeenHeadsLetOnePersonAdd200Files(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	c, dev := newSeenHTTP(t, srv, db, "kydrive"), p256Device(t)
	now, waited := time.Now(), time.Duration(0)
	srv.middleware.now = func() time.Time { return now.Add(waited) }
	for range 1000 {
		// The write has no If-Match: refused with 428, but only after both limits.
		for _, call := range []struct {
			method, target string
			body           []byte
			want           int
		}{{"GET", seenHeadsPath + "?log=0&after=0", nil, http.StatusOK}, {"PUT", seenHeadsPath, []byte("{}"), http.StatusPreconditionRequired}} {
			for {
				code := c.do(dev, call.method, call.target, "", call.body).Code
				if code == call.want {
					break
				}
				if code != http.StatusTooManyRequests {
					t.Fatalf("%s got %d", call.method, code)
				}
				waited += time.Second
			}
		}
	}
	if waited > 2*time.Minute {
		t.Fatalf("200 new files took %s", waited)
	}
}

// One address has a limit of its own in front of every route, before the Origin's client
// lookup and before a token is read. It leaves room for everybody behind one KyDrive node.
func TestSeenHeadsRefuseAFloodFirst(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	if seenFlood.burst < 2*seenApp.burst || seenFlood.refill < 2*seenApp.refill {
		t.Fatal("the flood limit is below what the app may send")
	}
	c, dev := newSeenHTTP(t, srv, db, "kydrive"), p256Device(t)
	origin := func(r *http.Request, _, _ *string, _ bool) { r.Header.Set("Origin", "https://drive.example") }
	from := func(ip string) seenOpt {
		return func(r *http.Request, _, _ *string, _ bool) { r.RemoteAddr = ip + ":41000" }
	}
	const read = seenHeadsPath + "?log=0&after=0"
	flooding, calm := from("10.42.0.7"), from("10.42.0.8")
	if w := c.do(nil, "OPTIONS", seenHeadsPath, "", nil, flooding, origin); w.Code != http.StatusNoContent {
		t.Fatalf("preflight got %d", w.Code)
	}
	req := httptest.NewRequest("GET", read, nil)
	flooding(req, nil, nil, true)
	key := "seen_heads_flood:" + srv.middleware.rateLimitIP(req)
	for range int(seenFlood.burst) - 1 {
		if !srv.middleware.allowLocal(key, seenFlood.burst, seenFlood.refill, srv.middleware.now()) {
			t.Fatal("the flood limit was spent early")
		}
	}
	device := strings.Replace(seenHeadsPinsPath, "{device}", strings.Repeat("a", 32), 1)
	for _, route := range [][2]string{{"GET", read}, {"PUT", seenHeadsPath}, {"PUT", device}, {"DELETE", device}, {"POST", seenHeadsKeyPath},
		{"OPTIONS", seenHeadsPath}, {"OPTIONS", device}, {"OPTIONS", seenHeadsKeyPath}, {"GET", seenHeadsPublisherPath}} {
		w := c.do(dev, route[0], route[1], "", nil, flooding, origin)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s %s past the flood limit got %d, Allow-Origin %q", route[0], route[1], w.Code, w.Header().Get("Access-Control-Allow-Origin"))
		}
	}
	// What the flood limit refused was not counted against the person.
	for range 130 {
		c.do(dev, "GET", read, "", nil, flooding)
	}
	for i := range 120 {
		if code := c.do(dev, "GET", read, "", nil, calm).Code; code != http.StatusOK {
			t.Fatalf("read %d from another address got %d", i+1, code)
		}
	}
}

// An address may cause only so many checks that end without a KyDrive token. After that an
// unknown token is refused unchecked, and people whose tokens passed before go on.
func TestSeenHeadsTokenChecksAreBounded(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	freeze(srv)
	newClient(t, db, "kydrive", []string{"https://drive.example/cb"}, []string{"openid"})
	newClient(t, db, "kynotes", []string{"https://notes.example/cb"}, []string{"openid"})
	checks, mux := 0, http.NewServeMux()
	h := &seenHeadsHandler{s: srv, verify: func(raw string) (string, string, string, string, bool, bool) {
		checks++
		return srv.oauthEngine.ReadingAccessToken(raw)
	}}
	h.routes(mux)
	srv.httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
	const read = seenHeadsPath + "?log=0&after=0"
	from := func(ip string) seenOpt {
		return func(r *http.Request, _, _ *string, _ bool) { r.RemoteAddr = ip + ":41000" }
	}
	office, elsewhere := from("10.42.0.7"), from("10.42.0.8")
	dev := p256Device(t)
	get := func(c *seenHTTP, at seenOpt, code, checked int) {
		t.Helper()
		checks = 0
		if got := c.do(dev, "GET", read, "", nil, at).Code; got != code || checks != checked {
			t.Fatalf("got %d after %d checks, want %d after %d", got, checks, code, checked)
		}
	}
	worker, late, notes := newSeenHTTP(t, srv, db, "kydrive"), newSeenHTTP(t, srv, db, "kydrive"), newSeenHTTP(t, srv, db, "kynotes")
	// KyDrive's own calls never use up the budget, and each costs one check.
	for range 2 * appAuthFailBurst {
		get(worker, office, http.StatusOK, 1)
	}
	// Nor does KyDrive's expired token.
	signed := func(c *seenHTTP, client string, left time.Duration) *seenHTTP {
		t.Helper()
		other := *c
		var err error
		other.token, err = srv.keyManager.SignJWT(map[string]any{"iss": srv.cfg.IssuerURL, "sub": c.sub, "aud": client,
			"exp": time.Now().Add(left).Unix(), "token_use": "access_token"})
		if err != nil {
			t.Fatal(err)
		}
		return &other
	}
	expired := signed(late, "kydrive", -time.Minute)
	for range 2 * appAuthFailBurst {
		get(expired, office, http.StatusUnauthorized, 1)
	}
	// Forged tokens and another app's share one budget, expired ones included.
	get(signed(notes, "kynotes", -time.Minute), office, http.StatusUnauthorized, 1)
	get(signed(late, "kydrive", time.Minute), office, http.StatusUnauthorized, 1) // has no jti
	forged := *expired
	forged.token = expired.token[:len(expired.token)-6] + "999999"
	get(&forged, office, http.StatusUnauthorized, 1)
	for i := range appAuthFailBurst - 4 {
		forged.token = late.token[:len(late.token)-6] + fmt.Sprintf("%06d", i)
		get(&forged, office, http.StatusUnauthorized, 1)
	}
	get(notes, office, http.StatusForbidden, 1)
	forged.token = late.token[:len(late.token)-6] + "999999"
	for range 50 {
		get(&forged, office, http.StatusTooManyRequests, 0)
		get(notes, office, http.StatusTooManyRequests, 0)
		get(expired, office, http.StatusTooManyRequests, 0)
	}
	// Whoever was working goes on; a token not seen before waits, but only at that address.
	get(worker, office, http.StatusOK, 1)
	get(late, office, http.StatusTooManyRequests, 0)
	get(late, elsewhere, http.StatusOK, 1)
	get(late, office, http.StatusOK, 1)
	// A known token that no longer passes loses its place.
	h.known.add(sha256.Sum256([]byte(forged.token)))
	get(&forged, office, http.StatusUnauthorized, 1)
	get(&forged, office, http.StatusTooManyRequests, 0)
	// The budget comes back.
	now := srv.middleware.now().Add(2 * time.Second)
	srv.middleware.now = func() time.Time { return now }
	fresh := newSeenHTTP(t, srv, db, "kydrive")
	get(fresh, office, http.StatusOK, 1)
}

func TestKnownTokensAreBounded(t *testing.T) {
	t.Parallel()
	var k knownTokens
	hash := func(i int) [sha256.Size]byte { return sha256.Sum256([]byte(strconv.Itoa(i))) }
	for i := range 5 * knownTokensMax {
		k.add(hash(i))
		k.add(hash(0))
		if len(k.recent) > knownTokensMax || len(k.older) > knownTokensMax {
			t.Fatalf("%d and %d tokens are kept", len(k.recent), len(k.older))
		}
	}
	if !k.has(hash(0)) || !k.has(hash(5*knownTokensMax-1)) || k.has(hash(1)) {
		t.Fatal("a token in use or a new one was forgotten, or an old one kept")
	}
	k.drop(hash(0))
	if k.has(hash(0)) {
		t.Fatal("a dropped token is still known")
	}
}
