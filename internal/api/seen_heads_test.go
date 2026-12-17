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
	"net/http"
	"net/http/httptest"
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
}

// newSeenHTTP is an ordinary user with an access token for client, issued and recorded.
func newSeenHTTP(t *testing.T, srv *Server, db *store.Store, client string) *seenHTTP {
	t.Helper()
	u := newUser(t, db, "user")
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
	return &seenHTTP{t: t, srv: srv, jti: jti, token: jwt}
}

// seenOpt edits the request after signing inputs are chosen (date, nonce) or after the
// headers are set (r), to forge one part of a request.
type seenOpt func(r *http.Request, date, nonce *string, after bool)

// do sends a request signed by dev (nil sends no proof) and returns the recorder.
func (c *seenHTTP) do(dev *seenDevice, method, target, ifMatch string, body []byte, opts ...seenOpt) *httptest.ResponseRecorder {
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
	w := httptest.NewRecorder()
	c.srv.httpServer.Handler.ServeHTTP(w, req)
	if w.Header().Get("Cache-Control") != "no-store" {
		c.t.Fatalf("%s %s: no Cache-Control: no-store", method, target)
	}
	return w
}

func (c *seenHTTP) want(w *httptest.ResponseRecorder, code int) string {
	c.t.Helper()
	if w.Code != code {
		c.t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body.String())
	}
	return w.Body.String()
}

func seenBody(logIndex int64, link store.SeenLink, sealed []byte) []byte {
	b, _ := json.Marshal(map[string]any{"log_index": logIndex, "link": link, "sealed": base64.StdEncoding.EncodeToString(sealed)})
	return b
}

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
	sealed1 := bytes.Repeat([]byte{1}, 4096)
	l1 := seenLink(1, "", sealed1)
	c.want(c.do(dev, "PUT", seenHeadsPath, "", seenBody(0, l1, sealed1)), 428)
	var put struct {
		Receipt SeenReceipt    `json:"receipt"`
		Head    store.SeenHead `json:"head"`
	}
	if err := json.Unmarshal([]byte(c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, seenBody(0, l1, sealed1)), 200)), &put); err != nil {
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
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), seenBody(0, bad, sealed2)), 400)
	// Three stale writers in a row each get 412.
	for range 3 {
		c.want(c.do(dev, "PUT", seenHeadsPath, store.SeenHeadsZero, seenBody(0, l2, sealed2)), 412)
	}
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), seenBody(0, l2, sealed2)), 200)
	// A lost response: the retry is 412, and a re-read shows the entry with its receipt.
	c.want(c.do(dev, "PUT", seenHeadsPath, l1.Hash(), seenBody(0, l2, sealed2)), 412)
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
	c.want(c.do(dev, "DELETE", seenHeadsDevicePath, "", nil), 204)
	// A hybrid device key works the same way.
	c.want(c.do(hybridDevice(t), "GET", seenHeadsPath+"?log=0&after=0", "", nil), 200)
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
