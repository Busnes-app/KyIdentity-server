package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// oneSlot is a server with a single slot, so one request that keeps it stops every other. The
// tests come from many addresses, through a trusted proxy.
func oneSlot(c *config.Config) {
	c.PostgresPools.MaxOpen = 1
	c.TrustedProxyCIDRs, c.ForwardedHeader = []string{"127.0.0.1/32"}, "X-Forwarded-For"
}

// listen serves s, with its timeouts, on a loopback port.
func listen(t *testing.T, s *http.Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return ln.Addr().String()
}

func callAt(t *testing.T, addr, ip, method, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("X-CSRF-Token", "t")
	req.Header.Set("Cookie", "kyidentity_csrf=t")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	return res, string(got)
}

// wireRequest is a whole request, to be written to a connection as it is.
func wireRequest(ip, method, path string, body []byte, headers http.Header) []byte {
	h := headers.Clone()
	if h == nil {
		h = http.Header{}
	}
	for k, v := range map[string]string{"X-Forwarded-For": ip, "Content-Type": "application/json", "X-CSRF-Token": "t",
		"Cookie": "kyidentity_csrf=t", "Content-Length": strconv.Itoa(len(body))} {
		h.Set(k, v)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: localhost:5867\r\n", method, path)
	_ = h.Write(&b)
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// sendRaw writes a request, in parts, on a new connection and returns the status of its answer, 0
// without one.
func sendRaw(addr string, req ...[]byte) int {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
	for _, part := range req { // a refused body's connection ends early, with its answer sent
		_, _ = conn.Write(part)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// largestRequests are the requests that take the most memory, by kind, as they go over a
// connection. Each call makes new ones, since a record entry is good once.
type largestRequests struct {
	ordinary, form, purge []byte
	entry                 func() []byte
}

func newLargestRequests(t *testing.T, srv *Server, db *store.Store, org store.OrgID) largestRequests {
	t.Helper()
	var l largestRequests
	l.ordinary = wireRequest("192.0.2.1", "POST", "/api/auth/opaque/login/start",
		[]byte(`{"username":"`+strings.Repeat("a", maxRequestBody-20)+`"}`), nil)
	l.form = wireRequest("192.0.2.2", "POST", "/oauth/token", []byte("grant_type="+strings.Repeat("a", maxRequestBody-20)),
		nil)
	l.form = bytes.Replace(l.form, []byte("application/json"), []byte("application/x-www-form-urlencoded"), 1)

	var lines strings.Builder // as KyPost writes it, for as many people as the limit allows
	for i := 0; lines.Len() < maxPurgeOrderBody/4*3-1024; i++ {
		fmt.Fprintf(&lines, "subject\t%s\t%036d\n", srv.cfg.IssuerURL, i)
	}
	order, err := json.Marshal(map[string]any{"org_id": org.String(), "issuer": "", "subject": "", "database": strings.Repeat("0a", 16),
		"list": []byte(lines.String())})
	if err != nil || len(order) > maxPurgeOrderBody {
		t.Fatal(len(order), err)
	}
	basic := http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("kypost:post-secret"))}}
	l.purge = wireRequest("192.0.2.3", "POST", purgeOrderPath, order, basic)

	full := bytes.Repeat([]byte{1}, store.SeenHeadsMaxSealed/4*3)
	account, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	l.entry = func() []byte {
		u, _ := eraseMember(t, srv, db, org, uuid.NewString())
		c := seenHTTPFor(t, srv, db, u, "kydrive")
		jwt, err := srv.keyManager.SignJWT(map[string]any{"iss": srv.cfg.IssuerURL, "sub": c.sub, "aud": "kydrive", "org_id": org.String(),
			"exp": time.Now().Add(time.Hour).Unix(), "jti": c.jti, "token_use": "access_token"})
		if err != nil {
			t.Fatal(err)
		}
		c.token = jwt
		body := c.appendBody(account, 0, true, 0, seenLink(1, "", full), full)
		r := c.request(p256Device(t), "PUT", seenHeadsPath, store.SeenHeadsZero, body)
		return wireRequest("192.0.2.4", "PUT", seenHeadsPath, body, r.Header)
	}
	return l
}

// serve is listen with the server's own limit on connections.
func serve(t *testing.T, s *http.Server, p *connPlaces) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(p.listener(ln)) }()
	t.Cleanup(func() { _ = s.Close() })
	return ln.Addr().String()
}
