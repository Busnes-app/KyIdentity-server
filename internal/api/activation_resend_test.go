package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Self-service activation resend (tenancy design, "Self-service activation resend"): only a
// pending account holder gets a new link, which ends the old one; every caller gets the
// same answer at once, and the per-address and per-IP limits hold.
func TestActivationResendOnlyForAPendingHolder(t *testing.T) {
	ps := newPlatformSuite(t)
	// The limiters' clock, moved by the test through an atomic: the resend runs in a goroutine.
	var skew atomic.Int64
	base := time.Now()
	ps.srv.middleware.now = func() time.Time { return base.Add(time.Duration(skew.Load())) }
	// A relay that accepts and then stalls: the answer must not wait for it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(3 * time.Second); c.Close() }()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := mail.Save(ps.db, ps.srv.cfg.EncryptionKey, &mail.Settings{Host: "127.0.0.1", Port: p, From: "id@example.test", Security: "starttls"}); err != nil {
		t.Fatal(err)
	}
	ps.create("rp", "holder-rp@example.test") // the holder stays pending
	oldLink := ps.activationLink("holder-rp@example.test")
	active := ps.create("ra", "holder-ra@example.test")["id"].(string)
	ps.holderToken(active, ps.activate("holder-ra@example.test"))
	if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+active+"/members", "m", `{"email":"kid-ra@example.test","name":"K"}`); code != 201 {
		t.Fatalf("add member: %d %s", code, raw)
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	links := func(addr string) int {
		t.Helper()
		var n int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM account_tokens a JOIN users u ON u.id=a.user_id WHERE u.email=? AND a.kind='activation'`, addr).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ask := func(ip, email string) (*httptest.ResponseRecorder, time.Duration) {
		t.Helper()
		start := time.Now()
		rec := anonPostFrom(t, ps.srv, ip, "/api/auth/activation/resend", map[string]string{"email": email})
		return rec, time.Since(start)
	}
	var first string
	for i, email := range []string{"nobody@example.test", "kid-ra@example.test", "holder-ra@example.test", "  Holder-RP@Example.TEST "} {
		res, took := ask("198.51.100."+strconv.Itoa(i+1), email)
		body := res.Body.String()
		if first == "" {
			first = body
		}
		if res.Code != 200 || body != first || took > time.Second {
			t.Fatalf("%s: %d %s after %v", email, res.Code, body, took)
		}
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	waitFor("no new link for the pending holder", func() bool { return links("holder-rp@example.test") == 2 })
	if n := links("kid-ra@example.test"); n != 1 {
		t.Errorf("a pending member who is not the holder: %d links", n)
	}
	if n := links("holder-ra@example.test"); n != 1 {
		t.Errorf("an activated holder: %d links", n)
	}
	if rr := anonPost(t, ps.srv, "/api/auth/activate", map[string]string{"token": oldLink, "password": "correct-horse-battery"}); rr.Code != http.StatusBadRequest {
		t.Errorf("the old link still works: %d", rr.Code)
	}
	var audited int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events a JOIN users u ON u.id=a.target_id WHERE a.action='account.activation_resent' AND a.org_id=u.org_id AND u.email='holder-rp@example.test'`).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("audited in the org's log: %d %v", audited, err)
	}

	// Per holder: 3 an hour, whichever IP asks; the answer does not change.
	for i := range 3 {
		if res, _ := ask("203.0.113."+strconv.Itoa(i+1), "holder-rp@example.test"); res.Code != 200 {
			t.Fatalf("over the address limit: %d", res.Code)
		}
	}
	waitFor("the holder limit let fewer than 3 through", func() bool { return links("holder-rp@example.test") >= 4 })
	time.Sleep(200 * time.Millisecond)
	if n := links("holder-rp@example.test"); n != 4 {
		t.Errorf("the holder limit let %d links through, want 3", n-1)
	}
	// It refills at 3 an hour: one more after 20 minutes, and not two.
	skew.Store(int64(21 * time.Minute))
	for i := range 2 {
		ask("203.0.113."+strconv.Itoa(10+i), "holder-rp@example.test")
	}
	waitFor("no link after the bucket refilled", func() bool { return links("holder-rp@example.test") >= 5 })
	time.Sleep(200 * time.Millisecond)
	if n := links("holder-rp@example.test"); n != 5 {
		t.Errorf("after 21 minutes: %d links, want 5", n)
	}
	// Per IP: 5 at once.
	for i := range 6 {
		res, _ := ask("192.0.2.77", "x"+strconv.Itoa(i)+"@example.test")
		if want := map[bool]int{true: 429, false: 200}[i == 5]; res.Code != want {
			t.Fatalf("request %d from one IP: %d, want %d", i+1, res.Code, want)
		}
	}
}

// A single-tenant install has no such route.
func TestActivationResendIsMultiTenantOnly(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	if rr := anonPost(t, srv, "/api/auth/activation/resend", map[string]string{"email": "a@example.test"}); rr.Code != http.StatusNotFound {
		t.Fatalf("single-tenant: %d %s", rr.Code, rr.Body.String())
	}
}
