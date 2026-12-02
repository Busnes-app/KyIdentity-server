package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	t.Setenv("KYIDENTITY_PORT", port)

	for _, host := range []string{"", "0.0.0.0", "::", "127.0.0.1"} {
		t.Setenv("KYIDENTITY_LISTEN_HOST", host)
		if err := healthcheck(); err != nil {
			t.Fatalf("ready server, listen host %q: %v", host, err)
		}
	}
	t.Setenv("KYIDENTITY_LISTEN_HOST", "")
	status = http.StatusServiceUnavailable
	if err := healthcheck(); err == nil {
		t.Fatal("draining server (503) passed the health check")
	}
	srv.Close()
	if err := healthcheck(); err == nil {
		t.Fatal("stopped server passed the health check")
	}
}

// A server pinned to one address (here IPv6 loopback) is probed there, not on 127.0.0.1.
func TestHealthcheckFollowsListenHost(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	t.Setenv("KYIDENTITY_PORT", port)
	t.Setenv("KYIDENTITY_LISTEN_HOST", "::1")
	if err := healthcheck(); err != nil {
		t.Fatalf("IPv6-only listener: %v", err)
	}
}
