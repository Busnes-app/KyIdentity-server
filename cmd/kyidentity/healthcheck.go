package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// healthcheck is the image's HEALTHCHECK: the runtime image has no shell or wget, so the
// binary asks its own /readyz. It exits non-zero unless the answer is 200.
func healthcheck() error {
	port := os.Getenv("KYIDENTITY_PORT")
	if port == "" {
		port = "5867"
	}
	// The server's own listener: KYIDENTITY_LISTEN_HOST when it pins one, else loopback.
	host := os.Getenv("KYIDENTITY_LISTEN_HOST")
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}} // no proxy
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz: %s", resp.Status)
	}
	return nil
}
