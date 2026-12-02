package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// delayPostgres puts only the benchmark's throwaway database connections through a
// loopback TCP relay. Each direction waits once per socket read, not once per SQL row.
func delayPostgres(t *testing.T, oneWay time.Duration) {
	t.Helper()
	const env = "KYIDENTITY_TEST_DATABASE_URL"
	u, err := url.Parse(os.Getenv(env))
	if err != nil || u.Port() == "" || (u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback()) {
		t.Fatal("latency benchmark requires a loopback PostgreSQL URL with a port")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	target := u.Host
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				backend, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer backend.Close()
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(backend, delayedSocket{client, oneWay})
					_ = backend.SetDeadline(time.Now())
					close(done)
				}()
				_, _ = io.Copy(client, delayedSocket{backend, oneWay})
				_ = client.SetDeadline(time.Now())
				<-done
			}()
		}
	}()
	u.Host = ln.Addr().String()
	t.Setenv(env, u.String())
}

type delayedSocket struct {
	socket io.Reader
	delay  time.Duration
}

func (d delayedSocket) Read(p []byte) (int, error) {
	n, err := d.socket.Read(p)
	if n > 0 {
		time.Sleep(d.delay)
	}
	return n, err
}

func runLatencyWorkers(t *testing.T, replicas []*Server) func() {
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	for _, srv := range replicas {
		workers.Go(func() { srv.oauthEngine.StartLogoutWorker(ctx) })
		workers.Go(func() {
			s := srv.store
			tick := time.NewTicker(3 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tick.C:
					_, syncErr := s.ClaimDueSyncEvents(50, time.Minute)
					_, hrErr := s.ClaimHR()
					if errors.Is(hrErr, store.ErrNotFound) {
						hrErr = nil
					}
					_, reconcileErr := s.ClaimReconcileJob(time.Minute)
					_, eventErr := s.Platform().ClaimPlatformEvent(time.Minute)
					alertErr := s.EvaluateAlerts(now.UTC())
					_, deliveryErr := s.DeliverAlerts(ctx, now.UTC(), func(string, string, string) error { return nil })
					if err := errors.Join(syncErr, hrErr, reconcileErr, eventErr, alertErr, deliveryErr); err != nil && ctx.Err() == nil {
						t.Errorf("local benchmark workers: %v", err)
					}
				}
			}
		})
	}
	return func() { cancel(); workers.Wait() }
}

func signInCPU() float64 {
	s := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}, {Name: "/cpu/classes/idle:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64() - s[1].Value.Float64()
}
