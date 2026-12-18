package config

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	pgMaxOpen           = "KYIDENTITY_DB_MAX_OPEN_CONNS"
	pgAtomicOpen        = "KYIDENTITY_DB_ATOMIC_OPEN_CONNS"
	pgReadOpen          = "KYIDENTITY_DB_READ_OPEN_CONNS"
	pgMaxIdle           = "KYIDENTITY_DB_MAX_IDLE_CONNS"
	pgMaxLifetime       = "KYIDENTITY_DB_CONN_MAX_LIFETIME"
	pgMaxIdleTime       = "KYIDENTITY_DB_CONN_MAX_IDLE_TIME"
	envMaxInflight      = "KYIDENTITY_MAX_INFLIGHT_REQUESTS"
	minDefaultInflight  = 48
	inflightPerOpenConn = 4
)

// DefaultMaxInflightRequests returns the HTTP admission concurrency limit derived from an
// explicit PostgreSQL open-connection budget, decoupled from the raw pool size so requests
// doing CPU crypto or JSON I/O do not trigger premature 503 database_busy responses.
func DefaultMaxInflightRequests(maxOpen int) int {
	if maxOpen <= 0 {
		return 0
	}
	return max(maxOpen*inflightPerOpenConn, minDefaultInflight)
}

func loadMaxInflightRequests(maxOpen int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(envMaxInflight))
	if raw == "" {
		return DefaultMaxInflightRequests(maxOpen), nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%s must be a positive integer", envMaxInflight)
	}
	return n, nil
}

type PostgresPoolConfig struct {
	MaxOpen, AtomicOpen, ReadOpen int
	maxIdle                       *int
	maxLifetime                   *time.Duration
	maxIdleTime                   time.Duration
}

type PostgresPool struct {
	Open, Idle         int
	Lifetime, IdleTime time.Duration
}

// splitIdle distributes idle connections across pools in proportion to their open limits
// (largest-remainder allocation) so every pool retains warm connections without exceeding
// its open limit and their sum equals idle exactly.
func splitIdle(idle int, opens [3]int) [3]int {
	total := opens[0] + opens[1] + opens[2]
	if idle <= 0 || total <= 0 {
		return [3]int{}
	}
	if idle >= total {
		return opens
	}
	var out, rem [3]int
	assigned := 0
	for i, o := range opens {
		num := idle * o
		out[i] = num / total
		rem[i] = num % total
		assigned += out[i]
	}
	for assigned < idle {
		best := -1
		for i := range opens {
			if out[i] >= opens[i] {
				continue
			}
			if best == -1 || rem[i] > rem[best] {
				best = i
			}
		}
		if best == -1 {
			break
		}
		out[best]++
		rem[best] = -1
		assigned++
	}
	return out
}

// Pools returns the write, read and atomic pool limits. Startup holds the migration
// advisory lock on the atomic pool (always >= 2 connections), so an explicit budget of 4
// cleanly splits into write=1, read=1, atomic=2 (preserving one atomic slot for non-PoW
// auth) while budgets >= 5 keep write >= 2, read >= 1, atomic >= 2.
func (c PostgresPoolConfig) Pools() (write, read, atomic PostgresPool) {
	write.Open, read.Open, atomic.Open = runtime.NumCPU()+4, runtime.NumCPU()+4, 8
	write.Idle, read.Idle, atomic.Idle = 4, 4, 4
	if c.MaxOpen != 0 {
		atomic.Open = c.AtomicOpen
		if atomic.Open == 0 {
			// Always reserve at least 2 atomic connections so /api/auth/pow can cap active
			// concurrency at AtomicOpen-1 and leave at least one atomic slot free.
			atomic.Open = min(max(2, c.MaxOpen/5), max(2, c.MaxOpen-2))
		}
		if c.ReadOpen != 0 {
			read.Open = c.ReadOpen
			write.Open = c.MaxOpen - atomic.Open - read.Open
		} else {
			write.Open = (c.MaxOpen - atomic.Open + 1) / 2
			read.Open = c.MaxOpen - atomic.Open - write.Open
		}
		// Keep budgeted connections warm unless the operator caps total idle connections.
		write.Idle, read.Idle, atomic.Idle = write.Open, read.Open, atomic.Open
	}
	if c.maxIdle != nil {
		idles := splitIdle(*c.maxIdle, [3]int{write.Open, read.Open, atomic.Open})
		write.Idle, read.Idle, atomic.Idle = idles[0], idles[1], idles[2]
	}
	for _, p := range []*PostgresPool{&write, &read, &atomic} {
		p.Lifetime = 5 * time.Minute
		if c.maxLifetime != nil {
			p.Lifetime = *c.maxLifetime
		}
		p.IdleTime = c.maxIdleTime
	}
	return write, read, atomic
}

func loadPostgresPools(databaseURL string) (PostgresPoolConfig, error) {
	var c PostgresPoolConfig
	open := strings.TrimSpace(os.Getenv(pgMaxOpen))
	atomicOpen := strings.TrimSpace(os.Getenv(pgAtomicOpen))
	readOpen := strings.TrimSpace(os.Getenv(pgReadOpen))
	idle := strings.TrimSpace(os.Getenv(pgMaxIdle))
	lifetime := strings.TrimSpace(os.Getenv(pgMaxLifetime))
	idleTime := strings.TrimSpace(os.Getenv(pgMaxIdleTime))
	if databaseURL == "" && (open != "" || atomicOpen != "" || readOpen != "" || idle != "" || lifetime != "" || idleTime != "") {
		return c, fmt.Errorf("PostgreSQL pool settings require KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE")
	}
	if open != "" {
		n, err := strconv.Atoi(open)
		if err != nil || n < 4 {
			return c, fmt.Errorf("%s must be an integer of at least 4", pgMaxOpen)
		}
		c.MaxOpen = n
	}
	minWrite := 2
	if c.MaxOpen == 4 {
		minWrite = 1
	}
	if atomicOpen != "" {
		if c.MaxOpen == 0 {
			return c, fmt.Errorf("%s requires %s", pgAtomicOpen, pgMaxOpen)
		}
		maxAtomic := c.MaxOpen - minWrite - 1
		n, err := strconv.Atoi(atomicOpen)
		if err != nil || n < 2 || n > maxAtomic {
			return c, fmt.Errorf("%s must be an integer from 2 to %d to reserve an atomic connection for non-PoW work", pgAtomicOpen, maxAtomic)
		}
		c.AtomicOpen = n
	}
	if readOpen != "" {
		if c.MaxOpen == 0 {
			return c, fmt.Errorf("%s requires %s", pgReadOpen, pgMaxOpen)
		}
		effectiveAtomic := c.AtomicOpen
		if effectiveAtomic == 0 {
			effectiveAtomic = max(2, c.MaxOpen/5)
		}
		maxRead := c.MaxOpen - minWrite - effectiveAtomic
		n, err := strconv.Atoi(readOpen)
		if err != nil || n < 1 || n > maxRead {
			return c, fmt.Errorf("%s must be an integer from 1 to %d", pgReadOpen, maxRead)
		}
		c.ReadOpen = n
	}
	if idle != "" {
		w, r, a := c.Pools()
		n, err := strconv.Atoi(idle)
		if err != nil || n < 0 || n > w.Open+r.Open+a.Open {
			return c, fmt.Errorf("%s must be an integer from 0 to the total open connection limit", pgMaxIdle)
		}
		c.maxIdle = &n
	}
	if lifetime != "" {
		d, err := time.ParseDuration(lifetime)
		if err != nil || d < 0 {
			return c, fmt.Errorf("%s must be a nonnegative Go duration (for example 5m or 0)", pgMaxLifetime)
		}
		c.maxLifetime = &d
	}
	if idleTime != "" {
		d, err := time.ParseDuration(idleTime)
		if err != nil || d < 0 {
			return c, fmt.Errorf("%s must be a nonnegative Go duration (for example 1m or 0)", pgMaxIdleTime)
		}
		c.maxIdleTime = d
	}
	return c, nil
}
