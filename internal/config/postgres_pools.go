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
	pgMaxOpen     = "KYIDENTITY_DB_MAX_OPEN_CONNS"
	pgAtomicOpen  = "KYIDENTITY_DB_ATOMIC_OPEN_CONNS"
	pgMaxIdle     = "KYIDENTITY_DB_MAX_IDLE_CONNS"
	pgMaxLifetime = "KYIDENTITY_DB_CONN_MAX_LIFETIME"
	pgMaxIdleTime = "KYIDENTITY_DB_CONN_MAX_IDLE_TIME"
)

type PostgresPoolConfig struct {
	MaxOpen, AtomicOpen int
	maxIdle             *int
	maxLifetime         *time.Duration
	maxIdleTime         time.Duration
}

type PostgresPool struct {
	Open, Idle         int
	Lifetime, IdleTime time.Duration
}

// Pools returns the write, read and atomic pool limits. The writer needs two connections
// during migrations: one holds the session advisory lock while the other runs the SQL.
func (c PostgresPoolConfig) Pools() (write, read, atomic PostgresPool) {
	write.Open, read.Open, atomic.Open = runtime.NumCPU()+4, runtime.NumCPU()+4, 8
	write.Idle, read.Idle, atomic.Idle = 4, 4, 4
	if c.MaxOpen != 0 {
		atomic.Open = c.AtomicOpen
		if atomic.Open == 0 {
			atomic.Open = max(1, c.MaxOpen/5)
		}
		write.Open = (c.MaxOpen - atomic.Open + 1) / 2
		read.Open = c.MaxOpen - atomic.Open - write.Open
		write.Idle, read.Idle, atomic.Idle = min(4, write.Open), min(4, read.Open), min(4, atomic.Open)
	}
	if c.maxIdle != nil {
		idle := *c.maxIdle
		atomic.Idle = min(atomic.Open, max(min(1, idle/3), idle/5, idle-write.Open-read.Open))
		idle -= atomic.Idle
		write.Idle = (idle + 1) / 2
		read.Idle = idle - write.Idle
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
	idle := strings.TrimSpace(os.Getenv(pgMaxIdle))
	lifetime := strings.TrimSpace(os.Getenv(pgMaxLifetime))
	idleTime := strings.TrimSpace(os.Getenv(pgMaxIdleTime))
	if databaseURL == "" && (open != "" || atomicOpen != "" || idle != "" || lifetime != "" || idleTime != "") {
		return c, fmt.Errorf("PostgreSQL pool settings require KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE")
	}
	if open != "" {
		n, err := strconv.Atoi(open)
		if err != nil || n < 4 {
			return c, fmt.Errorf("%s must be an integer of at least 4", pgMaxOpen)
		}
		c.MaxOpen = n
	}
	if atomicOpen != "" {
		if c.MaxOpen == 0 {
			return c, fmt.Errorf("%s requires %s", pgAtomicOpen, pgMaxOpen)
		}
		n, err := strconv.Atoi(atomicOpen)
		if err != nil || n < 1 || n > c.MaxOpen-3 {
			return c, fmt.Errorf("%s must be an integer from 1 to %d", pgAtomicOpen, c.MaxOpen-3)
		}
		c.AtomicOpen = n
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
