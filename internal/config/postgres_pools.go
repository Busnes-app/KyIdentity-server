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
	pgMaxIdle     = "KYIDENTITY_DB_MAX_IDLE_CONNS"
	pgMaxLifetime = "KYIDENTITY_DB_CONN_MAX_LIFETIME"
	pgMaxIdleTime = "KYIDENTITY_DB_CONN_MAX_IDLE_TIME"
	pgWrite       = "KYIDENTITY_DB_WRITE_CONNS"
	pgAtomic      = "KYIDENTITY_DB_ATOMIC_CONNS"
	pgActive      = "KYIDENTITY_DB_ADMISSION_ACTIVE"
	pgQueued      = "KYIDENTITY_DB_ADMISSION_QUEUE"
	pgWait        = "KYIDENTITY_DB_ADMISSION_WAIT"
)

type PostgresPoolConfig struct {
	MaxOpen         int
	AdmissionActive int
	AdmissionQueue  int
	AdmissionWait   time.Duration
	write, atomic   int
	maxIdle         *int
	maxLifetime     *time.Duration
	maxIdleTime     time.Duration
}

func (c PostgresPoolConfig) AdmissionLimits() (active, queued int, wait time.Duration) {
	if c.MaxOpen == 0 {
		return 0, 0, 0
	}
	_, _, atomic := c.Pools()
	active, queued, wait = c.AdmissionActive, c.AdmissionQueue, c.AdmissionWait
	if active == 0 {
		active = c.MaxOpen + atomic.Open
	}
	if queued == 0 {
		queued = c.MaxOpen
	}
	if wait == 0 {
		wait = 250 * time.Millisecond
	}
	return active, queued, wait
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
		atomic.Open = min(max(3, c.MaxOpen/5), max(1, c.MaxOpen-4))
		if c.atomic != 0 {
			atomic.Open = c.atomic
		}
		write.Open = (c.MaxOpen - atomic.Open + 1) / 2
		if c.write != 0 {
			write.Open = c.write
		}
		read.Open = c.MaxOpen - atomic.Open - write.Open
		write.Idle, read.Idle, atomic.Idle = min(4, write.Open), min(4, read.Open), min(4, atomic.Open)
	}
	if c.maxIdle != nil {
		idle := *c.maxIdle
		atomic.Idle = min(atomic.Open, max(min(1, idle/3), idle/5, idle-write.Open-read.Open))
		idle -= atomic.Idle
		write.Idle = min(write.Open, max(idle-read.Open, (idle+1)/2))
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
	idle := strings.TrimSpace(os.Getenv(pgMaxIdle))
	lifetime := strings.TrimSpace(os.Getenv(pgMaxLifetime))
	idleTime := strings.TrimSpace(os.Getenv(pgMaxIdleTime))
	if databaseURL == "" && (open != "" || idle != "" || lifetime != "" || idleTime != "") {
		return c, fmt.Errorf("PostgreSQL pool settings require KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE")
	}
	if open != "" {
		n, err := strconv.Atoi(open)
		if err != nil || n < 4 {
			return c, fmt.Errorf("%s must be an integer of at least 4", pgMaxOpen)
		}
		c.MaxOpen = n
	}
	for _, field := range []struct {
		name string
		min  int
		dst  *int
	}{
		{pgWrite, 2, &c.write}, {pgAtomic, 1, &c.atomic},
		{pgActive, 1, &c.AdmissionActive}, {pgQueued, 1, &c.AdmissionQueue},
	} {
		if value := strings.TrimSpace(os.Getenv(field.name)); value != "" {
			if c.MaxOpen == 0 {
				return c, fmt.Errorf("%s requires %s", field.name, pgMaxOpen)
			}
			n, err := strconv.Atoi(value)
			if err != nil || n < field.min {
				return c, fmt.Errorf("%s must be an integer of at least %d", field.name, field.min)
			}
			*field.dst = n
		}
	}
	if value := strings.TrimSpace(os.Getenv(pgWait)); value != "" {
		if c.MaxOpen == 0 {
			return c, fmt.Errorf("%s requires %s", pgWait, pgMaxOpen)
		}
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 || d > time.Second {
			return c, fmt.Errorf("%s must be a Go duration greater than zero and at most 1s", pgWait)
		}
		c.AdmissionWait = d
	}
	if c.MaxOpen != 0 {
		w, r, a := c.Pools()
		if w.Open < 2 || a.Open >= c.MaxOpen || w.Open >= c.MaxOpen || r.Open < 1 {
			return c, fmt.Errorf("%s and %s must leave room for two writer connections and at least one read and one atomic connection within %s", pgWrite, pgAtomic, pgMaxOpen)
		}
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
