package netguard

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RetryAfter parses a Retry-After header (delta-seconds or HTTP-date), clamped to [0, 1h].
func RetryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(h, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds >= 3600 {
			return time.Hour
		}
		return time.Duration(seconds) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		return max(0, min(time.Until(t), time.Hour))
	}
	return 0
}
