// Package quotas implements in-memory per-app/env rate limiting (token bucket)
// plus payload/batch guards. DB-persisted quotas live in applications.config.
package quotas

import (
	"sync"
	"time"
)

type Limiter struct {
	mu     sync.Mutex
	rate   float64 // tokens/sec
	burst  float64
	tokens map[string]float64
	last   map[string]time.Time
}

func New(ratePerSec, burst float64) *Limiter {
	return &Limiter{rate: ratePerSec, burst: burst, tokens: map[string]float64{}, last: map[string]time.Time{}}
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	tok, ok := l.tokens[key]
	if !ok {
		tok = l.burst
	}
	last, ok := l.last[key]
	if !ok {
		last = now
	}
	tok += now.Sub(last).Seconds() * l.rate
	if tok > l.burst {
		tok = l.burst
	}
	if tok < 1 {
		l.tokens[key] = tok
		l.last[key] = now
		return false
	}
	l.tokens[key] = tok - 1
	l.last[key] = now
	return true
}
