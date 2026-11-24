package auth

import (
	"sync"
	"time"
)

// RateLimiter is an in-memory sliding-window rate limiter keyed by arbitrary string identifiers.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
	nowFn   func() time.Time
	ops     int
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string][]time.Time),
		nowFn:   time.Now,
	}
}

// Allow records an attempt under key if fewer than max occurred within window.
func (rl *RateLimiter) Allow(key string, max int, window time.Duration) bool {
	if rl == nil || max <= 0 {
		return true
	}
	now := rl.nowFn().UTC()
	cutoff := now.Add(-window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.ops++
	if rl.ops%512 == 0 {
		rl.pruneLocked(now.Add(-time.Hour))
	}

	hist := rl.buckets[key]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= max {
		rl.buckets[key] = kept
		return false
	}
	kept = append(kept, now)
	rl.buckets[key] = kept
	return true
}

func (rl *RateLimiter) pruneLocked(oldest time.Time) {
	for k, hist := range rl.buckets {
		kept := hist[:0]
		for _, ts := range hist {
			if ts.After(oldest) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(rl.buckets, k)
		} else {
			rl.buckets[k] = kept
		}
	}
}
