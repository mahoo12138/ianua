package auth

import (
	"container/list"
	"sync"
	"time"
)

const (
	// DefaultRateLimiterMaxEntries caps total tracked keys in memory to prevent unbounded growth DoS.
	DefaultRateLimiterMaxEntries = 10000
	rateLimiterPruneInterval     = 256
)

type rateBucket struct {
	key       string
	times     []time.Time
	expiresAt time.Time
}

// RateLimiter is a bounded-capacity, LRU-evicting in-memory sliding-window rate limiter.
type RateLimiter struct {
	mu         sync.Mutex
	maxEntries int
	buckets    map[string]*list.Element
	lru        *list.List
	nowFn      func() time.Time
	ops        int
}

func NewRateLimiter() *RateLimiter {
	return NewRateLimiterWithMax(DefaultRateLimiterMaxEntries)
}

func NewRateLimiterWithMax(maxEntries int) *RateLimiter {
	if maxEntries <= 0 {
		maxEntries = DefaultRateLimiterMaxEntries
	}
	return &RateLimiter{
		maxEntries: maxEntries,
		buckets:    make(map[string]*list.Element, min(maxEntries, 256)),
		lru:        list.New(),
		nowFn:      time.Now,
	}
}

// Len returns the number of keys currently tracked by the limiter.
func (rl *RateLimiter) Len() int {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.buckets)
}

// Allow records an attempt under key if fewer than max occurred within window.
func (rl *RateLimiter) Allow(key string, max int, window time.Duration) bool {
	if rl == nil || max <= 0 {
		return true
	}
	if window <= 0 {
		window = time.Minute
	}
	now := rl.nowFn().UTC()
	cutoff := now.Add(-window)
	exp := now.Add(window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.ops++
	if rl.ops%rateLimiterPruneInterval == 0 {
		rl.pruneExpiredLocked(now)
	}

	if elem, ok := rl.buckets[key]; ok {
		b := elem.Value.(*rateBucket)
		kept := b.times[:0]
		for _, ts := range b.times {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if exp.After(b.expiresAt) {
			b.expiresAt = exp
		}
		rl.lru.MoveToFront(elem)
		if len(kept) >= max {
			b.times = kept
			return false
		}
		b.times = append(kept, now)
		return true
	}

	// Ensure capacity before inserting a brand-new key: drop expired entries first, then LRU tail.
	if len(rl.buckets) >= rl.maxEntries {
		rl.pruneExpiredLocked(now)
		for len(rl.buckets) >= rl.maxEntries {
			tail := rl.lru.Back()
			if tail == nil {
				break
			}
			rl.removeElementLocked(tail)
		}
	}

	b := &rateBucket{
		key:       key,
		times:     []time.Time{now},
		expiresAt: exp,
	}
	elem := rl.lru.PushFront(b)
	rl.buckets[key] = elem
	return true
}

func (rl *RateLimiter) removeElementLocked(elem *list.Element) {
	b := elem.Value.(*rateBucket)
	delete(rl.buckets, b.key)
	rl.lru.Remove(elem)
}

func (rl *RateLimiter) pruneExpiredLocked(now time.Time) {
	for elem := rl.lru.Back(); elem != nil; {
		prev := elem.Prev()
		b := elem.Value.(*rateBucket)
		if !now.Before(b.expiresAt) {
			rl.removeElementLocked(elem)
		}
		elem = prev
	}
}
