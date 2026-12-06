package auth

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRateLimiterBoundedCapacityAndLRUEviction(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiterWithMax(64)
	rl.nowFn = func() time.Time { return now }

	// Hot key hits its limit (3/5m) and stays at the front of LRU.
	for i := 0; i < 3; i++ {
		if !rl.Allow("hot:user", 3, 5*time.Minute) {
			t.Fatalf("hot attempt %d should be allowed", i+1)
		}
	}
	if rl.Allow("hot:user", 3, 5*time.Minute) {
		t.Fatal("hot 4th attempt should be denied")
	}

	// Flood 500 unique keys: map size must never exceed maxEntries (64).
	for i := 0; i < 500; i++ {
		k := fmt.Sprintf("flood:ip:%d", i)
		if !rl.Allow(k, 10, 5*time.Minute) {
			t.Fatalf("first attempt for %s should be allowed", k)
		}
		// Periodically touch hot key so it remains recently used.
		if i%30 == 0 {
			_ = rl.Allow("hot:user", 3, 5*time.Minute)
		}
		if rl.Len() > 64 {
			t.Fatalf("RateLimiter exceeded maxEntries: len=%d > 64", rl.Len())
		}
	}

	// Hot key should still be tracked and blocked because it remained fresh in LRU.
	if rl.Allow("hot:user", 3, 5*time.Minute) {
		t.Fatal("hot:user should remain rate-limited while actively accessed")
	}

	// Advance clock past window -> expired entries are pruned and hot key is allowed again.
	now = now.Add(6 * time.Minute)
	if !rl.Allow("fresh:key", 5, 5*time.Minute) {
		t.Fatal("fresh:key should be allowed")
	}
	// Trigger cleanup via capacity pressure or direct Allow on hot key.
	if !rl.Allow("hot:user", 3, 5*time.Minute) {
		t.Fatal("hot:user should be allowed after sliding window expires")
	}
}

func TestRateLimiterConcurrentSafety(t *testing.T) {
	rl := NewRateLimiterWithMax(128)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = rl.Allow(fmt.Sprintf("g%d:k%d", id, i%50), 5, time.Minute)
			}
		}(g)
	}
	wg.Wait()
	if rl.Len() > 128 {
		t.Fatalf("concurrent RateLimiter len=%d > 128", rl.Len())
	}
}
