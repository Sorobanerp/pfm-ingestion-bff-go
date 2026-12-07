package http

import (
	"sync"
	"time"
)

const (
	DefaultRateLimiterMaxEntries = 10000
	DefaultGlobalLimitMultiplier = 20
)

// TenantRateLimiter implements a bounded, thread-safe per-tenant/per-origin and global
// Sliding Window Rate Limiter with periodic expiration and capacity eviction (ADR-008 / OWASP A04).
type TenantRateLimiter struct {
	mu                sync.Mutex
	maxRequests       int
	globalMaxRequests int
	maxEntries        int
	window            time.Duration
	counters          map[string]*tenantWindow
	globalCount       int
	globalResetTime   time.Time
	lastSweep         time.Time
	nowFn             func() time.Time
}

type tenantWindow struct {
	count     int
	resetTime time.Time
	lastSeen  time.Time
}

func NewTenantRateLimiter(maxRequests int, window time.Duration) *TenantRateLimiter {
	if maxRequests <= 0 {
		maxRequests = 120
	}
	return NewBoundedTenantRateLimiter(
		maxRequests,
		maxRequests*DefaultGlobalLimitMultiplier,
		DefaultRateLimiterMaxEntries,
		window,
	)
}

func NewBoundedTenantRateLimiter(maxRequests, globalMaxRequests, maxEntries int, window time.Duration) *TenantRateLimiter {
	if maxRequests <= 0 {
		maxRequests = 120
	}
	if globalMaxRequests <= 0 {
		globalMaxRequests = maxRequests * DefaultGlobalLimitMultiplier
	}
	if maxEntries <= 0 {
		maxEntries = DefaultRateLimiterMaxEntries
	}
	if window <= 0 {
		window = time.Minute
	}
	now := time.Now()
	return &TenantRateLimiter{
		maxRequests:       maxRequests,
		globalMaxRequests: globalMaxRequests,
		maxEntries:        maxEntries,
		window:            window,
		counters:          make(map[string]*tenantWindow),
		globalResetTime:   now.Add(window),
		lastSweep:         now,
		nowFn:             time.Now,
	}
}

func (rl *TenantRateLimiter) Allow(key string) bool {
	if rl == nil || key == "" {
		return true
	}
	now := rl.nowFn()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Periodic expiration sweep of inactive/expired entries to bound memory growth.
	if now.Sub(rl.lastSweep) >= rl.window || len(rl.counters) >= rl.maxEntries {
		rl.evictExpiredLocked(now)
		rl.lastSweep = now
	}

	// Global window cap across all tenants/origins.
	if now.After(rl.globalResetTime) {
		rl.globalCount = 0
		rl.globalResetTime = now.Add(rl.window)
	}
	if rl.globalCount >= rl.globalMaxRequests {
		return false
	}

	entry, exists := rl.counters[key]
	if !exists || now.After(entry.resetTime) {
		if !exists && len(rl.counters) >= rl.maxEntries {
			rl.evictOldestLocked()
		}
		rl.counters[key] = &tenantWindow{
			count:     1,
			resetTime: now.Add(rl.window),
			lastSeen:  now,
		}
		rl.globalCount++
		return true
	}

	if entry.count >= rl.maxRequests {
		return false
	}
	entry.count++
	entry.lastSeen = now
	rl.globalCount++
	return true
}

// Len returns the current number of active tracked keys (for observability and testing).
func (rl *TenantRateLimiter) Len() int {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.counters)
}

func (rl *TenantRateLimiter) evictExpiredLocked(now time.Time) {
	for k, v := range rl.counters {
		if now.After(v.resetTime) {
			delete(rl.counters, k)
		}
	}
}

func (rl *TenantRateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, v := range rl.counters {
		if first || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
			first = false
		}
	}
	if oldestKey != "" {
		delete(rl.counters, oldestKey)
	}
}
