package api

import (
	"sync"
	"time"
)

const defaultLimiterMaxKeys = 4096

type loginLimiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	maxKeys  int
	attempts map[string][]time.Time
}

func newLoginLimiter(limit int, window time.Duration) *loginLimiter {
	return newBoundedLimiter(limit, window, defaultLimiterMaxKeys)
}

func newBoundedLimiter(limit int, window time.Duration, maxKeys int) *loginLimiter {
	if maxKeys <= 0 {
		maxKeys = defaultLimiterMaxKeys
	}
	return &loginLimiter{
		limit:    limit,
		window:   window,
		maxKeys:  maxKeys,
		attempts: map[string][]time.Time{},
	}
}

func (l *loginLimiter) pruneKeyLocked(key string, cutoff time.Time) []time.Time {
	entries := l.attempts[key]
	if len(entries) == 0 {
		return nil
	}
	kept := entries[:0]
	for _, t := range entries {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return nil
	}
	l.attempts[key] = kept
	return kept
}

func (l *loginLimiter) evictIfFullLocked(key string, cutoff time.Time) {
	if _, exists := l.attempts[key]; exists || l.maxKeys <= 0 || len(l.attempts) < l.maxKeys {
		return
	}
	for k := range l.attempts {
		l.pruneKeyLocked(k, cutoff)
	}
	if len(l.attempts) < l.maxKeys {
		return
	}
	oldestKey := ""
	var oldestNewest time.Time
	for k, entries := range l.attempts {
		if len(entries) == 0 {
			oldestKey = k
			break
		}
		newest := entries[len(entries)-1]
		if oldestKey == "" || newest.Before(oldestNewest) {
			oldestKey = k
			oldestNewest = newest
		}
	}
	if oldestKey != "" {
		delete(l.attempts, oldestKey)
	}
}

func (l *loginLimiter) appendLocked(key string, kept []time.Time, now time.Time) {
	if l.limit > 0 && len(kept) >= l.limit {
		kept = kept[len(kept)-l.limit+1:]
	}
	l.attempts[key] = append(kept, now)
}

func (l *loginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.pruneKeyLocked(key, time.Now().Add(-l.window))
	return len(kept) < l.limit
}

func (l *loginLimiter) record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	kept := l.pruneKeyLocked(key, cutoff)
	l.evictIfFullLocked(key, cutoff)
	l.appendLocked(key, kept, now)
}

func (l *loginLimiter) checkAndRecord(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	kept := l.pruneKeyLocked(key, cutoff)
	if len(kept) >= l.limit {
		return false
	}
	l.evictIfFullLocked(key, cutoff)
	l.appendLocked(key, kept, now)
	return true
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}
