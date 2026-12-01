// Package ratelimit implements a small in-memory fixed-window limiter.
package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	count   int
	resetAt time.Time
}

type Limiter struct {
	mu      sync.Mutex
	entries map[string]*entry
}

func New() *Limiter {
	return &Limiter{entries: make(map[string]*entry)}
}

// Allow reports whether a request with the given key is within the limit.
func (l *Limiter) Allow(key string, limit int, window time.Duration) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.entries[key]
	if e == nil || !now.Before(e.resetAt) {
		e = &entry{resetAt: now.Add(window)}
		l.entries[key] = e
	}
	// Opportunistic cleanup keeps the map bounded.
	if len(l.entries) > 4096 {
		for k, v := range l.entries {
			if !now.Before(v.resetAt) {
				delete(l.entries, k)
			}
		}
	}
	e.count++
	return e.count <= limit
}
