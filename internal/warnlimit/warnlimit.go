// Package warnlimit rate-limits a WARN that would otherwise repeat on every
// request, for every package of the module that logs one.
package warnlimit

import (
	"log/slog"
	"sync"
	"time"
)

// Interval is how long after a WARN further occurrences of its message are
// only counted: a store failing every write, or a misconfigured proxy,
// would otherwise log once per request.
const Interval = time.Minute

// Limiter rate-limits one WARN message. Each message has its own, so each
// suppressed count is that message's. The zero value reads time.Now.
type Limiter struct {
	last time.Time
	// Now is read only under mu, so the times Allow compares never run
	// backwards: a time read before the lock lets a later occurrence log
	// first and date the interval from the later instant.
	Now        func() time.Time
	mu         sync.Mutex
	suppressed int
}

// Allow reports whether an occurrence now logs and, when it does, the
// occurrences counted since the last WARN, resetting the count.
func (l *Limiter) Allow() (ok bool, suppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	if now.Sub(l.last) < Interval {
		l.suppressed++
		return false, 0
	}
	suppressed, l.last, l.suppressed = l.suppressed, now, 0
	return true, suppressed
}

// On is logger while Allow admits an occurrence, with the suppressed count when it
// is not zero, and else a logger that writes nothing. Nobody holds the lock while
// the caller logs, so a slow handler never holds up another caller of Allow.
func (l *Limiter) On(logger *slog.Logger) *slog.Logger {
	switch ok, n := l.Allow(); {
	case !ok:
		return silent
	case n > 0:
		return logger.With("suppressed", n)
	}
	return logger
}

var silent = slog.New(slog.DiscardHandler)
