package account

import (
	"maps"
	"slices"
	"sync"
	"time"
)

// mailShare keeps, in memory, how many mails of one kind each account had: one within
// pause and perDay within a day, so that nobody fills a mailbox.
type mailShare struct {
	of     map[int64]*mailed
	pause  time.Duration
	perDay int
	mu     sync.Mutex
}

type mailed struct {
	last time.Time   // the newest, whether it came or not
	came []time.Time // those of the last day that count
}

// take counts one for userID at now and answers now, or, when it is too soon or the day
// has had its share, from when on there is room again.
func (l *mailShare) take(userID int64, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at := l.nextLocked(userID, now); at.After(now) {
		return at
	}
	if l.of == nil {
		l.of = map[int64]*mailed{}
	}
	m := l.of[userID]
	if m == nil {
		m = &mailed{}
		l.of[userID] = m
	}
	m.last, m.came = now, append(m.came, now)
	return now
}

// next is from when on userID can have another, now for at once.
func (l *mailShare) next(userID int64, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextLocked(userID, now)
}

func (l *mailShare) nextLocked(userID int64, now time.Time) time.Time {
	m := l.of[userID]
	if m == nil {
		return now
	}
	m.came = slices.DeleteFunc(m.came, func(t time.Time) bool { return now.Sub(t) >= 24*time.Hour })
	at := m.last.Add(l.pause)
	if len(m.came) >= l.perDay {
		if day := m.came[0].Add(24 * time.Hour); day.After(at) {
			at = day
		}
	}
	if at.Before(now) {
		return now
	}
	return at
}

// giveBack takes the one of at from what counts for the day: it never came.
func (l *mailShare) giveBack(userID int64, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := l.of[userID]; m != nil {
		m.came = slices.DeleteFunc(m.came, at.Equal)
	}
}

// prune forgets whoever had none for a day.
func (l *mailShare) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.of, func(_ int64, m *mailed) bool { return now.Sub(m.last) >= 24*time.Hour })
}
