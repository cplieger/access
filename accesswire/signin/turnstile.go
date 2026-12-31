package signin

import (
	"slices"
	"sync"
	"time"
)

const (
	testsAnHour = 10
	testTime    = 30 * time.Second
)

// turnstile lets one test of another service in at a time, and testsAnHour in an
// hour, so that the page is no tool against that service.
type turnstile struct {
	last []time.Time // of the last hour
	mu   sync.Mutex
	busy bool
}

// enter counts a test at now and answers the function that ends it, or how long
// there is no place.
func (s *turnstile) enter(now time.Time) (leave func(), wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = slices.DeleteFunc(s.last, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	switch {
	case s.busy:
		return nil, testTime
	case len(s.last) >= testsAnHour:
		return nil, s.last[0].Add(time.Hour).Sub(now)
	}
	s.last, s.busy = append(s.last, now), true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy = false
	}, 0
}
