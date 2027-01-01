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

// enter answers the function that ends a test, or how long there is no place. The test
// counts once it goes out: see count.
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
	s.busy = true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy = false
	}, 0
}

// count counts the test that has entered.
func (s *turnstile) count(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = append(s.last, now)
}
