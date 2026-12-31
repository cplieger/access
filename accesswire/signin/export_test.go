package signin

import (
	"context"
	"testing"
	"time"

	"github.com/cplieger/go/sqlitestore"
)

// SaveFactors saves v without a page.
func (s *Set) SaveFactors(ctx context.Context, tx *sqlitestore.Tx, v Factors) error {
	_, err := s.factors.Change(ctx, tx, "test", func(w *Factors) error { *w = v; return nil })
	return err
}

// Lag runs do and leaves the app going by what it went by before, as it does for a
// moment after each save. Nothing follows a save by itself any more.
func (s *Set) Lag(stop func(), db *sqlitestore.DB, do func()) {
	stop()
	s.db.Store(db)
	was := s.now.Load()
	do()
	s.now.Store(was)
}

// RetryAfter is the wait after a first try that failed, for a Set that is not open yet.
func (s *Set) RetryAfter(d time.Duration) { s.login.first = d }

// Fails reports whether a try to reach the login service has failed.
func (s *Set) Fails() bool { return s.login.failing.Load() != nil }

// FailingFor makes the login service one that has been away for d, once a try has
// failed.
func (s *Set) FailingFor(t *testing.T, d time.Duration) {
	t.Helper()
	was := s.login.failing.Load()
	for deadline := time.Now().Add(20 * time.Second); was == nil; was = s.login.failing.Load() {
		if time.Now().After(deadline) {
			t.Fatal("no try has failed")
		}
		time.Sleep(time.Millisecond)
	}
	s.login.failing.Store(&providerFailure{since: time.Now().Add(-d), reason: was.reason})
}
