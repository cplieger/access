package signin

import (
	"context"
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

// FailingFor makes the login service one that has been away for d.
func (s *Set) FailingFor(d time.Duration) {
	f := *s.login.failing.Load()
	f.since = time.Now().Add(-d)
	s.login.failing.Store(&f)
}
