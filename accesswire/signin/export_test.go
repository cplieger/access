package signin

import (
	"context"

	"github.com/cplieger/go/sqlitestore"
)

// SaveFactors saves v without a page.
func (s *Set) SaveFactors(ctx context.Context, tx *sqlitestore.Tx, v Factors) error {
	_, err := s.factors.Change(ctx, tx, "test", func(w *Factors) error { *w = v; return nil })
	return err
}
