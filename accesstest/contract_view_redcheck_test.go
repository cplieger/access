package accesstest

import (
	"context"

	"github.com/cplieger/access/account"
)

// writableViewStore's View hands fn the published snapshot's own tx, so a
// write inside it succeeds and changes the snapshot in place.
type writableViewStore struct{ *MemStore }

func (s *writableViewStore) View(_ context.Context, fn func(tx account.Tx) error) error {
	return fn(s.view())
}

// lockedViewStore's View takes the writer mutex, so it waits out an Update.
type lockedViewStore struct{ *MemStore }

func (s *lockedViewStore) View(ctx context.Context, fn func(tx account.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.MemStore.View(ctx, fn)
}

// errorDroppingViewStore's View answers nil whatever fn returns.
type errorDroppingViewStore struct{ *MemStore }

func (s *errorDroppingViewStore) View(ctx context.Context, fn func(tx account.Tx) error) error {
	_ = s.MemStore.View(ctx, fn)
	return nil
}
