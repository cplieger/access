package accesstest

import (
	"context"

	"github.com/cplieger/access"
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

// liveViewStore's View reads the newest state at each call, as a PostgreSQL
// transaction does that is only READ COMMITTED.
type liveViewStore struct{ *MemStore }

func (s *liveViewStore) View(_ context.Context, fn func(tx account.Tx) error) error {
	return fn(liveTx{readTx: readTx{s.view()}, s: s.MemStore})
}

type liveTx struct {
	readTx
	s *MemStore
}

func (t liveTx) UserCount(ctx context.Context) (int, error) { return t.s.view().UserCount(ctx) }

func (t liveTx) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	return t.s.view().UserByUsername(ctx, name)
}
