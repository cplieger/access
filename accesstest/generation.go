package accesstest

import (
	"context"

	"github.com/cplieger/access/account"
)

func (t *memTx) Generation(context.Context) (account.StoreGeneration, error) {
	return account.StoreGeneration{Structure: t.s.structure, Generation: t.s.generation}, nil
}

// Generation implements [account.GenerationStore].
func (m *MemStore) Generation(ctx context.Context) (account.StoreGeneration, error) {
	return m.view().Generation(ctx)
}

// Restore replaces m's records with from's, as a store restored from a copy:
// m keeps its Structure and answers a Generation above both stores', and
// from is unchanged (account rule 29). Later writes to either reach only
// that store.
func (m *MemStore) Restore(from *MemStore) {
	src := from.snap.Load()
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.snap.Load()
	next := src.clone()
	next.structure = cur.structure
	next.generation = max(cur.generation, src.generation) + 1
	m.snap.Store(next)
}
