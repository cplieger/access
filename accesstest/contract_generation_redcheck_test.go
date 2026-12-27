package accesstest

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/cplieger/access/account"
)

// generationVariants are the broken stores for rule 29.
var generationVariants = map[string]variant{
	"generation-per-call": {
		make:  memVariant(func(m *MemStore) account.Store { return &generationPerCallStore{m} }),
		fails: []string{"rule_29_generation/agree", "rule_29_generation/writes_keep"}, only: true,
	},
	"write-raises-generation": {
		make:  memVariant(func(m *MemStore) account.Store { return &writeRaisesGenerationStore{m} }),
		fails: []string{"rule_29_generation/writes_keep"}, only: true,
	},
	"structure-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = newStructure }),
		fails: []string{"rule_29_generation/reopen", "via_tx/rule_29_generation/reopen"}, only: true,
	},
	"restore-keeps-generation": {
		make: restoreVariant(func(st, from *state) {
			st.generation = max(st.generation, from.generation)
		}),
		fails: []string{"rule_29_generation/restore", "via_tx/rule_29_generation/restore"}, only: true,
	},
	"restore-new-structure": {
		make:  restoreVariant(func(st, _ *state) { st.structure = rand.Text() }),
		fails: []string{"rule_29_generation/restore", "via_tx/rule_29_generation/restore"}, only: true,
	},
}

// restoreVariant runs the contract on MemStores whose restore copies the
// records and then lets breakIt set the restored state's structure and
// generation from m's state, which it starts as.
func restoreVariant(breakIt func(st, from *state)) func() (func(*testing.T) account.Store, ContractConfig) {
	return func() (func(*testing.T) account.Store, ContractConfig) {
		return func(*testing.T) account.Store { return NewMemStore() }, ContractConfig{
			Restore: func(t *testing.T, s account.Store) {
				t.Helper()
				m := s.(*MemStore)
				from := m.snap.Load().clone()
				check(t, "restore", edit(m, func(st *state) {
					next := from.clone()
					next.structure, next.generation = st.structure, st.generation
					breakIt(next, from)
					*st = *next
				}))
			},
		}
	}
}

// generationPerCallStore answers a new Structure on every call outside
// Update.
type generationPerCallStore struct{ *MemStore }

func (*generationPerCallStore) Generation(context.Context) (account.StoreGeneration, error) {
	return account.StoreGeneration{Structure: rand.Text()}, nil
}

// writeRaisesGenerationStore raises the generation on every SetFailureKey.
type writeRaisesGenerationStore struct{ *MemStore }

func (s *writeRaisesGenerationStore) SetFailureKey(ctx context.Context, sealed string) error {
	if err := s.MemStore.SetFailureKey(ctx, sealed); err != nil {
		return err
	}
	return edit(s.MemStore, func(st *state) { st.generation++ })
}

func newStructure(committed *state) *state {
	s := committed.clone()
	s.structure = rand.Text()
	return s
}
