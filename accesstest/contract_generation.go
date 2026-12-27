package accesstest

import (
	"slices"
	"testing"

	"github.com/cplieger/access/account"
)

func readGeneration(t *testing.T, s account.GenerationStore, when string) account.StoreGeneration {
	t.Helper()
	g, err := s.Generation(t.Context())
	if err != nil {
		t.Fatalf("%s: Generation = %v", when, err)
	}
	if g.Structure == "" {
		t.Errorf("%s: Generation answers an empty Structure", when)
	}
	return g
}

func sameGeneration(t *testing.T, when string, got, want account.StoreGeneration) {
	t.Helper()
	if got != want {
		t.Errorf("%s: Generation = %+v, want %+v", when, got, want)
	}
}

// generation: rule 29, the store's structure and restore generation.
func (c *contract) generation(t *testing.T) {
	t.Run("agree", c.generationAgrees)
	t.Run("writes_keep", c.generationWritesKeep)
	t.Run("stores_differ", func(t *testing.T) {
		a, b := readGeneration(t, c.store(t), "one store"), readGeneration(t, c.store(t), "another store")
		if a.Structure == b.Structure {
			t.Errorf("two stores share the Structure %q", a.Structure)
		}
	})
	t.Run("reopen", func(t *testing.T) {
		c.needReopen(t, "rule 29 (the generation across a reopen)")
		s := c.store(t)
		before := readGeneration(t, s, "before a reopen")
		sameGeneration(t, "after a reopen", readGeneration(t, c.reopen(t, "rule 29", s), "after a reopen"), before)
	})
	t.Run("restore", c.generationRestore)
}

func (c *contract) generationAgrees(t *testing.T) {
	s := c.store(t)
	outside := readGeneration(t, s, "a new store")
	check(t, "Update", s.Update(t.Context(), func(tx account.Tx) error {
		first := readGeneration(t, tx, "the first read in an Update")
		sameGeneration(t, "the second read in the same Update", readGeneration(t, tx, "the second read"), first)
		sameGeneration(t, "a read in an Update", first, outside)
		return nil
	}))
}

func (c *contract) generationWritesKeep(t *testing.T) {
	s := c.store(t)
	before := readGeneration(t, s, "a new store")
	mustUser(t, s, fresh("generation"))
	check(t, "SetFailureKey", s.SetFailureKey(t.Context(), failureKeys[0]))
	check(t, "Update", s.Update(t.Context(), func(tx account.Tx) error {
		if err := tx.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
			return err
		}
		sameGeneration(t, "after a write in the same Update", readGeneration(t, tx, "after a write"), before)
		return nil
	}))
	sameGeneration(t, "after writes", readGeneration(t, s, "after writes"), before)
}

func (c *contract) generationRestore(t *testing.T) {
	if c.cfg.Restore == nil {
		t.Skip("rule 29 (a restore): needs ContractConfig.Restore")
	}
	const restores = 2
	s := c.store(t)
	seen := make([]account.StoreGeneration, 0, restores+1)
	seen = append(seen, readGeneration(t, s, "before a restore"))
	for range restores {
		c.cfg.Restore(t, s)
		g := readGeneration(t, s, "after a restore")
		if g.Structure != seen[0].Structure {
			t.Errorf("a restore changed the Structure from %q to %q", seen[0].Structure, g.Structure)
		}
		if slices.ContainsFunc(seen, func(e account.StoreGeneration) bool { return e.Generation == g.Generation }) {
			t.Errorf("a restore answers the Generation %d the store answered before", g.Generation)
		}
		check(t, "Update", s.Update(t.Context(), func(tx account.Tx) error {
			sameGeneration(t, "a read in an Update after a restore", readGeneration(t, tx, "in an Update"), g)
			return nil
		}))
		seen = append(seen, g)
	}
}
