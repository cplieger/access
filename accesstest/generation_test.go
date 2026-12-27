package accesstest_test

import (
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

func generationOf(t *testing.T, m *accesstest.MemStore) account.StoreGeneration {
	t.Helper()
	g, err := m.Generation(t.Context())
	if err != nil {
		t.Fatalf("Generation: %v", err)
	}
	return g
}

func hasUser(t *testing.T, m *accesstest.MemStore, name string) bool {
	t.Helper()
	_, found, err := m.UserByUsername(t.Context(), name)
	if err != nil {
		t.Fatalf("UserByUsername(%q): %v", name, err)
	}
	return found
}

// TestMemStoreRestore pins what account/doc.go rule 29 asks of a restore:
// the restored store holds the copy's records, keeps its own Structure and
// answers a Generation above both stores', and the two stores stay apart.
func TestMemStoreRestore(t *testing.T) {
	t.Parallel()
	m, backup := accesstest.NewMemStore(), accesstest.NewMemStore()
	mustCreateUser(t, m, &access.User{Username: "dropped", Role: access.RoleUser})
	mustCreateUser(t, backup, &access.User{Username: "kept", Role: access.RoleUser})
	before, backupBefore := generationOf(t, m), generationOf(t, backup)

	m.Restore(backup)

	if !hasUser(t, m, "kept") || hasUser(t, m, "dropped") {
		t.Error("the restored store does not hold exactly the copy's users")
	}
	after := generationOf(t, m)
	if after.Structure != before.Structure {
		t.Errorf("Restore changed the Structure from %q to %q", before.Structure, after.Structure)
	}
	if after.Generation <= max(before.Generation, backupBefore.Generation) {
		t.Errorf("Generation after Restore = %d, want above %d and %d", after.Generation, before.Generation, backupBefore.Generation)
	}
	if got := generationOf(t, backup); got != backupBefore {
		t.Errorf("the copy's Generation = %+v after Restore, want %+v", got, backupBefore)
	}
	mustCreateUser(t, backup, &access.User{Username: "later-in-copy", Role: access.RoleUser})
	mustCreateUser(t, m, &access.User{Username: "later-in-restored", Role: access.RoleUser})
	if hasUser(t, m, "later-in-copy") || hasUser(t, backup, "later-in-restored") {
		t.Error("a write after Restore reached the other store")
	}
}
