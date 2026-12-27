package fixturestore

import (
	"context"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/filesafe"
)

var errMedium = errors.New("medium failed")

// swapWrite makes writeFile answer as filesafe does for a failed write
// (fail) or a directory sync that failed after the rename, until the test
// ends. It does not run in parallel.
func swapWrite(t *testing.T, fail error) {
	t.Helper()
	orig := writeFile
	t.Cleanup(func() { writeFile = orig })
	writeFile = func(ctx context.Context, path string, data []byte, opts ...filesafe.WriteOption) (filesafe.Result, error) {
		if fail != nil {
			return filesafe.Result{}, fail
		}
		r, err := orig(ctx, path, data, opts...)
		r.Durable = false
		return r, err
	}
}

// TestWriteFailedNotPublished checks the store contract's rule 10: a write
// that never reached the file is an error and publishes nothing.
func TestWriteFailedNotPublished(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	swapWrite(t, errMedium)
	if err := s.CreateUser(t.Context(), &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}); !errors.Is(err, errMedium) {
		t.Errorf("CreateUser over a failed write = %v, want its error", err)
	}
	if _, found, err := s.UserByUsername(t.Context(), "alice"); err != nil || found {
		t.Errorf("after the failed write UserByUsername found %t (%v), want the write unpublished", found, err)
	}
}

// TestWriteNotDurableKeepsFileAndMemoryAgreed checks a directory sync that
// failed after the rename (filesafe's Result.Durable false: "the data is
// present at Path but may not survive an immediate power loss"): the write
// is an error under the store contract's rule 10, and since the file holds
// it, memory, the next write and a reopen all hold it too.
func TestWriteNotDurableKeepsFileAndMemoryAgreed(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	swapWrite(t, nil)
	if err := s.CreateUser(t.Context(), &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}); err == nil {
		t.Error("CreateUser over a write that is not durable returned nil")
	}
	if _, found, err := s.UserByUsername(t.Context(), "alice"); err != nil || !found {
		t.Errorf("after the write the file holds, UserByUsername found %t (%v), want alice", found, err)
	}
	writeFile = filesafe.WriteFile
	if err := s.CreateUser(t.Context(), &access.User{Username: "bob", Role: access.RoleUser, Enabled: true}); err != nil {
		t.Fatalf("the next CreateUser = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, found, err := again.UserByUsername(t.Context(), name); err != nil || !found {
			t.Errorf("after a reopen UserByUsername(%s) found %t (%v), want it", name, found, err)
		}
	}
}
