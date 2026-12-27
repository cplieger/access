// Package fixturestore is an [account.Store] for tests and dev builds. [New]
// holds it in memory; [Open] also keeps it in one file in a directory, so a
// restart reads it back. It imports no testing package, so a dev binary may
// link it. It makes no format or durability promise beyond the store
// contract accesstest.StoreContract checks, and is never for a release
// image: the file format can change in any version.
package fixturestore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cplieger/access/accesstest/internal/memstore"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/filesafe"
)

// fileName is the store's one file in Open's directory.
const fileName = "store.json"

// writeFile is the file write, a seam for the tests of a failed write.
var writeFile = filesafe.WriteFile

var (
	errClosed     = errors.New("fixturestore: store closed")
	errNotDurable = errors.New("fixturestore: the write is in the file but its directory sync failed")
)

// Store is an [account.Store]. Every read returns a deep copy and every
// write stores one; a read takes no lock and never waits on a write.
type Store struct {
	account.Store
	mem    *memstore.Store
	closed bool // guarded by mem.Mu
}

// New returns an empty store held in memory only.
func New() *Store { return newStore(memstore.New(), "") }

// Open returns the store kept in dir, an existing directory: empty when dir
// holds no store file yet, else what the last committed write left. Each
// committed write then replaces the file atomically, at mode 0600, before
// it is published. A write whose file replacement succeeded but whose
// directory sync failed returns an error and is published, since the file
// already holds it. A file Open cannot read is an error naming it.
func Open(dir string) (*Store, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("fixturestore: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("fixturestore: %s is not a directory", dir)
	}
	path, err := filepath.Abs(filepath.Join(dir, fileName))
	if err != nil {
		return nil, fmt.Errorf("fixturestore: %w", err)
	}
	m := memstore.New()
	switch b, err := os.ReadFile(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("fixturestore: %w", err)
	default:
		st, err := decode(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m.Snap.Store(st)
	}
	return newStore(m, path), nil
}

func newStore(m *memstore.Store, path string) *Store {
	s := &Store{Store: m, mem: m}
	m.Medium = medium{store: s, path: path}
	return s
}

// medium persists s's writes to the file at path, or nowhere for an empty
// path.
type medium struct {
	store *Store
	path  string
}

// Persist runs under the writer mutex, which Close also takes. A nil error
// with Durable false means the rename already put st in the file
// (filesafe's Result.Durable).
func (md medium) Persist(st *memstore.State) (bool, error) {
	if md.store.closed {
		return false, errClosed
	}
	if md.path == "" {
		return true, nil
	}
	b, err := encode(st)
	if err != nil {
		return false, err
	}
	res, err := writeFile(context.Background(), md.path, b, filesafe.WithMode(0o600))
	if err != nil {
		return false, fmt.Errorf("fixturestore: %w", err)
	}
	if !res.Durable {
		return true, errNotDurable
	}
	return true, nil
}

// Close ends the store: every later write fails and publishes nothing, so
// a store a later Open of the same directory replaced cannot overwrite its
// file. Reads keep answering the last committed state. Close always
// returns nil.
func (s *Store) Close() error {
	s.mem.Mu.Lock()
	defer s.mem.Mu.Unlock()
	s.closed = true
	return nil
}
