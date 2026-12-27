package account_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// clashStore answers ErrIDTaken to the first clashes creates of a user or a
// key and records every ID a create carried.
type clashStore struct {
	account.Store
	mu      sync.Mutex
	clashes int
	tried   []int64
}

func (s *clashStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(clashTx{tx, s}) })
}

// clash records id and reports whether this create is refused.
func (s *clashStore) clash(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tried = append(s.tried, id)
	s.clashes--
	return s.clashes >= 0
}

func (s *clashStore) arm(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clashes, s.tried = n, nil
}

func (s *clashStore) triedIDs() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tried)
}

type clashTx struct {
	account.Tx
	s *clashStore
}

func (t clashTx) CreateUser(ctx context.Context, u *access.User) error {
	if t.s.clash(u.ID) {
		return account.ErrIDTaken
	}
	return t.Tx.CreateUser(ctx, u)
}

func (t clashTx) CreateAPIKey(ctx context.Context, k *access.Key) error {
	if t.s.clash(k.ID) {
		return account.ErrIDTaken
	}
	return t.Tx.CreateAPIKey(ctx, k)
}

// TestIDsDrawnAtRandom: the app security standard's rule 6.10 and the store
// contract's rule 17. account draws every user and key ID at random in
// [1, 2^53-1], so the IDs of successive creates follow no sequence.
func TestIDsDrawnAtRandom(t *testing.T) {
	t.Parallel()
	const users, keys = 200, 50
	f := newFixture(t, keyOptions(options{}, nil))
	socket := account.OutOfBand("socket")
	userIDs := make([]int64, 0, users)
	for i := range users {
		u, err := f.svc.CreateUser(t.Context(), socket, account.NewUser{Username: fmt.Sprintf("user%d", i)})
		if err != nil {
			t.Fatalf("CreateUser = %v", err)
		}
		userIDs = append(userIDs, u.ID)
	}
	keyIDs := make([]int64, 0, keys)
	for range keys {
		keyIDs = append(keyIDs, f.mint(t, socket, userIDs[0], account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}}).key.ID)
	}
	for kind, ids := range map[string][]int64{"user": userIDs, "key": keyIDs} {
		if slices.IsSorted(ids) {
			t.Errorf("%s IDs %v ascend in creation order, as a sequence does", kind, ids[:5])
		}
		if slices.Max(ids) < 1<<32 {
			t.Errorf("every %s ID is below 2^32 (max %d), not drawn from 53 bits", kind, slices.Max(ids))
		}
		if sorted := slices.Sorted(slices.Values(ids)); sorted[0] < 1 || sorted[len(sorted)-1] > 1<<53-1 || len(slices.Compact(sorted)) != len(ids) {
			t.Errorf("%s IDs are not %d distinct values in [1, 2^53-1]", kind, len(ids))
		}
	}
}

// TestIDTakenDrawsAgain: a create the store refuses with ErrIDTaken draws
// another ID in the same Update, at most three times; the third refusal
// fails the create as a backend failure and stores nothing.
func TestIDTakenDrawsAgain(t *testing.T) {
	t.Parallel()
	socket := account.OutOfBand("socket")
	creates := []struct {
		run  func(t *testing.T, f *fixture, owner int64) (int64, error)
		name string
	}{
		{name: "user", run: func(t *testing.T, f *fixture, _ int64) (int64, error) {
			u, err := f.svc.CreateUser(t.Context(), socket, account.NewUser{Username: "bob"})
			if err != nil {
				return 0, err
			}
			return u.ID, nil
		}},
		{name: "key", run: func(t *testing.T, f *fixture, owner int64) (int64, error) {
			k, err := f.svc.CreateAPIKey(t.Context(), socket, owner, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
			return k.Key.ID, err
		}},
	}
	for _, c := range creates {
		for _, clashes := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s_%d_clashes", c.name, clashes), func(t *testing.T) {
				t.Parallel()
				cs := &clashStore{}
				f := newFixture(t, keyOptions(options{edit: func(cfg *account.Config) { cs.Store, cfg.Store = cfg.Store, cs }}, nil))
				owner := mustUser(t, f.mem, "alice", access.RoleUser)
				cs.arm(clashes)
				id, err := c.run(t, f, owner.ID)
				tried := cs.triedIDs()
				if len(tried) != 3 || len(slices.Compact(slices.Sorted(slices.Values(tried)))) != 3 {
					t.Fatalf("the creates carried IDs %v, want three distinct draws", tried)
				}
				users, keys := len(usersOf(t, f.mem)), len(keysOf(t, f.mem, owner.ID))
				if clashes == 3 {
					if !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, account.ErrIDTaken) {
						t.Errorf("err = %v, want a backend failure that does not match ErrIDTaken", err)
					}
					if users != 1 || keys != 0 {
						t.Errorf("after the failed create the store holds %d users and %d keys, want 1 and 0", users, keys)
					}
					return
				}
				if err != nil || id != tried[2] {
					t.Fatalf("create = (%d, %v), want the third draw %d", id, err, tried[2])
				}
			})
		}
	}
}

func usersOf(t *testing.T, s account.Store) []access.User {
	t.Helper()
	var us []access.User
	if err := s.View(t.Context(), func(tx account.Tx) error {
		var err error
		us, err = tx.ListUsers(t.Context())
		return err
	}); err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	return us
}
