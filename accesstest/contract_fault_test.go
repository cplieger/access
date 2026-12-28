package accesstest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

var (
	errBeforePublish = errors.New("accesstest: simulated medium failed before publish")
	errAfterPublish  = errors.New("accesstest: simulated medium published but could not confirm durability")
)

// medium is the simulated durable medium under faultStore. Its committed
// state survives a reopen, and every write reaches it through a grouped
// commit that, like bbolt's db.Batch, re-runs the group without a member
// whose callback failed (go.etcd.io/bbolt@v1.5.0/db.go:1054).
type medium struct {
	committed *state
	hold      chan struct{} // non-nil: the next commit waits for its close
	// take, confirm and reload are the red-check variants' seams; nil is
	// the correct medium: a commit takes every queued call, an
	// after-publish failure is reported, and a reopen reads what was
	// committed.
	take                  func(queued int) int
	confirm               func(err error) error
	reload                func(s *state) *state
	queue                 []*call
	publishes             int
	mu                    sync.Mutex
	failBefore, failAfter bool
}

// call is one write waiting for its commit.
type call struct {
	fn        func(tx *memTx) error
	err       error
	recovered any
	done      chan struct{}
	panicked  bool
}

// run runs c's callback on tx and reports whether it failed or panicked.
func (c *call) run(tx *memTx) (failed bool) {
	defer func() {
		if r := recover(); r != nil {
			c.recovered, c.panicked, failed = r, true, true
		}
	}()
	c.err = c.fn(tx)
	return c.err != nil
}

func newMedium() *medium {
	return &medium{committed: NewMemStore().snap.Load()}
}

func (m *medium) enqueue(c *call) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queue = append(m.queue, c)
}

func (m *medium) pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.queue)
}

// next waits out an armed hold, then dequeues the calls one commit serves.
func (m *medium) next() []*call {
	m.mu.Lock()
	hold := m.hold
	m.hold = nil
	m.mu.Unlock()
	if hold != nil {
		<-hold
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.queue)
	if m.take != nil {
		n = min(n, m.take(n))
	}
	batch := slices.Clone(m.queue[:n])
	m.queue = slices.Delete(m.queue, 0, n)
	return batch
}

// publish makes s durable unless a fault is armed; published reports
// whether s reached the medium.
func (m *medium) publish(s *state) (published bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failBefore {
		m.failBefore = false
		return false, errBeforePublish
	}
	m.committed = s
	m.publishes++
	if !m.failAfter {
		return true, nil
	}
	m.failAfter = false
	if m.confirm != nil {
		return true, m.confirm(errAfterPublish)
	}
	return true, errAfterPublish
}

func (m *medium) load() *state {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reload != nil {
		return m.reload(m.committed)
	}
	return m.committed
}

func (m *medium) faults() DurabilityFaults {
	set := func(flag *bool) func() {
		return func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			*flag = true
		}
	}
	return DurabilityFaults{
		BeforePublish: set(&m.failBefore),
		AfterPublish:  set(&m.failAfter),
		Publishes: func() int {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.publishes
		},
		HoldPublish: func() (func() int, func()) {
			ch := make(chan struct{})
			m.mu.Lock()
			m.hold = ch
			m.mu.Unlock()
			return m.pending, sync.OnceFunc(func() { close(ch) })
		},
	}
}

// faultStore is a MemStore whose every write goes through its medium. Reads
// load the in-memory snapshot without a lock; the MemStore's writer mutex
// serialises commits.
type faultStore struct {
	med *medium
	mem *MemStore
}

var _ account.Store = (*faultStore)(nil)

func openFaultStore(med *medium) *faultStore {
	f := &faultStore{med: med, mem: &MemStore{}}
	f.mem.snap.Store(med.load())
	return f
}

// commit queues fn and returns once a commit has served it, leading the
// commit itself when no other writer has.
func (f *faultStore) commit(fn func(tx *memTx) error) error {
	c := &call{fn: fn, done: make(chan struct{})}
	f.med.enqueue(c)
	f.mem.mu.Lock()
	for !isDone(c) {
		f.runGroup()
	}
	f.mem.mu.Unlock()
	if c.panicked {
		panic(c.recovered)
	}
	return c.err
}

func isDone(c *call) bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// runGroup serves one commit's calls on one private copy, dropping each
// call whose callback fails and re-running the rest, then publishes.
func (f *faultStore) runGroup() {
	batch := f.med.next()
	var tx *memTx
	for len(batch) > 0 {
		tx = &memTx{s: f.mem.snap.Load().clone()}
		failed := slices.IndexFunc(batch, func(c *call) bool { return c.run(tx) })
		if failed < 0 {
			break
		}
		close(batch[failed].done)
		batch = slices.Delete(batch, failed, failed+1)
	}
	if len(batch) == 0 {
		return
	}
	published, err := f.med.publish(tx.s)
	if published {
		f.mem.snap.Store(tx.s)
	}
	for _, c := range batch {
		c.err = err
		close(c.done)
	}
}

// reopen returns a store over f's medium, as a restart would.
func (f *faultStore) reopen() *faultStore { return openFaultStore(f.med) }

// Update implements [account.Store].
func (f *faultStore) Update(_ context.Context, fn func(tx account.Tx) error) error {
	return f.commit(func(tx *memTx) error { return fn(tx) })
}

// View implements [account.Store] on the in-memory snapshot.
func (f *faultStore) View(ctx context.Context, fn func(tx account.Tx) error) error {
	return f.mem.View(ctx, fn)
}

func (f *faultStore) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	switch {
	case limit < 1:
		return nil, errLimit
	case timeouts.Idle <= 0 || timeouts.TrustedIdle <= 0:
		return nil, errTimeouts
	}
	var refs []access.SessionRef
	err := f.commit(func(tx *memTx) error {
		refs = tx.cleanup(now, timeouts, limit)
		return nil
	})
	return refs, err
}

func (f *faultStore) CleanupExpiredOneTimeTokens(_ context.Context, now time.Time) (int64, error) {
	var n int
	err := f.commit(func(tx *memTx) error {
		n = tx.deleteTokens(func(tok access.OneTimeToken) bool { return !tok.ExpiresAt.After(now) })
		return nil
	})
	return int64(n), err
}

func (f *faultStore) ClearRetiredAPIKeySecrets(_ context.Context, now time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errLimit
	}
	var n int
	err := f.commit(func(tx *memTx) error {
		n = tx.clearRetired(now, limit)
		return nil
	})
	return n, err
}

// faultConfig is the ContractConfig over media that mk wraps: NewFaulty
// returns every hook, and Reopen reopens the medium.
func faultConfig(mk func(med *medium) account.Store, reopen func(old account.Store) account.Store) (func(*testing.T) account.Store, ContractConfig) {
	newStore := func(*testing.T) account.Store { return mk(newMedium()) }
	return newStore, ContractConfig{
		NewFaulty: func(*testing.T) (account.Store, DurabilityFaults) {
			med := newMedium()
			return mk(med), med.faults()
		},
		Reopen: func(t *testing.T, old account.Store) account.Store {
			t.Helper()
			return reopen(old)
		},
	}
}

func plainFaultConfig() (func(*testing.T) account.Store, ContractConfig) {
	return faultConfig(
		func(med *medium) account.Store { return openFaultStore(med) },
		func(old account.Store) account.Store { return old.(*faultStore).reopen() },
	)
}

func TestStoreContractFaultMedium(t *testing.T) {
	newStore, cfg := plainFaultConfig()
	StoreContract(t, newStore, cfg)
}

func TestStoreContractFaultMediumSkips(t *testing.T) {
	t.Parallel()
	out, err := rerun(t, "TestStoreContractFaultMedium")
	if err != nil {
		t.Fatalf("TestStoreContractFaultMedium failed: %v\n%s", err, out)
	}
	if got := reported(out, "SKIP"); len(got) != 0 {
		t.Errorf("TestStoreContractFaultMedium skipped %v, want nothing skipped", got)
	}
}
