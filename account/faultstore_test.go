package account_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// errFault is the error a faultStore injects.
var errFault = errors.New("faultstore: injected fault")

// faultStore wraps a MemStore for the tests that need a store to fail,
// hold, record or group its writes, or behave as another store may. Its
// instruments are the faults, hooks, delays, grouping and re-runs, off
// until set and settable while operations run, and the counts and records,
// which take every call; none takes a call whose own ctx is a marked
// sweep's (unarmed). Its store behaviours (honourCtx, msTimes, dirtyMisses,
// skipUnchanged, locksFirst and the de-scopes) hold for every caller.
type faultStore struct {
	mem *accesstest.MemStore
	// faultTx serves the single calls outside Update, with update 0.
	faultTx
	beforeUpdate  func(ctx context.Context, n int) // runs as an Update starts
	betweenRuns   func()                           // runs once, between the two runs of the next re-run Update
	onSingleRead  func(name string)                // runs on each single-call read
	open          *batch                           // the grouped commit still collecting
	calls         []storeCall
	commits       []commitRecord
	descoped      map[int64][]string // scopes removed per key, from their Update's commit on
	mu            sync.Mutex
	omu           sync.RWMutex // guards descoped
	gmu           sync.Mutex   // guards open
	readDelay     atomic.Int64 // nanoseconds a single-call read sleeps
	publishDelay  atomic.Int64 // nanoseconds a publish, or a grouping window, takes
	groupSize     atomic.Int64 // a grouped commit runs once this many Updates joined; 0: after the window
	updates       atomic.Int64
	writes        atomic.Int64           // writes inside Updates since the last arm
	seq           atomic.Int64           // orders commits and a test's own marks
	failAt        atomic.Int64           // the write, counted from the arm, that fails; 0 off
	panicAt       atomic.Int64           // likewise, panicking instead
	panicStaged   atomic.Bool            // the next Update panics once its callback returned nil, before it publishes
	panicApplied  atomic.Bool            // the next ungrouped Update publishes, then panics
	panicNamed    atomic.Pointer[string] // the next ungrouped Update writing this name publishes, then panics
	panicNamedIn  atomic.Int64           // that Update's ordinal, once it wrote the name
	published     atomic.Int64           // durable commits; a grouped one counts once
	updateNanos   atomic.Int64           // wall time spent inside Update calls
	failNamed     atomic.Pointer[string] // the next write of this name inside an Update fails
	namedSkip     atomic.Int64           // writes of failNamed's name that pass before it fails
	refuseNamed   atomic.Pointer[namedRefusal]
	failApplied   atomic.Bool            // the next Update publishes, then returns errFault
	failAppliedOf atomic.Pointer[string] // the next Update writing this name publishes, then fails
	failAppliedIn atomic.Int64           // that Update's ordinal, once it wrote the name
	honourCtx     atomic.Bool            // an Update, or a UserByID inside one, whose ctx has ended returns its error
	grouping      atomic.Bool
	msTimes       atomic.Bool            // PutAuthFailure keeps LockedAt to the millisecond, as rule 11 allows
	dirtyMisses   atomic.Bool            // AuthFailure answers a miss beside a locked record, which rule 1 allows
	skipUnchanged atomic.Bool            // a PutAuthFailure equal to the stored record inside an Update is no write, as bolttable/v2 skips an unchanged row
	reRuns        atomic.Bool            // an ungrouped Update runs fn once and rolls it back before the run it keeps
	locksFirst    atomic.Pointer[string] // UnreportedLocks returns this name's records first; nil: the MemStore's order
}

var _ account.Store = (*faultStore)(nil)

// storeCall is one recorded store call. update is the ordinal of the
// Update it ran in, 0 for a single call; arg is the name a failure-record
// or username call carries, and ref the record a one-record failure call
// names.
type storeCall struct {
	ctx    context.Context
	name   string
	arg    string
	ref    account.FailureRef
	update int
}

// commitRecord is one Update's published commit, at seq.
type commitRecord struct {
	ctx context.Context
	seq int64
}

func newFaultStore() *faultStore {
	s := &faultStore{mem: accesstest.NewMemStore()}
	s.faultTx = faultTx{inner: s.mem, s: s}
	return s
}

type sweepMark struct{}

func markSweep(ctx context.Context) context.Context { return context.WithValue(ctx, sweepMark{}, true) }

// armedSweep is a SweepContext that leaves the sweep's ctx unmarked.
func armedSweep(ctx context.Context) context.Context { return ctx }

// unarmed reports whether ctx is a marked sweep's, which no instrument
// takes: the sweep runs on its own ticks and wakes, so an armed "next" call
// would go to whichever comes first.
func unarmed(ctx context.Context) bool { return ctx.Value(sweepMark{}) != nil }

// failWrite makes the nth write inside an Update, counted from now, return
// errFault; 0 disarms it.
func (s *faultStore) failWrite(n int) {
	s.writes.Store(0)
	s.failAt.Store(int64(n))
}

// failCall makes the next write named name inside an Update return
// errFault.
func (s *faultStore) failCall(name string) { s.failCallNth(name, 1) }

// failCallNth makes the nth write named name inside an Update, counted from
// now, return errFault.
func (s *faultStore) failCallNth(name string, n int) {
	s.namedSkip.Store(int64(n - 1))
	s.failNamed.Store(&name)
}

// namedRefusal is the error the next write of name returns.
type namedRefusal struct {
	err  error
	name string
}

// refuseCall makes the next write, or the next read that goes through
// refusableRead, named name, inside an Update or a single call, return err.
func (s *faultStore) refuseCall(name string, err error) {
	s.refuseNamed.Store(&namedRefusal{name: name, err: err})
}

// panicWrite makes the nth write inside an Update, counted from now, panic.
func (s *faultStore) panicWrite(n int) {
	s.writes.Store(0)
	s.panicAt.Store(int64(n))
}

// panicOnceStaged makes the next Update panic after its callback returned
// nil, before anything is published.
func (s *faultStore) panicOnceStaged() { s.panicStaged.Store(true) }

// panicAfterApply makes the next ungrouped Update publish its writes and
// then panic, a case storage rule 5 does not cover.
func (s *faultStore) panicAfterApply() { s.panicApplied.Store(true) }

// panicAfterApplyOf is panicAfterApply for the next ungrouped Update that
// writes name.
func (s *faultStore) panicAfterApplyOf(name string) { s.panicNamed.Store(&name) }

// failAfterApply makes the next Update publish its writes and then return
// errFault (rule 10).
func (s *faultStore) failAfterApply() { s.failApplied.Store(true) }

// failAfterApplyOf makes the next Update that writes name publish its
// writes and then return errFault; an Update that fails anyway spends it.
func (s *faultStore) failAfterApplyOf(name string) { s.failAppliedOf.Store(&name) }

// appliedFault reports whether Update n, about to publish under the
// MemStore's writer lock, answers errFault instead (failAfterApply,
// failAfterApplyOf), grouped or not.
func (s *faultStore) appliedFault(n int) bool {
	return s.failApplied.Swap(false) || s.failAppliedIn.CompareAndSwap(int64(n), 0)
}

// group makes concurrent Updates share one commit, collected for delay.
func (s *faultStore) group(delay time.Duration) {
	s.publishDelay.Store(int64(delay))
	s.grouping.Store(true)
}

// groupOf makes concurrent Updates share one commit, run once n of them
// have joined it, whatever the scheduler does meanwhile.
func (s *faultStore) groupOf(n int) {
	s.groupSize.Store(int64(n))
	s.grouping.Store(true)
}

func (s *faultStore) delayReads(d time.Duration) { s.readDelay.Store(int64(d)) }

// millisecondTimes makes the store keep FailureCount.LockedAt truncated to
// the millisecond, the least precision StoreContract allows.
func (s *faultStore) millisecondTimes() { s.msTimes.Store(true) }

// reRun makes each ungrouped Update but a marked sweep's roll back a first
// run of its callback before the run it keeps, as a store that retries a
// conflicting transaction does (rule 5); a first run that fails is the
// Update's answer.
func (s *faultStore) reRun(on bool) { s.reRuns.Store(on) }

// onReRun makes f run once, after the next re-run Update rolled its first
// run back and before the run it keeps.
func (s *faultStore) onReRun(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.betweenRuns = f
}

// errRolledBack ends a re-run's discarded first run.
var errRolledBack = errors.New("faultstore: first run rolled back")

// onRead sets the hook a single-call read runs once recorded, with its
// name; nil removes it.
func (s *faultStore) onRead(f func(name string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onSingleRead = f
}

// onUpdate sets the hook an Update runs as it starts, with its ordinal.
func (s *faultStore) onUpdate(f func(ctx context.Context, n int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeUpdate = f
}

// holdUpdate holds the next Update to start until release; entered is
// closed once it is held.
func (s *faultStore) holdUpdate() (entered <-chan struct{}, release func()) {
	in, out := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.onUpdate(func(context.Context, int) {
		held := false
		once.Do(func() { held = true })
		if held {
			s.onUpdate(nil)
			close(in)
			<-out
		}
	})
	var rel sync.Once
	return in, func() { rel.Do(func() { close(out) }) }
}

// mark is the next sequence number, shared with the commit records.
func (s *faultStore) mark() int64 { return s.seq.Add(1) }

func (s *faultStore) recorded() []storeCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *faultStore) committed() []commitRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commits)
}

// countUpdateCalls is the names of the calls inside the last Update that
// read a user by name, a password attempt's count Update, without the
// Update itself; nil when no Update read one.
func countUpdateCalls(s *faultStore) []string {
	calls := s.recorded()
	n := 0
	for _, c := range calls {
		if c.name == "UserByUsername" && c.update != 0 {
			n = c.update
		}
	}
	var names []string
	for _, c := range calls {
		if n != 0 && c.update == n && c.name != "Update" {
			names = append(names, c.name)
		}
	}
	return names
}

// resetRecord drops the recorded calls and commits.
func (s *faultStore) resetRecord() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls, s.commits = nil, nil
}

func (s *faultStore) record(c storeCall) {
	if unarmed(c.ctx) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, c)
}

func (s *faultStore) read(ctx context.Context, update int, name, arg string) {
	s.readCall(storeCall{ctx: ctx, name: name, arg: arg, update: update})
}

func (s *faultStore) readCall(c storeCall) {
	if unarmed(c.ctx) {
		return
	}
	s.record(c)
	s.mu.Lock()
	hook := s.onSingleRead
	s.mu.Unlock()
	if hook != nil && c.update == 0 {
		hook(c.name)
	}
	if d := time.Duration(s.readDelay.Load()); c.update == 0 && d > 0 {
		time.Sleep(d) // the sleeping-single-call store: a check outside Update loses its race
	}
}

// refusableRead is read for a call refuseCall can fail.
func (s *faultStore) refusableRead(ctx context.Context, update int, name string) error {
	if unarmed(ctx) {
		return nil
	}
	s.read(ctx, update, name, "")
	if r := s.refuseNamed.Load(); r != nil && r.name == name && s.refuseNamed.CompareAndSwap(r, nil) {
		return r.err
	}
	return nil
}

func (s *faultStore) write(ctx context.Context, update int, name, arg string) error {
	return s.writeCall(storeCall{ctx: ctx, name: name, arg: arg, update: update})
}

func (s *faultStore) writeCall(c storeCall) error {
	if unarmed(c.ctx) {
		return nil
	}
	s.record(c)
	if of := s.failAppliedOf.Load(); c.update != 0 && of != nil && *of == c.name && s.failAppliedOf.CompareAndSwap(of, nil) {
		s.failAppliedIn.Store(int64(c.update))
	}
	if of := s.panicNamed.Load(); c.update != 0 && of != nil && *of == c.name && s.panicNamed.CompareAndSwap(of, nil) {
		s.panicNamedIn.Store(int64(c.update))
	}
	if r := s.refuseNamed.Load(); r != nil && r.name == c.name && s.refuseNamed.CompareAndSwap(r, nil) {
		return r.err
	}
	if c.update == 0 {
		return nil
	}
	if named := s.failNamed.Load(); named != nil && *named == c.name && s.namedSkip.Add(-1) < 0 && s.failNamed.CompareAndSwap(named, nil) {
		return errFault
	}
	n := s.writes.Add(1)
	if s.panicAt.Load() == n {
		panic(errFault)
	}
	if s.failAt.Load() == n {
		return errFault
	}
	return nil
}

// commit records that ctx's Update is in a published commit.
func (s *faultStore) commit(ctx context.Context) {
	seq := s.mark()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commits = append(s.commits, commitRecord{ctx: ctx, seq: seq})
}

// Update records itself, runs the start hook, and then runs fn on the
// MemStore, alone or in a grouped commit; a marked sweep's Update runs fn
// alone, as update sweepUpdate.
func (s *faultStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	if unarmed(ctx) {
		if s.honourCtx.Load() && ctx.Err() != nil {
			return ctx.Err()
		}
		var faulted bool
		return s.mem.Update(ctx, func(tx account.Tx) error { return s.run(fn, tx, sweepUpdate, &faulted) })
	}
	start := time.Now()
	defer func() { s.updateNanos.Add(int64(time.Since(start))) }()
	n := int(s.updates.Add(1))
	s.record(storeCall{ctx: ctx, name: "Update", update: n})
	s.mu.Lock()
	hook := s.beforeUpdate
	s.mu.Unlock()
	if hook != nil {
		hook(ctx, n)
	}
	if s.honourCtx.Load() && ctx.Err() != nil {
		return ctx.Err()
	}
	if s.grouping.Load() {
		return s.grouped(ctx, n, fn)
	}
	if s.reRuns.Load() {
		err := s.mem.Update(ctx, func(tx account.Tx) error {
			if err := fn(&faultTx{inner: tx, s: s, update: n}); err != nil {
				return err
			}
			return errRolledBack
		})
		if !errors.Is(err, errRolledBack) {
			return err
		}
		s.mu.Lock()
		between := s.betweenRuns
		s.betweenRuns = nil
		s.mu.Unlock()
		if between != nil {
			between()
		}
	}
	var faulted bool
	err := s.mem.Update(ctx, func(tx account.Tx) error { return s.run(fn, tx, n, &faulted) })
	if err != nil {
		return err
	}
	s.published.Add(1)
	s.commit(ctx)
	if d := time.Duration(s.publishDelay.Load()); d > 0 {
		time.Sleep(d) // a durable medium's publish
	}
	if s.panicApplied.CompareAndSwap(true, false) || s.panicNamedIn.CompareAndSwap(int64(n), 0) {
		panic(errFault)
	}
	if faulted {
		return errFault
	}
	return nil
}

// batch is one grouped commit: the calls that joined it before it ran.
type batch struct {
	done  chan struct{}
	full  chan struct{} // closed once groupSize calls joined
	calls []*groupedCall
}

type groupedCall struct {
	ctx     context.Context
	fn      func(account.Tx) error
	err     error
	n       int
	faulted bool // it takes the armed after-apply fault
}

// grouped joins the open batch, or opens one and, once groupSize calls
// joined or else after the publish delay, runs it as bbolt's db.Batch does:
// every fn in one Update, and a fn that fails is taken out, run alone with
// its own answer, and the rest retried.
func (s *faultStore) grouped(ctx context.Context, n int, fn func(account.Tx) error) error {
	c := &groupedCall{ctx: ctx, fn: fn, n: n}
	size := int(s.groupSize.Load())
	s.gmu.Lock()
	b := s.open
	leader := b == nil
	if leader {
		b = &batch{done: make(chan struct{}), full: make(chan struct{})}
		s.open = b
	}
	b.calls = append(b.calls, c)
	if size > 0 && len(b.calls) == size {
		s.open = nil
		close(b.full)
	}
	s.gmu.Unlock()
	if !leader {
		<-b.done
		return c.err
	}
	if size > 0 {
		<-b.full
	} else {
		time.Sleep(time.Duration(s.publishDelay.Load())) // the batch window
		s.gmu.Lock()
		s.open = nil
		s.gmu.Unlock()
	}
	s.runBatch(b.calls)
	close(b.done)
	return c.err
}

// runBatch commits calls as one Update; when one fails, it runs that one
// alone and the rest again. A committed call that took the after-apply
// fault answers errFault.
func (s *faultStore) runBatch(calls []*groupedCall) {
	for len(calls) > 0 {
		failed := -1
		err := s.mem.Update(calls[0].ctx, func(tx account.Tx) error {
			var pending []descoping
			for i, c := range calls {
				ft := &faultTx{inner: tx, s: s, update: c.n}
				if err := c.fn(ft); err != nil {
					failed = i
					return err
				}
				pending = append(pending, ft.descopes...)
			}
			s.applyDescopes(pending)
			for _, c := range calls {
				c.faulted = s.appliedFault(c.n)
			}
			return nil
		})
		if err == nil {
			s.published.Add(1)
			for _, c := range calls {
				s.commit(c.ctx)
				if c.faulted {
					c.err = errFault
				}
			}
			return
		}
		c := calls[failed]
		c.err = s.mem.Update(c.ctx, func(tx account.Tx) error { return s.run(c.fn, tx, c.n, &c.faulted) })
		if c.err == nil {
			s.published.Add(1)
			s.commit(c.ctx)
			if c.faulted {
				c.err = errFault
			}
		}
		calls = slices.Delete(slices.Clone(calls), failed, failed+1)
	}
}

// run is one Update callback on the MemStore's tx: fn, then the de-scopes
// fn made, applied while the MemStore still holds its writer lock, so the
// next Update reads them and a failed fn applies none. Under the same lock
// it sets faulted when this Update takes the armed after-apply fault, so
// the fault goes to the first Update to publish. A marked sweep's Update
// takes neither that fault nor the staged panic.
func (s *faultStore) run(fn func(account.Tx) error, tx account.Tx, n int, faulted *bool) error {
	ft := &faultTx{inner: tx, s: s, update: n}
	if err := fn(ft); err != nil {
		return err
	}
	if n != sweepUpdate && s.panicStaged.CompareAndSwap(true, false) {
		panic(errFault)
	}
	s.applyDescopes(ft.descopes)
	*faulted = n != sweepUpdate && s.appliedFault(n)
	return nil
}

// descoping is one scope removal a descope Update makes.
type descoping struct {
	scope string
	keyID int64
}

// descope removes scope from key keyID in its own Update, the stand-in for
// a scope removal the SPI has no write for: from that Update's commit on,
// every key the wrapper returns, inside or outside an Update, lacks it. The
// MemStore row keeps the scope. A failing write fault fails the Update and
// removes nothing.
func (s *faultStore) descope(ctx context.Context, keyID int64, scope string) error {
	return s.Update(ctx, func(tx account.Tx) error {
		ft, ok := tx.(*faultTx)
		if !ok {
			return errors.New("faultstore: descope outside the wrapper")
		}
		if err := s.write(ctx, ft.update, "Descope", ""); err != nil {
			return err
		}
		ft.descopes = append(ft.descopes, descoping{keyID: keyID, scope: scope})
		return nil
	})
}

func (s *faultStore) applyDescopes(ds []descoping) {
	if len(ds) == 0 {
		return
	}
	s.omu.Lock()
	defer s.omu.Unlock()
	if s.descoped == nil {
		s.descoped = map[int64][]string{}
	}
	for _, d := range ds {
		s.descoped[d.keyID] = append(s.descoped[d.keyID], d.scope)
	}
}

// scrub removes the de-scoped scopes from keys in place.
func (s *faultStore) scrub(keys ...*access.Key) {
	s.omu.RLock()
	defer s.omu.RUnlock()
	for _, k := range keys {
		if gone := s.descoped[k.ID]; len(gone) > 0 {
			k.Scopes = slices.DeleteFunc(slices.Clone(k.Scopes), func(sc string) bool { return slices.Contains(gone, sc) })
		}
	}
}

func (s *faultStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.record(storeCall{ctx: ctx, name: "CleanupExpiredSessions"})
	return s.mem.CleanupExpiredSessions(ctx, now, timeouts, limit)
}

func (s *faultStore) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error) {
	s.record(storeCall{ctx: ctx, name: "CleanupExpiredOneTimeTokens"})
	return s.mem.CleanupExpiredOneTimeTokens(ctx, now)
}

func (s *faultStore) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	s.record(storeCall{ctx: ctx, name: "ClearRetiredAPIKeySecrets"})
	return s.mem.ClearRetiredAPIKeySecrets(ctx, now, limit)
}

// sweepUpdate is the ordinal of a marked sweep's Update: inside an
// Update, and no test's.
const sweepUpdate = -1

// faultTx records a call and applies the store's write faults inside an
// Update; inner is the Update's Tx, or the MemStore for a single call.
type faultTx struct {
	inner    account.Tx
	descopes []descoping // made by this Update's run, applied at its commit
	s        *faultStore
	update   int
}

func (t *faultTx) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	t.s.read(ctx, t.update, "UserByID", "")
	if t.update != 0 && t.s.honourCtx.Load() && ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	return t.inner.UserByID(ctx, id)
}

func (t *faultTx) CreateUser(ctx context.Context, user *access.User) error {
	if err := t.s.write(ctx, t.update, "CreateUser", ""); err != nil {
		return err
	}
	return t.inner.CreateUser(ctx, user)
}

func (t *faultTx) CreateInitialUser(ctx context.Context, user *access.User) error {
	if err := t.s.write(ctx, t.update, "CreateInitialUser", ""); err != nil {
		return err
	}
	return t.inner.CreateInitialUser(ctx, user)
}

func (t *faultTx) UserByUsername(ctx context.Context, canonical string) (*access.User, bool, error) {
	t.s.read(ctx, t.update, "UserByUsername", canonical)
	return t.inner.UserByUsername(ctx, canonical)
}

func (t *faultTx) UserByOIDC(ctx context.Context, id access.OIDCIdentity) (*access.User, bool, error) {
	t.s.read(ctx, t.update, "UserByOIDC", "")
	return t.inner.UserByOIDC(ctx, id)
}

func (t *faultTx) UserByWebAuthnHandle(ctx context.Context, handle []byte) (*access.User, bool, error) {
	t.s.read(ctx, t.update, "UserByWebAuthnHandle", "")
	return t.inner.UserByWebAuthnHandle(ctx, handle)
}

func (t *faultTx) ListUsers(ctx context.Context) ([]access.User, error) {
	t.s.read(ctx, t.update, "ListUsers", "")
	return t.inner.ListUsers(ctx)
}

func (t *faultTx) UpdateUser(ctx context.Context, user *access.User) error {
	if err := t.s.write(ctx, t.update, "UpdateUser", ""); err != nil {
		return err
	}
	return t.inner.UpdateUser(ctx, user)
}

func (t *faultTx) DeleteUser(ctx context.Context, id int64) error {
	if err := t.s.write(ctx, t.update, "DeleteUser", ""); err != nil {
		return err
	}
	return t.inner.DeleteUser(ctx, id)
}

func (t *faultTx) UserCount(ctx context.Context) (int, error) {
	t.s.read(ctx, t.update, "UserCount", "")
	return t.inner.UserCount(ctx)
}

func (t *faultTx) CreateSession(ctx context.Context, sess *access.Session) error {
	if err := t.s.write(ctx, t.update, "CreateSession", ""); err != nil {
		return err
	}
	return t.inner.CreateSession(ctx, sess)
}

func (t *faultTx) SessionByHash(ctx context.Context, tokenHash access.Hash) (*access.Session, bool, error) {
	t.s.read(ctx, t.update, "SessionByHash", "")
	return t.inner.SessionByHash(ctx, tokenHash)
}

func (t *faultTx) SessionsByUserID(ctx context.Context, userID int64) ([]access.Session, error) {
	if err := t.s.refusableRead(ctx, t.update, "SessionsByUserID"); err != nil {
		return nil, err
	}
	return t.inner.SessionsByUserID(ctx, userID)
}

func (t *faultTx) UpdateSessionActivity(ctx context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	if err := t.s.write(ctx, t.update, "UpdateSessionActivity", ""); err != nil {
		return err
	}
	return t.inner.UpdateSessionActivity(ctx, tokenHash, act)
}

func (t *faultTx) RotateSession(ctx context.Context, rot account.Rotation) error {
	if err := t.s.write(ctx, t.update, "RotateSession", ""); err != nil {
		return err
	}
	return t.inner.RotateSession(ctx, rot)
}

func (t *faultTx) UpdateSessionLabel(ctx context.Context, ref access.SessionRef, label string) error {
	if err := t.s.write(ctx, t.update, "UpdateSessionLabel", ""); err != nil {
		return err
	}
	return t.inner.UpdateSessionLabel(ctx, ref, label)
}

func (t *faultTx) DeleteSession(ctx context.Context, ref access.SessionRef) error {
	if err := t.s.write(ctx, t.update, "DeleteSession", ""); err != nil {
		return err
	}
	return t.inner.DeleteSession(ctx, ref)
}

func (t *faultTx) DeleteSessionByHash(ctx context.Context, tokenHash access.Hash) error {
	if err := t.s.write(ctx, t.update, "DeleteSessionByHash", ""); err != nil {
		return err
	}
	return t.inner.DeleteSessionByHash(ctx, tokenHash)
}

func (t *faultTx) DeleteUserSessions(ctx context.Context, userID int64, exceptID string) ([]string, error) {
	if err := t.s.write(ctx, t.update, "DeleteUserSessions", ""); err != nil {
		return nil, err
	}
	return t.inner.DeleteUserSessions(ctx, userID, exceptID)
}

func (t *faultTx) CreatePasskey(ctx context.Context, cred *access.PasskeyCredential) error {
	if err := t.s.write(ctx, t.update, "CreatePasskey", ""); err != nil {
		return err
	}
	return t.inner.CreatePasskey(ctx, cred)
}

func (t *faultTx) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	t.s.read(ctx, t.update, "PasskeysByUserID", "")
	return t.inner.PasskeysByUserID(ctx, userID)
}

func (t *faultTx) UpdatePasskeyAfterLogin(ctx context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error {
	if err := t.s.write(ctx, t.update, "UpdatePasskeyAfterLogin", ""); err != nil {
		return err
	}
	return t.inner.UpdatePasskeyAfterLogin(ctx, userID, credID, upd)
}

func (t *faultTx) RenamePasskey(ctx context.Context, ref access.PasskeyRef, name string) error {
	if err := t.s.write(ctx, t.update, "RenamePasskey", ""); err != nil {
		return err
	}
	return t.inner.RenamePasskey(ctx, ref, name)
}

func (t *faultTx) DeletePasskey(ctx context.Context, ref access.PasskeyRef) error {
	if err := t.s.write(ctx, t.update, "DeletePasskey", ""); err != nil {
		return err
	}
	return t.inner.DeletePasskey(ctx, ref)
}

func (t *faultTx) DeleteUserPasskeys(ctx context.Context, userID int64) ([]int64, error) {
	if err := t.s.write(ctx, t.update, "DeleteUserPasskeys", ""); err != nil {
		return nil, err
	}
	return t.inner.DeleteUserPasskeys(ctx, userID)
}

func (t *faultTx) CreateAPIKey(ctx context.Context, key *access.Key) error {
	if err := t.s.write(ctx, t.update, "CreateAPIKey", ""); err != nil {
		return err
	}
	return t.inner.CreateAPIKey(ctx, key)
}

func (t *faultTx) APIKeyByHash(ctx context.Context, hash access.Hash) (*access.Key, bool, error) {
	t.s.read(ctx, t.update, "APIKeyByHash", "")
	k, found, err := t.inner.APIKeyByHash(ctx, hash)
	if found {
		t.s.scrub(k)
	}
	return k, found, err
}

func (t *faultTx) APIKeyByID(ctx context.Context, id int64) (*access.Key, bool, error) {
	if err := t.s.refusableRead(ctx, t.update, "APIKeyByID"); err != nil {
		return nil, false, err
	}
	k, found, err := t.inner.APIKeyByID(ctx, id)
	if found {
		t.s.scrub(k)
	}
	return k, found, err
}

func (t *faultTx) ListAPIKeysByUserID(ctx context.Context, userID int64) ([]access.Key, error) {
	if err := t.s.refusableRead(ctx, t.update, "ListAPIKeysByUserID"); err != nil {
		return nil, err
	}
	return t.scrubbed(t.inner.ListAPIKeysByUserID(ctx, userID))
}

func (t *faultTx) ListAPIKeys(ctx context.Context) ([]access.Key, error) {
	if err := t.s.refusableRead(ctx, t.update, "ListAPIKeys"); err != nil {
		return nil, err
	}
	return t.scrubbed(t.inner.ListAPIKeys(ctx))
}

func (t *faultTx) scrubbed(keys []access.Key, err error) ([]access.Key, error) {
	for i := range keys {
		t.s.scrub(&keys[i])
	}
	return keys, err
}

func (t *faultTx) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	if err := t.s.write(ctx, t.update, "DeleteAPIKey", ""); err != nil {
		return err
	}
	return t.inner.DeleteAPIKey(ctx, ref)
}

func (t *faultTx) DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) {
	if err := t.s.write(ctx, t.update, "DeleteUserAPIKeys", ""); err != nil {
		return nil, err
	}
	return t.inner.DeleteUserAPIKeys(ctx, userID)
}

func (t *faultTx) TouchAPIKey(ctx context.Context, keyID int64, hash access.Hash, at time.Time) error {
	if err := t.s.write(ctx, t.update, "TouchAPIKey", ""); err != nil {
		return err
	}
	return t.inner.TouchAPIKey(ctx, keyID, hash, at)
}

func (t *faultTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	if err := t.s.write(ctx, t.update, "UpdateAPIKeySecret", ""); err != nil {
		return err
	}
	return t.inner.UpdateAPIKeySecret(ctx, ref, sec)
}

func (t *faultTx) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	if err := t.s.write(ctx, t.update, "UpdateAPIKeyLabel", ""); err != nil {
		return err
	}
	return t.inner.UpdateAPIKeyLabel(ctx, ref, label)
}

func (t *faultTx) CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error {
	if err := t.s.write(ctx, t.update, "CreateOneTimeToken", ""); err != nil {
		return err
	}
	return t.inner.CreateOneTimeToken(ctx, tok)
}

func (t *faultTx) OneTimeTokenByHash(ctx context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	t.s.read(ctx, t.update, "OneTimeTokenByHash", "")
	return t.inner.OneTimeTokenByHash(ctx, hash)
}

func (t *faultTx) ConsumeOneTimeToken(ctx context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	if err := t.s.write(ctx, t.update, "ConsumeOneTimeToken", ""); err != nil {
		return access.OneTimeToken{}, false, err
	}
	return t.inner.ConsumeOneTimeToken(ctx, hash, now)
}

func (t *faultTx) DeleteOneTimeTokens(ctx context.Context, purpose access.TokenPurpose) (int, error) {
	if err := t.s.write(ctx, t.update, "DeleteOneTimeTokens", ""); err != nil {
		return 0, err
	}
	return t.inner.DeleteOneTimeTokens(ctx, purpose)
}

func (t *faultTx) DeleteOneTimeToken(ctx context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	if err := t.s.write(ctx, t.update, "DeleteOneTimeToken", ""); err != nil {
		return access.OneTimeToken{}, err
	}
	return t.inner.DeleteOneTimeToken(ctx, id, purpose)
}

func (t *faultTx) LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	t.s.read(ctx, t.update, "LiveOneTimeTokens", "")
	return t.inner.LiveOneTimeTokens(ctx, purposes, now)
}

func (t *faultTx) DeleteOneTimeTokensIssuedBy(ctx context.Context, keyIDs []int64) (int, error) {
	if err := t.s.write(ctx, t.update, "DeleteOneTimeTokensIssuedBy", ""); err != nil {
		return 0, err
	}
	return t.inner.DeleteOneTimeTokensIssuedBy(ctx, keyIDs)
}

func (t *faultTx) DeleteInvitesIssuedByUser(ctx context.Context, userID int64) (int, error) {
	if err := t.s.write(ctx, t.update, "DeleteInvitesIssuedByUser", ""); err != nil {
		return 0, err
	}
	return t.inner.DeleteInvitesIssuedByUser(ctx, userID)
}

func (t *faultTx) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	t.s.read(ctx, t.update, "UsersWaiting", "")
	return t.inner.UsersWaiting(ctx, limit)
}

func (t *faultTx) TOTPByUserID(ctx context.Context, userID int64) (access.TOTP, bool, error) {
	t.s.read(ctx, t.update, "TOTPByUserID", "")
	return t.inner.TOTPByUserID(ctx, userID)
}

func (t *faultTx) SetTOTP(ctx context.Context, rec access.TOTP) error {
	if err := t.s.write(ctx, t.update, "SetTOTP", ""); err != nil {
		return err
	}
	return t.inner.SetTOTP(ctx, rec)
}

func (t *faultTx) DeleteTOTP(ctx context.Context, userID int64) error {
	if err := t.s.write(ctx, t.update, "DeleteTOTP", ""); err != nil {
		return err
	}
	return t.inner.DeleteTOTP(ctx, userID)
}

func (t *faultTx) ListTOTP(ctx context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	t.s.read(ctx, t.update, "ListTOTP", "")
	return t.inner.ListTOTP(ctx, afterUserID, limit)
}

func (t *faultTx) RecoveryCodeByUserID(ctx context.Context, userID int64) (access.RecoveryCode, bool, error) {
	if err := t.s.refusableRead(ctx, t.update, "RecoveryCodeByUserID"); err != nil {
		return access.RecoveryCode{}, false, err
	}
	return t.inner.RecoveryCodeByUserID(ctx, userID)
}

func (t *faultTx) SetRecoveryCode(ctx context.Context, rec access.RecoveryCode) error {
	if err := t.s.write(ctx, t.update, "SetRecoveryCode", ""); err != nil {
		return err
	}
	return t.inner.SetRecoveryCode(ctx, rec)
}

func (t *faultTx) DeleteRecoveryCode(ctx context.Context, userID int64) error {
	if err := t.s.write(ctx, t.update, "DeleteRecoveryCode", ""); err != nil {
		return err
	}
	return t.inner.DeleteRecoveryCode(ctx, userID)
}

func (t *faultTx) SSOMode(ctx context.Context) (mode account.SSOMode, found bool, err error) {
	if err = t.s.refusableRead(ctx, t.update, "SSOMode"); err != nil {
		return mode, false, err
	}
	return t.inner.SSOMode(ctx)
}

func (t *faultTx) SetSSOMode(ctx context.Context, mode account.SSOMode) error {
	if err := t.s.write(ctx, t.update, "SetSSOMode", ""); err != nil {
		return err
	}
	return t.inner.SetSSOMode(ctx, mode)
}

func (t *faultTx) SessionPolicy(ctx context.Context) (p account.SessionPolicy, set bool, err error) {
	if err = t.s.refusableRead(ctx, t.update, "SessionPolicy"); err != nil {
		return p, false, err
	}
	return t.inner.SessionPolicy(ctx)
}

func (t *faultTx) SetSessionPolicy(ctx context.Context, p account.SessionPolicy) error {
	if err := t.s.write(ctx, t.update, "SetSessionPolicy", ""); err != nil {
		return err
	}
	return t.inner.SetSessionPolicy(ctx, p)
}

func (t *faultTx) CreateKeyAttribution(ctx context.Context, a *access.KeyAttribution) error {
	if err := t.s.write(ctx, t.update, "CreateKeyAttribution", ""); err != nil {
		return err
	}
	return t.inner.CreateKeyAttribution(ctx, a)
}

func (t *faultTx) ListKeyAttributions(ctx context.Context) ([]access.KeyAttribution, error) {
	t.s.read(ctx, t.update, "ListKeyAttributions", "")
	return t.inner.ListKeyAttributions(ctx)
}

func (t *faultTx) AuthFailure(ctx context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	t.s.readCall(storeCall{ctx: ctx, name: "AuthFailure", arg: ref.Name, ref: ref, update: t.update})
	rec, found, err := t.inner.AuthFailure(ctx, ref)
	if err == nil && !found && t.s.dirtyMisses.Load() {
		rec = account.FailureCount{FailureRef: ref, Count: account.FailureCap, Locked: true, LockedAt: time.Unix(1, 0), Unreported: true}
	}
	return rec, found, err
}

func (t *faultTx) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	if t.update != 0 && t.s.skipUnchanged.Load() {
		if cur, found, err := t.inner.AuthFailure(ctx, f.FailureRef); err == nil && found && cur == f {
			return nil
		}
	}
	if err := t.s.writeCall(storeCall{ctx: ctx, name: "PutAuthFailure", arg: f.Name, ref: f.FailureRef, update: t.update}); err != nil {
		return err
	}
	if t.s.msTimes.Load() {
		f.LockedAt = f.LockedAt.Truncate(time.Millisecond)
	}
	return t.inner.PutAuthFailure(ctx, f)
}

func (t *faultTx) UnreportedLocks(ctx context.Context) ([]account.FailureCount, error) {
	t.s.read(ctx, t.update, "UnreportedLocks", "")
	locks, err := t.inner.UnreportedLocks(ctx)
	if first := t.s.locksFirst.Load(); first != nil {
		rank := func(c account.FailureCount) int {
			if c.Name == *first {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(locks, func(a, b account.FailureCount) int { return rank(a) - rank(b) })
	}
	return locks, err
}

func (t *faultTx) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	if err := t.s.writeCall(storeCall{ctx: ctx, name: "DeleteAuthFailure", arg: ref.Name, ref: ref, update: t.update}); err != nil {
		return err
	}
	return t.inner.DeleteAuthFailure(ctx, ref)
}

func (t *faultTx) DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error {
	if err := t.s.write(ctx, t.update, "DeleteAuthFailures", name); err != nil {
		return err
	}
	return t.inner.DeleteAuthFailures(ctx, name, methods)
}

func (t *faultTx) PruneAuthFailures(ctx context.Context, keep []string) (int64, error) {
	if err := t.s.write(ctx, t.update, "PruneAuthFailures", ""); err != nil {
		return 0, err
	}
	return t.inner.PruneAuthFailures(ctx, keep)
}

func (t *faultTx) AppendLog(ctx context.Context, e *account.LogEntry) error {
	if err := t.s.write(ctx, t.update, "AppendLog", string(e.Event.Kind)); err != nil {
		return err
	}
	return t.inner.AppendLog(ctx, e)
}

func (t *faultTx) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	if err := t.s.refusableRead(ctx, t.update, "ListLog"); err != nil {
		return nil, err
	}
	return t.inner.ListLog(ctx, r)
}

func (t *faultTx) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	if err := t.s.write(ctx, t.update, "PruneLog", string(p.Class)); err != nil {
		return 0, err
	}
	return t.inner.PruneLog(ctx, p)
}

func (t *faultTx) LogStats(ctx context.Context) ([]account.LogClassStats, error) {
	if err := t.s.refusableRead(ctx, t.update, "LogStats"); err != nil {
		return nil, err
	}
	return t.inner.LogStats(ctx)
}

func TestFaultStore(t *testing.T) {
	t.Parallel()
	put := func(name string) func(account.Tx) error {
		return func(tx account.Tx) error {
			return tx.PutAuthFailure(t.Context(), account.FailureCount{Name: name, Method: access.MethodPassword, Count: 1})
		}
	}
	stored := func(s *faultStore, name string) bool {
		_, found, err := s.mem.AuthFailure(t.Context(), account.FailureRef{Name: name, Method: access.MethodPassword})
		if err != nil {
			t.Fatalf("AuthFailure: %v", err)
		}
		return found
	}
	t.Run("fail_write", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.failWrite(2)
		err := s.Update(t.Context(), func(tx account.Tx) error {
			if err := put("a")(tx); err != nil {
				return err
			}
			return put("b")(tx)
		})
		if !errors.Is(err, errFault) || stored(s, "a") {
			t.Errorf("Update failing its second write = %v, a stored %t; want errFault and nothing stored", err, stored(s, "a"))
		}
	})
	t.Run("fail_after_apply_of", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.failAfterApplyOf("PutAuthFailure")
		if err := s.Update(t.Context(), func(account.Tx) error { return nil }); err != nil {
			t.Errorf("an Update writing nothing = %v, want nil", err)
		}
		if err := s.Update(t.Context(), put("a")); !errors.Is(err, errFault) || !stored(s, "a") {
			t.Errorf("Update = %v, a stored %t; want errFault with the write published", err, stored(s, "a"))
		}
		if err := s.Update(t.Context(), put("b")); err != nil {
			t.Errorf("the next Update = %v, want nil", err)
		}
		refused := errors.New("refused")
		s.failAfterApplyOf("PutAuthFailure")
		s.refuseCall("PutAuthFailure", refused)
		if err := s.Update(t.Context(), put("c")); !errors.Is(err, refused) || stored(s, "c") {
			t.Errorf("an Update whose write is refused = %v, c stored %t; want the refusal, nothing stored", err, stored(s, "c"))
		}
		if err := s.Update(t.Context(), put("d")); err != nil {
			t.Errorf("the Update after a refused one = %v, want nil: the refused one spent the fault", err)
		}
	})
	type tag struct{}
	// putsAll runs n grouped Updates at once, Update i writing "w<i>" with i
	// on its context, and returns their answers.
	putsAll := func(s *faultStore, n int) []error {
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { errs[i] = s.Update(context.WithValue(t.Context(), tag{}, i), put("w"+strconv.Itoa(i))) })
		}
		wg.Wait()
		return errs
	}
	// putBy is the index of the Update that made s's nth PutAuthFailure.
	putBy := func(s *faultStore, nth int) int {
		who, puts, update := map[int]int{}, 0, 0
		for _, c := range s.recorded() {
			switch c.name {
			case "Update":
				who[c.update], _ = c.ctx.Value(tag{}).(int)
			case "PutAuthFailure":
				if puts++; puts == nth {
					update = c.update
				}
			}
		}
		return who[update]
	}
	// faultedOnly reports whether errs holds errFault at i alone, nil
	// elsewhere.
	faultedOnly := func(errs []error, i int) bool {
		for j, err := range errs {
			if (j == i) != errors.Is(err, errFault) || (j != i && err != nil) {
				return false
			}
		}
		return true
	}
	t.Run("fail_after_apply_after_solo_retry", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.groupOf(3)
		s.failCallNth("PutAuthFailure", 2)
		s.failAfterApply()
		errs := putsAll(s, 3)
		if solo := putBy(s, 2); !faultedOnly(errs, solo) {
			t.Errorf("answers %v; want errFault only for Update %d, retried alone, which committed first", errs, solo)
		}
		if s.published.Load() != 2 || !stored(s, "w0") || !stored(s, "w1") || !stored(s, "w2") {
			t.Errorf("%d commits; want the solo retry and the rest, every write stored", s.published.Load())
		}
	})
	t.Run("fail_after_apply_grouped", func(t *testing.T) {
		t.Parallel()
		for _, arm := range []struct {
			name string
			arm  func(*faultStore)
		}{
			{"any", (*faultStore).failAfterApply},
			{"of", func(s *faultStore) { s.failAfterApplyOf("PutAuthFailure") }},
		} {
			s := newFaultStore()
			s.groupOf(2)
			arm.arm(s)
			errs := putsAll(s, 2)
			if first := putBy(s, 1); !faultedOnly(errs, first) {
				t.Errorf("%s: grouped answers = %v; want errFault only for Update %d, whose write ran first", arm.name, errs, first)
			}
			if !stored(s, "w0") || !stored(s, "w1") || s.published.Load() != 1 {
				t.Errorf("%s: w0 %t, w1 %t, %d commits; want both published in one commit", arm.name, stored(s, "w0"), stored(s, "w1"), s.published.Load())
			}
		}
	})
	t.Run("fail_after_apply", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.failAfterApply()
		if err := s.Update(t.Context(), put("a")); !errors.Is(err, errFault) || !stored(s, "a") {
			t.Errorf("Update = %v, a stored %t; want errFault with the write published", err, stored(s, "a"))
		}
		if err := s.Update(t.Context(), put("b")); err != nil {
			t.Errorf("the next Update = %v, want nil", err)
		}
	})
	for _, tc := range []struct {
		arm       func(*faultStore)
		name      string
		published bool
	}{
		{name: "panic_once_staged", arm: (*faultStore).panicOnceStaged},
		{name: "panic_after_apply", arm: (*faultStore).panicAfterApply, published: true},
		{name: "panic_after_apply_of", arm: func(s *faultStore) { s.panicAfterApplyOf("PutAuthFailure") }, published: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newFaultStore()
			tc.arm(s)
			mustPanicInjected(t, func() { _ = s.Update(t.Context(), put("a")) })
			if stored(s, "a") != tc.published || (s.published.Load() == 1) != tc.published {
				t.Errorf("a stored %t after %d commits, want it published %t", stored(s, "a"), s.published.Load(), tc.published)
			}
			if err := s.Update(t.Context(), put("b")); err != nil || !stored(s, "b") {
				t.Errorf("the next Update = %v, b stored %t; want it committed", err, stored(s, "b"))
			}
		})
	}
	t.Run("panic_write", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.panicWrite(1)
		func() {
			defer func() {
				if r := recover(); r != errFault {
					t.Errorf("recovered %v, want errFault re-raised", r)
				}
			}()
			_ = s.Update(t.Context(), put("a"))
		}()
		if stored(s, "a") {
			t.Error("a panicking Update published its write")
		}
	})
	t.Run("hold", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		entered, release := s.holdUpdate()
		done := make(chan error)
		go func() { done <- s.Update(t.Context(), put("a")) }()
		<-entered
		if stored(s, "a") {
			t.Error("a held Update ran before its release")
		}
		release()
		if err := <-done; err != nil || !stored(s, "a") {
			t.Errorf("released Update = %v, a stored %t", err, stored(s, "a"))
		}
		if err := s.Update(t.Context(), put("b")); err != nil || !stored(s, "b") {
			t.Errorf("the next Update was held too: %v", err)
		}
	})
	t.Run("grouped", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.groupOf(3)
		errs := make([]error, 3)
		var wg sync.WaitGroup
		for i, fn := range []func(account.Tx) error{put("a"), func(account.Tx) error { return errFault }, put("c")} {
			wg.Go(func() { errs[i] = s.Update(t.Context(), fn) })
		}
		wg.Wait()
		if errs[0] != nil || !errors.Is(errs[1], errFault) || errs[2] != nil || !stored(s, "a") || !stored(s, "c") {
			t.Errorf("grouped answers = %v, a %t, c %t; want the failing call alone refused", errs, stored(s, "a"), stored(s, "c"))
		}
		if n := s.published.Load(); n != 1 {
			t.Errorf("published %d commits for 3 concurrent Updates, one failing; want 1", n)
		}
	})
	t.Run("grouped_window", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.group(time.Millisecond)
		if err := s.Update(t.Context(), put("a")); err != nil || !stored(s, "a") || s.published.Load() != 1 {
			t.Errorf("a lone grouped Update = %v, a stored %t, %d commits; want one commit after the window", err, stored(s, "a"), s.published.Load())
		}
	})
	t.Run("read_delay", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		const delay = 20 * time.Millisecond
		s.delayReads(delay)
		start := time.Now()
		if _, err := s.UserCount(t.Context()); err != nil {
			t.Fatalf("UserCount: %v", err)
		}
		if d := time.Since(start); d < delay {
			t.Errorf("a single-call read took %s, want at least %s", d, delay)
		}
	})
	t.Run("millisecond_times", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.millisecondTimes()
		at := time.Date(2026, 1, 2, 3, 4, 5, 6_789_012, time.UTC)
		if err := s.Update(t.Context(), func(tx account.Tx) error {
			return tx.PutAuthFailure(t.Context(), account.FailureCount{Name: "a", Method: access.MethodPassword, Locked: true, LockedAt: at})
		}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		rec, _, err := s.mem.AuthFailure(t.Context(), account.FailureRef{Name: "a", Method: access.MethodPassword})
		if want := at.Truncate(time.Millisecond); err != nil || !rec.LockedAt.Equal(want) {
			t.Errorf("stored LockedAt = %v, %v; want %v", rec.LockedAt, err, want)
		}
	})
	t.Run("sweep_calls_take_nothing", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		var mu sync.Mutex
		var reads []string
		var starts []int
		s.onRead(func(name string) {
			mu.Lock()
			defer mu.Unlock()
			reads = append(reads, name)
		})
		s.onUpdate(func(_ context.Context, n int) {
			mu.Lock()
			defer mu.Unlock()
			starts = append(starts, n)
		})
		hooked := func() ([]string, []int) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(reads), slices.Clone(starts)
		}
		s.refuseCall("SSOMode", errFault)
		s.failCall("PruneLog")
		prune := func(ctx context.Context) error {
			return s.Update(ctx, func(tx account.Tx) error {
				_, err := tx.PruneLog(ctx, account.LogPrune{Class: account.LogClassChange, Keep: 1, Limit: 1})
				return err
			})
		}
		calls := func(ctx context.Context) (refused, pruned error) {
			if _, err := s.UserCount(ctx); err != nil {
				t.Fatalf("UserCount: %v", err)
			}
			if _, err := s.CleanupExpiredOneTimeTokens(ctx, time.Now()); err != nil {
				t.Fatalf("CleanupExpiredOneTimeTokens: %v", err)
			}
			_, _, refused = s.SSOMode(ctx)
			return refused, prune(ctx)
		}
		if refused, pruned := calls(markSweep(t.Context())); refused != nil || pruned != nil {
			t.Errorf("the sweep's SSOMode = %v and PruneLog Update = %v, want both nil: they took the test's arms", refused, pruned)
		}
		if r, u := hooked(); len(r) != 0 || len(u) != 0 {
			t.Errorf("hooks the sweep's calls ran: reads %q, Updates %v; want none", r, u)
		}
		if rec, commits := s.recorded(), s.committed(); len(rec) != 0 || len(commits) != 0 {
			t.Errorf("the sweep's calls left records %+v and commits %+v, want none", rec, commits)
		}
		if n, p := s.updates.Load(), s.published.Load(); n != 0 || p != 0 {
			t.Errorf("the sweep's Update counted %d Updates and %d commits, want none", n, p)
		}
		if refused, pruned := calls(t.Context()); !errors.Is(refused, errFault) || !errors.Is(pruned, errFault) {
			t.Errorf("the test's SSOMode = %v and PruneLog Update = %v, want each the fault it armed", refused, pruned)
		}
		if r, u := hooked(); !slices.Equal(r, []string{"UserCount", "SSOMode"}) || !slices.Equal(u, []int{1}) {
			t.Errorf("hooks the test's calls ran: reads %q, Updates %v; want UserCount and SSOMode, then Update 1", r, u)
		}
		if !slices.ContainsFunc(s.recorded(), func(c storeCall) bool { return c.name == "CleanupExpiredOneTimeTokens" }) {
			t.Error("the test's CleanupExpiredOneTimeTokens is not recorded")
		}
	})
	t.Run("sweep_calls_keep_the_store_behaviours", func(t *testing.T) {
		t.Parallel()
		s := newFaultStore()
		s.millisecondTimes()
		s.honourCtx.Store(true)
		ctx := markSweep(t.Context())
		at := time.Date(2026, 1, 2, 3, 4, 5, 6_789_012, time.UTC)
		if err := s.Update(ctx, func(tx account.Tx) error {
			return tx.PutAuthFailure(ctx, account.FailureCount{Name: "a", Method: access.MethodPassword, Locked: true, LockedAt: at})
		}); err != nil {
			t.Fatalf("the sweep's Update: %v", err)
		}
		rec, _, err := s.mem.AuthFailure(t.Context(), account.FailureRef{Name: "a", Method: access.MethodPassword})
		if want := at.Truncate(time.Millisecond); err != nil || !rec.LockedAt.Equal(want) {
			t.Errorf("the sweep's stored LockedAt = %v, %v; want %v", rec.LockedAt, err, want)
		}
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if err := s.Update(ended, func(account.Tx) error { return nil }); !errors.Is(err, context.Canceled) {
			t.Errorf("the sweep's Update under an ended ctx = %v, want context.Canceled", err)
		}
	})
	t.Run("armed_sweep_calls_on_its_ctx", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			woken, ticked := sweepBranches(t, func(ctx context.Context) context.Context { return context.WithValue(ctx, sweepTag{}, true) }, nil)
			locked := "AppendLog " + string(account.EventMethodLocked)
			for _, phase := range []struct {
				name      string
				calls     []storeCall
				want, not []string
			}{
				{"the wake", woken, []string{"ListUsers", "UnreportedLocks", "PutAuthFailure", locked, "PruneAuthFailures"}, []string{"CleanupExpiredSessions", "UsersWaiting"}},
				{"the tick", ticked, []string{
					"SessionPolicy", "SessionsByUserID", "SetSessionPolicy", "CleanupExpiredSessions", "CleanupExpiredOneTimeTokens",
					"ClearRetiredAPIKeySecrets", "UnreportedLocks", "PutAuthFailure", locked, "PruneAuthFailures",
					"UsersWaiting", "UserByID", "DeleteUser", "AppendLog " + string(account.EventRegistrationExpired), "PruneLog",
				}, nil},
			} {
				var swept []string
				for _, c := range phase.calls {
					switch {
					case c.ctx.Value(sweepTag{}) != nil && c.name == "AppendLog":
						swept = append(swept, c.name+" "+c.arg)
					case c.ctx.Value(sweepTag{}) != nil:
						swept = append(swept, c.name)
					case c.ctx.Value(callerTag{}) == nil:
						t.Errorf("%s recorded %s on a ctx that is neither the sweep's nor the test's", phase.name, c.name)
					}
				}
				for _, name := range phase.want {
					if !slices.Contains(swept, name) {
						t.Errorf("%s's sweep calls = %q, want %s among them", phase.name, swept, name)
					}
				}
				for _, name := range phase.not {
					if slices.Contains(swept, name) {
						t.Errorf("%s's sweep calls = %q, want no %s: a wake runs the failure leg alone", phase.name, swept, name)
					}
				}
			}
		})
	})
	t.Run("fixture_marks_the_sweep", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var fs *faultStore
			woken, ticked := sweepBranches(t, nil, func(s *faultStore) { fs = s; s.failCall("PruneLog") })
			for _, c := range slices.Concat(woken, ticked) {
				if c.ctx.Value(callerTag{}) == nil {
					t.Errorf("the fault store recorded the sweep's %s (update %d): that branch's ctx lacks the fixture's mark", c.name, c.update)
				}
			}
			err := fs.Update(t.Context(), func(tx account.Tx) error {
				_, err := tx.PruneLog(t.Context(), account.LogPrune{Class: account.LogClassChange, Keep: 1, Limit: 1})
				return err
			})
			if !errors.Is(err, errFault) {
				t.Errorf("the test's PruneLog Update after the tick = %v, want the fault it armed", err)
			}
		})
	})
}

// callerTag and sweepTag mark a test's own ctx and its Service's sweep
// ctx, so a recorded call shows whose it is.
type (
	callerTag struct{}
	sweepTag  struct{}
)

// sweepBranches starts a Service over a fault store with sweep as its
// SweepContext (nil: the fixture's mark) and runs every sweep branch that
// calls the store only on data: the failure leg, woken before any tick,
// over an unreported lock, then a tick over seedLiveTick's records and log
// entries past LogMaxAge. arm, when set, runs just before the tick. It
// checks each branch's effect and returns the calls each phase recorded.
func sweepBranches(t *testing.T, sweep func(context.Context) context.Context, arm func(*faultStore)) (woken, ticked []storeCall) {
	t.Helper()
	fs := newFaultStore()
	src := newTimeoutSource(2*time.Hour, 24*time.Hour)
	p := newPW(t, pwOptions{
		store: fs, timeouts: src.get, hooks: account.Hooks{SweepContext: sweep},
		edit: func(c *account.Config) { withInterval(c); c.LogMaxAge = time.Hour },
	})
	lock := unreportedLock(t, p.fixture, "alice")
	fs.resetRecord()
	wakeFailureLeg(context.WithValue(t.Context(), callerTag{}, true), t, p.svc)
	reported(t, fs.mem, lock, "the woken failure leg")
	woken = fs.recorded()
	live := seedLiveTick(t, p.fixture, src)
	old := fill(t, fs.mem, account.LogClassChange, 2, time.Now().Add(-time.Hour-time.Second))
	fs.resetRecord()
	if arm != nil {
		arm(fs)
	}
	tick()
	live.check(t, fs.mem)
	if left := classSeqs(t, fs.mem, account.LogClassChange); slices.ContainsFunc(old, func(seq uint64) bool { return slices.Contains(left, seq) }) {
		t.Errorf("the change class after the tick = %v, want %v pruned", left, old)
	}
	return woken, fs.recorded()
}

func TestFaultStoreDescope(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*faultStore, access.Key) {
		s := newFaultStore()
		u := mustUser(t, s.mem, "alice", access.RoleAdmin)
		key := access.Key{UserID: u.ID, KeyHash: access.APIKeyHash("descope-key"), Scopes: []string{"read", "create_keys"}}
		if err := s.mem.CreateAPIKey(t.Context(), &key); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		return s, key
	}
	scopesIn := func(t *testing.T, tx account.Tx, key access.Key) [][]string {
		t.Helper()
		byUser, err := tx.ListAPIKeysByUserID(t.Context(), key.UserID)
		if err != nil {
			t.Fatalf("ListAPIKeysByUserID: %v", err)
		}
		all, err := tx.ListAPIKeys(t.Context())
		if err != nil {
			t.Fatalf("ListAPIKeys: %v", err)
		}
		byHash, found, err := tx.APIKeyByHash(t.Context(), key.KeyHash)
		if err != nil || !found {
			t.Fatalf("APIKeyByHash = %v, %v", found, err)
		}
		byID, found, err := tx.APIKeyByID(t.Context(), key.ID)
		if err != nil || !found {
			t.Fatalf("APIKeyByID = %v, %v", found, err)
		}
		return [][]string{byUser[0].Scopes, all[0].Scopes, byHash.Scopes, byID.Scopes}
	}
	has := func(views [][]string, scope string) []bool {
		out := make([]bool, len(views))
		for i, v := range views {
			out[i] = slices.Contains(v, scope)
		}
		return out
	}
	t.Run("serialized_orders", func(t *testing.T) {
		t.Parallel()
		s, key := setup(t)
		read, release := make(chan []bool, 1), make(chan struct{})
		before := make(chan error, 1)
		go func() {
			before <- s.Update(t.Context(), func(tx account.Tx) error {
				read <- has(scopesIn(t, tx, key), "create_keys")
				<-release
				return nil
			})
		}()
		got := <-read
		done := make(chan error, 1)
		go func() { done <- s.descope(t.Context(), key.ID, "create_keys") }()
		close(release)
		if err := <-before; err != nil {
			t.Fatalf("the earlier Update = %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("descope = %v", err)
		}
		if !slices.Equal(got, []bool{true, true, true, true}) {
			t.Errorf("the Update serialized before the de-scope read the scope as %v, want it in every view", got)
		}
		var after []bool
		if err := s.Update(t.Context(), func(tx account.Tx) error {
			after = has(scopesIn(t, tx, key), "create_keys")
			return nil
		}); err != nil {
			t.Fatalf("Update = %v", err)
		}
		if !slices.Equal(after, []bool{false, false, false, false}) {
			t.Errorf("the Update serialized after the de-scope read the scope as %v, want it in no view", after)
		}
		if got := has(scopesIn(t, s, key), "read"); !slices.Equal(got, []bool{true, true, true, true}) {
			t.Errorf("the scope left in place reads as %v, want it in every view", got)
		}
	})
	t.Run("failed_descope_keeps_scope", func(t *testing.T) {
		t.Parallel()
		s, key := setup(t)
		s.failWrite(1)
		if err := s.descope(t.Context(), key.ID, "create_keys"); !errors.Is(err, errFault) {
			t.Fatalf("failing descope = %v, want errFault", err)
		}
		if got := has(scopesIn(t, s, key), "create_keys"); !slices.Equal(got, []bool{true, true, true, true}) {
			t.Errorf("after a failed de-scope the scope reads as %v, want it in every view", got)
		}
	})
	t.Run("marked_descope_holds", func(t *testing.T) {
		t.Parallel()
		s, key := setup(t)
		s.failAfterApply()
		if err := s.descope(markSweep(t.Context()), key.ID, "create_keys"); err != nil {
			t.Fatalf("a marked sweep's descope = %v, want it committed", err)
		}
		if got := has(scopesIn(t, s, key), "create_keys"); !slices.Equal(got, []bool{false, false, false, false}) {
			t.Errorf("after a marked sweep's de-scope the scope reads as %v, want it in no view", got)
		}
		if !s.failApplied.Load() {
			t.Error("the marked sweep's Update took the after-apply fault the test armed")
		}
	})
	t.Run("single_calls_follow_commit", func(t *testing.T) {
		t.Parallel()
		s, key := setup(t)
		if got := has(scopesIn(t, s, key), "create_keys"); !slices.Equal(got, []bool{true, true, true, true}) {
			t.Fatalf("before the de-scope the single calls read %v, want the scope in every view", got)
		}
		if err := s.descope(t.Context(), key.ID, "create_keys"); err != nil {
			t.Fatalf("descope = %v", err)
		}
		if got := has(scopesIn(t, s, key), "create_keys"); !slices.Equal(got, []bool{false, false, false, false}) {
			t.Errorf("after the de-scope the single calls read %v, want the scope in no view", got)
		}
		if got := has(scopesIn(t, s.mem, key), "create_keys"); !slices.Equal(got, []bool{true, true, true, true}) {
			t.Errorf("the MemStore row reads %v, want the overlay to leave it unchanged", got)
		}
	})
}
