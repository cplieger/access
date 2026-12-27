package accesstest

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access/account"
)

// logVariants are rule 22's broken stores and the log cases of rules 11, 18
// and 20.
var logVariants = map[string]variant{
	"log-seq-highest-live-plus-one": {
		make:  brokenTx(func(v vtx) account.Tx { return logHighestPlusOneStore{v} }),
		fails: []string{"rule_22_log/seq_never_reused"},
	},
	"log-seq-recomputed-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = recomputeLogSeq }),
		fails: []string{"rule_22_log/seq_never_reused_reopen", "rule_22_log/heads_reopen"}, only: true,
	},
	"log-rollback-consumes-seq": {
		make:  memVariant(func(m *MemStore) account.Store { return &rollbackConsumesSeqStore{m} }),
		fails: []string{"rule_22_log/seq_gapless"},
	},
	"log-seq-steps-two": {
		make:  brokenTx(func(v vtx) account.Tx { return seqStepsTwoStore{v} }),
		fails: []string{"rule_22_log/seq_gapless"},
	},
	"log-change-left-zero": {
		make:  brokenTx(func(v vtx) account.Tx { return changeLeftZeroStore{v} }),
		fails: []string{"rule_22_log/change_assigned"},
	},
	"log-change-always-seq": {
		make:  brokenTx(func(v vtx) account.Tx { return changeAlwaysSeqStore{v} }),
		fails: []string{"rule_22_log/change_assigned"},
	},
	"log-head-highest-live": {
		make:  brokenTx(func(v vtx) account.Tx { return liveHeadStore{v} }),
		fails: []string{"rule_22_log/log_head"},
	},
	"log-end-head-any-kind": {
		make:  brokenTx(func(v vtx) account.Tx { return anyEndStore{v} }),
		fails: []string{"rule_22_log/end_head"},
	},
	"log-end-head-highest-live": {
		make:  brokenTx(func(v vtx) account.Tx { return liveEndStore{v} }),
		fails: []string{"rule_22_log/end_head"},
	},
	"log-end-head-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropEndHead }),
		fails: []string{"rule_22_log/heads_reopen"}, only: true,
	},
	"log-pruned-through-keep-only": {
		make:  brokenTx(func(v vtx) account.Tx { return keepOnlyThroughStore{v} }),
		fails: []string{"rule_22_log/pruned_through"},
	},
	"log-pruned-through-every-class": {
		make:  brokenTx(func(v vtx) account.Tx { return everyClassThroughStore{v} }),
		fails: []string{"rule_22_log/pruned_through"},
	},
	"log-pruned-through-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropPrunedThrough }),
		fails: []string{"rule_22_log/stats_reopen"}, only: true,
	},
	"log-append-survives-rollback": {
		make:  memVariant(func(m *MemStore) account.Store { return &rollbackKeepsLogStore{m} }),
		fails: []string{"rule_22_log/seq_rolled_back"},
	},
	"log-seq-before-lock": {
		make:  memVariant(func(m *MemStore) account.Store { return &seqBeforeLockStore{MemStore: m, seen: make(chan struct{})} }),
		fails: []string{"rule_22_log/seq_visible_in_order"},
	},
	"log-seq-past-json-bound": {
		make:  brokenTx(func(v vtx) account.Tx { return seqPastBoundStore{v} }),
		fails: []string{"rule_22_log/seq_bound"},
	},
	"log-list-always-descending": {
		make:  brokenTx(func(v vtx) account.Tx { return descendingListStore{v} }),
		fails: []string{"rule_22_log/list_range", "rule_22_log/seq_increasing"},
	},
	"log-list-includes-after": {
		make:  brokenTx(func(v vtx) account.Tx { return inclusiveAfterStore{v} }),
		fails: []string{"rule_22_log/list_range"},
	},
	"log-aliases-session-ids": {
		make: memVariant(func(m *MemStore) account.Store {
			k := &keptSessionIDs{kept: map[uint64][]string{}}
			return &txVariant{MemStore: m, wrap: func(v vtx) account.Tx { return aliasSessionIDsTx{v, k} }}
		}),
		fails: []string{"rule_22_log/list_copies"},
	},
	"log-drops-method": {
		make:  brokenTx(func(v vtx) account.Tx { return dropMethodStore{v} }),
		fails: []string{"rule_22_log/list_copies"},
	},
	"log-drops-key-label": {
		make:  brokenTx(func(v vtx) account.Tx { return dropKeyLabelStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"Event.KeyLabel"},
	},
	"log-drops-outside": {
		make:  brokenTx(func(v vtx) account.Tx { return dropOutsideStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"Event.Outside"},
	},
	"log-drops-refusal": {
		make:  brokenTx(func(v vtx) account.Tx { return dropRefusalStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"Event.Refusal"},
	},
	"log-prune-ignores-class": {
		make:  brokenTx(func(v vtx) account.Tx { return pruneEveryClassStore{v} }),
		fails: []string{"rule_22_log/prune_class"},
	},
	"log-keep-removes-newest": {
		make:  brokenTx(func(v vtx) account.Tx { return keepNewestStore{v} }),
		fails: []string{"rule_22_log/prune_keep"},
	},
	"log-before-inclusive": {
		make:  brokenTx(func(v vtx) account.Tx { return inclusiveBeforeStore{v} }),
		fails: []string{"rule_22_log/prune_before"},
	},
	"log-prune-ignores-limit": {
		make:  brokenTx(func(v vtx) account.Tx { return unlimitedPruneStore{v} }),
		fails: []string{"rule_22_log/prune_limit"},
	},
	"log-prune-keep-wins": {
		make:  brokenTx(func(v vtx) account.Tx { return keepWinsStore{v} }),
		fails: []string{"rule_22_log/prune_one_criterion"},
	},
	"log-stats-count-includes-evicted": {
		make:  brokenTx(func(v vtx) account.Tx { return countEvictedStore{v} }),
		fails: []string{"rule_22_log/stats_count"},
	},
	"log-noop-prune-writes-stats": {
		make:  brokenTx(func(v vtx) account.Tx { return noopPruneStatsStore{v} }),
		fails: []string{"rule_22_log/stats_count"},
	},
	"log-keep-not-evicted": {
		make:  brokenTx(func(v vtx) account.Tx { return keepUncountedStore{v} }),
		fails: []string{"rule_22_log/stats_evicted"},
	},
	"log-before-evicts": {
		make:  brokenTx(func(v vtx) account.Tx { return beforeCountedStore{v} }),
		fails: []string{"rule_22_log/stats_evicted"},
	},
	"log-evicted-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropEvicted }),
		fails: []string{"rule_22_log/stats_reopen"}, only: true,
	},
	"log-delete-user-deletes-entries": {
		make:  brokenTx(func(v vtx) account.Tx { return userDropsLogStore{v} }),
		fails: []string{"rule_22_log/delete_user_keeps"},
	},
	"log-re-run-keeps-earlier-appends": {
		make:  faultStoreVariant(func(f *faultStore) account.Store { return &keptAppendsStore{f} }),
		fails: []string{"rule_22_log/seq_re_run"},
	},
	"log-user-agent-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropActorUserAgents }),
		fails: []string{"rule_20_fidelity/reopen"}, mention: []string{"LogEntry.ActorUserAgent"}, only: true,
	},
	"log-append-replaces-context": {
		make:  brokenTx(func(v vtx) account.Tx { return ownContextLogStore{v} }),
		fails: []string{"rule_18_context"},
	},
	"log-at-whole-seconds": {
		make:  brokenTx(func(v vtx) account.Tx { return secondsLogStore{v} }),
		fails: []string{"rule_11_time"},
	},
}

// logClauseVariants names, per rule 22 clause, the variants that must fail
// its subtest.
var logClauseVariants = map[string][]string{
	"seq_increasing":          {"log-list-always-descending"},
	"seq_visible_in_order":    {"log-seq-before-lock"},
	"seq_never_reused":        {"log-seq-highest-live-plus-one"},
	"seq_never_reused_reopen": {"log-seq-recomputed-on-reopen"},
	"seq_bound":               {"log-seq-past-json-bound"},
	"seq_rolled_back":         {"log-append-survives-rollback"},
	"seq_gapless":             {"log-rollback-consumes-seq", "log-seq-steps-two"},
	"change_assigned":         {"log-change-left-zero", "log-change-always-seq"},
	"log_head":                {"log-head-highest-live"},
	"end_head":                {"log-end-head-any-kind", "log-end-head-highest-live"},
	"heads_reopen":            {"log-seq-recomputed-on-reopen", "log-end-head-lost-on-reopen"},
	"pruned_through":          {"log-pruned-through-keep-only", "log-pruned-through-every-class"},
	"seq_re_run":              {"log-re-run-keeps-earlier-appends"},
	"list_range":              {"log-list-includes-after", "log-list-always-descending"},
	"list_copies":             {"log-aliases-session-ids", "log-drops-method"},
	"prune_class":             {"log-prune-ignores-class"},
	"prune_keep":              {"log-keep-removes-newest"},
	"prune_before":            {"log-before-inclusive"},
	"prune_limit":             {"log-prune-ignores-limit"},
	"prune_one_criterion":     {"log-prune-keep-wins"},
	"stats_count":             {"log-stats-count-includes-evicted", "log-noop-prune-writes-stats"},
	"stats_evicted":           {"log-keep-not-evicted", "log-before-evicts"},
	"stats_reopen":            {"log-evicted-lost-on-reopen", "log-pruned-through-lost-on-reopen"},
	"delete_user_keeps":       {"log-delete-user-deletes-entries"},
	"list_never_waits":        {"view-waits-on-update"},
}

// TestLogClausesRedChecked pins rule 22's clause table to the red-check
// variants: every clause names at least one variant, and each named variant
// must fail that clause's subtest.
func TestLogClausesRedChecked(t *testing.T) {
	t.Parallel()
	clauses := (&contract{}).logClauses()
	if len(logClauseVariants) != len(clauses) {
		t.Errorf("logClauseVariants has %d rows for %d clauses", len(logClauseVariants), len(clauses))
	}
	for _, cl := range clauses {
		if len(logClauseVariants[cl.name]) == 0 {
			t.Errorf("clause %s names no red-check variant", cl.name)
		}
		for _, name := range logClauseVariants[cl.name] {
			if v, ok := redCheckVariants()[name]; !ok || !slices.Contains(v.fails, "rule_22_log/"+cl.name) {
				t.Errorf("clause %s names variant %s, which does not fail rule_22_log/%s", cl.name, name, cl.name)
			}
		}
	}
}

// redCheckVariants is every variant TestStoreContractRedCheck runs.
func redCheckVariants() map[string]variant {
	all := maps.Clone(variants)
	maps.Copy(all, logVariants)
	maps.Copy(all, recordVariants)
	if len(all) != len(variants)+len(logVariants)+len(recordVariants) {
		panic("accesstest: a log or record variant reuses another variant's name")
	}
	return all
}

// edit changes t's state in place of a correct write.
func edit(t *memTx, fn func(s *state)) error {
	fn(t.s)
	return nil
}

// logHighestPlusOneStore lowers its Seq counter to the highest live Seq on
// every prune.
type logHighestPlusOneStore struct{ vtx }

func (s logHighestPlusOneStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	n, err := s.Tx.PruneLog(ctx, p)
	return n, errors.Join(err, edit(s.m, func(st *state) { *st = *recomputeLogSeq(st) }))
}

// recomputeLogSeq is a medium that recomputes its Seq counter from the
// highest live Seq on reopen.
func recomputeLogSeq(committed *state) *state {
	s := committed.clone()
	s.lastLog = 0
	for _, l := range s.log {
		for _, e := range l.entries {
			s.lastLog = max(s.lastLog, e.Event.Seq)
		}
	}
	return s
}

// rollbackKeepsLogStore appends an Update's entries even when its callback
// fails.
type rollbackKeepsLogStore struct{ *MemStore }

func (s *rollbackKeepsLogStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	var kept []account.LogEntry
	err := s.MemStore.Update(ctx, func(tx account.Tx) error {
		kept = nil
		return fn(&keepingTx{memTx: tx.(*memTx), kept: &kept})
	})
	if err != nil {
		for i := range kept {
			_ = s.MemStore.Update(ctx, func(tx account.Tx) error { return tx.AppendLog(ctx, &kept[i]) })
		}
	}
	return err
}

// seqBeforeLockStore reserves each Update's Seq before it takes the writer
// lock. Its first Update with a competitor holds between the reservation
// and the lock until a ListLog has returned a larger Seq, so that larger
// Seq is visible before the smaller one commits.
type seqBeforeLockStore struct {
	*MemStore
	seen     chan struct{}
	seenOnce sync.Once
	next     atomic.Uint64
	held     atomic.Uint64
	pending  atomic.Int64
	holdOnce atomic.Bool
}

func (s *seqBeforeLockStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	s.pending.Add(1)
	defer s.pending.Add(-1)
	seq := s.next.Add(1)
	if s.holdOnce.CompareAndSwap(false, true) && waitFor(100*time.Millisecond, func() bool { return s.pending.Load() > 1 }) {
		s.held.Store(seq)
		select {
		case <-s.seen:
		case <-time.After(5 * time.Second):
		}
	}
	return s.MemStore.Update(ctx, func(tx account.Tx) error {
		return fn(&reservedSeqTx{memTx: tx.(*memTx), seq: seq, next: &s.next})
	})
}

func (s *seqBeforeLockStore) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.View(ctx, func(tx account.Tx) error { return fn(seenListTx{tx, s}) })
}

// seenListTx's ListLog closes seen once it returns a Seq above the held one.
type seenListTx struct {
	account.Tx
	s *seqBeforeLockStore
}

func (t seenListTx) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	out, err := t.Tx.ListLog(ctx, r)
	if held := t.s.held.Load(); held != 0 && slices.ContainsFunc(out, func(e account.LogEntry) bool { return e.Event.Seq > held }) {
		t.s.seenOnce.Do(func() { close(t.s.seen) })
	}
	return out, err
}

// reservedSeqTx appends its first entry at the reserved Seq.
type reservedSeqTx struct {
	*memTx
	next *atomic.Uint64
	seq  uint64
}

func (t *reservedSeqTx) AppendLog(_ context.Context, e *account.LogEntry) error {
	seq := t.seq
	if seq == 0 {
		seq = t.next.Add(1)
	}
	t.seq = 0
	cp := cloneEntry(e)
	cp.Event.Seq = seq
	l := t.s.log[e.Class]
	l.entries = append(l.entries, cp)
	t.s.log[e.Class] = l
	e.Event.Seq = seq
	return nil
}

// seqPastBoundStore hands back Seqs above 2^53 − 1.
type seqPastBoundStore struct{ vtx }

func (s seqPastBoundStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	err := s.Tx.AppendLog(ctx, e)
	e.Event.Seq += maxID
	return err
}

// descendingListStore ignores Descending and always lists newest first.
type descendingListStore struct{ vtx }

func (s descendingListStore) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	r.Descending = true
	return s.Tx.ListLog(ctx, r)
}

// inclusiveAfterStore includes the entry at AfterSeq.
type inclusiveAfterStore struct{ vtx }

func (s inclusiveAfterStore) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	r.AfterSeq = max(r.AfterSeq, 1) - 1
	return s.Tx.ListLog(ctx, r)
}

// aliasSessionIDsTx keeps the caller's SessionIDs and returns them.
type aliasSessionIDsTx struct {
	vtx
	*keptSessionIDs
}

type keptSessionIDs struct {
	kept map[uint64][]string
	mu   sync.Mutex
}

func (s aliasSessionIDsTx) AppendLog(ctx context.Context, e *account.LogEntry) error {
	err := s.Tx.AppendLog(ctx, e)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kept[e.Event.Seq] = e.Event.SessionIDs
	return err
}

func (s aliasSessionIDsTx) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	out, err := s.Tx.ListLog(ctx, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range out {
		if ids, ok := s.kept[out[i].Event.Seq]; ok {
			out[i].Event.SessionIDs = ids
		}
	}
	return out, err
}

// dropMethodStore stores each entry without its Event.Method.
type dropMethodStore struct{ vtx }

func (s dropMethodStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	cp := cloneEntry(e)
	cp.Event.Method = ""
	err := s.Tx.AppendLog(ctx, &cp)
	e.Event.Seq = cp.Event.Seq
	return err
}

// dropKeyLabelStore stores each entry without its Event.KeyLabel.
type dropKeyLabelStore struct{ vtx }

func (s dropKeyLabelStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	cp := cloneEntry(e)
	cp.Event.KeyLabel = ""
	err := s.Tx.AppendLog(ctx, &cp)
	e.Event.Seq, e.Event.Change = cp.Event.Seq, cp.Event.Change
	return err
}

// dropOutsideStore stores each entry without its Event.Outside.
type dropOutsideStore struct{ vtx }

func (s dropOutsideStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	cp := cloneEntry(e)
	cp.Event.Outside = false
	err := s.Tx.AppendLog(ctx, &cp)
	e.Event.Seq, e.Event.Change = cp.Event.Seq, cp.Event.Change
	return err
}

// dropRefusalStore stores each entry without its Event.Refusal.
type dropRefusalStore struct{ vtx }

func (s dropRefusalStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	cp := cloneEntry(e)
	cp.Event.Refusal = ""
	err := s.Tx.AppendLog(ctx, &cp)
	e.Event.Seq, e.Event.Change = cp.Event.Seq, cp.Event.Change
	return err
}

// pruneEveryClassStore applies a prune to every class.
type pruneEveryClassStore struct{ vtx }

func (s pruneEveryClassStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	var total int
	for _, class := range account.LogClasses() {
		p.Class = class
		n, err := s.Tx.PruneLog(ctx, p)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// keepNewestStore's Keep prune removes the newest entries instead.
type keepNewestStore struct{ vtx }

func (s keepNewestStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	if p.Keep <= 0 || !p.Before.IsZero() {
		return s.Tx.PruneLog(ctx, p)
	}
	var n int
	err := edit(s.m, func(st *state) {
		l := st.log[p.Class]
		n = min(p.Limit, max(len(l.entries)-p.Keep, 0))
		l.entries = l.entries[:len(l.entries)-n]
		l.evicted += uint64(n)
		st.log[p.Class] = l
	})
	return n, err
}

// inclusiveBeforeStore's Before prune also removes an entry at Before.
type inclusiveBeforeStore struct{ vtx }

func (s inclusiveBeforeStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	if !p.Before.IsZero() {
		p.Before = p.Before.Add(time.Nanosecond)
	}
	return s.Tx.PruneLog(ctx, p)
}

// unlimitedPruneStore ignores Limit.
type unlimitedPruneStore struct{ vtx }

func (s unlimitedPruneStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	p.Limit = math.MaxInt
	return s.Tx.PruneLog(ctx, p)
}

// keepWinsStore applies Keep and ignores Before when both are set.
type keepWinsStore struct{ vtx }

func (s keepWinsStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	if p.Keep > 0 {
		p.Before = time.Time{}
	}
	return s.Tx.PruneLog(ctx, p)
}

// countEvictedStore counts evicted entries as held.
type countEvictedStore struct{ vtx }

func (s countEvictedStore) LogStats(ctx context.Context) ([]account.LogClassStats, error) {
	out, err := s.Tx.LogStats(ctx)
	for i := range out {
		out[i].Count += int(out[i].Evicted)
	}
	return out, err
}

// noopPruneStatsStore gives a class its stats row on any prune, one of a
// class that never held an entry included.
type noopPruneStatsStore struct{ vtx }

func (s noopPruneStatsStore) PruneLog(_ context.Context, p account.LogPrune) (int, error) {
	if _, ok := s.m.s.log[p.Class]; !ok {
		s.m.s.log[p.Class] = classLog{}
	}
	return s.m.pruneLog(p)
}

// keepUncountedStore's Keep prune does not raise Evicted.
type keepUncountedStore struct{ vtx }

func (s keepUncountedStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	n, err := s.Tx.PruneLog(ctx, p)
	if err != nil || p.Keep <= 0 {
		return n, err
	}
	return n, edit(s.m, func(st *state) {
		l := st.log[p.Class]
		l.evicted -= uint64(n)
		st.log[p.Class] = l
	})
}

// beforeCountedStore's Before prune raises Evicted too.
type beforeCountedStore struct{ vtx }

func (s beforeCountedStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	n, err := s.Tx.PruneLog(ctx, p)
	if err != nil || p.Before.IsZero() {
		return n, err
	}
	return n, edit(s.m, func(st *state) {
		l := st.log[p.Class]
		l.evicted += uint64(n)
		st.log[p.Class] = l
	})
}

// dropEvicted is a medium that never wrote the Evicted counters to disk.
func dropEvicted(committed *state) *state {
	s := committed.clone()
	for class, l := range s.log {
		l.evicted = 0
		s.log[class] = l
	}
	return s
}

// dropActorUserAgents is a medium that never wrote ActorUserAgent to disk.
func dropActorUserAgents(committed *state) *state {
	s := committed.clone()
	for class, l := range s.log {
		for i := range l.entries {
			l.entries[i].ActorUserAgent = ""
		}
		s.log[class] = l
	}
	return s
}

// userDropsLogStore's DeleteUser also deletes the entries naming the user.
type userDropsLogStore struct{ vtx }

func (s userDropsLogStore) DeleteUser(ctx context.Context, id int64) error {
	return errors.Join(s.Tx.DeleteUser(ctx, id), edit(s.m, func(st *state) {
		for class, l := range st.log {
			l.entries = slices.DeleteFunc(l.entries, func(e account.LogEntry) bool {
				return e.Event.UserID == id || e.Event.Actor.UserID == id
			})
			st.log[class] = l
		}
	}))
}

// keptAppendsStore re-appends, on each run of an Update's callback, every
// entry an earlier run of it appended.
type keptAppendsStore struct{ *faultStore }

func (s *keptAppendsStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	var kept []account.LogEntry
	return s.commit(func(tx *memTx) error {
		for i := range kept {
			if err := tx.AppendLog(ctx, new(cloneEntry(&kept[i]))); err != nil {
				return err
			}
		}
		return fn(&keepingTx{memTx: tx, kept: &kept})
	})
}

type keepingTx struct {
	*memTx
	kept *[]account.LogEntry
}

func (t *keepingTx) AppendLog(ctx context.Context, e *account.LogEntry) error {
	*t.kept = append(*t.kept, cloneEntry(e))
	return t.memTx.AppendLog(ctx, e)
}

// ownContextLogStore runs AppendLog on a context of its own, which it
// cancels when the caller's has ended, so it reports a cancellation that
// is not the caller's.
type ownContextLogStore struct{ vtx }

func (s ownContextLogStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	own, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	if ctx.Err() != nil {
		cancel()
	}
	if err := own.Err(); err != nil {
		return err
	}
	return s.Tx.AppendLog(own, e)
}

// secondsLogStore keeps LogEntry.At to whole seconds.
type secondsLogStore struct{ vtx }

func (s secondsLogStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	cp := cloneEntry(e)
	cp.At = cp.At.Truncate(time.Second)
	err := s.Tx.AppendLog(ctx, &cp)
	e.Event.Seq = cp.Event.Seq
	return err
}

// rollbackConsumesSeqStore spends one Seq for every Update whose callback
// fails, as a counter outside the transaction would.
type rollbackConsumesSeqStore struct{ *MemStore }

func (s *rollbackConsumesSeqStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	err := s.MemStore.Update(ctx, fn)
	if err != nil {
		_ = s.write(func(tx *memTx) (bool, error) { tx.s.lastLog++; return true, nil })
	}
	return err
}

// seqStepsTwoStore skips a Seq before each append.
type seqStepsTwoStore struct{ vtx }

func (s seqStepsTwoStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	return errors.Join(edit(s.m, func(st *state) { st.lastLog++ }), s.Tx.AppendLog(ctx, e))
}

// changeLeftZeroStore never assigns Change.
type changeLeftZeroStore struct{ vtx }

func (s changeLeftZeroStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	given := e.Event.Change
	err := s.Tx.AppendLog(ctx, e)
	if given == 0 {
		e.Event.Change = 0
		_ = edit(s.m, func(st *state) {
			l := st.log[e.Class]
			l.entries[len(l.entries)-1].Event.Change = 0
		})
	}
	return err
}

// changeAlwaysSeqStore sets Change to the Seq over a given one.
type changeAlwaysSeqStore struct{ vtx }

func (s changeAlwaysSeqStore) AppendLog(ctx context.Context, e *account.LogEntry) error {
	e.Event.Change = 0
	return s.Tx.AppendLog(ctx, e)
}

// liveSeqs is the largest Seq st holds, of the kinds keep accepts.
func liveSeqs(st *state, keep func(account.EventKind) bool) uint64 {
	var out uint64
	for _, l := range st.log {
		for i := range l.entries {
			if keep(l.entries[i].Event.Kind) {
				out = max(out, l.entries[i].Event.Seq)
			}
		}
	}
	return out
}

// liveHeadStore answers LogHead from the entries still held.
type liveHeadStore struct{ vtx }

func (s liveHeadStore) LogHead(context.Context) (uint64, error) {
	return liveSeqs(s.m.s, func(account.EventKind) bool { return true }), nil
}

// anyEndStore answers EndHead with LogHead.
type anyEndStore struct{ vtx }

func (s anyEndStore) EndHead(ctx context.Context) (uint64, error) { return s.LogHead(ctx) }

// liveEndStore answers EndHead from the ends still held.
type liveEndStore struct{ vtx }

func (s liveEndStore) EndHead(context.Context) (uint64, error) {
	return liveSeqs(s.m.s, func(k account.EventKind) bool {
		return k == account.EventSessionRevoked || k == account.EventUserSessionsRevoked
	}), nil
}

// dropEndHead is a medium that never wrote EndHead to disk.
func dropEndHead(committed *state) *state {
	s := committed.clone()
	s.lastEnd = 0
	return s
}

// keepOnlyThroughStore's Before prune leaves PrunedThrough.
type keepOnlyThroughStore struct{ vtx }

func (s keepOnlyThroughStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	before := s.m.s.log[p.Class].prunedThrough
	n, err := s.Tx.PruneLog(ctx, p)
	if p.Before.IsZero() {
		return n, err
	}
	return n, errors.Join(err, edit(s.m, func(st *state) {
		l := st.log[p.Class]
		l.prunedThrough = before
		st.log[p.Class] = l
	}))
}

// everyClassThroughStore raises every held class's PrunedThrough on a prune.
type everyClassThroughStore struct{ vtx }

func (s everyClassThroughStore) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	n, err := s.Tx.PruneLog(ctx, p)
	return n, errors.Join(err, edit(s.m, func(st *state) {
		through := st.log[p.Class].prunedThrough
		for class, l := range st.log {
			l.prunedThrough = max(l.prunedThrough, through)
			st.log[class] = l
		}
	}))
}

// dropPrunedThrough is a medium that never wrote PrunedThrough to disk.
func dropPrunedThrough(committed *state) *state {
	s := committed.clone()
	for class, l := range s.log {
		l.prunedThrough = 0
		s.log[class] = l
	}
	return s
}
