package account

import (
	"context"
	"encoding/binary"
	"slices"
	"strconv"

	"github.com/cplieger/access"
)

// LogFilter narrows SecurityLog; the zero value is every entry of every
// kind, app entries included, newest first. Kinds is a set: its order and
// repeats change neither the answer nor which cursors open.
type LogFilter struct {
	Kinds       []EventKind // library or app kinds; nil is every kind
	UserID      int64       // the subject (Event.UserID); 0 is every entry
	ActorUserID int64       // Event.Actor.UserID; 0 is any
	ActorKeyID  int64       // Event.Actor.KeyID; 0 is any
	OldestFirst bool        // ascending Seq; false is newest first
}

// LogPage is one SecurityLog answer: the req page of the matching entries,
// and every class's count and cap evictions, read in the same snapshot.
type LogPage struct {
	Classes []LogClassStats // one per LogClasses() value; a class never written has zero counts
	Page[LogEntry]
}

// SecurityLog answers the req page of the entries matching f, newest
// first, or oldest first when f.OldestFirst is set, and every class's
// stats, for a principal AdmitsSecurityLog admits. A refused principal
// never learns whether f or req is valid; an invalid f is a
// *LogFilterError, refused before any store read. It reads one snapshot
// and writes nothing.
func (s *Service) SecurityLog(ctx context.Context, p access.Principal, f LogFilter, req PageRequest) (LogPage, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.AdmitsSecurityLog(ctx, p); err != nil {
		return LogPage{}, err
	}
	if err := f.check(); err != nil {
		return LogPage{}, err
	}
	if err := req.check(); err != nil {
		return LogPage{}, err
	}
	kinds := slices.Compact(slices.Sorted(slices.Values(f.Kinds)))
	f.Kinds = kinds
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = string(k)
	}
	l := listing{op: "SecurityLog", owner: p.User.ID, order: "seq_desc", filters: map[string][]string{
		"kinds": names, "user": {strconv.FormatInt(f.UserID, 10)},
		"actor": {strconv.FormatInt(f.ActorUserID, 10)}, "actor_key": {strconv.FormatInt(f.ActorKeyID, 10)},
	}}
	key := func(e *LogEntry) []byte { return binary.BigEndian.AppendUint64(nil, ^e.Event.Seq) }
	if f.OldestFirst {
		l.order = "seq_asc"
		key = func(e *LogEntry) []byte { return binary.BigEndian.AppendUint64(nil, e.Event.Seq) }
	}
	var out LogPage
	err := s.update(ctx, func(tx Tx) error {
		entries, err := readLog(ctx, tx, &f)
		if err != nil {
			return err
		}
		if out.Page, err = pageOf(ctx, s, tx, &l, entries, key, req); err != nil {
			return err
		}
		stats, err := tx.LogStats(ctx)
		out.Classes = everyClass(stats)
		return err
	})
	if err != nil {
		return LogPage{}, err
	}
	return out, nil
}

// AdmitsSecurityLog answers nil for a principal SecurityLog admits, what
// Users admits: a session or an admin-scope key whose Policy allows
// OpListUsers; else the refusal SecurityLog answers it. It asks the Policy
// and reads no store, so an app relaying accounts events may call it per
// event and per recipient.
func (s *Service) AdmitsSecurityLog(ctx context.Context, p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.admitAdminScope(p); err != nil {
		return err
	}
	return s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)})
}

func (f *LogFilter) check() error {
	switch {
	case slices.ContainsFunc(f.Kinds, func(k EventKind) bool { return !slices.Contains(EventKinds(), k) && !isAppKind(string(k)) }):
		return &LogFilterError{Reason: ReasonLogKind}
	case f.UserID < 0 || f.ActorUserID < 0 || f.ActorKeyID < 0:
		return &LogFilterError{Reason: ReasonLogID}
	}
	return nil
}

func (f *LogFilter) matches(e *LogEntry) bool {
	return (len(f.Kinds) == 0 || slices.Contains(f.Kinds, e.Event.Kind)) &&
		(f.UserID == 0 || e.Event.UserID == f.UserID) &&
		(f.ActorUserID == 0 || e.Event.Actor.UserID == f.ActorUserID) &&
		(f.ActorKeyID == 0 || e.Event.Actor.KeyID == f.ActorKeyID)
}

// readLog is every entry of tx matching f, in ascending Seq, read
// MaxSweepBatch entries at a time.
func readLog(ctx context.Context, tx Tx, f *LogFilter) ([]LogEntry, error) {
	r := LogRange{Limit: MaxSweepBatch}
	out := []LogEntry{}
	for {
		page, err := tx.ListLog(ctx, r)
		if err != nil {
			return nil, err
		}
		for i := range page {
			if f.matches(&page[i]) {
				out = append(out, page[i])
			}
		}
		if len(page) < MaxSweepBatch {
			return out, nil
		}
		r.AfterSeq = page[len(page)-1].Event.Seq
	}
}

// everyClass is stats filled to one row per LogClasses value, in order.
func everyClass(stats []LogClassStats) []LogClassStats {
	out := make([]LogClassStats, 0, len(LogClasses()))
	for _, c := range LogClasses() {
		row := LogClassStats{Class: c}
		if i := slices.IndexFunc(stats, func(st LogClassStats) bool { return st.Class == c }); i >= 0 {
			row = stats[i]
		}
		out = append(out, row)
	}
	return out
}
