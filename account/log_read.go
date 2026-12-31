package account

import (
	"cmp"
	"context"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/jsonx"
)

// The SecurityLog page sizes.
const (
	DefaultLogPage = 50  // a LogFilter's zero Limit
	MaxLogPage     = 500 // the largest Limit, and the size of each store read
)

// maxSeq is the largest Seq a store assigns (rule 22: JSON's exact
// integer range).
const maxSeq = jsonx.MaxSafeInteger

// LogFilter narrows SecurityLog; the zero value is the newest DefaultLogPage
// entries of every kind, app entries included.
type LogFilter struct {
	Kinds               []EventKind // library or app kinds; nil is every kind
	AfterSeq, BeforeSeq uint64      // exclusive bounds; 0 is unbounded; neither sets the order
	UserID              int64       // the subject (Event.UserID); 0 is every entry
	ActorUserID         int64       // Event.Actor.UserID; 0 is any
	ActorKeyID          int64       // Event.Actor.KeyID; 0 is any
	Limit               int         // 0 is DefaultLogPage; at most MaxLogPage
	OldestFirst         bool        // ascending Seq; false is newest first
}

// LogPage is one SecurityLog answer: the matching entries, and every
// class's count and cap evictions, read from the same store as the page.
type LogPage struct {
	Entries []LogEntry
	Classes []LogClassStats // one per LogClasses() value; a class never written has zero counts
}

// SecurityLog returns the entries matching f, newest first, or oldest
// first when f.OldestFirst is set, at most f.Limit of them, and every
// class's stats, for a principal AdmitsSecurityLog admits. A refused
// principal never learns whether f is valid; an invalid f is a
// *LogFilterError, refused before any store read. It reads in one View,
// so it never waits on a commit.
func (s *Service) SecurityLog(ctx context.Context, p access.Principal, f LogFilter) (LogPage, error) {
	if err := s.AdmitsSecurityLog(ctx, p); err != nil {
		return LogPage{}, err
	}
	if err := f.check(); err != nil {
		return LogPage{}, err
	}
	var page LogPage
	if err := s.view(ctx, func(tx Tx) error {
		entries, err := readLog(ctx, tx, &f)
		if err != nil {
			return err
		}
		stats, err := tx.LogStats(ctx)
		page = LogPage{Entries: entries, Classes: everyClass(stats)}
		return err
	}); err != nil {
		return LogPage{}, err
	}
	return page, nil
}

// AdmitsSecurityLog answers nil for a principal SecurityLog admits, what
// Users admits: whoever has access.RightUsers and whose Policy
// allows OpListUsers; else the refusal SecurityLog answers it. In an app of one
// person it is access.RightAPIKeys, since nobody has access.RightUsers there. It asks the Policy
// and reads no store, so an app relaying accounts events may call it per
// event and per recipient.
func (s *Service) AdmitsSecurityLog(ctx context.Context, p access.Principal) error {
	right := access.RightUsers
	if s.singleUser {
		right = access.RightAPIKeys
	}
	if err := s.admitReader(p, right); err != nil {
		return err
	}
	return s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)})
}

func (f *LogFilter) check() error {
	switch {
	case f.Limit < 0 || f.Limit > MaxLogPage:
		return &LogFilterError{Reason: ReasonLogLimit}
	case f.AfterSeq > maxSeq || f.BeforeSeq > maxSeq ||
		(f.AfterSeq != 0 && f.BeforeSeq != 0 && f.AfterSeq+1 >= f.BeforeSeq):
		return &LogFilterError{Reason: ReasonLogRange}
	case slices.ContainsFunc(f.Kinds, unknownKind):
		return &LogFilterError{Reason: ReasonLogKind, Index: slices.IndexFunc(f.Kinds, unknownKind)}
	case f.UserID < 0 || f.ActorUserID < 0 || f.ActorKeyID < 0:
		return &LogFilterError{Reason: ReasonLogID}
	}
	return nil
}

func unknownKind(k EventKind) bool { return !slices.Contains(EventKinds(), k) && !isAppKind(string(k)) }

func (f *LogFilter) matches(e *LogEntry) bool {
	return (len(f.Kinds) == 0 || slices.Contains(f.Kinds, e.Event.Kind)) &&
		(f.UserID == 0 || e.Event.UserID == f.UserID) &&
		(f.ActorUserID == 0 || e.Event.Actor.UserID == f.ActorUserID) &&
		(f.ActorKeyID == 0 || e.Event.Actor.KeyID == f.ActorKeyID)
}

// readLog pages through tx in f's order from its bound, MaxLogPage entries
// a read, until f.Limit entries match or the range ends.
func readLog(ctx context.Context, tx Tx, f *LogFilter) ([]LogEntry, error) {
	limit := cmp.Or(f.Limit, DefaultLogPage)
	r := LogRange{UserID: f.UserID, AfterSeq: f.AfterSeq, BeforeSeq: f.BeforeSeq, Limit: MaxLogPage, Descending: !f.OldestFirst}
	out := []LogEntry{}
	for {
		page, err := tx.ListLog(ctx, r)
		if err != nil {
			return nil, err
		}
		if out = f.take(out, page, limit); len(out) == limit || len(page) < MaxLogPage {
			return out, nil
		}
		if last := page[len(page)-1].Event.Seq; r.Descending {
			r.BeforeSeq = last
		} else {
			r.AfterSeq = last
		}
	}
}

// take appends to out page's entries that match f, until out holds limit.
func (f *LogFilter) take(out, page []LogEntry, limit int) []LogEntry {
	for i := range page {
		if len(out) == limit {
			break
		}
		if f.matches(&page[i]) {
			out = append(out, page[i])
		}
	}
	return out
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
