package account_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// appendEvents appends one entry per event straight through s, in order,
// signed_in in the session class and every other kind in the change class,
// and returns their Seqs.
func appendEvents(t testing.TB, s account.Store, evs ...account.Event) []uint64 {
	t.Helper()
	var seqs []uint64
	err := s.Update(t.Context(), func(tx account.Tx) error {
		seqs = make([]uint64, 0, len(evs))
		for _, ev := range evs {
			e := account.LogEntry{At: time.Now().Truncate(time.Millisecond), Class: account.LogClassChange, Event: ev}
			if ev.Kind == account.EventSignedIn {
				e.Class = account.LogClassSession
			}
			if err := tx.AppendLog(t.Context(), &e); err != nil {
				return err
			}
			seqs = append(seqs, e.Event.Seq)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return seqs
}

// pageSeqs is the Seqs of a page's entries, in page order.
func pageSeqs(page account.LogPage) []uint64 {
	seqs := make([]uint64, 0, len(page.Items))
	for i := range page.Items {
		seqs = append(seqs, page.Items[i].Event.Seq)
	}
	return seqs
}

// pick is the Seqs at the given positions of seqs.
func pick(seqs []uint64, at ...int) []uint64 {
	out := make([]uint64, 0, len(at))
	for _, i := range at {
		out = append(out, seqs[i])
	}
	return out
}

// logReads is the names of the log reads among calls.
func logReads(calls []storeCall) []string {
	var names []string
	for _, c := range calls {
		if c.name == "ListLog" || c.name == "LogStats" {
			names = append(names, c.name)
		}
	}
	return names
}

func filterReason(err error) string {
	if fe, ok := errors.AsType[*account.LogFilterError](err); ok && errors.Is(err, account.ErrLogFilterInvalid) {
		return fe.Reason
	}
	return ""
}

func TestSecurityLog(t *testing.T) {
	t.Parallel()
	t.Run("gate", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, keyOptions(options{}, nil))
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		user := mustUser(t, f.mem, "alice", access.RoleUser)
		for _, tc := range []struct {
			p    func(t *testing.T) access.Principal
			want error
			name string
		}{
			{name: "admin_session", p: func(t *testing.T) access.Principal {
				return f.sessionPrincipal(t, admin, time.Now())
			}},
			{name: "admin_scope_key", p: func(t *testing.T) access.Principal { return f.keyPrincipal(t, admin, scopeAdmin) }},
			{name: "user_session", want: account.ErrPolicyRefused, p: func(t *testing.T) access.Principal {
				return f.sessionPrincipal(t, user, time.Now())
			}},
			{name: "key_without_scope", want: account.ErrScopeRequired, p: func(t *testing.T) access.Principal { return f.keyPrincipal(t, admin, scopeUsers) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := f.svc.SecurityLog(t.Context(), tc.p(t), account.LogFilter{}, account.PageRequest{})
				if (tc.want == nil && err != nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
					t.Errorf("SecurityLog = %v, want %v", err, tc.want)
				}
			})
		}
	})
	t.Run("gate_before_validation", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		user := mustUser(t, f.mem, "alice", access.RoleUser)
		p := f.sessionPrincipal(t, user, time.Now())
		if _, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{UserID: -1}, account.PageRequest{Limit: -1}); !errors.Is(err, account.ErrPolicyRefused) || errors.Is(err, account.ErrLogFilterInvalid) || errors.Is(err, account.ErrPageLimit) {
			t.Errorf("a non-admin's invalid filter and limit = %v, want ErrPolicyRefused and neither refusal of them", err)
		}
	})
	t.Run("rules_invalid", func(t *testing.T) {
		t.Parallel()
		var invalid atomic.Bool
		fs := newFaultStore()
		f := newFixture(t, options{store: fs, rules: func() account.Rules {
			if invalid.Load() {
				return account.Rules{Breach: account.BreachFailOpen}
			}
			return account.Rules{}
		}})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		fs.resetRecord()
		if _, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{}); err != nil {
			t.Fatalf("SecurityLog under valid Rules = %v", err)
		}
		if got := logReads(fs.recorded()); !slices.Equal(got, []string{"ListLog", "LogStats"}) {
			t.Fatalf("log reads under valid Rules = %v, want [ListLog LogStats]; the counting store does not see them", got)
		}
		invalid.Store(true)
		fs.resetRecord()
		_, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{})
		if _, ok := errors.AsType[*account.RulesError](err); !ok || !errors.Is(err, account.ErrRulesInvalid) {
			t.Errorf("SecurityLog under invalid Rules = %v, want a *RulesError matching ErrRulesInvalid", err)
		}
		if got := logReads(fs.recorded()); len(got) != 0 {
			t.Errorf("SecurityLog under invalid Rules read %v, want no log read", got)
		}
	})
	t.Run("filters", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		seqs := appendEvents(t, f.mem,
			account.Event{Kind: account.EventUserCreated, UserID: 1, Actor: account.EventActor{UserID: 9}},
			account.Event{Kind: account.EventKeyMinted, UserID: 2, Actor: account.EventActor{UserID: 9, KeyID: 5}},
			account.Event{Kind: account.EventSignedIn, UserID: 1},
			account.Event{Kind: "app.x", Actor: account.EventActor{UserID: 2, SessionID: "s"}},
			account.Event{Kind: account.EventUserCreated, UserID: 2, Actor: account.EventActor{UserID: 1}},
		)
		for _, tc := range []struct {
			name string
			f    account.LogFilter
			want []int // positions in seqs, in page order
			req  account.PageRequest
		}{
			{"zero", account.LogFilter{}, []int{4, 3, 2, 1, 0}, account.PageRequest{}},
			{"kind_library", account.LogFilter{Kinds: []account.EventKind{account.EventUserCreated}}, []int{4, 0}, account.PageRequest{}},
			{"kind_library_and_app", account.LogFilter{Kinds: []account.EventKind{account.EventKeyMinted, "app.x"}}, []int{3, 1}, account.PageRequest{}},
			{"user", account.LogFilter{UserID: 1}, []int{2, 0}, account.PageRequest{}},
			{"actor_user", account.LogFilter{ActorUserID: 9}, []int{1, 0}, account.PageRequest{}},
			{"actor_key", account.LogFilter{ActorKeyID: 5}, []int{1}, account.PageRequest{}},
			{"oldest_first", account.LogFilter{OldestFirst: true}, []int{0, 1, 2, 3, 4}, account.PageRequest{}},
			{"limit", account.LogFilter{}, []int{4, 3}, account.PageRequest{Limit: 2}},
			{"limit_oldest_first", account.LogFilter{OldestFirst: true}, []int{0, 1}, account.PageRequest{Limit: 2}},
			{"together", account.LogFilter{Kinds: []account.EventKind{account.EventUserCreated, account.EventKeyMinted}, ActorUserID: 9, UserID: 2}, []int{1}, account.PageRequest{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				page, err := f.svc.SecurityLog(t.Context(), p, tc.f, tc.req)
				if err != nil {
					t.Fatalf("SecurityLog(%+v) = %v", tc.f, err)
				}
				if got, want := pageSeqs(page), pick(seqs, tc.want...); !slices.Equal(got, want) {
					t.Errorf("SecurityLog(%+v) = %v, want %v", tc.f, got, want)
				}
			})
		}
	})
	t.Run("zero_filter_newest_page", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		seqs := fill(t, f.mem, account.LogClassChange, 60, time.Now())
		page, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{})
		if err != nil {
			t.Fatalf("SecurityLog = %v", err)
		}
		want := slices.Clone(seqs[10:])
		slices.Reverse(want)
		if got := pageSeqs(page); !slices.Equal(got, want) {
			t.Errorf("zero filter = %v, want the newest 50 newest first %v", got, want)
		}
	})
	t.Run("validation", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		for _, tc := range []struct {
			name   string
			f      account.LogFilter
			reason string // "" accepted
		}{
			{"kind_library", account.LogFilter{Kinds: []account.EventKind{account.EventSignedIn}}, ""},
			{"kind_app", account.LogFilter{Kinds: []account.EventKind{"app.x"}}, ""},
			{"kind_unknown", account.LogFilter{Kinds: []account.EventKind{"app.x", "signed_out"}}, account.ReasonLogKind},
			{"kind_uppercase_app", account.LogFilter{Kinds: []account.EventKind{"App.x"}}, account.ReasonLogKind},
			{"user_negative", account.LogFilter{UserID: -1}, account.ReasonLogID},
			{"actor_user_negative", account.LogFilter{ActorUserID: -1}, account.ReasonLogID},
			{"actor_key_negative", account.LogFilter{ActorKeyID: -1}, account.ReasonLogID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fs.resetRecord()
				_, err := f.svc.SecurityLog(t.Context(), p, tc.f, account.PageRequest{})
				if tc.reason == "" {
					if err != nil {
						t.Errorf("SecurityLog(%+v) = %v, want nil", tc.f, err)
					}
					return
				}
				if filterReason(err) != tc.reason {
					t.Errorf("SecurityLog(%+v) = %v, want a *LogFilterError with Reason %q matching ErrLogFilterInvalid", tc.f, err, tc.reason)
				}
				if got := logReads(fs.recorded()); len(got) != 0 {
					t.Errorf("a refused filter read %v, want no log read", got)
				}
			})
		}
	})
	t.Run("page_limit", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		for _, tc := range []struct {
			want  error
			name  string
			limit int
		}{
			{name: "limit_max", limit: 200},
			{name: "limit_negative", limit: -1, want: account.ErrPageLimit},
			{name: "limit_above_max", limit: 201, want: account.ErrPageLimit},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fs.resetRecord()
				_, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{Limit: tc.limit})
				if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
					t.Errorf("SecurityLog(Limit %d) = %v, want %v", tc.limit, err, tc.want)
				}
				if got := logReads(fs.recorded()); tc.want != nil && len(got) != 0 {
					t.Errorf("a refused limit read %v, want no log read", got)
				}
			})
		}
	})
	t.Run("classes", func(t *testing.T) {
		t.Parallel()
		t.Run("never_written_class", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			admin := mustUser(t, f.mem, "root", access.RoleAdmin)
			p := f.sessionPrincipal(t, admin, time.Now())
			fill(t, f.mem, account.LogClassChange, 2, time.Now())
			page, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{})
			if err != nil {
				t.Fatalf("SecurityLog = %v", err)
			}
			want := []account.LogClassStats{{Class: account.LogClassChange, Count: 2}, {Class: account.LogClassSession}}
			if !slices.Equal(page.Classes, want) {
				t.Errorf("Classes = %+v, want %+v", page.Classes, want)
			}
		})
		t.Run("evicted", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{edit: withLogCaps(3, 2)})
			admin := mustUser(t, f.mem, "root", access.RoleAdmin)
			p := f.sessionPrincipal(t, admin, time.Now())
			createUsers(t, f, 5)
			page, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{})
			if err != nil {
				t.Fatalf("SecurityLog = %v", err)
			}
			want := []account.LogClassStats{{Class: account.LogClassChange, Count: 3, Evicted: 2}, {Class: account.LogClassSession}}
			if !slices.Equal(page.Classes, want) {
				t.Errorf("Classes = %+v, want %+v", page.Classes, want)
			}
			filtered, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{Kinds: []account.EventKind{account.EventSignedIn}}, account.PageRequest{})
			if err != nil {
				t.Fatalf("SecurityLog(filtered) = %v", err)
			}
			if len(filtered.Items) != 0 || !slices.Equal(filtered.Classes, page.Classes) {
				t.Errorf("filtered page %v Classes %+v, want no entries and the unfiltered Classes %+v", pageSeqs(filtered), filtered.Classes, page.Classes)
			}
		})
	})
	t.Run("store_errors", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"ListLog", "LogStats"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newFixture(t, options{store: fs})
				admin := mustUser(t, f.mem, "root", access.RoleAdmin)
				p := f.sessionPrincipal(t, admin, time.Now())
				fs.refuseCall(name, errFault)
				if _, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{}); !errors.Is(err, access.ErrAuthBackend) || !errors.Is(err, errFault) {
					t.Errorf("SecurityLog with a failing %s = %v, want access.ErrAuthBackend wrapping the store error", name, err)
				}
			})
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		if _, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{}); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("SecurityLog after Shutdown = %v, want ErrServiceClosed", err)
		}
	})
}

// TestSecurityLogPaging follows each order's cursors through a filtered
// log, each page held to httpwire's docs/wire.md "Pages" by walkPages.
func TestSecurityLogPaging(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	admin := mustUser(t, f.mem, "root", access.RoleAdmin)
	p := f.sessionPrincipal(t, admin, time.Now())
	evs := make([]account.Event, 120)
	for i := range evs {
		evs[i] = account.Event{Kind: account.EventUserCreated}
		if i%3 == 2 {
			evs[i].Kind = account.EventKeyMinted
		}
	}
	seqs := appendEvents(t, f.mem, evs...)
	var matches []uint64
	for i, s := range seqs {
		if i%3 == 2 {
			matches = append(matches, s)
		}
	}
	keys := []account.EventKind{account.EventKeyMinted}
	t.Run("newest_first", func(t *testing.T) {
		want := slices.Clone(matches)
		slices.Reverse(want)
		if got := walkLog(t.Context(), t, f.svc, p, account.LogFilter{Kinds: keys}, 10); !slices.Equal(got, want) {
			t.Errorf("pages together = %v, want every match once, newest first %v", got, want)
		}
	})
	t.Run("oldest_first", func(t *testing.T) {
		if got := walkLog(t.Context(), t, f.svc, p, account.LogFilter{Kinds: keys, OldestFirst: true}, 10); !slices.Equal(got, matches) {
			t.Errorf("pages together = %v, want every match once, oldest first %v", got, matches)
		}
	})
	t.Run("prune_between_pages", func(t *testing.T) {
		g := newFixture(t, options{})
		gadmin := mustUser(t, g.mem, "root", access.RoleAdmin)
		gp := g.sessionPrincipal(t, gadmin, time.Now())
		gseqs := appendEvents(t, g.mem, evs...)
		lf := account.LogFilter{Kinds: keys}
		first, err := g.svc.SecurityLog(t.Context(), gp, lf, account.PageRequest{Limit: 10})
		if err != nil || len(first.Items) != 10 {
			t.Fatalf("first page = %v, %v; want 10 entries", pageSeqs(first), err)
		}
		if err := g.mem.Update(t.Context(), func(tx account.Tx) error {
			_, err := tx.PruneLog(t.Context(), account.LogPrune{Class: account.LogClassChange, Keep: 60, Limit: 120})
			return err
		}); err != nil {
			t.Fatalf("PruneLog: %v", err)
		}
		var rest []uint64
		for cursor := first.NextCursor; cursor != ""; {
			got, err := g.svc.SecurityLog(t.Context(), gp, lf, account.PageRequest{Cursor: cursor, Limit: 10})
			if err != nil {
				t.Fatalf("SecurityLog = %v", err)
			}
			rest = append(rest, pageSeqs(got)...)
			cursor = got.NextCursor
		}
		var want []uint64
		for i := 119; i >= 60; i-- {
			if i%3 == 2 && gseqs[i] < pageSeqs(first)[9] {
				want = append(want, gseqs[i])
			}
		}
		if !slices.Equal(rest, want) {
			t.Errorf("pages after the prune = %v, want the kept matches below the first page %v", rest, want)
		}
	})
	t.Run("across_store_reads", func(t *testing.T) {
		// The log is read MaxSweepBatch entries at a time. The matches are
		// each full read's last entry and the next read's first, so a
		// continuation bound off by one either way duplicates or drops one.
		g := newFixture(t, options{})
		gadmin := mustUser(t, g.mem, "root", access.RoleAdmin)
		gp := g.sessionPrincipal(t, gadmin, time.Now())
		m := account.MaxSweepBatch
		big := make([]account.Event, 2*m+200)
		seams := []int{m - 1, m, 2*m - 1, 2 * m}
		for i := range big {
			big[i] = account.Event{Kind: account.EventUserCreated}
		}
		for _, i := range seams {
			big[i] = account.Event{Kind: account.EventKeyMinted, UserID: 7}
		}
		oldest := pick(appendEvents(t, g.mem, big...), seams...)
		for _, tc := range []struct {
			name   string
			lf     account.LogFilter
			newest bool
		}{
			{"kind_newest_first", account.LogFilter{Kinds: keys}, true},
			{"kind_oldest_first", account.LogFilter{Kinds: keys, OldestFirst: true}, false},
			{"user_newest_first", account.LogFilter{UserID: 7}, true},
			{"user_oldest_first", account.LogFilter{UserID: 7, OldestFirst: true}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				want := slices.Clone(oldest)
				if tc.newest {
					slices.Reverse(want)
				}
				if got := walkLog(t.Context(), t, g.svc, gp, tc.lf, 3); !slices.Equal(got, want) {
					t.Errorf("pages together = %v, want every seam match once, in order: %v", got, want)
				}
			})
		}
	})
}

// walkLog is every Seq SecurityLog answers for lf, following its cursors
// from the first page under limit, each page checked by walkPages.
func walkLog(ctx context.Context, tb fataler, svc *account.Service, p access.Principal, lf account.LogFilter, limit int) []uint64 {
	tb.Helper()
	return walkPages(tb, limit, func(req account.PageRequest) (account.Page[account.LogEntry], error) {
		page, err := svc.SecurityLog(ctx, p, lf, req)
		return page.Page, err
	}, func(e *account.LogEntry) uint64 { return e.Event.Seq })
}

// TestSecurityLogRefusesOwnKey: a key reads the security log only as an
// admin-scope key, never its own user's or its own entries through a
// filter, since a stream and the API are one surface (standard rule 3.11;
// ASVS 5.0 V8.2.2).
func TestSecurityLogRefusesOwnKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	for _, tc := range []struct {
		want   error
		name   string
		scopes []string
	}{
		{name: "no_scope", want: account.ErrScopeRequired},
		{name: "users_scope", want: account.ErrScopeRequired, scopes: []string{scopeUsers}},
		{name: "admin_scope_of_a_user", want: account.ErrPolicyRefused, scopes: []string{scopeAdmin}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := f.keyPrincipal(t, alice, tc.scopes...)
			appendEvents(t, f.mem, account.Event{Kind: account.EventKeyMinted, UserID: alice.ID, Actor: account.EventActor{UserID: alice.ID, KeyID: p.KeyID}})
			for name, filter := range map[string]account.LogFilter{
				"own_user": {UserID: alice.ID},
				"own_key":  {ActorKeyID: p.KeyID},
			} {
				if page, err := f.svc.SecurityLog(t.Context(), p, filter, account.PageRequest{}); !errors.Is(err, tc.want) || len(page.Items) != 0 {
					t.Errorf("%s: SecurityLog = %d entries, %v; want none and %v", name, len(page.Items), err, tc.want)
				}
			}
		})
	}
}
