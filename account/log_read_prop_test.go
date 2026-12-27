package account_test

import (
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"pgregory.net/rapid"
)

// TestSecurityLogPagesEqualFilter appends a random log of up to
// 2*MaxSweepBatch+2 entries, follows SecurityLog's cursors under a random
// kind and user filter, limit and order, and requires the pages together
// to be every appended entry the filter matches, once, in the walk's
// order.
func TestSecurityLogPagesEqualFilter(t *testing.T) {
	kinds := []account.EventKind{account.EventUserCreated, account.EventKeyMinted, account.EventKeyRevoked}
	rapid.Check(t, func(rt *rapid.T) {
		// Whole store reads plus a rest: a walk of one, two or three reads is
		// equally likely, where one draw over the range favours small logs.
		n := rapid.IntRange(0, 1).Draw(rt, "fullReads")*account.MaxSweepBatch + rapid.IntRange(0, account.MaxSweepBatch+2).Draw(rt, "rest")
		evs := make([]account.Event, n)
		for i := range evs {
			evs[i] = account.Event{
				Kind:   rapid.SampledFrom(kinds).Draw(rt, "kind"),
				UserID: rapid.Int64Range(0, 2).Draw(rt, "user"),
			}
		}
		lf := account.LogFilter{UserID: rapid.Int64Range(0, 2).Draw(rt, "filterUser")}
		limit := rapid.IntRange(1, account.MaxPageLimit).Draw(rt, "limit")
		for _, k := range kinds {
			if rapid.Bool().Draw(rt, "filterKind "+string(k)) {
				lf.Kinds = append(lf.Kinds, k)
			}
		}
		lf.OldestFirst = rapid.Bool().Draw(rt, "oldestFirst")

		f := newFixture(t, options{})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		p := f.sessionPrincipal(t, admin, time.Now())
		seqs := appendEvents(t, f.mem, evs...)
		var want []uint64
		for i, ev := range evs {
			if (len(lf.Kinds) == 0 || slices.Contains(lf.Kinds, ev.Kind)) && (lf.UserID == 0 || ev.UserID == lf.UserID) {
				want = append(want, seqs[i])
			}
		}
		if !lf.OldestFirst {
			slices.Reverse(want)
		}
		got := walkLog(t.Context(), rt, f.svc, p, lf, limit)
		if !slices.Equal(got, want) {
			rt.Fatalf("pages together = %v, want every match once, in order: %v", got, want)
		}
	})
}
