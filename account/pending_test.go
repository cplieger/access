package account_test

import (
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// mustPut is c.Put, failing t on a refusal.
func mustPut(t testing.TB, c account.PendingCache, purpose account.PendingPurpose, u access.User, now time.Time) string {
	t.Helper()
	id, err := c.Put(purpose, u, now)
	if err != nil {
		t.Fatalf("Put(%d, user %d) = %v", purpose, u.ID, err)
	}
	return id
}

func TestPendingCache(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	user := func(id int64) access.User { return access.User{ID: id} }
	t.Run("ids", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		a, b := mustPut(t, c, account.PurposeRegistration, user(1), t0), mustPut(t, c, account.PurposeRegistration, user(2), t0)
		for _, id := range []string{a, b} {
			if raw, err := hex.DecodeString(id); err != nil || len(raw) != 32 {
				t.Errorf("ID %q is not 256 bits of hex", id)
			}
		}
		if a == b {
			t.Error("two entries share an ID")
		}
	})
	t.Run("single_use", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		id := mustPut(t, c, account.PurposeStepUp, user(7), t0)
		if u, ok := c.Take(id, account.PurposeStepUp, t0); !ok || u.ID != 7 {
			t.Fatalf("Take = %v, %t, want user 7", u, ok)
		}
		if _, ok := c.Take(id, account.PurposeStepUp, t0); ok {
			t.Error("a second Take of one ID succeeded")
		}
		if _, ok := c.Take("unknown", account.PurposeStepUp, t0); ok {
			t.Error("Take of an unknown ID succeeded")
		}
	})
	t.Run("purpose_mismatch", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		id := mustPut(t, c, account.PurposeAddPasskey, user(1), t0)
		if _, ok := c.Take(id, account.PurposeStepUp, t0); ok {
			t.Error("Take of another purpose succeeded")
		}
		if _, ok := c.Take(id, account.PurposeAddPasskey, t0); ok {
			t.Error("the entry survived a mismatched Take")
		}
	})
	t.Run("a_ticket_is_never_taken", func(t *testing.T) {
		t.Parallel()
		tickets := map[string]struct {
			kind, ceremony account.PendingPurpose
			put            func(c account.PendingCache) string
		}{
			"sign_in": {account.PurposeSignIn, account.PurposeSecondFactor, func(c account.PendingCache) string {
				return mustPut(t, c, account.PurposeSignIn, user(1), t0)
			}},
			"draft": {account.PurposeDraft, account.PurposeEnrolPasskey, func(c account.PendingCache) string {
				id, err := c.PutToken(account.PurposeDraft, access.NewHash("invite"), t0)
				if err != nil {
					t.Fatalf("PutToken = %v", err)
				}
				return id
			}},
			"registration_draft": {account.PurposeRegistrationDraft, account.PurposeEnrolPasskey, func(c account.PendingCache) string {
				return mustPut(t, c, account.PurposeRegistrationDraft, user(1), t0)
			}},
		}
		for name, tc := range tickets {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c := account.NewPendingCache(10)
				ticket := tc.put(c)
				ceremony, ok := c.PutOnTicket(ticket, tc.ceremony, user(1), t0)
				if !ok {
					t.Fatal("PutOnTicket refused a live ticket")
				}
				for _, purpose := range []account.PendingPurpose{tc.kind, tc.ceremony} {
					if _, ok := c.Take(ticket, purpose, t0); ok {
						t.Errorf("Take of the ticket as purpose %d succeeded", purpose)
					}
				}
				if !c.Peek(ticket, tc.kind, t0) || !c.Peek(ceremony, tc.ceremony, t0) {
					t.Error("a refused Take of the ticket removed it or its ceremony")
				}
			})
		}
	})
	t.Run("expiry_at_take", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		early := mustPut(t, c, account.PurposeRegistration, user(1), t0)
		late := mustPut(t, c, account.PurposeRegistration, user(2), t0)
		if _, ok := c.Take(early, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout-time.Nanosecond)); !ok {
			t.Error("Take just before the ceremony timeout failed")
		}
		if _, ok := c.Take(late, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout)); ok {
			t.Error("Take at the ceremony timeout succeeded")
		}
	})
	t.Run("expiry_at_insert", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		mustPut(t, c, account.PurposeRegistration, user(1), t0)
		mustPut(t, c, account.PurposeRegistration, user(2), t0.Add(time.Minute))
		mustPut(t, c, account.PurposeRegistration, user(3), t0.Add(access.PasskeyCeremonyTimeout))
		if n := c.Len(); n != 2 {
			t.Errorf("entries after a put at the first one's expiry = %d, want 2", n)
		}
		c.Prune(t0.Add(access.PasskeyCeremonyTimeout + time.Minute))
		if n := c.Len(); n != 1 {
			t.Errorf("entries after a prune = %d, want 1", n)
		}
	})
	t.Run("out_of_order_puts_keep_their_expiry", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		late := mustPut(t, c, account.PurposeRegistration, user(1), t0.Add(2*time.Second))
		early := mustPut(t, c, account.PurposeRegistration, user(2), t0)
		middle := mustPut(t, c, account.PurposeRegistration, user(3), t0.Add(time.Second))
		if !c.Peek(early, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout-time.Nanosecond)) || c.Peek(early, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout)) {
			t.Error("an entry put after a later one did not expire one ceremony timeout after its own put")
		}
		if _, ok := c.Take(late, account.PurposeRegistration, t0); !ok {
			t.Fatal("Take of the latest entry failed")
		}
		c.Prune(t0.Add(access.PasskeyCeremonyTimeout))
		if n := c.Len(); n != 1 || !c.Peek(middle, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout)) {
			t.Errorf("entries after the latest was taken and a prune at the earliest expiry = %d, want only the middle one", n)
		}
		c.Prune(t0.Add(access.PasskeyCeremonyTimeout + time.Second))
		if n := c.Len(); n != 0 {
			t.Errorf("entries after a prune at the last expiry = %d, want none", n)
		}
	})
	t.Run("a_full_list_retries_at_its_earliest_expiry", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(2)
		mustPut(t, c, account.PurposeRegistration, user(1), t0.Add(time.Second))
		mustPut(t, c, account.PurposeRegistration, user(2), t0)
		_, err := c.Put(account.PurposeRegistration, user(3), t0.Add(2*time.Second))
		requireFull(t, err, t0, t0.Add(2*time.Second), access.PasskeyCeremonyTimeout)
	})
	t.Run("refuses_at_max", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(3)
		ids := make([]string, 3)
		for i := range ids {
			ids[i] = mustPut(t, c, account.PurposeRegistration, user(int64(i)), t0.Add(time.Duration(i)*time.Second))
		}
		_, err := c.Put(account.PurposeRegistration, user(3), t0.Add(3*time.Second))
		requireFull(t, err, t0, t0.Add(3*time.Second), access.PasskeyCeremonyTimeout)
		for i, id := range ids {
			if _, ok := c.Take(id, account.PurposeRegistration, t0.Add(5*time.Second)); !ok {
				t.Errorf("entry %d is gone: a refused newcomer evicted it", i)
			}
		}
	})
	t.Run("service_bound", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			edit func(*account.Config)
			name string
			max  int
		}{
			{name: "max_pending_2", edit: func(c *account.Config) { c.MaxPending = 2 }, max: 2},
			{name: "default", max: 10000},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				c := account.PendingOf(newFixture(t, options{edit: tc.edit}).svc)
				for i := range tc.max {
					mustPut(t, c, account.PurposeRegistration, user(int64(i)), t0)
				}
				if _, err := c.Put(account.PurposeRegistration, user(int64(tc.max)), t0); !errors.Is(err, ratelimit.ErrRefused) {
					t.Errorf("entry %d past the bound = %v, want a *ratelimit.RefusedError", tc.max+1, err)
				}
				if n := c.Len(); n != tc.max {
					t.Errorf("entries = %d, want %d", n, tc.max)
				}
			})
		}
	})
}

func TestPendingCacheConcurrent(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	t.Run("no_double_take", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(1000)
		ids := make([]string, 200)
		for i := range ids {
			ids[i] = mustPut(t, c, account.PurposeRegistration, access.User{ID: int64(i)}, t0)
		}
		var taken [200]atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for i, id := range ids {
					if _, ok := c.Take(id, account.PurposeRegistration, t0); ok {
						taken[i].Add(1)
					}
				}
			})
		}
		wg.Wait()
		for i := range taken {
			if n := taken[i].Load(); n != 1 {
				t.Errorf("entry %d taken %d times, want once", i, n)
			}
		}
	})
	t.Run("flood_keeps_bound", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(100)
		var wg sync.WaitGroup
		var over atomic.Bool
		for g := range 16 {
			wg.Go(func() {
				for i := range 500 {
					id, _ := c.Put(account.PurposeRegistration, access.User{ID: int64(g*1000 + i)}, t0)
					if c.Len() > 100 {
						over.Store(true)
					}
					if i%3 == 0 {
						c.Take(id, account.PurposeRegistration, t0)
					}
				}
			})
		}
		wg.Wait()
		if over.Load() || c.Len() > 100 {
			t.Errorf("the cache exceeded its bound of 100 under a flood (now %d)", c.Len())
		}
	})
}

// TestPendingCacheLists checks the per-purpose cache: each list has
// its own lifetime and cap, a pending sign-in replaces its user's earlier
// one, and a user's sign-in drops through the index.
func TestPendingCacheLists(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	user := func(id int64) access.User { return access.User{ID: id} }
	t.Run("ceremonies_never_evict_a_sign_in", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(2)
		signIn := mustPut(t, c, account.PurposeSignIn, user(1), t0)
		for i := range 5 {
			_, _ = c.Put(account.PurposeRegistration, user(0), t0.Add(time.Duration(i)*time.Second)) // refused past the list's cap
		}
		if !c.Peek(signIn, account.PurposeSignIn, t0.Add(time.Minute)) {
			t.Error("a flood of ceremonies evicted a pending sign-in")
		}
	})
	t.Run("lifetimes", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		ceremony := mustPut(t, c, account.PurposeRegistration, user(0), t0)
		late := mustPut(t, c, account.PurposeSignIn, user(1), t0)
		early := mustPut(t, c, account.PurposeSignIn, user(2), t0)
		if _, ok := c.Take(ceremony, account.PurposeRegistration, t0.Add(access.PasskeyCeremonyTimeout)); ok {
			t.Error("a ceremony outlived PasskeyCeremonyTimeout")
		}
		if !c.Peek(early, account.PurposeSignIn, t0.Add(10*time.Minute-time.Nanosecond)) {
			t.Error("a pending sign-in died before its ten minutes")
		}
		if c.Peek(late, account.PurposeSignIn, t0.Add(10*time.Minute)) {
			t.Error("a pending sign-in outlived its ten minutes")
		}
	})
	t.Run("one_sign_in_per_user", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		old := mustPut(t, c, account.PurposeSignIn, user(1), t0)
		other := mustPut(t, c, account.PurposeSignIn, user(2), t0)
		fresh := mustPut(t, c, account.PurposeSignIn, user(1), t0)
		if c.Peek(old, account.PurposeSignIn, t0) {
			t.Error("a user's earlier pending sign-in survived a new one")
		}
		for name, id := range map[string]string{"fresh": fresh, "other user's": other} {
			if !c.Peek(id, account.PurposeSignIn, t0) {
				t.Errorf("the %s pending sign-in is gone", name)
			}
		}
	})
	t.Run("drop_user", func(t *testing.T) {
		t.Parallel()
		c := account.NewPendingCache(10)
		mine := mustPut(t, c, account.PurposeSignIn, user(1), t0)
		ceremony := mustPut(t, c, account.PurposeStepUp, user(1), t0)
		theirs := mustPut(t, c, account.PurposeSignIn, user(2), t0)
		c.DropUser(1)
		if c.Peek(mine, account.PurposeSignIn, t0) {
			t.Error("DropUser left the user's pending sign-in")
		}
		if !c.Peek(theirs, account.PurposeSignIn, t0) {
			t.Error("DropUser dropped another user's pending sign-in")
		}
		if _, ok := c.Take(ceremony, account.PurposeStepUp, t0); !ok {
			t.Error("DropUser dropped a ceremony")
		}
		if n := c.Len(); n != 1 {
			t.Errorf("entries after the drop and the take = %d, want the other user's pending sign-in alone", n)
		}
	})
}
