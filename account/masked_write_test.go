package account_test

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// sameFailure reports whether a and b hold the same record.
func sameFailure(a, b account.FailureCount) bool {
	return a.FailureRef == b.FailureRef && a.Count == b.Count && a.Locked == b.Locked &&
		a.LockedAt.Equal(b.LockedAt) && a.Unreported == b.Unreported
}

// TestMaskedWriteAndAllowance: a masked sign-in writes its record back with
// every field as read, lock metadata included, writes a zero-count row for
// a name with none, never locks, even a record already at FailureCap, and
// takes one allowance slot for its committed write.
func TestMaskedWriteAndAllowance(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{edit: noTick, limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
	}})
	ctx := t.Context()
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	passwordUser(t, p.mem, p.hasher, "carol@home", goodPassword)
	ref := func(name string) account.FailureRef {
		return account.FailureRef{Name: account.FailureName(p.svc, name), Method: access.MethodPassword}
	}
	lockedAt := time.Now().Truncate(time.Millisecond)
	for i, tc := range []struct {
		name   string
		stored *account.FailureCount // nil: no record before the masked attempt
	}{
		{"alice@home", &account.FailureCount{FailureRef: ref("alice@home"), Count: account.FailureCap}},
		{"carol@home", &account.FailureCount{FailureRef: ref("carol@home"), Count: account.FailureCap, Locked: true, LockedAt: lockedAt, Unreported: true}},
		{"nobody", nil},
	} {
		if _, err := p.login(ctx, clientAt(10+i), tc.name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != "" {
			t.Fatalf("%s's counted failure = %v, want ErrInvalidCredentials", tc.name, err)
		}
		want := account.FailureCount{FailureRef: ref(tc.name)}
		if tc.stored != nil {
			want = *tc.stored
			if err := p.mem.PutAuthFailure(ctx, want); err != nil {
				t.Fatalf("PutAuthFailure: %v", err)
			}
		} else if err := p.mem.DeleteAuthFailures(ctx, want.Name, []access.Method{access.MethodPassword}); err != nil {
			t.Fatalf("DeleteAuthFailures: %v", err)
		}
		used := account.AllowanceUsed(p.svc)
		if _, err := p.login(ctx, clientAt(50+i), tc.name, goodPassword); failreason.Of(err) != failreason.AccountLimited {
			t.Fatalf("%s past the full window = %v, want a masked attempt", tc.name, err)
		}
		if got, found := failureOf(t, p.mem, p.svc, tc.name, access.MethodPassword, false); !found || !sameFailure(got, want) {
			t.Errorf("%s's record after a masked attempt = (%+v, %t), want %+v: a masked write keeps the record as read and never locks", tc.name, got, found, want)
		}
		if got := account.AllowanceUsed(p.svc); got != used+1 {
			t.Errorf("%s: slots taken = %d after a masked attempt, want %d: one per committed write", tc.name, got, used+1)
		}
	}
}

// TestRebindDuringMaskedFloodStaysRebound: a masked sign-in reads its
// record and writes it back in its one count Update, so a new password
// set during a flood of them, which deletes the record, stays in force:
// no write-back of an older read restores the lock (the store's rule 5).
func TestRebindDuringMaskedFloodStaysRebound(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs, edit: noTick, limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
	}})
	ctx := t.Context()
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	trusted := localClient
	trusted.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
	pr, _ := p.signedInVia(t, u, access.MethodPassword)
	if _, err := p.login(ctx, clientAt(10), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("the failure that fills the window = %v, want ErrInvalidCredentials", err)
	}
	lockPassword(t, p.mem, p.svc, u, false)
	if _, err := p.login(ctx, clientAt(11), "alice@home", wrongPassword); failreason.Of(err) != failreason.AccountLimited {
		t.Fatalf("an attempt past the full window = %v, want a masked one", err)
	}
	calls := countUpdateCalls(fs)
	if i := slices.Index(calls, "AuthFailure"); i < 0 || !slices.Contains(calls[i+1:], "PutAuthFailure") {
		t.Fatalf("the masked attempt's count Update made %v, want the record's read and its write-back in it", calls)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 8 {
		wg.Go(func() {
			<-start
			for j := range 4 {
				if _, err := p.login(ctx, clientAt(20+4*i+j), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
					t.Errorf("a masked attempt = %v, want ErrInvalidCredentials", err)
				}
			}
		})
	}
	var setErr error
	wg.Go(func() {
		<-start
		_, setErr = p.svc.SetPassword(ctx, trusted, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword))
	})
	close(start)
	wg.Wait()
	if setErr != nil {
		t.Fatalf("SetPassword during the flood = %v", setErr)
	}
	if rec, found := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false); found && (rec.Locked || rec.Count != 0) {
		t.Errorf("alice's untrusted record after the flood and the new password = %+v, want none or a zero count: a write-back undid the new password", rec)
	}
}

// TestIPFillsDuringNameLookup: when the IP's window fills between CheckIP
// and the attempt, while the name is read, a fresh name and a name whose
// account window is full both answer the IP's refusal, never a masked
// wrong password that would tell them apart.
func TestIPFillsDuringNameLookup(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
		c.IP = ratelimit.Rate{Limit: 3, Window: time.Hour}
	}})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	if _, err := p.login(t.Context(), clientAt(10), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("the failure that fills alice's window = %v, want ErrInvalidCredentials", err)
	}
	for i, name := range []string{"nobody", "alice@home"} {
		c := clientAt(30 + i)
		fs.onRead(func(call string) {
			if call != "UserByUsername" {
				return
			}
			fs.onRead(nil)
			for range 3 {
				res, err := p.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP())})
				if err != nil {
					t.Errorf("filling the IP window: %v", err)
					return
				}
				res.Fail()
			}
		})
		_, err := p.login(t.Context(), c, name, goodPassword)
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
			t.Errorf("%s with the IP window filled during its lookup = %v, want the IP's refusal", name, err)
		}
	}
}
