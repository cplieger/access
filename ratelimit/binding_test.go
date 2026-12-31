package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// knownAttempt is one from the browser id of user 1 at the address ip.
func knownAttempt(ip, id string) Attempt {
	return Attempt{IP: ipOf(ip), Account: UserKey(1), Browser: id}
}

// TestKnownBrowserIsOutOfTheAccountsWindow: tries of a known browser are never
// in the window new browsers share, and never refused for it, whichever way
// each is settled. The IP window holds for both.
func TestKnownBrowserIsOutOfTheAccountsWindow(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.IP = Rate{Limit: 1000, Window: time.Hour}
	cfg.Account = Rate{Limit: 3, Window: time.Hour}
	fill := func(t *testing.T, l *Limiter) {
		t.Helper()
		for i := range 3 {
			admit(t, l, Attempt{IP: nthIP(i), Account: UserKey(1)}).Fail()
		}
		refuseIn(t, l, Attempt{IP: nthIP(3), Account: UserKey(1)}, "account")
	}
	t.Run("a full window of new browsers does not refuse it", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		fill(t, l)
		r := admit(t, l, knownAttempt("198.51.100.7", "b1"))
		if !r.Known() || r.Binding().Browser() != "b1" {
			t.Errorf("Known() = %t, Browser() = %q", r.Known(), r.Binding().Browser())
		}
		r.Succeed()
		refuseIn(t, l, Attempt{IP: nthIP(4), Account: UserKey(1)}, "account")
	})
	t.Run("its failures leave the window empty", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		for range 20 {
			admit(t, l, knownAttempt("198.51.100.7", "b1")).Fail()
		}
		admit(t, l, knownAttempt("198.51.100.7", "b1")).Cancel()
		fill(t, l)
	})
	t.Run("it does not fill its address, and a full one does not refuse it", func(t *testing.T) {
		t.Parallel()
		c := cfg
		c.IP.Limit = 1
		l, _ := newTest(t, c)
		shared := ipOf("198.51.100.7")
		admit(t, l, knownAttempt("198.51.100.7", "b1")).Fail()
		admit(t, l, Attempt{IP: shared, Account: UserKey(2)}).Fail()
		refuseIn(t, l, Attempt{IP: shared, Account: UserKey(1)}, "ip")
		admit(t, l, knownAttempt("198.51.100.7", "b1")).Succeed()
		refuseIn(t, l, Attempt{IP: shared, Account: UserKey(1)}, "ip")
	})
}

// TestAttemptBinding: a later step counts as a known browser's only on the
// browser and the account of its first step, never after a new browser's, and
// a first step as whatever its caller found.
func TestAttemptBinding(t *testing.T) {
	t.Parallel()
	alice, bob := UserKey(1), UserKey(2)
	for _, tc := range []struct {
		name         string
		first, later string // the browser each step names
		acct         Account
		zero         bool // the later step passes the zero Binding
		want         bool
	}{
		{name: "the same browser", first: "b1", later: "b1", acct: alice, want: true},
		{name: "another browser of the user", first: "b1", later: "b2", acct: alice},
		{name: "the same browser for another user", first: "b1", later: "b1", acct: bob},
		{name: "no browser any more", first: "b1", acct: alice},
		{name: "a known browser after a new one", later: "b1", acct: alice},
		{name: "a name nobody has", first: "b1", later: "b1", acct: NameKey("alice")},
		{name: "an identity", first: "b1", later: "b1", acct: IdentityKey(access.OIDCIdentity{Issuer: "https://idp.example", Subject: "1"})},
		{name: "a first step", later: "b1", acct: alice, zero: true, want: true},
		{name: "a first step on a name nobody has", later: "b1", acct: NameKey("alice"), zero: true},
		{name: "a first step on no account", later: "b1", zero: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, _ := newTest(t, testConfig())
			first := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: alice, Browser: tc.first})
			first.Cancel()
			binding := first.Binding()
			if binding == (Binding{}) || binding.Known() != (tc.first != "") {
				t.Fatalf("the first step's Binding = %+v, want one set, known exactly when its browser is", binding)
			}
			if tc.zero {
				binding = Binding{}
			}
			r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: tc.acct, Browser: tc.later, Binding: binding})
			defer r.Cancel()
			if r.Known() != tc.want {
				t.Errorf("Known() = %t, want %t", r.Known(), tc.want)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if counted := len(l.account.windows) == 1; counted != (!tc.want && !tc.acct.isZero()) {
				t.Errorf("counted in the account's window: %t, known: %t", counted, tc.want)
			}
		})
	}
}

// TestKnown pins the window of each known browser: it counts
// each sign-in, success or not, refuses past its limit without counting, and
// frees one place at a time.
func TestKnown(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Known = Rate{Limit: 3, Window: time.Minute}
	want := func(t *testing.T, l *Limiter, browser string, room bool) {
		t.Helper()
		if got := l.Known(browser); got != room {
			t.Fatalf("Known(%s) = %t, want %t", browser, got, room)
		}
	}
	t.Run("one window for each browser", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		for range 3 {
			want(t, l, "b1", true)
			clk.advance(10 * time.Second)
		}
		want(t, l, "b1", false)
		want(t, l, "b2", true)
		clk.advance(29 * time.Second)
		want(t, l, "b1", false)
		clk.advance(time.Second)
		want(t, l, "b1", true)
		want(t, l, "b1", false)
	})
	t.Run("a refused one counts nothing", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		for range 3 {
			want(t, l, "b1", true)
		}
		clk.advance(30 * time.Second)
		for range 5 {
			want(t, l, "b1", false)
		}
		clk.advance(30 * time.Second)
		for range 3 {
			want(t, l, "b1", true)
		}
	})
	t.Run("a sign-in forgives none of it", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		for range 3 {
			want(t, l, "b1", true)
			admit(t, l, knownAttempt("192.0.2.1", "b1")).Succeed()
		}
		want(t, l, "b1", false)
	})
	t.Run("concurrent ones admit exactly the limit", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		var admitted atomic.Int64
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				if l.Known("b1") {
					admitted.Add(1)
				}
			})
		}
		wg.Wait()
		if got := admitted.Load(); got != 3 {
			t.Errorf("64 concurrent ones admitted %d, want 3", got)
		}
	})
}
