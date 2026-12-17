package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// callNames is calls' store method names, in order.
func callNames(calls []storeCall) []string {
	names := make([]string, len(calls))
	for i, c := range calls {
		names[i] = c.name
	}
	return names
}

// TestForeignCookieNeverLooksUpTypedName pins the known-browser read: a
// device cookie that opens reads its own user by ID and never the typed
// name, so one account's cookie learns nothing of another name. A cookie
// that does not match goes on as a new device, from the IP check on, as no
// cookie would.
func TestForeignCookieNeverLooksUpTypedName(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*pwFixture, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: ipLimit(1)})
		alice := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		passwordUser(t, p.mem, p.hasher, "bob", goodPassword)
		return p, fs, alice
	}
	for _, typed := range []string{"bob", "nobody"} {
		t.Run("typing_"+typed+"_from_a_full_IP", func(t *testing.T) {
			t.Parallel()
			p, fs, alice := setup(t)
			if _, err := p.login(t.Context(), clientAt(1), "carol", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the IP's one attempt = %v, want ErrInvalidCredentials", err)
			}
			c := clientAt(1)
			c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), access.Secret{})
			fs.resetRecord()
			_, err := p.login(t.Context(), c, typed, goodPassword)
			if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
				t.Errorf("alice's cookie typing %s = %v, want the IP's refusal", typed, err)
			}
			if names := callNames(fs.recorded()); len(names) != 1 || names[0] != "UserByID" {
				t.Errorf("store calls = %v, want the cookie's own UserByID alone", names)
			}
		})
	}
	t.Run("a_matching_cookie_reads_no_name_first", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t)
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), access.Secret{})
		fs.resetRecord()
		if _, err := p.login(t.Context(), c, "alice", goodPassword); err != nil {
			t.Fatalf("alice's known browser = %v, want a sign-in", err)
		}
		calls := fs.recorded()
		if len(calls) == 0 || calls[0].name != "UserByID" {
			t.Fatalf("store calls = %v, want the cookie's UserByID first", callNames(calls))
		}
		for _, call := range calls {
			if call.name == "UserByUsername" && call.update == 0 {
				t.Errorf("store calls = %v: the known browser looked the name up outside the count", callNames(calls))
			}
		}
	})
	t.Run("a_foreign_cookie_signs_in_as_a_new_device", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), access.Secret{})
		if _, err := p.login(t.Context(), c, "bob", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's cookie typing a wrong password for bob = %v, want ErrInvalidCredentials", err)
		}
		untrusted, _ := failureOf(t, p.mem, p.svc, "bob", access.MethodPassword, false)
		if _, found := failureOf(t, p.mem, p.svc, "bob", access.MethodPassword, true); found || untrusted.Count != 1 {
			t.Errorf("bob's untrusted record = %+v, trusted record found = %t, want the failure counted as a new device's", untrusted, found)
		}
		c.Peer = clientAt(3).Peer // the IP's one attempt is spent
		in, err := p.login(t.Context(), c, "bob", goodPassword)
		if err != nil || in.User == nil || in.User.Username != "bob" {
			t.Fatalf("alice's cookie typing bob's password = %+v, %v, want bob signed in", in.User, err)
		}
	})
	t.Run("a_disabled_accounts_cookie_goes_on_as_a_new_device", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		alice.Enabled = false
		if err := p.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), access.Secret{})
		if _, err := p.login(t.Context(), c, "alice", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a disabled account's known browser = %v, want ErrInvalidCredentials", err)
		}
		untrusted, _ := failureOf(t, p.mem, p.svc, "alice", access.MethodPassword, false)
		if _, found := failureOf(t, p.mem, p.svc, "alice", access.MethodPassword, true); found || untrusted.Count != 1 {
			t.Errorf("untrusted record = %+v, trusted record found = %t, want the failure counted as a new device's", untrusted, found)
		}
	})
}

// TestTrustedWindowCountsEveryTry pins the account's Trusted window: every
// sign-in from a device cookie of one account, over all its browsers,
// successes, foreign names and a missing user included, shares one window
// on the sealed user ID, charged before the cookie's read. The try past it
// is refused before any store call; another account keeps its own window.
func TestTrustedWindowCountsEveryTry(t *testing.T) {
	t.Parallel()
	const limit = 3
	opts := pwOptions{limiter: func(c *ratelimit.Config) { c.Trusted = ratelimit.Rate{Limit: limit, Window: time.Hour} }}
	refusedBeforeReads := func(t *testing.T, fs *faultStore, err error, what string) {
		t.Helper()
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "trusted" || refused.RetryAfter <= 0 {
			t.Errorf("%s = %v, want the Trusted window's refusal", what, err)
		}
		if names := callNames(fs.recorded()); len(names) != 0 {
			t.Errorf("%s made the store calls %v, want none", what, names)
		}
	}
	t.Run("every_browser_and_every_answer", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		o := opts
		o.store = fs
		p := newPW(t, o)
		alice := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		bob := passwordUser(t, p.mem, p.hasher, "bob", goodPassword)
		browser := func(i int, u *access.User) account.Client {
			c := clientAt(i)
			c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), access.Secret{})
			return c
		}
		if _, err := p.login(t.Context(), browser(1, alice), "alice", goodPassword); err != nil {
			t.Fatalf("alice's first browser = %v, want a sign-in", err)
		}
		if _, err := p.login(t.Context(), browser(2, alice), "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's second browser = %v, want ErrInvalidCredentials", err)
		}
		if _, err := p.login(t.Context(), browser(3, alice), "bob", goodPassword); err != nil {
			t.Fatalf("alice's third browser typing bob = %v, want bob signed in", err)
		}
		fs.resetRecord()
		_, err := p.login(t.Context(), browser(4, alice), "alice", goodPassword)
		refusedBeforeReads(t, fs, err, "alice's fourth browser")
		if _, err := p.login(t.Context(), browser(5, bob), "bob", goodPassword); err != nil {
			t.Errorf("bob's browser after alice's window filled = %v, want a sign-in", err)
		}
	})
	t.Run("a_missing_user_still_costs_a_try", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		o := opts
		o.store = fs
		p := newPW(t, o)
		passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		c := clientAt(1)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(1<<40), access.Secret{})
		for range limit {
			if _, err := p.login(t.Context(), c, "alice", goodPassword); err != nil {
				t.Fatalf("a missing user's cookie typing alice = %v, want alice signed in as a new device", err)
			}
		}
		fs.resetRecord()
		_, err := p.login(t.Context(), c, "alice", goodPassword)
		refusedBeforeReads(t, fs, err, "a missing user's cookie past its window")
	})
}
