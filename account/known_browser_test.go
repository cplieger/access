package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// byIDReads is the single UserByID calls fs recorded, outside any Update:
// the cookie's own reads.
func byIDReads(fs *faultStore) int {
	n := 0
	for _, c := range fs.recorded() {
		if c.name == "UserByID" && c.update == 0 {
			n++
		}
	}
	return n
}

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
// on the sealed user ID, charged before the cookie's read. Past it a try
// goes on as a new device with no cookie read, as a request without a
// cookie would, under the new-device limits; another account keeps its
// own window.
func TestTrustedWindowCountsEveryTry(t *testing.T) {
	t.Parallel()
	const limit = 3
	setup := func(t *testing.T, edit func(*ratelimit.Config)) (*pwFixture, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
			c.Trusted = ratelimit.Rate{Limit: limit, Window: time.Hour}
			if edit != nil {
				edit(c)
			}
		}})
		return p, fs, passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
	}
	browser := func(p *pwFixture, i int, u *access.User) account.Client {
		c := clientAt(i)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), access.Secret{})
		return c
	}
	// asNewDevice signs in with c and with a cookieless client of its
	// own address in turn, and wants the same store calls from both.
	asNewDevice := func(t *testing.T, p *pwFixture, fs *faultStore, c account.Client, i int) {
		t.Helper()
		fs.resetRecord()
		if _, err := p.login(t.Context(), c, "alice", goodPassword); err != nil {
			t.Fatalf("a try past the window = %v, want a sign-in as a new device", err)
		}
		past := callNames(fs.recorded())
		fs.resetRecord()
		if _, err := p.login(t.Context(), clientAt(i), "alice", goodPassword); err != nil {
			t.Fatalf("a sign-in without a cookie = %v", err)
		}
		if plain := callNames(fs.recorded()); !slices.Equal(past, plain) {
			t.Errorf("store calls past the window = %v, want a new device's %v", past, plain)
		}
	}
	t.Run("every_browser_and_every_answer", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, nil)
		bob := passwordUser(t, p.mem, p.hasher, "bob", goodPassword)
		if _, err := p.login(t.Context(), browser(p, 1, alice), "alice", goodPassword); err != nil {
			t.Fatalf("alice's first browser = %v, want a sign-in", err)
		}
		if _, err := p.login(t.Context(), browser(p, 2, alice), "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's second browser = %v, want ErrInvalidCredentials", err)
		}
		if _, err := p.login(t.Context(), browser(p, 3, alice), "bob", goodPassword); err != nil {
			t.Fatalf("alice's third browser typing bob = %v, want bob signed in", err)
		}
		asNewDevice(t, p, fs, browser(p, 4, alice), 5)
		fs.resetRecord()
		if _, err := p.login(t.Context(), browser(p, 6, bob), "bob", goodPassword); err != nil {
			t.Fatalf("bob's browser after alice's window filled = %v, want a sign-in", err)
		}
		if names := callNames(fs.recorded()); len(names) == 0 || names[0] != "UserByID" {
			t.Errorf("bob's browser made the store calls %v, want its own UserByID first", names)
		}
	})
	t.Run("a_cookie_that_no_longer_matches_charges_once_per_try", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, nil)
		c := browser(p, 1, alice)
		alice.Enabled = false
		if err := p.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		for i := range limit + 2 {
			fs.resetRecord()
			if _, err := p.login(t.Context(), c, "alice", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("a disabled account's cookie = %v, want ErrInvalidCredentials", err)
			}
			want := 0
			if i < limit {
				want = 1
			}
			if got := byIDReads(fs); got != want {
				t.Errorf("try %d read the cookie's user %d times, want %d: once inside the window, never past it", i+1, got, want)
			}
		}
	})
	t.Run("a_missing_user_still_costs_a_try", func(t *testing.T) {
		t.Parallel()
		p, fs, _ := setup(t, nil)
		c := clientAt(1)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(1<<40), access.Secret{})
		for i := range limit {
			fs.resetRecord()
			if _, err := p.login(t.Context(), c, "alice", goodPassword); err != nil {
				t.Fatalf("a missing user's cookie typing alice = %v, want alice signed in as a new device", err)
			}
			if names := callNames(fs.recorded()); len(names) == 0 || names[0] != "UserByID" || byIDReads(fs) != 1 {
				t.Errorf("try %d made the store calls %v, want the cookie's one UserByID first", i+1, names)
			}
		}
		asNewDevice(t, p, fs, c, 2)
	})
	t.Run("the_new_device_limits_apply_past_it", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, func(c *ratelimit.Config) {
			c.IP = ratelimit.Rate{Limit: 1, Window: time.Hour}
			c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
		})
		for i := range limit {
			if _, err := p.login(t.Context(), browser(p, 10+i, alice), "alice", goodPassword); err != nil {
				t.Fatalf("alice's browser %d = %v, want a sign-in", i, err)
			}
		}
		if _, err := p.login(t.Context(), clientAt(20), "carol", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the address's one attempt = %v, want ErrInvalidCredentials", err)
		}
		fs.resetRecord()
		_, err := p.login(t.Context(), browser(p, 20, alice), "alice", goodPassword)
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
			t.Errorf("a try past the window from a full IP = %v, want the IP's refusal", err)
		}
		if names := callNames(fs.recorded()); len(names) != 0 {
			t.Errorf("a try past the window from a full IP made the store calls %v, want none", names)
		}
		if _, err := p.login(t.Context(), clientAt(21), "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's one new-device failure = %v, want ErrInvalidCredentials", err)
		}
		_, err = p.login(t.Context(), browser(p, 22, alice), "alice", goodPassword)
		if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.AccountLimited {
			t.Errorf("a try past the window on a full new-device window = %v (reason %q), want the masked answer", err, failreason.Of(err))
		}
		if rec, _ := failureOf(t, p.mem, p.svc, "alice", access.MethodPassword, false); rec.Count != 1 {
			t.Errorf("alice's new-device record = %+v after the masked try, want its one failure alone", rec)
		}
	})
}
