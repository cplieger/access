package account_test

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// from is a client at address, as a proxy that the app trusts names it.
func from(address string) account.Client {
	c := clientAt(1)
	c.Forwarded, c.Direct = netip.MustParseAddr(address), false
	return c
}

// The security standard's rule 1.4: while nobody has to have a second factor, every admin
// hears so, and hears who signed in from outside the home network.
func TestSecondFactorOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSF(t, secondFactorRule(false), pwOptions{limiter: manyTries, edit: withInterval})
		storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		want := func(when string, off account.FactorOff, name string) {
			t.Helper()
			got, err := f.svc.SecondFactorOff(t.Context())
			if err != nil || got.Username != name || !got.Since.Equal(off.Since) || !got.First.Equal(off.First) || !got.Last.Equal(off.Last) || got.UserID != off.UserID {
				t.Errorf("%s: SecondFactorOff = %+v, %v; want %+v by %q", when, got, err, off, name)
			}
		}
		in := func(address, name string) time.Time {
			t.Helper()
			time.Sleep(time.Hour)
			if _, err := f.login(t.Context(), from(address), name, goodPassword); err != nil {
				t.Fatalf("%s from %s = %v", name, address, err)
			}
			return time.Now().UTC().Truncate(time.Second)
		}
		since := time.Now()
		want("a new app", account.FactorOff{Since: since}, "")
		in("192.168.1.20", "alice@home")
		want("after a sign-in at home", account.FactorOff{Since: since}, "")
		first := in("203.0.113.9", "alice@home")
		want("after one from outside", account.FactorOff{Since: since, First: first, Last: first, UserID: alice.ID}, "alice@home")
		last := in("2001:db8::7", "bob@home")
		in("192.168.1.20", "bob@home")
		bob, _, err := f.mem.UserByUsername(t.Context(), "bob@home")
		if err != nil {
			t.Fatal(err)
		}
		want("after a second one, and one at home", account.FactorOff{Since: since, First: first, Last: last, UserID: bob.ID}, "bob@home")
		if err := f.mem.DeleteUser(t.Context(), bob.ID); err != nil {
			t.Fatal(err)
		}
		want("once the account is gone", account.FactorOff{Since: since, First: first, Last: last, UserID: bob.ID}, "")
		f.set(secondFactorRule(true))
		tick()
		want("with the factor on", account.FactorOff{}, "")
		f.set(secondFactorRule(false))
		tick()
		if got, err := f.svc.SecondFactorOff(t.Context()); err != nil || !got.Since.After(last) || !got.First.IsZero() || got.UserID != 0 {
			t.Errorf("off once more: %+v, %v; want it to begin anew", got, err)
		}
	})
}

// A store that had its policy before it had this record says it from the next start on.
func TestSecondFactorOffOfAStoreFromBefore(t *testing.T) {
	t.Parallel()
	store := newFaultStore()
	if err := accesstest.Direct(store).SetSessionPolicy(t.Context(), account.SessionPolicy{Timeouts: access.SessionTimeouts{Idle: 30 * time.Minute, TrustedIdle: 7 * 24 * time.Hour}}); err != nil {
		t.Fatal(err)
	}
	f := newSF(t, account.Rules{}, pwOptions{store: store, limiter: manyTries})
	if got, err := f.svc.SecondFactorOff(t.Context()); err != nil || got.Since.IsZero() {
		t.Errorf("SecondFactorOff = %+v, %v; want it off since the start", got, err)
	}
}

// An owner without a way in at home holds the rule back, and so the warning stays.
func TestSecondFactorOffWhileTheRuleWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSF(t, secondFactorRule(false), pwOptions{limiter: manyTries, edit: withInterval})
		root := storeHolding(t, f, "root@home", true, access.MethodPassword)
		if _, err := f.login(t.Context(), from("203.0.113.9"), "root@home", goodPassword); err != nil {
			t.Fatalf("sign-in = %v", err)
		}
		before, err := f.svc.SecondFactorOff(t.Context())
		if err != nil || before.UserID != root.u.ID {
			t.Fatalf("SecondFactorOff = %+v, %v; want root from outside", before, err)
		}
		f.set(secondFactorRule(true))
		tick()
		if got, err := f.svc.SecondFactorOff(t.Context()); err != nil || got != before {
			t.Errorf("while the rule waits: %+v, %v; want %+v", got, err, before)
		}
		sealTOTP(t, f.mem, f.sealer, root.u)
		tick()
		if got, err := f.svc.SecondFactorOff(t.Context()); err != nil || !got.Since.IsZero() {
			t.Errorf("once it is applied: %+v, %v; want nothing", got, err)
		}
	})
}

// RFC 1918, 4193, 6598, 4291 and 1122: what is not of the internet.
func TestASignInFromOutside(t *testing.T) {
	t.Parallel()
	for address, outside := range map[string]bool{
		"10.0.0.7": false, "172.18.0.1": false, "192.168.178.20": false, "127.0.0.1": false, "169.254.7.7": false, "100.64.0.9": false,
		"fd12::7": false, "fe80::7": false, "::1": false, "::ffff:192.168.1.7": false,
		"203.0.113.9": true, "100.128.0.1": true, "172.32.0.1": true, "2001:db8::7": true, "::ffff:203.0.113.9": true,
	} {
		t.Run(address, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{limiter: manyTries})
			passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			if _, err := f.login(t.Context(), from(address), "alice@home", goodPassword); err != nil {
				t.Fatalf("sign-in = %v", err)
			}
			if got, err := f.svc.SecondFactorOff(t.Context()); err != nil || got.First.IsZero() == outside {
				t.Errorf("SecondFactorOff = %+v, %v; want it counted as outside: %t", got, err, outside)
			}
		})
	}
}
