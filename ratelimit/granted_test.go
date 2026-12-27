package ratelimit

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestGrantedCookie pins an admin code redemption's cookie: the granted flag,
// the account's current device generation and a one-hour seal. A normal
// cookie of the account under that generation is kept (the zero answer); any
// other cookie is replaced, a granted one of the account keeping its device
// ID; and DeviceCookie at the first completed sign-in replaces a granted
// cookie with a normal 180-day cookie of the same device. Its Binding trusts
// the cookie left, kept or granted, and no other.
func TestGrantedCookie(t *testing.T) {
	t.Parallel()
	alice, bob := UserKey(1), UserKey(2)
	grant := func(l *Limiter, acct Account, generation uint64, presented access.Secret) access.Secret {
		g, _ := l.GrantedCookie(acct, generation, presented)
		return g
	}
	granted := func(t *testing.T, l *Limiter, at time.Time, cookie access.Secret) sealedDevice {
		t.Helper()
		d, ok := l.openDevice(alice, 4, cookie, at)
		if !ok || !d.granted {
			t.Fatalf("cookie opens to %+v, %t at %v; want a granted cookie of alice at generation 4", d, ok, at)
		}
		return d
	}
	t.Run("granted, under the generation, for an hour", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		g := grant(l, alice, 4, access.Secret{})
		granted(t, l, clk.now(), g)
		granted(t, l, t0.Add(time.Hour-time.Nanosecond), g)
		if _, ok := l.openDevice(alice, 4, g, t0.Add(time.Hour)); ok {
			t.Error("a granted cookie opens at its hour")
		}
		if _, ok := l.openDevice(alice, 3, g, clk.now()); ok {
			t.Error("a granted cookie opens under another generation")
		}
		if id, generation, ok := l.KnownBrowser(g); id != 1 || generation != 4 || !ok {
			t.Errorf("KnownBrowser = (%d, %d, %t), want (1, 4, true)", id, generation, ok)
		}
	})
	t.Run("a normal cookie of the account at the generation is kept", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		if got := grant(l, alice, 4, l.DeviceCookie(alice, 4, access.Secret{})); !got.IsZero() {
			t.Error("GrantedCookie replaced a normal cookie of the account at its generation")
		}
	})
	t.Run("any other cookie gets a new device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		for name, cookie := range map[string]access.Secret{
			"an older generation's":     l.DeviceCookie(alice, 3, access.Secret{}),
			"another account's":         l.DeviceCookie(bob, 4, access.Secret{}),
			"another account's granted": grant(l, bob, 4, access.Secret{}),
		} {
			old, _ := l.openCookie(cookie, clk.now())
			if d := granted(t, l, clk.now(), grant(l, alice, 4, cookie)); d.id == old.id {
				t.Errorf("%s cookie: the granted cookie kept its device ID", name)
			}
		}
	})
	t.Run("a granted cookie of the account keeps its device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		first := grant(l, alice, 4, access.Secret{})
		clk.advance(30 * time.Minute)
		again := grant(l, alice, 4, first)
		if granted(t, l, clk.now(), again).id != granted(t, l, clk.now(), first).id {
			t.Error("a second redemption changed the granted cookie's device ID")
		}
		granted(t, l, clk.now().Add(time.Hour-time.Nanosecond), again)
	})
	t.Run("the first completed sign-in makes it a normal cookie of the same device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		g := grant(l, alice, 4, access.Secret{})
		n := l.DeviceCookie(alice, 4, g)
		d, ok := l.openDevice(alice, 4, n, t0.Add(deviceLifetime-time.Nanosecond))
		if !ok || d.granted || d.id != granted(t, l, clk.now(), g).id {
			t.Errorf("DeviceCookie on a granted cookie = %+v, %t at its 180 days; want a normal cookie of the same device", d, ok)
		}
	})
	t.Run("no cookie for a name key", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		if g, b := l.GrantedCookie(NameKey("alice"), 0, access.Secret{}); !g.IsZero() || b.Trusted() || b == (Binding{}) {
			t.Errorf("GrantedCookie for a NameKey = (%t, %+v), want the zero Secret and an untrusted Binding", g.IsZero(), b)
		}
	})
	t.Run("its binding trusts the cookie left alone", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		src := ipOf("192.0.2.1")
		trusted := func(device access.Secret, b Binding) bool {
			r := admit(t, l, Attempt{IP: src, Account: alice, Device: device, Generation: 4, Binding: b})
			defer r.Cancel()
			return r.Trusted()
		}
		normal := l.DeviceCookie(alice, 4, access.Secret{})
		kept, keptBinding := l.GrantedCookie(alice, 4, normal)
		g, grantedBinding := l.GrantedCookie(alice, 4, access.Secret{})
		for name, c := range map[string]struct {
			binding     Binding
			left, other access.Secret
		}{
			"kept":    {binding: keptBinding, left: normal, other: l.DeviceCookie(alice, 4, access.Secret{})},
			"granted": {binding: grantedBinding, left: g, other: grant(l, alice, 4, access.Secret{})},
		} {
			if !trusted(c.left, c.binding) {
				t.Errorf("%s: the Binding does not trust the cookie the browser holds", name)
			}
			if trusted(c.other, c.binding) {
				t.Errorf("%s: the Binding trusts another cookie of the account", name)
			}
		}
		if !kept.IsZero() {
			t.Error("GrantedCookie replaced a normal cookie of the account at its generation")
		}
	})
}

// TestGrantedDeviceBucket pins a granted cookie's device bucket: trusted
// for its account only, 3 failures an hour (Config.Device allows 10), apart
// from the account's other device buckets. A later step bound to it charges
// that bucket, and its Binding admits no normal cookie of the same device.
func TestGrantedDeviceBucket(t *testing.T) {
	t.Parallel()
	alice := UserKey(1)
	src := ipOf("192.0.2.1")
	l, clk := newTest(t, testConfig())
	inDevice := func(r *Reservation) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.device.windows[r.deviceKey()] != nil
	}
	g, _ := l.GrantedCookie(alice, 0, access.Secret{})
	for i := range 3 { // grantedRate: 3 failed sign-ins an hour
		r := admit(t, l, Attempt{IP: src, Account: alice, Device: g})
		if !r.Trusted() || !chargedDevice(l, r) || inDevice(r) {
			t.Fatalf("failure %d: trusted %t, granted bucket %t; want only the granted bucket charged", i, r.Trusted(), chargedDevice(l, r))
		}
		r.Fail()
	}
	refuseIn(t, l, Attempt{IP: src, Account: alice, Device: g}, "granted_device")
	normal := admit(t, l, Attempt{IP: src, Account: alice, Device: l.DeviceCookie(alice, 0, access.Secret{})})
	if !normal.Trusted() || normal.binding.granted {
		t.Error("a full granted bucket refused the account's normal cookie, or charged it there")
	}
	normal.Cancel()
	if r := admit(t, l, Attempt{IP: src, Account: UserKey(2), Device: g}); r.Trusted() {
		t.Error("another account's attempt trusted alice's granted cookie")
	} else {
		r.Cancel()
	}

	clk.advance(59 * time.Minute)
	g, _ = l.GrantedCookie(alice, 0, g) // the same device, sealed again before its hour ends
	clk.advance(time.Minute)
	first := admit(t, l, Attempt{IP: src, Account: alice, Device: g})
	binding := first.Binding()
	first.Cancel()
	later := admit(t, l, Attempt{IP: src, Account: alice, Device: g, Binding: binding})
	if !later.Trusted() || !later.binding.granted || !chargedDevice(l, later) {
		t.Error("a later step bound to the granted cookie is not trusted in the granted bucket once its failures aged out")
	}
	later.Cancel()
	d, _ := l.openCookie(g, clk.now())
	same := l.sealDevice(sealedDevice{userID: 1, id: d.id}, clk.now())
	if r := admit(t, l, Attempt{IP: src, Account: alice, Device: same, Binding: binding}); r.Trusted() {
		t.Error("a granted Binding admitted a normal cookie of the same device")
	} else {
		r.Cancel()
	}
}

// TestAdminCodeMiss pins the code route's limit: 10 misses per 15 minutes
// per IP key (an IPv6 /64), a refused miss not counted, apart from the IP
// dimension of sign-in attempts, and pruned once aged out.
func TestAdminCodeMiss(t *testing.T) {
	t.Parallel()
	l, clk := newTest(t, testConfig())
	src, same64, other := ipOf("2001:db8::1"), ipOf("2001:db8::ffff"), ipOf("192.0.2.1")
	for i := range 10 { // adminCodeRate: 10 misses per 15 minutes
		ip := src
		if i%2 == 1 {
			ip = same64
		}
		if err := l.AdminCodeMiss(ip); err != nil {
			t.Fatalf("miss %d: %v", i, err)
		}
	}
	clk.advance(time.Minute)
	err := l.AdminCodeMiss(same64)
	var ref *RefusedError
	if !errors.As(err, &ref) || ref.Dimension != "admin_code" || ref.RetryAfter != 14*time.Minute {
		t.Fatalf("the 11th miss = %v, want admin_code after 14m", err)
	}
	if err := l.AdminCodeMiss(other); err != nil {
		t.Errorf("another IP's miss = %v", err)
	}
	admit(t, l, Attempt{IP: src, Account: NameKey("alice")}).Fail() // a sign-in from the full key is admitted, and charges no miss

	clk.advance(14 * time.Minute) // the first ten age out; the refused one was not counted
	for i := range 10 {
		if err := l.AdminCodeMiss(src); err != nil {
			t.Fatalf("miss %d of the next window: %v (a refused miss counted)", i, err)
		}
	}
	clk.advance(15 * time.Minute)
	l.pruneAll()
	l.mu.Lock()
	n := len(l.adminCode.windows)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("admin-code windows after every miss aged out and a prune = %d, want 0", n)
	}
}
