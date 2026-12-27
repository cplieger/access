package ratelimit

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// deviceOf returns the device ID cookie carries for acct, failing the test
// when the cookie is not valid for acct at clk's time.
func deviceOf(t *testing.T, l *Limiter, clk *testClock, acct Account, cookie access.Secret) deviceID {
	t.Helper()
	id, _, ok := l.openDevice(acct, cookie, clk.now())
	if !ok {
		t.Fatal("cookie is not a valid device cookie for its account")
	}
	return id
}

func TestDeviceCookieKeepsID(t *testing.T) {
	t.Parallel()
	alice := UserKey(1)
	src := ipOf("192.0.2.1")

	t.Run("a trusted sign-in keeps the device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		first := l.DeviceCookie(alice, 0, access.Secret{})
		r := admit(t, l, Attempt{IP: src, Account: alice, Device: first})
		r.Succeed()
		second := l.DeviceCookie(alice, 0, first)
		if !r.Trusted() || deviceOf(t, l, clk, alice, second) != deviceOf(t, l, clk, alice, first) {
			t.Error("a trusted sign-in changed the device ID")
		}
		if second.Reveal() == first.Reveal() {
			t.Error("DeviceCookie returned the presented cookie, want a fresh seal")
		}
	})
	t.Run("an untrusted sign-in mints a new device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		a := l.DeviceCookie(alice, 0, access.Secret{})
		b := l.DeviceCookie(alice, 0, access.Secret{})
		if deviceOf(t, l, clk, alice, a) == deviceOf(t, l, clk, alice, b) {
			t.Error("two untrusted sign-ins share a device ID")
		}
	})
	t.Run("DeviceCookie keeps a valid cookie's device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		first := l.DeviceCookie(alice, 0, access.Secret{})
		clk.advance(time.Hour)
		again := l.DeviceCookie(alice, 0, first)
		if deviceOf(t, l, clk, alice, again) != deviceOf(t, l, clk, alice, first) {
			t.Error("DeviceCookie changed a valid cookie's device ID")
		}
	})
	t.Run("DeviceCookie replaces an unusable cookie", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		old := l.DeviceCookie(alice, 0, access.Secret{})
		oldID := deviceOf(t, l, clk, alice, old)
		clk.advance(deviceLifetime)
		for name, presented := range map[string]access.Secret{
			"absent":  {},
			"garbage": access.NewSecret("not-a-cookie"),
			"expired": old,
		} {
			if deviceOf(t, l, clk, alice, l.DeviceCookie(alice, 0, presented)) == oldID {
				t.Errorf("%s: DeviceCookie kept the old device ID", name)
			}
		}
	})
	t.Run("a cookie lasts 180 days", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		if _, _, ok := l.openDevice(alice, cookie, t0.Add(180*24*time.Hour-time.Nanosecond)); !ok {
			t.Error("cookie invalid before 180 days")
		}
		if _, _, ok := l.openDevice(alice, cookie, t0.Add(180*24*time.Hour)); ok {
			t.Error("cookie valid at 180 days")
		}
	})
	t.Run("the zero Account gets no cookie", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		if c := l.DeviceCookie(Account{}, 0, access.Secret{}); !c.IsZero() {
			t.Error("DeviceCookie(Account{}) returned a cookie")
		}
	})
}

func TestDeviceCookieOtherAccountUntrusted(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Account = Rate{Limit: 1, Window: time.Hour}
	alice, bob := UserKey(1), UserKey(2)

	t.Run("another account's cookie counts as untrusted", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: bob, Device: cookie})
		if r.Trusted() {
			t.Fatal("alice's cookie trusted for bob")
		}
		r.Fail()
		refuseIn(t, l, Attempt{IP: ipOf("192.0.2.2"), Account: bob, Device: cookie}, "account")
	})
	t.Run("DeviceCookie gives the other account a new device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		if deviceOf(t, l, clk, bob, l.DeviceCookie(bob, 0, cookie)) == deviceOf(t, l, clk, alice, cookie) {
			t.Error("bob's cookie kept alice's device ID")
		}
	})
	t.Run("a refused name is not its canonical twin", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		name := strings.Repeat("a", 256)
		cookie := l.DeviceCookie(NameKey(name), 0, access.Secret{})
		if _, _, ok := l.openDevice(NameKey(name+" "), cookie, clk.now()); ok {
			t.Error("a canonical name's cookie is valid for a refused name with the same key bytes")
		}
	})
	t.Run("a value sealed for another purpose", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		id := newDeviceID()
		forged, err := cfg.Devices.Seal("oidc-flow", append(alice.digest[:], id[:]...), clk.now().Add(time.Hour))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if _, _, ok := l.openDevice(alice, access.NewSecret(forged), clk.now()); ok {
			t.Error("a value sealed for another purpose opened as a device cookie")
		}
	})
	t.Run("a payload of the wrong length", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		short, err := cfg.Devices.Seal(devicePurpose, alice.digest[:], clk.now().Add(time.Hour))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if _, _, ok := l.openDevice(alice, access.NewSecret(short), clk.now()); ok {
			t.Error("a payload without a device ID opened as a device cookie")
		}
	})
	t.Run("another sealer's cookie", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		other := testConfig()
		l2, _ := newTest(t, other)
		r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: alice, Device: l2.DeviceCookie(alice, 0, access.Secret{})})
		if r.Trusted() {
			t.Error("a cookie from another key ring is trusted")
		}
	})
}

// TestTrustedIsAttemptsContext pins Trusted to the trust context Attempt
// gives the same cookie, for every cookie Attempt tells apart.
func TestTrustedIsAttemptsContext(t *testing.T) {
	t.Parallel()
	alice, bob := UserKey(1), UserKey(2)
	l, clk := newTest(t, testConfig())
	cookie := l.DeviceCookie(alice, 0, access.Secret{})
	for _, tc := range []struct {
		name    string
		acct    Account
		cookie  access.Secret
		advance time.Duration
		want    bool
	}{
		{name: "its own account", acct: alice, cookie: cookie, want: true},
		{name: "another account", acct: bob, cookie: cookie},
		{name: "no cookie", acct: alice},
		{name: "a name key", acct: NameKey("alice"), cookie: l.DeviceCookie(NameKey("alice"), 0, access.Secret{})},
		{name: "expired", acct: alice, cookie: cookie, advance: deviceLifetime + time.Second},
	} {
		clk.advance(tc.advance)
		got := l.Trusted(tc.acct, tc.cookie)
		r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: tc.acct, Device: tc.cookie})
		if got != tc.want || r.Trusted() != tc.want {
			t.Errorf("%s: Trusted = %t, Attempt trusted = %t, want %t", tc.name, got, r.Trusted(), tc.want)
		}
		r.Cancel()
	}
}

// TestAttemptBinding checks a later step's trust under its first step's
// Binding: a trusted binding trusts only a cookie, opening now, of its user
// and device, a fresh seal included, under that user's account; an
// untrusted one trusts no cookie; the zero Binding keeps a first step's
// rule. Each row checks which bucket the reservation charged.
func TestAttemptBinding(t *testing.T) {
	t.Parallel()
	alice, bob := UserKey(1), UserKey(2)
	ip := ipOf("192.0.2.1")
	for _, tc := range []struct {
		// step1 is the first step's cookie and account; the binding is that
		// reservation's. later answers the later step's cookie and account.
		step1   func(l *Limiter) (access.Secret, Account)
		later   func(t *testing.T, l *Limiter, x access.Secret) (access.Secret, Account)
		zero    bool          // the later step passes the zero Binding
		advance time.Duration // before later
		after   time.Duration // after later, before the later step's Attempt
		name    string
		want    bool
	}{
		{name: "a fresh seal of the bound device", want: true, step1: aliceCookie, later: func(_ *testing.T, l *Limiter, x access.Secret) (access.Secret, Account) {
			return l.DeviceCookie(alice, 0, x), alice
		}},
		{name: "the very cookie step 1 presented", want: true, step1: aliceCookie, later: func(_ *testing.T, _ *Limiter, x access.Secret) (access.Secret, Account) { return x, alice }},
		{name: "another device of the user", step1: aliceCookie, later: func(_ *testing.T, l *Limiter, _ access.Secret) (access.Secret, Account) {
			return l.DeviceCookie(alice, 0, access.Secret{}), alice
		}},
		{name: "another user's cookie of the bound device ID, under the bound account", step1: aliceCookie, later: func(t *testing.T, l *Limiter, x access.Secret) (access.Secret, Account) {
			return bobSealOf(t, l, x), alice
		}},
		{name: "another user's cookie of the bound device ID, under that user's account", step1: aliceCookie, later: func(t *testing.T, l *Limiter, x access.Secret) (access.Secret, Account) {
			return bobSealOf(t, l, x), bob
		}},
		{name: "the bound cookie under another account", step1: aliceCookie, later: func(_ *testing.T, _ *Limiter, x access.Secret) (access.Secret, Account) { return x, bob }},
		{name: "a fresh seal once step 1's seal expired", want: true, step1: aliceCookie, advance: deviceLifetime - time.Minute, after: 2 * time.Minute, later: func(_ *testing.T, l *Limiter, x access.Secret) (access.Secret, Account) {
			return l.DeviceCookie(alice, 0, x), alice
		}},
		{name: "the presented seal expired", step1: aliceCookie, advance: deviceLifetime, later: func(_ *testing.T, _ *Limiter, x access.Secret) (access.Secret, Account) { return x, alice }},
		{name: "an untrusted binding with a valid cookie of the account", step1: func(*Limiter) (access.Secret, Account) { return access.Secret{}, alice }, later: func(_ *testing.T, l *Limiter, _ access.Secret) (access.Secret, Account) {
			return l.DeviceCookie(alice, 0, access.Secret{}), alice
		}},
		{name: "bound, no cookie", step1: aliceCookie, later: func(*testing.T, *Limiter, access.Secret) (access.Secret, Account) { return access.Secret{}, alice }},
		{name: "bound, a cookie that does not open", step1: aliceCookie, later: func(*testing.T, *Limiter, access.Secret) (access.Secret, Account) {
			return access.NewSecret("not-a-cookie"), alice
		}},
		{name: "bound, a name key", step1: aliceCookie, later: func(_ *testing.T, _ *Limiter, x access.Secret) (access.Secret, Account) { return x, NameKey("alice") }},
		{name: "the zero binding trusts a valid cookie of the account", want: true, zero: true, step1: func(*Limiter) (access.Secret, Account) { return access.Secret{}, alice }, later: func(_ *testing.T, l *Limiter, _ access.Secret) (access.Secret, Account) {
			return l.DeviceCookie(alice, 0, access.Secret{}), alice
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, clk := newTest(t, testConfig())
			x, acct := tc.step1(l)
			first := admit(t, l, Attempt{IP: ip, Account: acct, Device: x})
			first.Cancel()
			binding := first.Binding()
			if binding == (Binding{}) || binding.Trusted() != first.Trusted() {
				t.Fatalf("step 1's Binding = %+v, want set and trusted exactly as its reservation (%t)", binding, first.Trusted())
			}
			if tc.zero {
				binding = Binding{}
			}
			clk.advance(tc.advance)
			cookie, acct := tc.later(t, l, x)
			clk.advance(tc.after)
			r := admit(t, l, Attempt{IP: ip, Account: acct, Device: cookie, Binding: binding})
			defer r.Cancel()
			if r.Trusted() != tc.want || chargedDevice(l, r) != tc.want || chargedAccount(l, r) == tc.want {
				t.Errorf("later step trusted %t, device bucket %t, account bucket %t; want trusted %t", r.Trusted(), chargedDevice(l, r), chargedAccount(l, r), tc.want)
			}
		})
	}
}

// TestBoundFailureCountsInItsDevice checks that a later step's failure
// under a trusted binding counts in the bound device's bucket: with a
// one-entry device limit, that device is then refused, and another device
// of the user keeps its allowance.
func TestBoundFailureCountsInItsDevice(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Device = Rate{Limit: 1, Window: time.Hour}
	l, _ := newTest(t, cfg)
	alice, ip := UserKey(1), ipOf("192.0.2.1")
	x := l.DeviceCookie(alice, 0, access.Secret{})
	first := admit(t, l, Attempt{IP: ip, Account: alice, Device: x})
	first.Cancel()
	admit(t, l, Attempt{IP: ip, Account: alice, Device: l.DeviceCookie(alice, 0, x), Binding: first.Binding()}).Fail()
	if ref := refuse(t, l, Attempt{IP: ip, Account: alice, Device: x}); ref.Dimension != "device" {
		t.Errorf("the bound device after its failure = %+v, want refused in its device bucket", ref)
	}
	other := admit(t, l, Attempt{IP: ip, Account: alice, Device: l.DeviceCookie(alice, 0, access.Secret{})})
	defer other.Cancel()
	if !other.Trusted() {
		t.Error("another device of the user lost its trust")
	}
}

// aliceCookie is a first step from a fresh device of user 1.
func aliceCookie(l *Limiter) (access.Secret, Account) {
	return l.DeviceCookie(UserKey(1), 0, access.Secret{}), UserKey(1)
}

// bobSealOf is a cookie of user 2 that seals the device ID x seals.
func bobSealOf(t *testing.T, l *Limiter, x access.Secret) access.Secret {
	t.Helper()
	_, id, _, ok := l.openCookie(x, l.now())
	if !ok {
		t.Fatal("the bound cookie does not open")
	}
	return l.sealDevice(UserKey(2), id, 0, l.now())
}

// chargedDevice and chargedAccount report whether r holds an entry in its
// device bucket or its account's untrusted bucket.
func chargedDevice(l *Limiter, r *Reservation) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.device.windows[r.deviceKey()]
	return w != nil && slices.ContainsFunc(w.entries, func(e entry) bool { return e.id == r.id })
}

func chargedAccount(l *Limiter, r *Reservation) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.account.windows[r.account]
	return w != nil && slices.ContainsFunc(w.entries, func(e entry) bool { return e.id == r.id })
}

// TestDevicePayload pins the sealed format: the user ID, the device ID,
// the caller's generation, then the granted flag, sealed 0, so a cookie
// binds one device to one user (OWASP, "Slow Down Online Guessing Attacks
// with Device Cookies": a device cookie is the login, a nonce and their
// signature). Open refuses any other length, a flag that is not 0, and
// another user's ID; the generation decides no trust and is answered as
// sealed.
func TestDevicePayload(t *testing.T) {
	t.Parallel()
	alice := UserKey(1)
	src := ipOf("192.0.2.1")
	id := newDeviceID()
	payload := func(user uint64, tail ...byte) []byte {
		return append(append(binary.BigEndian.AppendUint64(nil, user), id[:]...), tail...)
	}
	zero := make([]byte, 9)
	t.Run("DeviceCookie seals it", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		l, clk := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0x0102030405060708, access.Secret{})
		got, err := cfg.Devices.Open(devicePurpose, cookie.Reveal(), clk.now())
		dev := deviceOf(t, l, clk, alice, cookie)
		want := append(append(binary.BigEndian.AppendUint64(nil, 1), dev[:]...), 1, 2, 3, 4, 5, 6, 7, 8, 0)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("sealed payload = %x, %v, want %x", got, err, want)
		}
	})
	for _, tc := range []struct {
		name       string
		payload    []byte
		generation uint64 // Binding.Generation once trusted
		opens      bool   // KnownBrowser counts it, for the user it seals
		trusted    bool   // and Attempt trusts it on alice's key
	}{
		{name: "user_device_zero_tail", payload: payload(1, zero...), opens: true, trusted: true},
		{name: "a_trailing_byte", payload: payload(1, append(zero, 0)...)},
		{name: "no_granted_flag", payload: payload(1, zero[:8]...)},
		{name: "generation_258", payload: payload(1, 0, 0, 0, 0, 0, 0, 1, 2, 0), generation: 258, opens: true, trusted: true},
		{name: "granted_1", payload: payload(1, 0, 0, 0, 0, 0, 0, 0, 0, 1)},
		{name: "another_user", payload: payload(2, zero...), opens: true},
		{name: "the_digest_form", payload: append(alice.digest[:], id[:]...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := testConfig()
			l, clk := newTest(t, cfg)
			sealed, err := cfg.Devices.Seal(devicePurpose, tc.payload, clk.now().Add(time.Hour))
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			r := admit(t, l, Attempt{IP: src, Account: alice, Device: access.NewSecret(sealed)})
			defer r.Cancel()
			_, opens := l.KnownBrowser(access.NewSecret(sealed))
			if got := r.Binding().Generation(); got != tc.generation {
				t.Errorf("payload %x: Generation() = %d, want %d", tc.payload, got, tc.generation)
			}
			if r.Trusted() != tc.trusted || opens != tc.opens {
				t.Errorf("payload %x: Trusted() = %t, KnownBrowser ok = %t, want %t and %t", tc.payload, r.Trusted(), opens, tc.trusted, tc.opens)
			}
		})
	}
}

// TestKnownBrowser pins the Trusted window: one window per sealed user ID,
// over every device of the account, each opened cookie counted, charged
// before its caller reads anything. A cookie that does not open and a try
// past a full window answer not known and count nothing, and Succeed
// forgives none of it.
func TestKnownBrowser(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Trusted = Rate{Limit: 3, Window: time.Minute}
	alice, bob := UserKey(1), UserKey(2)
	known := func(t *testing.T, l *Limiter, cookie access.Secret, wantID int64) {
		t.Helper()
		if id, ok := l.KnownBrowser(cookie); id != wantID || !ok {
			t.Fatalf("KnownBrowser = (%d, %t), want (%d, true)", id, ok, wantID)
		}
	}
	unknown := func(t *testing.T, l *Limiter, cookie access.Secret) {
		t.Helper()
		if id, ok := l.KnownBrowser(cookie); id != 0 || ok {
			t.Fatalf("KnownBrowser = (%d, %t), want (0, false)", id, ok)
		}
	}

	t.Run("one window over every device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		for range 3 {
			known(t, l, l.DeviceCookie(alice, 0, access.Secret{}), 1)
			clk.advance(10 * time.Second)
		}
		unknown(t, l, l.DeviceCookie(alice, 0, access.Secret{}))
		known(t, l, l.DeviceCookie(bob, 0, access.Secret{}), 2)
		clk.advance(29 * time.Second)
		unknown(t, l, l.DeviceCookie(alice, 0, access.Secret{}))
		clk.advance(time.Second)
		known(t, l, l.DeviceCookie(alice, 0, access.Secret{}), 1)
		unknown(t, l, l.DeviceCookie(alice, 0, access.Secret{}))
	})
	t.Run("a cookie that does not open counts nothing", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		other, _ := newTest(t, testConfig())
		expired := l.DeviceCookie(alice, 0, access.Secret{})
		clk.advance(deviceLifetime)
		for name, cookie := range map[string]access.Secret{
			"absent":         {},
			"garbage":        access.NewSecret("not-a-cookie"),
			"expired":        expired,
			"another_sealer": other.DeviceCookie(alice, 0, access.Secret{}),
		} {
			for range 4 {
				if id, ok := l.KnownBrowser(cookie); id != 0 || ok {
					t.Fatalf("%s: KnownBrowser = (%d, %t), want (0, false)", name, id, ok)
				}
			}
		}
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		for range 3 {
			known(t, l, cookie, 1)
		}
		unknown(t, l, cookie)
	})
	t.Run("a try past the window counts nothing", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		for range 3 {
			known(t, l, cookie, 1)
		}
		clk.advance(30 * time.Second)
		for range 5 {
			unknown(t, l, cookie)
		}
		clk.advance(30 * time.Second)
		for range 3 {
			known(t, l, cookie, 1)
		}
	})
	t.Run("Succeed forgives none of it", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		for range 3 {
			known(t, l, cookie, 1)
			r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: alice, Device: cookie})
			r.Succeed()
		}
		unknown(t, l, cookie)
	})
	t.Run("concurrent tries admit exactly the limit", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, 0, access.Secret{})
		var admitted atomic.Int64
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				if _, ok := l.KnownBrowser(cookie); ok {
					admitted.Add(1)
				}
			})
		}
		wg.Wait()
		if got := admitted.Load(); got != 3 {
			t.Errorf("64 concurrent tries admitted %d, want 3", got)
		}
	})
}
