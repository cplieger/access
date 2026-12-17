package ratelimit

import (
	"bytes"
	"encoding/binary"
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
	id, ok := l.openDevice(acct, cookie, clk.now())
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
		first := l.DeviceCookie(alice, access.Secret{})
		r := admit(t, l, Attempt{IP: src, Account: alice, Device: first})
		r.Succeed()
		second := l.DeviceCookie(alice, first)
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
		a := l.DeviceCookie(alice, access.Secret{})
		b := l.DeviceCookie(alice, access.Secret{})
		if deviceOf(t, l, clk, alice, a) == deviceOf(t, l, clk, alice, b) {
			t.Error("two untrusted sign-ins share a device ID")
		}
	})
	t.Run("DeviceCookie keeps a valid cookie's device", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		first := l.DeviceCookie(alice, access.Secret{})
		clk.advance(time.Hour)
		again := l.DeviceCookie(alice, first)
		if deviceOf(t, l, clk, alice, again) != deviceOf(t, l, clk, alice, first) {
			t.Error("DeviceCookie changed a valid cookie's device ID")
		}
	})
	t.Run("DeviceCookie replaces an unusable cookie", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, testConfig())
		old := l.DeviceCookie(alice, access.Secret{})
		oldID := deviceOf(t, l, clk, alice, old)
		clk.advance(deviceLifetime)
		for name, presented := range map[string]access.Secret{
			"absent":  {},
			"garbage": access.NewSecret("not-a-cookie"),
			"expired": old,
		} {
			if deviceOf(t, l, clk, alice, l.DeviceCookie(alice, presented)) == oldID {
				t.Errorf("%s: DeviceCookie kept the old device ID", name)
			}
		}
	})
	t.Run("a cookie lasts 180 days", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		cookie := l.DeviceCookie(alice, access.Secret{})
		if _, ok := l.openDevice(alice, cookie, t0.Add(180*24*time.Hour-time.Nanosecond)); !ok {
			t.Error("cookie invalid before 180 days")
		}
		if _, ok := l.openDevice(alice, cookie, t0.Add(180*24*time.Hour)); ok {
			t.Error("cookie valid at 180 days")
		}
	})
	t.Run("the zero Account gets no cookie", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, testConfig())
		if c := l.DeviceCookie(Account{}, access.Secret{}); !c.IsZero() {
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
		cookie := l.DeviceCookie(alice, access.Secret{})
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
		cookie := l.DeviceCookie(alice, access.Secret{})
		if deviceOf(t, l, clk, bob, l.DeviceCookie(bob, cookie)) == deviceOf(t, l, clk, alice, cookie) {
			t.Error("bob's cookie kept alice's device ID")
		}
	})
	t.Run("a refused name is not its canonical twin", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		name := strings.Repeat("a", 256)
		cookie := l.DeviceCookie(NameKey(name), access.Secret{})
		if _, ok := l.openDevice(NameKey(name+" "), cookie, clk.now()); ok {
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
		if _, ok := l.openDevice(alice, access.NewSecret(forged), clk.now()); ok {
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
		if _, ok := l.openDevice(alice, access.NewSecret(short), clk.now()); ok {
			t.Error("a payload without a device ID opened as a device cookie")
		}
	})
	t.Run("another sealer's cookie", func(t *testing.T) {
		t.Parallel()
		l, _ := newTest(t, cfg)
		other := testConfig()
		l2, _ := newTest(t, other)
		r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: alice, Device: l2.DeviceCookie(alice, access.Secret{})})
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
	cookie := l.DeviceCookie(alice, access.Secret{})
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
		{name: "a name key", acct: NameKey("alice"), cookie: l.DeviceCookie(NameKey("alice"), access.Secret{})},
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

// TestSameDevice checks that a device cookie matches another seal of its own
// device for its own account, and nothing else: a sign-in's later step
// trusts a refreshed cookie of step 1's device, and no other cookie.
func TestSameDevice(t *testing.T) {
	t.Parallel()
	alice, bob := UserKey(1), UserKey(2)
	l, clk := newTest(t, testConfig())
	x := l.DeviceCookie(alice, access.Secret{})
	refreshed := l.DeviceCookie(alice, x)
	if refreshed.Reveal() == x.Reveal() {
		t.Fatal("DeviceCookie returned the presented cookie, want a fresh seal")
	}
	for _, tc := range []struct {
		name               string
		acct               Account
		trusted, presented access.Secret
		advance            time.Duration
		want               bool
	}{
		{name: "the same cookie", acct: alice, trusted: x, presented: x, want: true},
		{name: "a fresh seal of the same device", acct: alice, trusted: x, presented: refreshed, want: true},
		{name: "another device of the account", acct: alice, trusted: x, presented: l.DeviceCookie(alice, access.Secret{})},
		{name: "another account's cookie", acct: alice, trusted: x, presented: l.DeviceCookie(bob, access.Secret{})},
		{name: "another account", acct: bob, trusted: x, presented: x},
		{name: "no trusted cookie", acct: alice, presented: x},
		{name: "no presented cookie", acct: alice, trusted: x},
		{name: "not a cookie", acct: alice, trusted: access.NewSecret("not-a-cookie"), presented: access.NewSecret("not-a-cookie")},
		{name: "a name key", acct: NameKey("alice"), trusted: x, presented: x},
		{name: "expired", acct: alice, trusted: x, presented: refreshed, advance: deviceLifetime},
	} {
		clk.advance(tc.advance)
		if got := l.SameDevice(tc.acct, tc.trusted, tc.presented); got != tc.want {
			t.Errorf("%s: SameDevice = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// TestDevicePayload pins the sealed format: the user ID, the device ID,
// then the device generation and the granted flag, both sealed 0, so a
// cookie binds one device to one user and carries nothing else (OWASP,
// "Slow Down Online Guessing Attacks with Device Cookies": a device cookie
// is the login, a nonce and their signature). Open refuses any other
// length, a tail that is not 0, and another user's ID.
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
		cookie := l.DeviceCookie(alice, access.Secret{})
		got, err := cfg.Devices.Open(devicePurpose, cookie.Reveal(), clk.now())
		dev := deviceOf(t, l, clk, alice, cookie)
		want := append(append(binary.BigEndian.AppendUint64(nil, 1), dev[:]...), zero...)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("sealed payload = %x, %v, want %x", got, err, want)
		}
	})
	for _, tc := range []struct {
		name    string
		payload []byte
		opens   bool // KnownBrowser counts it, for the user it seals
		trusted bool // and Attempt trusts it on alice's key
	}{
		{name: "user_device_zero_tail", payload: payload(1, zero...), opens: true, trusted: true},
		{name: "a_trailing_byte", payload: payload(1, append(zero, 0)...)},
		{name: "no_granted_flag", payload: payload(1, zero[:8]...)},
		{name: "generation_1", payload: payload(1, 0, 0, 0, 0, 0, 0, 0, 1, 0)},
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
			known(t, l, l.DeviceCookie(alice, access.Secret{}), 1)
			clk.advance(10 * time.Second)
		}
		unknown(t, l, l.DeviceCookie(alice, access.Secret{}))
		known(t, l, l.DeviceCookie(bob, access.Secret{}), 2)
		clk.advance(29 * time.Second)
		unknown(t, l, l.DeviceCookie(alice, access.Secret{}))
		clk.advance(time.Second)
		known(t, l, l.DeviceCookie(alice, access.Secret{}), 1)
		unknown(t, l, l.DeviceCookie(alice, access.Secret{}))
	})
	t.Run("a cookie that does not open counts nothing", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		other, _ := newTest(t, testConfig())
		expired := l.DeviceCookie(alice, access.Secret{})
		clk.advance(deviceLifetime)
		for name, cookie := range map[string]access.Secret{
			"absent":         {},
			"garbage":        access.NewSecret("not-a-cookie"),
			"expired":        expired,
			"another_sealer": other.DeviceCookie(alice, access.Secret{}),
		} {
			for range 4 {
				if id, ok := l.KnownBrowser(cookie); id != 0 || ok {
					t.Fatalf("%s: KnownBrowser = (%d, %t), want (0, false)", name, id, ok)
				}
			}
		}
		cookie := l.DeviceCookie(alice, access.Secret{})
		for range 3 {
			known(t, l, cookie, 1)
		}
		unknown(t, l, cookie)
	})
	t.Run("a try past the window counts nothing", func(t *testing.T) {
		t.Parallel()
		l, clk := newTest(t, cfg)
		cookie := l.DeviceCookie(alice, access.Secret{})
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
		cookie := l.DeviceCookie(alice, access.Secret{})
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
		cookie := l.DeviceCookie(alice, access.Secret{})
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
