package ratelimit

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestDeviceTrustFollowsUserID pins the device dimension to the immutable
// user ID: a cookie sealed for one user is trusted for that user only, and
// no cookie is sealed for, or trusted on, a name no user holds, so a new
// user given a freed name inherits no trusted device.
func TestDeviceTrustFollowsUserID(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	cookie := l.DeviceCookie(UserKey(1), 0, access.Secret{})
	if cookie.IsZero() {
		t.Fatal("DeviceCookie(UserKey(1)) is zero, want a sealed cookie")
	}
	if got := l.DeviceCookie(NameKey("alice"), 0, access.Secret{}); !got.IsZero() {
		t.Error("DeviceCookie(NameKey) sealed a cookie, want the zero Secret")
	}
	if got := l.DeviceCookie(IdentityKey(access.OIDCIdentity{Issuer: "https://idp.example", Subject: "1"}), 0, access.Secret{}); !got.IsZero() {
		t.Error("DeviceCookie(IdentityKey) sealed a cookie, want the zero Secret")
	}
	for name, tc := range map[string]struct {
		acct    Account
		trusted bool
	}{
		"its user":                {UserKey(1), true},
		"another user":            {UserKey(2), false},
		"a name":                  {NameKey("alice"), false},
		"the ID's decimal string": {NameKey("1"), false},
	} {
		r := admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: tc.acct, Device: cookie})
		if r.Trusted() != tc.trusted {
			t.Errorf("%s: Trusted() = %v, want %v", name, r.Trusted(), tc.trusted)
		}
		r.Cancel()
	}
}

// TestCheckIPReservesNothing: CheckIP refuses an IP whose failure window
// is full with the ip dimension's *RefusedError, admits any other, and
// never takes a slot itself.
func TestCheckIPReservesNothing(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.IP = Rate{Limit: 1, Window: time.Hour}
	l, _ := newTest(t, cfg)
	ip := ipOf("192.0.2.1")
	for range 3 {
		if err := l.CheckIP(ip); err != nil {
			t.Fatalf("CheckIP on an empty window: %v", err)
		}
	}
	admit(t, l, Attempt{IP: ip, Account: UserKey(1)}).Fail()
	var refused *RefusedError
	if err := l.CheckIP(ip); !errors.As(err, &refused) || refused.Dimension != "ip" || refused.RetryAfter <= 0 {
		t.Errorf("CheckIP on a full window = %v, want an ip *RefusedError with a wait", err)
	}
	if err := l.CheckIP(ipOf("192.0.2.2")); err != nil {
		t.Errorf("CheckIP on another IP: %v", err)
	}
}
