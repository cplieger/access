package ratelimit

import (
	"crypto/rand"
	"testing"
	"time"
)

// newDevice returns a random Device, as a caller draws one for a new device
// cookie.
func newDevice() Device {
	var d Device
	rand.Read(d[:])
	return d
}

// TestDeviceBucketNeedsAnAccount: OWASP's "Slow Down Online Guessing
// Attacks with Device Cookies" binds a device cookie to the login it was
// issued for, so a device with no account is no trusted device and counts
// as an untrusted client.
func TestDeviceBucketNeedsAnAccount(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.IP = Rate{Limit: 1, Window: time.Hour}
	l, _ := newTest(t, cfg)
	src := ipOf("192.0.2.1")
	r := admit(t, l, Attempt{IP: src, Device: newDevice()})
	if r.Trusted() {
		t.Error("Trusted() = true for a Device with no Account, want false")
	}
	r.Fail()
	refuseIn(t, l, Attempt{IP: src, Device: newDevice()}, "ip")
}

// TestDeviceBucketPerAccount: each device of each account counts in its own
// bucket, so a device another account names starts empty.
func TestDeviceBucketPerAccount(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Device = Rate{Limit: 1, Window: time.Hour}
	l, _ := newTest(t, cfg)
	d := newDevice()
	alice, bob := AccountKey("alice"), AccountKey("bob")
	admit(t, l, Attempt{IP: ipOf("192.0.2.1"), Account: alice, Device: d}).Fail()
	refuseIn(t, l, Attempt{IP: ipOf("192.0.2.2"), Account: alice, Device: d}, "device")
	if r := admit(t, l, Attempt{IP: ipOf("192.0.2.3"), Account: bob, Device: d}); !r.Trusted() {
		t.Error("bob's attempt naming the device is untrusted, want its own device bucket")
	}
}
