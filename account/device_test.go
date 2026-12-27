package account_test

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/sealed/v2"
)

// deviceLabel is the label docs/configuration.md names for the device
// cookie's sealer, derived from Config.Sealer, and the purpose of every
// value on it.
const deviceLabel = "access/device"

// userNamed is the user st holds under name, failing the test when it
// holds none.
func userNamed(t testing.TB, st account.Store, name string) *access.User {
	t.Helper()
	u, found, err := st.UserByUsername(t.Context(), name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%s) = %v, %v; want a user", name, found, err)
	}
	return u
}

// deviceOf is the device cookie names for name, failing the test when it
// names none.
func deviceOf(t testing.TB, svc *account.Service, name string, cookie masked.Secret) ratelimit.Device {
	t.Helper()
	d, err := account.TrustedDevice(t.Context(), svc, name, cookie)
	if err != nil || d == (ratelimit.Device{}) {
		t.Fatalf("TrustedDevice(%s) = %x, %v; want a device", name, d, err)
	}
	return d
}

// untrusted fails the test when cookie names a device for name.
func untrusted(t testing.TB, svc *account.Service, name string, cookie masked.Secret) {
	t.Helper()
	if d, err := account.TrustedDevice(t.Context(), svc, name, cookie); err != nil || d != (ratelimit.Device{}) {
		t.Errorf("TrustedDevice(%s) = %x, %v; want no device", name, d, err)
	}
}

// OWASP's "Slow Down Online Guessing Attacks with Device Cookies": a device
// cookie names the login it was issued for, so another account's attempt
// presenting it counts as an untrusted client.
func TestDeviceCookieBindsItsAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	bob := mustUser(t, f.mem, "bob", access.RoleUser)
	mustUser(t, f.mem, "alice2", access.RoleUser)
	cookie := account.IssueDeviceCookie(f.svc, alice, masked.Secret{})
	deviceOf(t, f.svc, "alice", cookie)
	untrusted(t, f.svc, "bob", cookie)
	untrusted(t, f.svc, "alice2", cookie)
	if bob := account.IssueDeviceCookie(f.svc, bob, cookie); deviceOf(t, f.svc, "bob", bob) == deviceOf(t, f.svc, "alice", cookie) {
		t.Error("bob's reissue kept alice's device")
	}
}

// OWASP's device-cookie protocol binds the cookie to the account it signed
// in to: a deleted account's name given to a new account names another
// account, so the old cookie names no device for it, and the limiter counts
// its attempts as untrusted.
func TestDeviceCookieDiesWithItsAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	cookie := account.IssueDeviceCookie(f.svc, alice, masked.Secret{})
	deviceOf(t, f.svc, "alice", cookie)
	if err := f.mem.DeleteUser(t.Context(), alice.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	untrusted(t, f.svc, "alice", cookie)
	if again := mustUser(t, f.mem, "alice", access.RoleUser); again.ID == alice.ID {
		t.Fatalf("fixture: the new alice reused ID %d", alice.ID)
	}
	untrusted(t, f.svc, "alice", cookie)
	res, err := account.LimitedAttempt(t.Context(), f.svc, "alice", cookie)
	if err != nil {
		t.Fatalf("LimitedAttempt: %v", err)
	}
	defer res.Cancel()
	if res.Trusted() {
		t.Error("the deleted alice's cookie admitted the new alice's attempt as trusted")
	}
}

// docs/configuration.md, "Rate limiter": a device cookie lasts 180 days
// from the sign-in that issued it.
func TestDeviceCookieExpiresAfter180Days(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, options{})
		cookie := account.IssueDeviceCookie(f.svc, mustUser(t, f.mem, "alice", access.RoleUser), masked.Secret{})
		time.Sleep(180*24*time.Hour - time.Second)
		deviceOf(t, f.svc, "alice", cookie)
		time.Sleep(time.Second)
		untrusted(t, f.svc, "alice", cookie)
	})
}

// OWASP's device-cookie protocol issues a new cookie at every successful
// sign-in; the cookie keeps naming the device a valid presented cookie
// names, so one browser stays one device, and an unusable one gets a new
// device.
func TestDeviceCookieKeepsItsDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, options{})
		alice := mustUser(t, f.mem, "alice", access.RoleUser)
		first := account.IssueDeviceCookie(f.svc, alice, masked.Secret{})
		id := deviceOf(t, f.svc, "alice", first)
		time.Sleep(time.Hour)
		again := account.IssueDeviceCookie(f.svc, alice, first)
		if deviceOf(t, f.svc, "alice", again) != id {
			t.Error("a reissue changed a valid cookie's device")
		}
		if again.Reveal() == first.Reveal() {
			t.Error("the reissue returned the presented cookie, want a fresh seal with a new lifetime")
		}
		time.Sleep(180 * 24 * time.Hour)
		for name, presented := range map[string]masked.Secret{
			"absent":  {},
			"garbage": masked.NewSecret("not-a-cookie"),
			"expired": first,
		} {
			if deviceOf(t, f.svc, "alice", account.IssueDeviceCookie(f.svc, alice, presented)) == id {
				t.Errorf("%s: the reissue kept the old device", name)
			}
		}
	})
}

// RFC 5116 section 2.2: an authenticated decryption refuses a value whose
// bytes changed, so a tampered cookie, one sealed for another purpose or
// under another key, and one holding any payload but a device, its
// account's user ID and its account's digest name no device.
func TestTamperedDeviceCookieIsUntrusted(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	devices := f.cfg.Sealer.Derive(deviceLabel)
	digest := sha256.Sum256([]byte("alice"))
	id := make([]byte, len(ratelimit.Device{}))
	id[0] = 1
	payload := func(user int64, digest []byte) []byte {
		return append(binary.BigEndian.AppendUint64(append([]byte{}, id...), uint64(user)), digest...)
	}
	seal := func(t *testing.T, s *sealed.Sealer, purpose string, payload []byte) masked.Secret {
		t.Helper()
		v, err := s.Seal(sealed.Purpose(purpose), payload, time.Hour)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		return masked.NewSecret(v)
	}
	good := payload(alice.ID, digest[:])
	if d := deviceOf(t, f.svc, "alice", seal(t, devices, deviceLabel, good)); d != ratelimit.Device(id) {
		t.Fatalf("fixture: the hand-sealed cookie names %x, want %x", d, id)
	}
	cookie := account.IssueDeviceCookie(f.svc, alice, masked.Secret{})
	for name, mk := range map[string]func(t *testing.T) masked.Secret{
		"tampered":        func(*testing.T) masked.Secret { return masked.NewSecret(capture.Tampered(cookie.Reveal())) },
		"another_purpose": func(t *testing.T) masked.Secret { return seal(t, devices, "access/oidc-flow", good) },
		"the_parent_key":  func(t *testing.T) masked.Secret { return seal(t, f.cfg.Sealer, deviceLabel, good) },
		"another_key": func(t *testing.T) masked.Secret {
			return seal(t, sealed.NewEphemeral().Derive(deviceLabel), deviceLabel, good)
		},
		"a_trailing_byte": func(t *testing.T) masked.Secret { return seal(t, devices, deviceLabel, append(good, 0)) },
		"no_device":       func(t *testing.T) masked.Secret { return seal(t, devices, deviceLabel, digest[:]) },
		"no_user_id": func(t *testing.T) masked.Secret {
			return seal(t, devices, deviceLabel, append(append([]byte{}, id...), digest[:]...))
		},
		"another_account": func(t *testing.T) masked.Secret {
			return seal(t, devices, deviceLabel, payload(alice.ID, make([]byte, sha256.Size)))
		},
		"another_user_id": func(t *testing.T) masked.Secret { return seal(t, devices, deviceLabel, payload(alice.ID+1, digest[:])) },
	} {
		t.Run(name, func(t *testing.T) {
			untrusted(t, f.svc, "alice", mk(t))
		})
	}
}
