package account_test

import (
	"testing"

	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestDeviceCookieEveryFullSessionPath holds every path that creates a
// session to returning a device cookie that names a device of the
// signed-in account, whatever its limiter reservation was: an IP-only one
// (password setup, invite acceptance) included.
func TestDeviceCookieEveryFullSessionPath(t *testing.T) {
	t.Parallel()
	for _, p := range creationPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-"+p.name), pwOptions{rules: func() account.Rules {
				return account.Rules{SetupTokenRequired: tokenless, Provisioning: account.Provisioning{Enabled: true}}
			}})
			in, _, err := p.run(t, f, localClient)
			if err != nil || in.User == nil {
				t.Fatalf("creating call = %+v, %v; want a session", in, err)
			}
			if in.DeviceCookie.IsZero() {
				t.Fatal("no device cookie returned")
			}
			if d, err := account.TrustedDevice(t.Context(), f.svc, in.User.Username, in.DeviceCookie); err != nil || d == (ratelimit.Device{}) {
				t.Errorf("the device cookie names device %x, %v, for %s; want a device", d, err, in.User.Username)
			}
		})
	}
}
