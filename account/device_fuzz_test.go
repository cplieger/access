package account_test

import (
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/masked"
)

// FuzzDeviceCookie: no presented bytes but a cookie the device sealer made
// name a device, and the cookie issued in their place names one for its
// account.
func FuzzDeviceCookie(f *testing.F) {
	for _, s := range []string{"", "x", strings.Repeat("A", 118), strings.Repeat("_", 5000), "a.b\r\n"} {
		f.Add(s)
	}
	fx := newFixture(f, options{})
	alice := &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}
	if err := fx.mem.CreateUser(f.Context(), alice); err != nil {
		f.Fatalf("CreateUser: %v", err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		presented := masked.NewSecret(s)
		untrusted(t, fx.svc, "alice", presented)
		deviceOf(t, fx.svc, "alice", account.IssueDeviceCookie(fx.svc, alice, presented))
	})
}
