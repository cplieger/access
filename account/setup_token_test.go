package account_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestSetupTokenOnEveryNetwork: the standard's rule 5.3, first setup takes
// the setup token on every network. A direct LAN or loopback peer, and a LAN
// client through a proxy, is refused with ErrSetupTokenRequired and writes
// nothing, on the direct path and on the path that pends at enrolment; with
// the token each goes on.
func TestSetupTokenOnEveryNetwork(t *testing.T) {
	t.Parallel()
	lan := netip.MustParseAddr("192.168.1.5")
	clients := []struct {
		name string
		c    account.Client
	}{
		{"lan", account.Client{Peer: lan, Via: access.ViaDirect, Secure: true}},
		{"loopback", account.Client{Peer: netip.MustParseAddr("127.0.0.1"), Via: access.ViaDirect, Secure: true}},
		{"through_a_proxy", account.Client{Peer: netip.MustParseAddr("172.17.0.1"), Forwarded: lan, Via: access.ViaProxy, Secure: true}},
	}
	paths := []struct {
		name  string
		rules account.Rules
	}{
		{"direct", account.Rules{SecondFactorOptional: true}},
		{"enrolment", account.Rules{HTTPSOrigin: testHTTPSOrigin}},
	}
	for _, p := range paths {
		for _, tc := range clients {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, p.rules, pwOptions{})
				tok := setupToken(t, f.svc)
				before := len(logOf(t, f.mem))
				in := setupIn("owner")
				if _, err := f.svc.SetupWithPassword(t.Context(), tc.c, in); !errors.Is(err, account.ErrSetupTokenRequired) {
					t.Fatalf("setup with no token = %v, want ErrSetupTokenRequired", err)
				}
				requireNoUsers(t, f.mem)
				if n := len(logOf(t, f.mem)); n != before {
					t.Errorf("log entries = %d after the refusal, want %d", n, before)
				}
				if n := account.PendingOf(f.svc).Len(); n != 0 {
					t.Errorf("pending entries = %d, want no ticket", n)
				}
				if !tokenLive(t, f.mem, access.NewHash(access.HexSHA256(tok.Reveal()))) {
					t.Fatal("the refusal spent the setup token")
				}
				in.Token = tok
				out, err := f.svc.SetupWithPassword(t.Context(), tc.c, in)
				if !p.rules.SecondFactorOptional {
					pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
					return
				}
				if got, err := completed(out, err); err != nil || got.User == nil || !got.User.Owner {
					t.Fatalf("setup with the token = %+v, %v; want the owner signed in", got.User, err)
				}
			})
		}
	}
}
