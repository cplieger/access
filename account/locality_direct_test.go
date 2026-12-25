package account_test

import (
	"net/netip"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// RFC 7239 §8.1 and the standard's rule 5.4: only a peer that is itself the
// client may be local; a request that carried a forwarding header, or that
// a proxy forwarded, never is, whatever its peer.
func TestLocalNeedsDirect(t *testing.T) {
	t.Parallel()
	l := account.Locality{Forwarder: noForwarder}
	for _, p := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "192.168.1.5", "fd00::5"} {
		peer := netip.MustParseAddr(p)
		if !l.Local(access.ClientAddr{Peer: peer, Direct: true}) {
			t.Errorf("direct %s: Local false, want true", p)
		}
		if l.Local(access.ClientAddr{Peer: peer}) {
			t.Errorf("%s with a forwarding header: Local true, want false", p)
		}
		if l.Local(access.ClientAddr{Peer: peer, Forwarded: peer}) {
			t.Errorf("%s forwarding itself: Local true, want false", p)
		}
		if l.Local(access.ClientAddr{Peer: peer, Forwarded: peer, Direct: true}) {
			t.Errorf("%s direct and forwarded: Local true, want false", p)
		}
	}
}
