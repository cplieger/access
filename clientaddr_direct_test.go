package access

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// RFC 7239 §8.1: a forwarding header a peer adds is trusted only when the
// peer is a proxy the app configured. The default resolver trusts none, so
// a request is Direct exactly when it carries no forwarding header.
func TestDirectOnlyWithoutForwarding(t *testing.T) {
	t.Parallel()
	a := mustAuthenticator(t, newFakeSessionStore(), Config{})
	for _, header := range []string{"", "Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "192.0.2.1:4711"
		if header != "" {
			r.Header.Set(header, "for=203.0.113.9")
		}
		got := a.ClientAddr(r)
		if want := header == ""; got.Direct != want {
			t.Errorf("header %q: Direct = %t, want %t", header, got.Direct, want)
		}
		if got.Forwarded.IsValid() || got.IP() != netip.MustParseAddr("192.0.2.1") {
			t.Errorf("header %q: Forwarded %v, IP %v; want no Forwarded and the peer", header, got.Forwarded, got.IP())
		}
	}
}

// RFC 7239 §5.2: the client a trusted proxy forwarded is the client's
// address; with none, the peer is.
func TestClientAddrIP(t *testing.T) {
	t.Parallel()
	peer, client := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("203.0.113.9")
	for _, tt := range []struct {
		c    ClientAddr
		want netip.Addr
	}{
		{ClientAddr{Peer: peer, Forwarded: client}, client},
		{ClientAddr{Forwarded: client}, client},
		{ClientAddr{Peer: peer, Forwarded: client, Direct: true}, client},
		{ClientAddr{Peer: peer}, peer},
		{ClientAddr{Peer: peer, Direct: true}, peer},
		{ClientAddr{Direct: true}, netip.Addr{}},
		{ClientAddr{}, netip.Addr{}},
	} {
		if got := tt.c.IP(); got != tt.want {
			t.Errorf("%+v.IP() = %v, want %v", tt.c, got, tt.want)
		}
	}
}
