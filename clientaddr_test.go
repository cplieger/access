package access

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultClientAddr(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		header     http.Header
		name       string
		remoteAddr string
		want       ClientAddr
	}{
		{
			name: "forwarded-for from an untrusted peer", remoteAddr: "10.0.0.5:4711",
			header: http.Header{"X-Forwarded-For": {"203.0.113.9"}},
			want:   ClientAddr{Peer: netip.MustParseAddr("10.0.0.5"), Via: ViaUntrustedForwarding},
		},
		{
			name: "Forwarded", remoteAddr: "10.0.0.5:4711", header: http.Header{"Forwarded": {"for=203.0.113.9"}},
			want: ClientAddr{Peer: netip.MustParseAddr("10.0.0.5"), Via: ViaUntrustedForwarding},
		},
		{
			name: "X-Real-IP", remoteAddr: "10.0.0.5:4711", header: http.Header{"X-Real-Ip": {"203.0.113.9"}},
			want: ClientAddr{Peer: netip.MustParseAddr("10.0.0.5"), Via: ViaUntrustedForwarding},
		},
		{
			name: "direct peer", remoteAddr: "192.0.2.1:80",
			want: ClientAddr{Peer: netip.MustParseAddr("192.0.2.1"), Via: ViaDirect},
		},
		{
			name: "4in6 is unmapped", remoteAddr: "[::ffff:10.0.0.5]:4711",
			want: ClientAddr{Peer: netip.MustParseAddr("10.0.0.5"), Via: ViaDirect},
		},
		{
			name: "IPv6", remoteAddr: "[2001:db8::1]:443",
			want: ClientAddr{Peer: netip.MustParseAddr("2001:db8::1"), Via: ViaDirect},
		},
		{
			name: "address without a port", remoteAddr: "192.0.2.1",
			want: ClientAddr{Peer: netip.MustParseAddr("192.0.2.1"), Via: ViaDirect},
		},
		{name: "unparseable", remoteAddr: "@pipe", want: ClientAddr{Via: ViaDirect}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := mustAuthenticator(t, newFakeSessionStore(), Config{})
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			maps.Copy(r.Header, tt.header)
			if got := a.ClientAddr(r); got != tt.want {
				t.Errorf("ClientAddr(%q, %v) = %+v, want %+v", tt.remoteAddr, tt.header, got, tt.want)
			}
		})
	}
}

var (
	testPeer      = netip.MustParseAddr("192.0.2.1")
	testForwarded = netip.MustParseAddr("203.0.113.9")
)

// TestDefaultClientAddrSecure pins the default resolver's transport: TLS at
// this server is secure, and an X-Forwarded-Proto from any peer is an
// untrusted forwarding header that never makes a request secure.
func TestDefaultClientAddrSecure(t *testing.T) {
	t.Parallel()
	peer := netip.MustParseAddr("192.0.2.1")
	for _, tt := range []struct {
		name   string
		target string
		proto  string
		want   ClientAddr
	}{
		{name: "tls", target: "https://app.example/", want: ClientAddr{Peer: peer, Via: ViaDirect, Secure: true}},
		{name: "plain", target: "http://app.example/", want: ClientAddr{Peer: peer, Via: ViaDirect}},
		{name: "plain claiming https", target: "http://app.example/", proto: "https", want: ClientAddr{Peer: peer, Via: ViaUntrustedForwarding}},
		{name: "tls with a proto header", target: "https://app.example/", proto: "https", want: ClientAddr{Peer: peer, Via: ViaUntrustedForwarding, Secure: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := mustAuthenticator(t, newFakeSessionStore(), Config{})
			r := httptest.NewRequest(http.MethodGet, tt.target, nil)
			r.RemoteAddr = "192.0.2.1:4711"
			if tt.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			if got := a.ClientAddr(r); got != tt.want {
				t.Errorf("ClientAddr(%s, X-Forwarded-Proto %q) = %+v, want %+v", tt.target, tt.proto, got, tt.want)
			}
		})
	}
}

type clientAddrCase struct {
	wantIP netip.Addr
	name   string
	c      ClientAddr
}

// clientAddrTable is every Via value × {valid, invalid} Peer × {Forwarded
// set, unset}, with the IP its definition gives.
var clientAddrTable = []clientAddrCase{
	{name: "unknown peer forwarded", c: ClientAddr{Peer: testPeer, Forwarded: testForwarded, Via: ViaUnknown}, wantIP: testPeer},
	{name: "unknown peer", c: ClientAddr{Peer: testPeer, Via: ViaUnknown}, wantIP: testPeer},
	{name: "unknown forwarded", c: ClientAddr{Forwarded: testForwarded, Via: ViaUnknown}},
	{name: "unknown empty", c: ClientAddr{Via: ViaUnknown}},
	{name: "direct peer forwarded", c: ClientAddr{Peer: testPeer, Forwarded: testForwarded, Via: ViaDirect}, wantIP: testPeer},
	{name: "direct peer", c: ClientAddr{Peer: testPeer, Via: ViaDirect}, wantIP: testPeer},
	{name: "direct forwarded", c: ClientAddr{Forwarded: testForwarded, Via: ViaDirect}},
	{name: "direct empty", c: ClientAddr{Via: ViaDirect}},
	{name: "untrusted peer forwarded", c: ClientAddr{Peer: testPeer, Forwarded: testForwarded, Via: ViaUntrustedForwarding}, wantIP: testPeer},
	{name: "untrusted peer", c: ClientAddr{Peer: testPeer, Via: ViaUntrustedForwarding}, wantIP: testPeer},
	{name: "untrusted forwarded", c: ClientAddr{Forwarded: testForwarded, Via: ViaUntrustedForwarding}},
	{name: "untrusted empty", c: ClientAddr{Via: ViaUntrustedForwarding}},
	{name: "proxy peer forwarded", c: ClientAddr{Peer: testPeer, Forwarded: testForwarded, Via: ViaProxy}, wantIP: testForwarded},
	{name: "proxy peer", c: ClientAddr{Peer: testPeer, Via: ViaProxy}},
	{name: "proxy forwarded", c: ClientAddr{Forwarded: testForwarded, Via: ViaProxy}, wantIP: testForwarded},
	{name: "proxy empty", c: ClientAddr{Via: ViaProxy}},
	{name: "proxy no client peer forwarded", c: ClientAddr{Peer: testPeer, Forwarded: testForwarded, Via: ViaProxyNoClient}, wantIP: testPeer},
	{name: "proxy no client peer", c: ClientAddr{Peer: testPeer, Via: ViaProxyNoClient}, wantIP: testPeer},
	{name: "proxy no client forwarded", c: ClientAddr{Forwarded: testForwarded, Via: ViaProxyNoClient}},
	{name: "proxy no client empty", c: ClientAddr{Via: ViaProxyNoClient}},
}

func TestClientAddrIP(t *testing.T) {
	t.Parallel()
	for _, tt := range clientAddrTable {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.c.IP(); got != tt.wantIP {
				t.Errorf("%+v.IP() = %v, want %v", tt.c, got, tt.wantIP)
			}
		})
	}
}

func TestViaString(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		want string
		via  Via
	}{
		{via: ViaUnknown, want: "ViaUnknown"},
		{via: ViaDirect, want: "ViaDirect"},
		{via: ViaUntrustedForwarding, want: "ViaUntrustedForwarding"},
		{via: ViaProxy, want: "ViaProxy"},
		{via: ViaProxyNoClient, want: "ViaProxyNoClient"},
		{via: Via(5), want: "Via(5)"},
	} {
		if got := tt.via.String(); got != tt.want {
			t.Errorf("Via(%d).String() = %q, want %q", uint8(tt.via), got, tt.want)
		}
	}
}

// TestConfigClientAddrServed pins the resolver as the one source of the
// address: Authenticator.ClientAddr returns it, and the session activity
// write records its IP as LastIP.
func TestConfigClientAddrServed(t *testing.T) {
	t.Parallel()
	want := ClientAddr{Peer: netip.MustParseAddr("10.0.0.5"), Forwarded: netip.MustParseAddr("203.0.113.9"), Via: ViaProxy, Secure: true}
	f := newChainFixture(t)
	a := mustAuthenticator(t, f.store, Config{ClientAddr: func(*http.Request) ClientAddr { return want }})

	r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
	r.AddCookie(&http.Cookie{Name: defaultSecureCookieName, Value: f.session})
	if got := a.ClientAddr(r); got != want {
		t.Errorf("ClientAddr = %+v, want the resolver's %+v", got, want)
	}
	if _, err := a.Authenticate(r); err != nil {
		t.Fatalf("Authenticate(session) error = %v", err)
	}
	sess, _, _ := f.store.SessionByHash(t.Context(), SessionHash(f.session))
	if sess.LastIP != "203.0.113.9" {
		t.Errorf("LastIP = %q, want the resolver's IP 203.0.113.9", sess.LastIP)
	}
	if time.Since(sess.LastActivity) > time.Minute {
		t.Errorf("LastActivity = %v, want the activity just written", sess.LastActivity)
	}
}

// countingResolver answers the client 203.0.113.n on its nth call, so a
// reader that resolves again reads another address.
func countingResolver(calls *atomic.Int32) func(*http.Request) ClientAddr {
	return func(*http.Request) ClientAddr {
		n := calls.Add(1)
		return ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}), Via: ViaProxy, Secure: true}
	}
}

type otherKey struct{}

// RFC 7239 §5.2 and Config.ClientAddr: one request has one client. A
// request ResolveClient returned carries the first answer to every reader:
// ClientAddr, Authenticate and its verifiers, the principal and the
// session's last IP, a request derived from its context included.
func TestClientAddrResolvedOnce(t *testing.T) {
	t.Parallel()
	first := netip.MustParseAddr("203.0.113.1")
	t.Run("every_reader_sees_the_first_answer", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{ClientAddr: countingResolver(&calls)})
		r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
		r.AddCookie(&http.Cookie{Name: defaultSecureCookieName, Value: f.session})
		r2, ca := a.ResolveClient(r)
		if ca.IP() != first {
			t.Fatalf("ResolveClient answered %v, want the first answer %v", ca.IP(), first)
		}
		if got := a.ClientAddr(r2); got != ca {
			t.Errorf("ClientAddr(resolved) = %+v, want the carried %+v", got, ca)
		}
		derived := r2.WithContext(context.WithValue(r2.Context(), otherKey{}, 1))
		if got := a.ClientAddr(derived); got != ca {
			t.Errorf("ClientAddr(derived) = %+v, want the carried %+v", got, ca)
		}
		again, ca2 := a.ResolveClient(r2)
		if again != r2 || ca2 != ca {
			t.Errorf("ResolveClient(resolved) = %p, %+v; want the same request %p and %+v", again, ca2, r2, ca)
		}
		p, err := a.Authenticate(r2)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if p.IP != first || !p.Secure {
			t.Errorf("principal IP %v Secure %t, want %v true", p.IP, p.Secure, first)
		}
		sess, _, _ := f.store.SessionByHash(t.Context(), SessionHash(f.session))
		if sess.LastIP != first.String() {
			t.Errorf("LastIP = %q, want %q", sess.LastIP, first)
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("resolver called %d times, want 1", n)
		}
	})
	t.Run("an_unresolved_request_resolves_per_read", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{ClientAddr: countingResolver(&calls)})
		r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
		r.AddCookie(&http.Cookie{Name: defaultSecureCookieName, Value: f.session})
		p, err := a.Authenticate(r)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if p.IP != first || calls.Load() != 1 {
			t.Errorf("Authenticate read %v after %d calls, want %v after 1", p.IP, calls.Load(), first)
		}
		if got := a.ClientAddr(r).IP(); got != netip.MustParseAddr("203.0.113.2") || calls.Load() != 2 {
			t.Errorf("ClientAddr(unresolved) = %v after %d calls, want the resolver's next answer after 2", got, calls.Load())
		}
	})
	t.Run("another_authenticator_resolves_its_own", func(t *testing.T) {
		t.Parallel()
		var calls, other atomic.Int32
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{ClientAddr: countingResolver(&calls)})
		b := mustAuthenticator(t, f.store, Config{ClientAddr: func(*http.Request) ClientAddr {
			other.Add(1)
			return ClientAddr{Peer: netip.MustParseAddr("192.0.2.9"), Via: ViaDirect}
		}})
		r, _ := a.ResolveClient(httptest.NewRequest(http.MethodGet, "https://app.example/", nil))
		if got := b.ClientAddr(r).IP(); got != netip.MustParseAddr("192.0.2.9") || other.Load() != 1 {
			t.Errorf("another Authenticator read %v after %d calls of its resolver, want its own 192.0.2.9 after 1", got, other.Load())
		}
		if got := a.ClientAddr(r).IP(); got != first || calls.Load() != 1 {
			t.Errorf("the resolving Authenticator read %v after %d calls, want %v after 1", got, calls.Load(), first)
		}
	})
}
