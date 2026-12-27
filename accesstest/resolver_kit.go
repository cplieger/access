package accesstest

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/cplieger/access"
)

// ResolverKit runs the trusted-proxy cases against resolve, the function an
// app passes as access.Config.ClientAddr: forged forwarding headers, a
// trusted proxy forwarding a client (behind a forged X-Forwarded-For start
// too) or none, a loopback tunnel, Docker's port publishing, an untrusted
// X-Forwarded-Proto and IPv4-mapped peers. proxy is the one address resolve
// trusts, or the zero Addr to skip the proxy cases. The other cases' peers,
// 203.0.113.50, 192.168.1.20, 172.17.0.1 and 127.0.0.1 (skipped when proxy
// is it), must be untrusted.
func ResolverKit(t *testing.T, resolve func(*http.Request) access.ClientAddr, proxy netip.Addr) {
	t.Helper()
	k := resolverKit{resolve: resolve, proxy: proxy}
	public := netip.MustParseAddr("203.0.113.50")
	lan := netip.MustParseAddr("192.168.1.20")
	client := netip.MustParseAddr("198.51.100.7")
	https := []string{tokenHTTPS}
	t.Run("forged_headers", func(t *testing.T) {
		for name, h := range map[string]http.Header{
			"forwarded":       {"Forwarded": {"for=192.168.1.10"}},
			"x_forwarded_for": {hdrXFF: {"127.0.0.1"}},
			"x_real_ip":       {"X-Real-Ip": {"192.168.1.10"}},
		} {
			t.Run(name, func(t *testing.T) {
				k.check(t, kitRequest{peer: public, header: h}, kitWant{via: access.ViaUntrustedForwarding, ip: public})
				k.check(t, kitRequest{peer: public, header: h, tls: true}, kitWant{via: access.ViaUntrustedForwarding, ip: public, secure: true})
			})
		}
	})
	t.Run("proxy_forwards_client", func(t *testing.T) {
		k.needProxy(t)
		t.Run("over_https", func(t *testing.T) {
			k.check(t, kitRequest{peer: proxy, header: http.Header{hdrXFF: {client.String()}, hdrProto: https}},
				kitWant{via: access.ViaProxy, ip: client, secure: true})
		})
		// RFC 7239 section 5.2: each proxy appends, so only the rightmost
		// entry not a trusted proxy's was written by one.
		t.Run("spoofed_chain", func(t *testing.T) {
			chain := "127.0.0.1, 192.168.1.10, " + client.String()
			k.check(t, kitRequest{peer: proxy, header: http.Header{hdrXFF: {chain}, hdrProto: https}},
				kitWant{via: access.ViaProxy, ip: client, secure: true})
		})
		// RFC 9700 section 4.13: a proxy's own TLS hop says nothing of the client's.
		t.Run("plain_over_tls_hop", func(t *testing.T) {
			k.check(t, kitRequest{peer: proxy, header: http.Header{hdrXFF: {client.String()}}, tls: true},
				kitWant{via: access.ViaProxy, ip: client})
		})
	})
	t.Run("proxy_no_client", func(t *testing.T) {
		k.needProxy(t)
		t.Run("no_header", func(t *testing.T) {
			k.check(t, kitRequest{peer: proxy}, kitWant{via: access.ViaProxyNoClient, ip: proxy})
		})
		t.Run("trusted_hops_only", func(t *testing.T) {
			k.check(t, kitRequest{peer: proxy, header: http.Header{hdrXFF: {proxy.String()}}}, kitWant{via: access.ViaProxyNoClient, ip: proxy})
		})
	})
	t.Run("loopback_tunnel", func(t *testing.T) {
		loop := netip.MustParseAddr("127.0.0.1")
		if proxy == loop {
			t.Skip("the resolver trusts the loopback peer")
		}
		k.check(t, kitRequest{peer: loop, header: http.Header{hdrXFF: {lan.String()}, hdrProto: https}},
			kitWant{via: access.ViaUntrustedForwarding, ip: loop})
	})
	t.Run("docker_port_publishing", func(t *testing.T) {
		gw := netip.MustParseAddr("172.17.0.1")
		k.check(t, kitRequest{peer: gw}, kitWant{via: access.ViaDirect, ip: gw})
	})
	t.Run("untrusted_proto_https", func(t *testing.T) {
		k.check(t, kitRequest{peer: lan, header: http.Header{hdrProto: https}}, kitWant{via: access.ViaUntrustedForwarding, ip: lan})
	})
	t.Run("mapped_peer", func(t *testing.T) {
		k.check(t, kitRequest{peer: netip.AddrFrom16(public.As16())}, kitWant{via: access.ViaDirect, ip: public})
	})
	t.Run("mapped_proxy", func(t *testing.T) {
		k.needProxy(t)
		if !proxy.Is4() {
			t.Skip("the proxy is not an IPv4 address")
		}
		k.check(t, kitRequest{peer: netip.AddrFrom16(proxy.As16()), header: http.Header{hdrXFF: {client.String()}, hdrProto: https}},
			kitWant{via: access.ViaProxy, ip: client, secure: true})
	})
}

// The forwarding fields the kit sends, names in canonical form.
const (
	hdrXFF     = "X-Forwarded-For"
	hdrProto   = "X-Forwarded-Proto"
	tokenHTTPS = "https"
)

type resolverKit struct {
	resolve func(*http.Request) access.ClientAddr
	proxy   netip.Addr
}

type kitRequest struct {
	header http.Header
	peer   netip.Addr
	tls    bool
}

type kitWant struct {
	ip     netip.Addr
	via    access.Via
	secure bool
}

func (k resolverKit) needProxy(t *testing.T) {
	t.Helper()
	if !k.proxy.IsValid() {
		t.Skip("the resolver trusts no proxy")
	}
}

func (k resolverKit) check(t *testing.T, in kitRequest, want kitWant) {
	t.Helper()
	target := "http://app.example/"
	if in.tls {
		target = "https://app.example/"
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	r.RemoteAddr = netip.AddrPortFrom(in.peer, 40000).String()
	maps.Copy(r.Header, in.header)
	got := k.resolve(r)
	if got.Via != want.via || got.IP() != want.ip || got.Secure != want.secure {
		t.Errorf("resolve(peer %s, TLS %t, %v) = Via %v, IP %v, Secure %t; want Via %v, IP %v, Secure %t",
			in.peer, in.tls, in.header, got.Via, got.IP(), got.Secure, want.via, want.ip, want.secure)
	}
}
