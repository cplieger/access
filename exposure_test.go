package access

import (
	"net/netip"
	"testing"
)

// TestExposureOf pins ExposureOf against the security standard's rules 5.6,
// 5.1 and 5.4 (RFC 7239 section 8.1, RFC 9700 section 4.13) and go/ssrf's
// IsPublicAddr: shared (RFC 6598 section 7), private (RFC 1918, RFC 4193),
// loopback, documentation (RFC 5737) and 6to4-wrapped private addresses are
// not public.
func TestExposureOf(t *testing.T) {
	t.Parallel()
	public := netip.MustParseAddr("9.9.9.9")
	public6 := netip.MustParseAddr("2620:fe::9")
	bridge := netip.MustParseAddr("172.17.0.1")
	proxy := netip.MustParseAddr("192.168.1.2")
	for _, tt := range []struct {
		name string
		f    ClientFacts
		want Exposure
	}{
		{"public client over plain HTTP", ClientFacts{Peer: public}, ExposurePlain},
		{"public IPv6 client over plain HTTP", ClientFacts{Peer: public6}, ExposurePlain},
		{"IPv4-mapped public client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("::ffff:9.9.9.9")}, ExposurePlain},
		{"public client over TLS", ClientFacts{Peer: public, TLS: true}, ExposureNone},
		{"shared-address client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("100.64.1.2")}, ExposureNone},
		{"private client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("192.168.1.5")}, ExposureNone},
		{"unique local IPv6 client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("fd00::5")}, ExposureNone},
		{"loopback client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("127.0.0.1")}, ExposureNone},
		{"documentation-range client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("203.0.113.7")}, ExposureNone},
		{"6to4-wrapped private client over plain HTTP", ClientFacts{Peer: netip.MustParseAddr("2002:c0a8:105::1")}, ExposureNone},
		{"no peer address", ClientFacts{}, ExposureNone},
		{
			"public peer whose forwarding headers were ignored, over TLS",
			ClientFacts{Peer: public, Forwarded: netip.MustParseAddr("192.168.1.5"), Forwarding: true, TLS: true},
			ExposureUntrustedForwarding,
		},
		{
			"public peer whose forwarding headers were ignored, over plain HTTP",
			ClientFacts{Peer: public, Forwarding: true},
			ExposurePlain,
		},
		{
			"untrusted proxy whose ignored header named a public client",
			ClientFacts{Peer: bridge, Forwarding: true, IgnoredPublic: true},
			ExposureUntrustedForwarding,
		},
		{
			"untrusted TLS proxy whose ignored header named a public client",
			ClientFacts{Peer: bridge, Forwarding: true, IgnoredPublic: true, TLS: true},
			ExposureUntrustedForwarding,
		},
		{
			"untrusted proxy whose ignored header named no public client",
			ClientFacts{Peer: bridge, Forwarding: true},
			ExposureNone,
		},
		{
			"trusted proxy forwarding a public client over HTTPS",
			ClientFacts{Peer: proxy, Forwarded: public, TrustedPeer: true, Forwarding: true, ForwardedHTTPS: true},
			ExposureNone,
		},
		{
			"trusted proxy forwarding a public client over its own TLS hop only",
			ClientFacts{Peer: proxy, Forwarded: public, TrustedPeer: true, Forwarding: true, TLS: true},
			ExposurePlain,
		},
		{
			"trusted proxy forwarding a shared-address client over plain HTTP",
			ClientFacts{Peer: proxy, Forwarded: netip.MustParseAddr("100.64.0.1"), TrustedPeer: true, Forwarding: true},
			ExposureNone,
		},
		{
			"a trusted proxy's IgnoredPublic is no ignored header",
			ClientFacts{Peer: proxy, Forwarded: public, TrustedPeer: true, Forwarding: true, ForwardedHTTPS: true, IgnoredPublic: true},
			ExposureNone,
		},
		{
			"IgnoredPublic with no forwarding header is no ignored header",
			ClientFacts{Peer: bridge, IgnoredPublic: true, TLS: true},
			ExposureNone,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ExposureOf(tt.f); got != tt.want {
				t.Errorf("ExposureOf(%+v) = %v, want %v", tt.f, got, tt.want)
			}
		})
	}
}

func TestExposureString(t *testing.T) {
	t.Parallel()
	for e, want := range map[Exposure]string{
		ExposureNone:                "ExposureNone",
		ExposurePlain:               "ExposurePlain",
		ExposureUntrustedForwarding: "ExposureUntrustedForwarding",
		Exposure(9):                 "Exposure(9)",
	} {
		if got := e.String(); got != want {
			t.Errorf("Exposure(%d).String() = %q, want %q", uint8(e), got, want)
		}
	}
}
