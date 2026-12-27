package access

import (
	"net/netip"
	"testing"
)

// TestMapClient pins MapClient against the rules it implements: forwarding
// headers count only from a trusted proxy (RFC 7239 section 8.1, the
// security standard's rule 5.4), a trusted proxy is HTTPS only on its one
// X-Forwarded-Proto: https field, whatever its own hop used, and every other
// peer only on TLS at this server (the standard's rules 5.1 and 5.4,
// RFC 9700 section 4.13), and an IPv4-mapped address reads as the IPv4
// address it holds (RFC 4291 section 2.5.5.2).
func TestMapClient(t *testing.T) {
	t.Parallel()
	peer := netip.MustParseAddr("192.0.2.1")
	client := netip.MustParseAddr("203.0.113.9")
	for _, tt := range []struct {
		name string
		f    ClientFacts
		want ClientAddr
	}{
		{
			name: "direct over TLS",
			f:    ClientFacts{Peer: peer, TLS: true},
			want: ClientAddr{Peer: peer, Via: ViaDirect, Secure: true},
		},
		{
			name: "direct over plain HTTP",
			f:    ClientFacts{Peer: peer},
			want: ClientAddr{Peer: peer, Via: ViaDirect},
		},
		{
			name: "an untrusted peer's forged client is ignored",
			f:    ClientFacts{Peer: peer, Forwarded: client, Forwarding: true},
			want: ClientAddr{Peer: peer, Via: ViaUntrustedForwarding},
		},
		{
			name: "an untrusted peer's X-Forwarded-Proto alone is untrusted forwarding",
			f:    ClientFacts{Peer: peer, Forwarding: true, ForwardedHTTPS: true},
			want: ClientAddr{Peer: peer, Via: ViaUntrustedForwarding},
		},
		{
			name: "an untrusted peer over TLS stays secure",
			f:    ClientFacts{Peer: peer, Forwarded: client, Forwarding: true, TLS: true},
			want: ClientAddr{Peer: peer, Via: ViaUntrustedForwarding, Secure: true},
		},
		{
			name: "an untrusted peer's https claim without a forwarding fact is still plain",
			f:    ClientFacts{Peer: peer, ForwardedHTTPS: true},
			want: ClientAddr{Peer: peer, Via: ViaDirect},
		},
		{
			name: "a trusted proxy forwards a client over https",
			f:    ClientFacts{Peer: peer, Forwarded: client, TrustedPeer: true, Forwarding: true, ForwardedHTTPS: true},
			want: ClientAddr{Peer: peer, Forwarded: client, Via: ViaProxy, Secure: true},
		},
		{
			name: "a trusted proxy's own TLS hop does not make a plain client secure",
			f:    ClientFacts{Peer: peer, Forwarded: client, TrustedPeer: true, Forwarding: true, TLS: true},
			want: ClientAddr{Peer: peer, Forwarded: client, Via: ViaProxy},
		},
		{
			name: "a trusted proxy with no client",
			f:    ClientFacts{Peer: peer, TrustedPeer: true},
			want: ClientAddr{Peer: peer, Via: ViaProxyNoClient},
		},
		{
			name: "a trusted proxy with no client over https",
			f:    ClientFacts{Peer: peer, TrustedPeer: true, Forwarding: true, ForwardedHTTPS: true},
			want: ClientAddr{Peer: peer, Via: ViaProxyNoClient, Secure: true},
		},
		{
			name: "an IPv4-mapped peer is unmapped",
			f:    ClientFacts{Peer: netip.MustParseAddr("::ffff:192.0.2.1")},
			want: ClientAddr{Peer: peer, Via: ViaDirect},
		},
		{
			name: "an IPv4-mapped forwarded client is unmapped",
			f:    ClientFacts{Peer: peer, Forwarded: netip.MustParseAddr("::ffff:203.0.113.9"), TrustedPeer: true, Forwarding: true},
			want: ClientAddr{Peer: peer, Forwarded: client, Via: ViaProxy},
		},
		{
			name: "no peer address",
			f:    ClientFacts{},
			want: ClientAddr{Via: ViaDirect},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := MapClient(tt.f); got != tt.want {
				t.Errorf("MapClient(%+v) = %+v, want %+v", tt.f, got, tt.want)
			}
		})
	}
}
