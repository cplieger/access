package accesswire

import (
	"net/http"
	"net/netip"

	"github.com/cplieger/access"
	"github.com/cplieger/go/httpserver/v3"
)

// ClientAddr is access.Config.ClientAddr for an app behind proxies: where r comes
// from, as httpserver.ResolveClient reads it with trusted, the addresses and
// networks of the proxies the app trusts. None trusts nobody, so no header counts.
//
// A trusted proxy has to write X-Forwarded-Proto by itself on every request, in
// place of what the client sent, and the address it saw at the end of
// X-Forwarded-For. A trusted peer that sends no header a proxy writes
// calls for itself, such as another container beside the proxy: its own connection
// says whether it is secure, and it is no direct client.
func ClientAddr(r *http.Request, trusted ...netip.Prefix) access.ClientAddr {
	res := httpserver.ResolveClient(r, trusted...)
	c := access.ClientAddr{Peer: res.Peer, Secure: r.TLS != nil, Direct: !res.PeerTrusted && !res.ForwardingSeen}
	if res.Forwarded {
		c.Forwarded = res.IP
	}
	if res.PeerTrusted && res.ForwardingSeen {
		c.Secure = res.ForwardedHTTPS
	}
	return c
}
