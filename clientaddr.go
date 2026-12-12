package access

import (
	"context"
	"net/http"
	"net/netip"
)

// ClientAddr is how the app's resolver ([Config.ClientAddr]) answered for the
// caller; the library never reads a forwarding header to decide an address.
// The zero value is no known client, not direct and plain.
type ClientAddr struct {
	Peer      netip.Addr // the connection's remote address, unmapped
	Forwarded netip.Addr // the client a trusted proxy forwarded; the zero Addr for any other request
	// Direct reports that the peer is the client: the request carries no
	// forwarding header (RFC 7239 §4, X-Forwarded-For, X-Real-IP or
	// X-Forwarded-Proto).
	Direct bool
	// Secure reports that the request crossed no network in clear: TLS
	// ended at this server or at a proxy the resolver trusts.
	Secure bool
}

// IP is the client address: Forwarded when it is valid, else Peer.
func (c ClientAddr) IP() netip.Addr {
	if c.Forwarded.IsValid() {
		return c.Forwarded
	}
	return c.Peer
}

// ClientAddr returns the answer [Authenticator.ResolveClient] carried on
// r's context, or else the Config.ClientAddr resolver's answer for r as it
// is; every address the library records or limits on comes
// from it.
func (a *Authenticator) ClientAddr(r *http.Request) ClientAddr {
	if ca, ok := r.Context().Value(clientKey{a}).(ClientAddr); ok {
		return ca
	}
	return a.cfg.ClientAddr(r)
}

// ResolveClient asks the Config.ClientAddr resolver once about r and
// returns r carrying the answer on its context, with that answer; r already
// carrying this Authenticator's answer is returned as it is. Every reader of
// a request derived from the one returned, [Authenticator.ClientAddr] and
// [Authenticator.Authenticate] included, gets that one answer. Middleware
// that reads the client address calls it first and passes on the request it
// returns.
func (a *Authenticator) ResolveClient(r *http.Request) (*http.Request, ClientAddr) {
	if ca, ok := r.Context().Value(clientKey{a}).(ClientAddr); ok {
		return r, ca
	}
	ca := a.cfg.ClientAddr(r)
	return r.WithContext(context.WithValue(r.Context(), clientKey{a}, ca)), ca
}

// clientKey carries one Authenticator's resolver answer, so a request
// passed through two Authenticators gets each one's own answer.
type clientKey struct{ a *Authenticator }

// defaultClientAddr is the resolver a nil Config.ClientAddr means; Peer is
// the zero Addr when r.RemoteAddr does not parse.
func defaultClientAddr(r *http.Request) ClientAddr {
	var peer netip.Addr
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		peer = ap.Addr().Unmap()
	} else if addr, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		peer = addr.Unmap()
	}
	secure := r.TLS != nil
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"} {
		if len(r.Header.Values(name)) > 0 {
			return ClientAddr{Peer: peer, Secure: secure}
		}
	}
	return ClientAddr{Peer: peer, Direct: true, Secure: secure}
}

// activityIP is addr in [Session.LastIP]'s form, or "" when unknown.
func activityIP(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}
