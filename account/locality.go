package account

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/cplieger/access"
)

// Locality is the library's rule for a local client, one a decision may
// trust more. TokenRequired, passed as Rules.SetupTokenRequired, lets a
// local client set up the first user with no token, and an app calls Local
// for any other such decision. The zero value makes no client local, and a
// nil Rules.SetupTokenRequired still means a token is always required.
type Locality struct {
	// Forwarder reports whether a direct peer relays others' connections
	// into this network namespace: a container bridge's gateway, the host's
	// own addresses seen through a port proxy. It is the app's, since only
	// the app can read its routes and interfaces, and it gets the peer with
	// no zone and unmapped. Nil means it cannot tell, so no client is local.
	// An app with no forwarder at all passes
	// func(netip.Addr) bool { return false } and says so in its code. An app
	// that runs other people's programs beside itself answers true for
	// loopback and for the networks they run in.
	Forwarder func(netip.Addr) bool
	// Copy reports that the app holds nothing a person made and has found a
	// copy of an older one, which holds people and their data: then the token
	// is required at home too. TokenRequired asks it last, of nobody it
	// refuses anyway, and each time. An app that cannot tell, as after a failed
	// read, answers true. Nil means the app looks for none.
	Copy func(context.Context) bool
}

// Local reports whether c is a local client: c.Direct holds with no valid
// c.Forwarded, Forwarder is set, and c.Peer is valid, loopback or private
// (127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7),
// and not a Forwarder. An IPv4-mapped peer is judged as IPv4, so
// ::ffff:192.168.1.5 is local and ::ffff:100.64.0.1 is not. A forwarded
// address is never local. A remote client behind a loopback relay, a NAT outside the
// namespace or an IPv6 overlay inside fc00::/7 reads as local.
func (l Locality) Local(c access.ClientAddr) bool {
	if !c.Direct || c.Forwarded.IsValid() || l.Forwarder == nil || !c.Peer.IsValid() {
		return false
	}
	peer := c.Peer.WithZone("").Unmap()
	return (peer.IsLoopback() || peer.IsPrivate()) && !l.Forwarder(peer)
}

// TokenRequired requires a setup token unless Local(c.ClientAddr) holds,
// c.Host, with its port removed, ASCII lower-cased and one trailing dot
// dropped, is an IP literal with no zone or "localhost", and Copy reports
// none. An empty or unparsable Host requires one. The Host rule closes DNS
// rebinding: a page that rebinds its own name to the server sends that name
// from a local peer.
func (l Locality) TokenRequired(ctx context.Context, c Client) bool {
	return !l.Local(c.ClientAddr) || !numberOrLocalhost(c.Host) || l.Copy != nil && l.Copy(ctx)
}

func numberOrLocalhost(host string) bool {
	name, ok := canonicalHost(host)
	if !ok {
		return false
	}
	addr, err := netip.ParseAddr(name)
	return err == nil && addr.Zone() == "" || name == "localhost"
}

// canonicalHost removes host's port (and an IPv6 literal's brackets),
// lower-cases ASCII and drops one trailing dot. It refuses an empty result
// and a malformed bracket.
func canonicalHost(host string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.ContainsAny(host, "[]") {
		inner, found := strings.CutPrefix(host, "[")
		inner, closed := strings.CutSuffix(inner, "]")
		if !found || !closed || strings.ContainsAny(inner, "[]") {
			return "", false
		}
		host = inner
	}
	host = strings.TrimSuffix(strings.Map(asciiLower, host), ".")
	return host, host != ""
}

func asciiLower(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + 'a' - 'A'
	}
	return r
}
