package access

import (
	"fmt"

	"github.com/cplieger/go/ssrf/v2"
)

// Exposure is how a public client reached the app on one request, as
// [ExposureOf] judges it. The app decides whether to show or alert on it.
type Exposure uint8

// The Exposure values ExposureOf answers.
const (
	ExposureNone Exposure = iota // no public client, or one over HTTPS through a trusted proxy or directly
	// ExposurePlain is a public client whose request is not Secure.
	ExposurePlain
	// ExposureUntrustedForwarding is a public client behind a peer the app
	// does not trust, whose forwarding headers were ignored, so the address
	// the app records and limits on is that peer's.
	ExposureUntrustedForwarding
)

// String returns the constant's name ("ExposureNone", "ExposurePlain",
// "ExposureUntrustedForwarding"), and "Exposure(N)" for a value out of range.
func (e Exposure) String() string {
	switch e {
	case ExposureNone:
		return "ExposureNone"
	case ExposurePlain:
		return "ExposurePlain"
	case ExposureUntrustedForwarding:
		return "ExposureUntrustedForwarding"
	default:
		return fmt.Sprintf("Exposure(%d)", uint8(e))
	}
}

// ExposureOf judges the request whose facts f are, under [MapClient]'s
// ClientAddr. A client is public when ssrf.IsPublicAddr says so, which
// excludes RFC 6598's shared range. ExposurePlain wins: the client address
// is public and the request not Secure. Otherwise ExposureUntrustedForwarding
// when the request is ViaUntrustedForwarding and its peer is public or
// f.IgnoredPublic is set.
func ExposureOf(f ClientFacts) Exposure {
	c := MapClient(f)
	switch {
	case ssrf.IsPublicAddr(c.IP()) && !c.Secure:
		return ExposurePlain
	case c.Via == ViaUntrustedForwarding && (f.IgnoredPublic || ssrf.IsPublicAddr(c.Peer)):
		return ExposureUntrustedForwarding
	default:
		return ExposureNone
	}
}
