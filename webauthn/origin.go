package webauthn

import (
	"fmt"

	"github.com/cplieger/go/core/urlform"
)

// localhost is the one single-label RP ID ValidateRPID admits and the one host
// CheckOrigin lets a ceremony run on over plain http.
const localhost = "localhost"

// OriginsError reports an RPConfig.Origins entry [New] refused: one that is not
// a usable origin, or one the origin policy for this relying party would itself
// reject. A list may only narrow what the policy admits, never widen it. Its
// message names the entry by Index; it wraps the
// *[urlform.OriginError] or *[access.OriginError] naming the reason, so errors.As
// reaches both.
type OriginsError struct {
	Err   error
	Entry string
	RPID  string
	Index int
}

func (e *OriginsError) Error() string {
	return fmt.Sprintf("access/webauthn: RPConfig.Origins[%d] cannot narrow the origin policy: %v", e.Index, e.Err)
}

func (e *OriginsError) Unwrap() error { return e.Err }

// defaultOrigins is the exact origin of relying party id: https on the default
// port, plus plain http for localhost, the one host WebAuthn lets run without
// TLS (W3C WebAuthn L3 §13.4.9 recommends accepting no more than needed).
func defaultOrigins(id string) ([]urlform.Origin, error) {
	raw := []string{"https://" + id}
	if id == localhost {
		raw = append(raw, "http://"+localhost)
	}
	exact := make([]urlform.Origin, 0, len(raw))
	for _, r := range raw {
		// ValidateRPID admits only hosts ParseOrigin accepts; an error means
		// the two rules diverged, and New must fail rather than hold no origin.
		o, err := urlform.ParseOrigin(r)
		if err != nil {
			return nil, fmt.Errorf("access/webauthn: the default origin of relying party %q: %w", id, err)
		}
		exact = append(exact, o)
	}
	return exact, nil
}
