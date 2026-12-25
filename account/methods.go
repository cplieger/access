package account

import "github.com/cplieger/access/internal/wiring"

// PasskeyMethod wires passkeys into a Service. The zero value wires none, and
// a non-zero value comes only from webauthn.Method.
type PasskeyMethod = wiring.Passkeys

// OIDCMethod wires single sign-on into a Service. The zero value wires none,
// and a non-zero value comes only from oidc.Method.
type OIDCMethod = wiring.OIDC
