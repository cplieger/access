// Package wiring joins account to the passkey and single sign-on engines.
// Only packages under access's import path can import it (the Go
// internal-directory rule), so only webauthn.Method and oidc.Method build a
// non-zero carrier, which account names by its PasskeyMethod and OIDCMethod
// aliases. The types that cross between account and an engine are written in
// root and standard-library types only, since this package imports no engine.
package wiring

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/cplieger/access"
)

// Passkeys carries the passkey operation set. The zero value wires nothing.
type Passkeys struct {
	resolve func() (PasskeyOps, bool)
}

// NewPasskeys answers the carrier over resolve, and the zero value for a nil
// resolve.
func NewPasskeys(resolve func() (PasskeyOps, bool)) Passkeys { return Passkeys{resolve: resolve} }

// ResolvePasskeys answers the operation set p's engine builds now, and false
// when p is zero or the engine is off now.
func ResolvePasskeys(p Passkeys) (PasskeyOps, bool) {
	if p.resolve == nil {
		return PasskeyOps{}, false
	}
	return p.resolve()
}

// OIDC carries the single sign-on operation set. The zero value wires
// nothing.
type OIDC struct {
	resolve func() (OIDCOps, bool)
}

// NewOIDC answers the carrier over resolve, and the zero value for a nil
// resolve.
func NewOIDC(resolve func() (OIDCOps, bool)) OIDC { return OIDC{resolve: resolve} }

// ResolveOIDC answers the operation set o's engine builds now, and false when
// o is zero or the engine is off now.
func ResolveOIDC(o OIDC) (OIDCOps, bool) {
	if o.resolve == nil {
		return OIDCOps{}, false
	}
	return o.resolve()
}

// Ceremony is a begun passkey ceremony, opaque outside the engine that sealed
// it.
type Ceremony struct{ state any }

// SealCeremony wraps an engine's ceremony state.
func SealCeremony(state any) Ceremony { return Ceremony{state: state} }

// OpenCeremony answers c's state and true when it was sealed as an S, and
// false for any other state and for the zero Ceremony.
func OpenCeremony[S any](c Ceremony) (S, bool) {
	s, ok := c.state.(S)
	return s, ok
}

// PasskeyOps is one relying party's passkey operations. Every begin and
// finish takes account's clock, so the ceremony's expiry and account's
// pending cache read one time.
type PasskeyOps struct {
	// BeginRegistration answers the PublicKeyCredentialCreationOptionsJSON
	// dictionary (WebAuthn L3 §5.1) for u, excluding creds.
	BeginRegistration func(u *access.User, creds []access.PasskeyCredential, origin access.Origin, now time.Time) (options json.RawMessage, c Ceremony, err error)
	// BeginLogin answers a PublicKeyCredentialRequestOptionsJSON dictionary
	// for a discoverable credential and the ceremony as versioned bytes of
	// one fixed size, far below access.MaxSealPayload, which the caller holds
	// sealed, so no server-side entry stands for it.
	BeginLogin func(origin access.Origin, now time.Time) (options json.RawMessage, state []byte, err error)
	// OpenLogin answers the ceremony BeginLogin encoded as state, to finish
	// at origin: access.ErrCeremonyInvalid for any other bytes, and for one
	// begun under another relying-party ID or at another origin.
	OpenLogin func(state []byte, origin access.Origin) (Ceremony, error)
	// FinishRegistration answers the new credential, its Name empty.
	FinishRegistration func(u *access.User, c Ceremony, response io.Reader, now time.Time) (access.PasskeyCredential, error)
	// FinishAssertion verifies a login, reaching the credential only through
	// find, and stores nothing.
	FinishAssertion func(ctx context.Context, c Ceremony, response io.Reader, find PasskeyFinder, now time.Time) (PasskeyAssertion, error)
	// Name answers an authenticator's friendly name, unique among existing.
	Name func(aaguid []byte, existing []string) string
	// CheckOrigin is the relying party's origin rule, which every ceremony
	// start applies: account offers a passkey only where it passes.
	CheckOrigin func(access.Origin) error
	// ID is the relying party's ID.
	ID string
}

// PasskeyFinder answers the account an assertion is for and its credential
// record credentialID (WebAuthn L3 §7.2, the identification step): the
// account whose WebAuthn user handle is userHandle. Found means a non-nil
// user and its record whose ID is credentialID, and found false that either
// is unknown. FinishAssertion answers any other found answer as
// access.ErrAuthBackend.
type PasskeyFinder func(ctx context.Context, userHandle, credentialID []byte) (user *access.User, cred access.PasskeyCredential, found bool, err error)

// PasskeyAssertion is what a verified assertion changes in the record find
// answered.
type PasskeyAssertion struct {
	// Update.CloneWarning reports the sign count's regression
	// (WebAuthn L3 §7.2, the signCount step).
	Update access.PasskeyLoginUpdate
}

// SignCountRegressed is WebAuthn L3 §7.2's signCount step's clone signal:
// either count nonzero and the asserted one not above the stored one. A
// stored 0 meets asserted <= stored only when both are 0, which signals
// nothing.
func SignCountRegressed(stored, asserted uint32) bool {
	return stored != 0 && asserted <= stored
}

// OIDCOps is one provider's single sign-on operations.
type OIDCOps struct {
	// Begin seals req in the flow cookie derived from session, a cookie
	// config the caller validated, and answers the provider's authorization
	// URL.
	Begin func(w http.ResponseWriter, r *http.Request, session access.CookieConfig, req OIDCBegin) (authURL string, err error)
	// Finish verifies cb against the flow cookie derived from session, a
	// cookie config the caller validated, and answers the flow and the ID
	// token's claims.
	Finish func(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback) (OIDCFlow, OIDCClaims, error)
}

// OIDCIntent is what a single sign-on flow is for. The flow cookie seals its
// value, so a changed value needs a new flow frame version.
type OIDCIntent string

// The six intents.
const (
	OIDCSignIn  OIDCIntent = "signin"
	OIDCLink    OIDCIntent = "link"    // from a session; links on return
	OIDCStepUp  OIDCIntent = "stepup"  // from a session; re-proves on return
	OIDCInvite  OIDCIntent = "invite"  // from an invite; creates the account on return
	OIDCConfirm OIDCIntent = "confirm" // from a pending identity; re-proves it on return
	OIDCRecover OIDCIntent = "recover" // from the recovery screen; holds the identity on return
)

// OIDCBegin is what a flow is begun for. SessionID, SessionDigest and
// UserID belong to OIDCLink and OIDCStepUp, InviteHash to OIDCInvite,
// Subject and Attempt to OIDCConfirm: the pending identity's subject and the
// attempt the confirm renews. SessionDigest and Attempt are opaque to the
// provider.
type OIDCBegin struct {
	Intent        OIDCIntent
	SessionID     string
	Redirect      string
	Subject       string
	Attempt       string
	SessionDigest []byte
	InviteHash    []byte
	UserID        int64
}

// OIDCFlow is the flow Finish opened from the flow cookie.
type OIDCFlow struct {
	BeganAt       time.Time
	Intent        OIDCIntent
	SessionID     string
	Redirect      string
	Subject       string
	Attempt       string
	SessionDigest []byte
	InviteHash    []byte
	UserID        int64
}

// OIDCClaims are what account reads from a verified ID token. Strings holds
// every claim whose value is a string, as one element, or an array of
// strings (OpenID Connect Core 1.0 §5.1), but an amr only as an array and
// an acr only as a string (OpenID Connect Core 1.0 §2).
type OIDCClaims struct {
	// AuthTime is the verified auth_time, when the End-User authenticated
	// (OpenID Connect Core 1.0 §2); zero when HasAuthTime is false.
	AuthTime          time.Time
	Strings           map[string][]string
	Identity          access.OIDCIdentity
	PreferredUsername string
	Email             string
	EmailVerified     bool
	// HasAuthTime reports that the token stated auth_time, the Unix epoch
	// included.
	HasAuthTime bool
}
