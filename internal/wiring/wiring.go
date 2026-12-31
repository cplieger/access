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
	"github.com/cplieger/go/core/urlform"
)

// Passkeys carries the passkey operation set. The zero value wires nothing.
type Passkeys struct {
	ops   *PasskeyOps
	wired bool
}

// NewPasskeys answers the carrier of ops, wired and off for a nil ops.
func NewPasskeys(ops *PasskeyOps) Passkeys { return Passkeys{ops: ops, wired: true} }

// PasskeysWired reports whether p is non-zero, a relying party that is off
// included.
func PasskeysWired(p Passkeys) bool { return p.wired }

// ResolvePasskeys answers p's operation set, and false when p is zero or off.
func ResolvePasskeys(p Passkeys) (PasskeyOps, bool) {
	if p.ops == nil {
		return PasskeyOps{}, false
	}
	return *p.ops, true
}

// OIDC carries the single sign-on operation set. The zero value wires
// nothing.
type OIDC struct {
	ops *OIDCOps
	// issuer and name are what is known of a provider that is set up and could not
	// be reached yet.
	issuer, name string
	wired        bool
}

// NewOIDC answers the carrier of ops, wired and off for a nil ops.
func NewOIDC(ops *OIDCOps) OIDC { return OIDC{ops: ops, wired: true} }

// NewOIDCUnreached answers the carrier of a provider that is set up and could not be
// reached yet: wired and off, with its issuer and its name.
func NewOIDCUnreached(issuer, name string) OIDC { return OIDC{issuer: issuer, name: name, wired: true} }

// OIDCUnreached answers both, empty for every other carrier.
func OIDCUnreached(o OIDC) (issuer, name string) { return o.issuer, o.name }

// OIDCWired reports whether o is non-zero, a provider that is off included.
func OIDCWired(o OIDC) bool { return o.wired }

// ResolveOIDC answers o's operation set, and false when o is zero or off.
func ResolveOIDC(o OIDC) (OIDCOps, bool) {
	if o.ops == nil {
		return OIDCOps{}, false
	}
	return *o.ops, true
}

// Ceremony is a begun passkey ceremony, opaque outside the engine that sealed
// it.
type Ceremony struct {
	issued time.Time
	state  any
}

// SealCeremony wraps an engine's ceremony state, its challenge issued at
// issued.
func SealCeremony(state any, issued time.Time) Ceremony {
	return Ceremony{state: state, issued: issued}
}

// Issued is when c's challenge was issued, the earliest the user can have
// been verified in answer to it (WebAuthn L3 §13.4.3); zero for the zero
// Ceremony.
func (c Ceremony) Issued() time.Time { return c.issued }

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
	BeginRegistration func(u *access.User, creds []access.PasskeyCredential, origin urlform.Origin, now time.Time) (options json.RawMessage, c Ceremony, err error)
	// BeginReauthentication answers the PublicKeyCredentialRequestOptionsJSON
	// dictionary allowing creds.
	BeginReauthentication func(u *access.User, creds []access.PasskeyCredential, origin urlform.Origin, now time.Time) (options json.RawMessage, c Ceremony, err error)
	// BeginLogin answers a PublicKeyCredentialRequestOptionsJSON dictionary
	// for a discoverable credential and the ceremony as versioned bytes of
	// one fixed size, far below access.MaxSealPayload, which the caller holds
	// sealed, so no server-side entry stands for it.
	BeginLogin func(origin urlform.Origin, now time.Time) (options json.RawMessage, state []byte, err error)
	// OpenLogin answers the ceremony BeginLogin encoded as state, to finish
	// at origin: access.ErrCeremonyInvalid for any other bytes, and for one
	// begun under another relying-party ID or at another origin.
	OpenLogin func(state []byte, origin urlform.Origin) (Ceremony, error)
	// FinishRegistration answers the new credential, its Name empty.
	FinishRegistration func(u *access.User, c Ceremony, response io.Reader, now time.Time) (access.PasskeyCredential, error)
	// FinishAssertion verifies a login or a reauthentication, reaching the
	// credential only through find, and stores nothing.
	FinishAssertion func(ctx context.Context, c Ceremony, response io.Reader, find PasskeyFinder, now time.Time) (PasskeyAssertion, error)
	// Name answers an authenticator's friendly name, unique among existing.
	Name func(aaguid []byte, existing []string) string
	// Signals answers the Signal API payloads for u and creds, which the
	// caller filters to ID; it reads nothing else.
	Signals func(u *access.User, creds []access.PasskeyCredential) json.RawMessage
	// CheckOrigin is the relying party's origin rule, which every ceremony
	// start applies: account offers a passkey only where it passes.
	CheckOrigin func(urlform.Origin) error
	// ID is the relying party's ID.
	ID string
	// Algorithms are the COSE algorithm identifiers BeginRegistration
	// offers, in its order.
	Algorithms []int
}

// PasskeyFinder answers the account an assertion is for and its credential
// record credentialID (WebAuthn L3 §7.2, the identification step): for a
// login, the account whose WebAuthn user handle is userHandle; for a
// reauthentication, the user identified before the ceremony. Found means a
// non-nil user and its record whose ID is credentialID, and found false that
// either is unknown. FinishAssertion answers any other found answer as
// access.ErrAuthBackend, and a reauthentication's user of another handle
// than the ceremony's as access.ErrCeremonyInvalid.
type PasskeyFinder func(ctx context.Context, userHandle, credentialID []byte) (user *access.User, cred access.PasskeyCredential, found bool, err error)

// PasskeyAssertion is a verified assertion and the custody update account
// writes for it. RecordID, CredentialID and PublicKey name the credential
// record the signature verified against, which account requires still
// stored when it commits what the assertion proves.
type PasskeyAssertion struct {
	// Update.CloneWarning reports the sign count's regression
	// (WebAuthn L3 §7.2, the signCount step).
	Update       access.PasskeyLoginUpdate
	User         *access.User
	CredentialID []byte
	PublicKey    []byte
	RecordID     int64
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
	// token's claims, with those of needed, which the caller's rules read, and
	// the names the provider states at its UserInfo endpoint alone.
	Finish func(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback, needed []string) (OIDCFlow, OIDCClaims, error)
	// Ask asks the provider with key, an OIDCKey's Sealed, whether its person is
	// still there, and answers their claims of now, those of needed among them.
	// When the provider gave another key, keep stores it before anything of the
	// answer is looked at, since the one before is used up; an error of keep is
	// OIDCNoAnswer. One key is sent once: a second use can be taken for a theft.
	// nil while the provider is configured to ask nothing.
	Ask func(ctx context.Context, key string, needed []string, keep func(OIDCKey) error) OIDCAnswer
	// WantKey makes the browser's next sign-in ask its person for their consent
	// again, for a provider that gives a key at no other. nil for any other.
	WantKey func(w http.ResponseWriter, session access.CookieConfig)
	// Issuer is the provider's issuer identifier.
	Issuer string
	// Name is the provider's display name in its RFC 8266 enforced form.
	Name string
	// Binding is the SHA-256 over the issuer, client ID and redirect URL,
	// equal for two providers exactly when a flow one began finishes on the
	// other.
	Binding []byte
}

// OIDCKey is what Ask asks about one person with: the provider's lasting key, a
// refresh token, and what reading an answer to it needs.
type OIDCKey struct {
	// From and Until are when the provider takes it, each zero while nobody can
	// tell. One sent before From may be destroyed.
	From, Until time.Time
	// Sealed is empty for no key.
	Sealed string
	// Leaves is set on the same key, sealed again: it goes to the provider next, so it
	// may be used up when no answer comes back.
	Leaves bool
}

// OIDCOutcome is what an answer to Ask says.
type OIDCOutcome uint8

const (
	// OIDCNoAnswer says nothing about the person: ask again.
	OIDCNoAnswer OIDCOutcome = iota
	// OIDCGood is a person who is there, with Claims.
	OIDCGood
	// OIDCGone is a person of whom the provider states no name any more, where it
	// did when they signed in.
	OIDCGone
	// OIDCDenied is a refusal of the person, which no other key would change.
	OIDCDenied
	// OIDCRefused is a refusal of the key. Whether the person has gone, or the key
	// has run out or was used, the age of the last good answer says.
	OIDCRefused
	// OIDCUnusable is a key that nobody can ask with: it does not open, or belongs
	// to another provider entry.
	OIDCUnusable
	// OIDCNotSetUp is a provider that does not let this app ask at all.
	OIDCNotSetUp
)

// OIDCAnswer is what Ask heard.
type OIDCAnswer struct {
	Claims OIDCClaims
	// Code is the provider's error code as RFC 6749 names it, "other" for one it
	// does not, and Status the HTTP status; both for the log.
	Code    string
	Status  int
	Outcome OIDCOutcome
	// Sent reports that the key left this process, so that it may be used up also
	// when no answer came.
	Sent bool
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
	// Claims are the ID token's claims the caller's rules read.
	Claims []string
	UserID int64
	// TrustedDevice is account.Client's at the begin, which Finish answers.
	TrustedDevice bool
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
	TrustedDevice bool
}

// OIDCClaims are what account reads from a verified ID token, and of the names
// and the claims a rule reads what UserInfo adds. Strings holds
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
	// Key asks about this person later, when the provider gave one and is
	// configured to be asked.
	Key OIDCKey
}

// Name is the name c states of the person: a confirmed address, else the name
// they chose, else none.
func (c *OIDCClaims) Name() string {
	if c.Email != "" && c.EmailVerified {
		return c.Email
	}
	return c.PreferredUsername
}
