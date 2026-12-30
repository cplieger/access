package account

import (
	"context"
	"fmt"
	"time"

	"github.com/cplieger/access"
)

// BreachMode is what a password set does with the breached-password check.
type BreachMode int

const (
	// BreachOff runs no breach check.
	BreachOff BreachMode = iota
	// BreachFailOpen refuses a breached password and accepts one the check
	// could not judge, logging one WARN; a caller whose context ended gets
	// that context's error instead.
	BreachFailOpen
	// BreachFailClosed refuses a breached password, and one the check could
	// not judge with ErrBreachCheckUnavailable.
	BreachFailClosed
)

// RegistrationMode is who may create their own account. It is an app
// setting, read from Rules on every operation.
type RegistrationMode int

const (
	// RegistrationOff lets no one sign up.
	RegistrationOff RegistrationMode = iota
	// RegistrationOpen creates an enabled regular account.
	RegistrationOpen
	// RegistrationApproval creates a regular account that waits, disabled,
	// until an admin enables it.
	RegistrationApproval
)

// RegistrationModeName is a RegistrationMode's wire name.
type RegistrationModeName string

// The wire names, in RegistrationMode order.
const (
	RegistrationNameOff      RegistrationModeName = "off"
	RegistrationNameOpen     RegistrationModeName = "open"
	RegistrationNameApproval RegistrationModeName = "approval"
)

var registrationModeNames = [...]RegistrationModeName{
	RegistrationOff: RegistrationNameOff, RegistrationOpen: RegistrationNameOpen, RegistrationApproval: RegistrationNameApproval,
}

// Name is the mode's wire name; empty for a value outside the modes.
func (m RegistrationMode) Name() RegistrationModeName {
	if m.valid() {
		return registrationModeNames[m]
	}
	return ""
}

// String is the mode's wire name, and "RegistrationMode(n)" for a value
// outside the modes.
func (m RegistrationMode) String() string {
	if m.valid() {
		return string(registrationModeNames[m])
	}
	return fmt.Sprintf("RegistrationMode(%d)", int(m))
}

// ParseRegistrationMode is the mode a wire name names; false for any other
// name.
func ParseRegistrationMode(name RegistrationModeName) (RegistrationMode, bool) {
	for m, n := range registrationModeNames {
		if n == name {
			return RegistrationMode(m), true
		}
	}
	return 0, false
}

func (m RegistrationMode) valid() bool { return m >= RegistrationOff && m <= RegistrationApproval }

// Rules is the app's policy as data, the relying party and the provider with
// it, so no operation runs on two sides of a save. Config.Rules is read once
// per operation, so a reloaded value applies from the next operation on.
//
// An app may refuse a sign-in method in its own gate before account sees
// the attempt; Rules has no sign-in hook for it, and MethodUsable keeps the
// last-method guard from counting such a method.
type Rules struct {
	// SetupTokenRequired reports whether a setup from c needs a token. It
	// gets the request context and the resolved client with its
	// provenance. An app whose accounts come from a backup, or were
	// reset on the server ([Service.AccountsReset]), asks for one whatever it
	// says. Nil means always; [Locality.TokenRequired] is the
	// library's rule for a local client.
	SetupTokenRequired func(ctx context.Context, c Client) bool
	// Passkeys is the relying party passkeys run under (webauthn.Method), and
	// OIDC the provider of single sign-on (oidc.Method). The zero value is an
	// app without them.
	Passkeys PasskeyMethod
	OIDC     OIDCMethod
	// MethodUsable reports whether m can sign u in now under the app's own
	// rules (Passkeys and OIDC read as published); nil allows
	// every held method. The last-method guard and UsableMethods AND it into
	// the methods they count, a live temporary password aside. A ticket asks
	// it for passkeys at its offer, each passkey begin (tx a View) and
	// finish (tx the deciding Update; u a draft's account, created there),
	// and a change's passkey proof before and in its Update. An app may
	// type-assert tx, and must not block or call the Store outside it.
	MethodUsable func(ctx context.Context, tx Tx, u *access.User, m access.Method) bool
	// SessionCaps returns per-session limits for a session about to be
	// created for c by sign-in method m, read once before the change that
	// creates it, so a password sign-in that then pends wastes one call. It is
	// asked again, for access.MethodOIDC, where a link or a step-up at the
	// provider moves a session onto single sign-on: the answer then counts from
	// that proof and only lowers what the session has. No other step-up asks. A positive idle lowers the timeout in force
	// then, and a positive absolute ends the session that long after its
	// sign-in, however much it is used, both for the session's whole life
	// (Session.IdleCap, Session.AbsoluteCap; kept on rotation). Zero or less,
	// or a nil func, leaves the session the timeout and no fixed end.
	SessionCaps func(ctx context.Context, c Client, m access.Method) (idle, absolute time.Duration)
	// KeyPrefix starts every minted key's plaintext; see access.GenerateAPIKey.
	KeyPrefix string
	// HTTPSOrigin is the app's HTTPS address, "https://host[:port]", which
	// State answers on a plain request so its screen can link there, and a
	// temporary-password issue answers beside the secret. With Origins it is
	// what Service.Origins answers; Validate checks only its form. Empty
	// means none.
	HTTPSOrigin string
	// Origins are the app's other public addresses, each an https origin in
	// HTTPSOrigin's canonical form, such as the URL a reverse proxy serves.
	Origins []string
	// ForbiddenWords join the username in the password context check.
	ForbiddenWords []string
	// RegistrationRights are the rights of an account a sign-up creates: at
	// least one while Registration is on and the app has rights, and never
	// access.RightUsers or access.RightAPIKeys.
	RegistrationRights []string
	// OIDCAdmission gates every OIDC sign-in, link, invite acceptance and
	// step-up, owners' included. The zero value admits every identity.
	OIDCAdmission OIDCAdmission
	// OIDCMultiFactor is the provider's evidence of a multi-factor sign-in:
	// Claim "amr" (an array of strings) or "acr" (a string), and the values
	// that provider gives such a sign-in. While RequireSecondFactor is on,
	// every OIDC sign-in, link, invite acceptance and step-up, owners'
	// included, needs a token holding one of them (ErrOIDCAssurance), and
	// single sign-on is off with the zero value (ErrOIDCMultiFactorUnset).
	OIDCMultiFactor OIDCAdmission
	// Provisioning creates an account at an admitted identity's first
	// OIDC sign-in, and maps its role. The zero value is off; a
	// single-user Policy refuses it on.
	Provisioning Provisioning
	// RecentAuth is how recent a sign-in or step-up must be for an
	// operation that requires recent authentication. Zero means 10m; a
	// value below 1m is invalid.
	RecentAuth time.Duration
	// KeyRotationOverlap is how long RotateAPIKey lets a key's superseded
	// secret verify while its new one is unused. Zero means 1h; a value
	// below 1m or above 24h is invalid.
	KeyRotationOverlap time.Duration
	// Breach is the breached-password check's mode; the zero value is off.
	Breach BreachMode
	// Registration is who may create their own account; the zero value is
	// off. A single-user Policy refuses it on, and so does
	// CheckRules while the stored SSO mode is SSOOnly.
	Registration RegistrationMode
	// MaxWaitingRegistrations bounds the accounts waiting for approval: at
	// it, a registration under RegistrationApproval is ErrRegistrationFull.
	// Zero means DefaultMaxWaitingRegistrations; negative is invalid.
	MaxWaitingRegistrations int
	// MaxSessionsPerUser bounds each user's sessions; creating one past it
	// ends the user's least recently active. Zero is unlimited.
	MaxSessionsPerUser int
	// OwnerPasswordsOnly leaves passwords to the owners. A password of anybody
	// else rests: it signs nobody in, answering as a wrong one, steps nobody up,
	// counts as no way in, and works again once this is off. Nobody else gets a
	// new one either (ErrPasswordOwnerOnly): a sign-up and an invitation take a
	// passkey or single sign-on, and a temporary password, which still signs in,
	// leads to a passkey. Service.RulesImpact counts who has no other way in. The
	// zero value allows everybody a password.
	OwnerPasswordsOnly bool
	// DisableTOTP turns TOTP enrolment and the code step off; a stored
	// record is kept, reads as absent, and works again once this is off.
	// The zero value offers TOTP where Config.TOTP wires it.
	DisableTOTP bool
	// RequireSecondFactor makes every password sign-in prove a second
	// factor, or bind one first; a passkey sign-in meets it already, and an
	// OIDC one on OIDCMultiFactor's evidence. Turning it on ends every
	// session whose sign-in did not (access.Session.MultiFactor) in the
	// store write that applies it, and while it is applied no such session
	// authenticates or is created. It needs Config.TOTP or Passkeys
	// set. The zero value is off.
	RequireSecondFactor bool
	// RevokeKeysOnCredentialChange deletes the user's API keys and their
	// tokens when SetPassword sets or changes the password, and withdraws
	// the open invites that user issued. Disable
	// and delete always do both, whatever this says.
	RevokeKeysOnCredentialChange bool
}

const (
	// MaxUsernameLength is the longest username, in bytes after
	// access.NormalizeUsername, that any creation path accepts: the longest
	// mail address SMTP carries (RFC 5321 §4.5.3.1.3, less its two brackets).
	MaxUsernameLength = 254
	// FailureCap is the consecutive-failure count, per (name, method) and
	// trust context, at which the method locks for that context.
	FailureCap = 100
	// MaxUntrustedCounts is how many untrusted attempts one Service counts
	// between two failure-record prunes; spending it wakes a prune, and
	// untrusted counted attempts are refused until it commits.
	MaxUntrustedCounts = 10000
	// MaxKeyLineage is the most IDs a Key.LineageIDs holds: a root and seven
	// generations of keys minted by keys. Minting below a key whose path is
	// full is *PolicyError{Reason: "lineage_too_deep"}.
	MaxKeyLineage = 8
	// MaxSweepBatch is the most sessions one CleanupExpiredSessions call
	// deletes, and so the most IDs one call's EventSessionsExpired events
	// carry together, the most keys one ClearRetiredAPIKeySecrets call
	// clears, the most entries one PruneLog call of New's log drain or
	// the sweep removes, and the most waiting accounts one UsersWaiting call
	// of the sweep reads; each calls again until a call removes fewer.
	MaxSweepBatch = 1000
	// DefaultLogMaxAge is Config.LogMaxAge's default.
	DefaultLogMaxAge = 365 * 24 * time.Hour
	// DefaultLogMaxChanges is Config.LogMaxChanges's default.
	DefaultLogMaxChanges = 10000
	// DefaultLogMaxSessions is Config.LogMaxSessions's default.
	DefaultLogMaxSessions = 10000
	// DefaultMaxWaitingRegistrations is Rules.MaxWaitingRegistrations's
	// default.
	DefaultMaxWaitingRegistrations = 50
	// WaitingRegistrationLifetime is how long an account waits for
	// approval before the sweep deletes it, freeing its name.
	WaitingRegistrationLifetime = 30 * 24 * time.Hour
)

const (
	defaultRecentAuth         = 10 * time.Minute
	minRecentAuth             = time.Minute
	defaultKeyRotationOverlap = time.Hour
	minKeyRotationOverlap     = time.Minute
	maxKeyRotationOverlap     = 24 * time.Hour
)

// passwordRests reports whether u's password counts for nothing now: under
// OwnerPasswordsOnly, everybody's who is no owner.
func (r *Rules) passwordRests(u *access.User) bool { return r.OwnerPasswordsOnly && !isOwner(u) }

// Validate checks every bounded field, KeyPrefix, OIDCAdmission,
// OIDCMultiFactor, Provisioning, Registration, and HTTPSOrigin's and
// Origins' form. The error is a *RulesError naming the field, which matches
// ErrRulesInvalid. The zero Rules are valid.
func (r Rules) Validate() error {
	switch {
	case r.RecentAuth != 0 && r.RecentAuth < minRecentAuth:
		return &RulesError{Field: "RecentAuth", Reason: "below 1m"}
	case r.Breach < BreachOff || r.Breach > BreachFailClosed:
		return &RulesError{Field: "Breach", Reason: "unknown mode"}
	case r.MaxSessionsPerUser < 0:
		return &RulesError{Field: "MaxSessionsPerUser", Reason: "negative"}
	case r.KeyRotationOverlap != 0 && r.KeyRotationOverlap < minKeyRotationOverlap:
		return &RulesError{Field: "KeyRotationOverlap", Reason: "below 1m"}
	case r.KeyRotationOverlap > maxKeyRotationOverlap:
		return &RulesError{Field: "KeyRotationOverlap", Reason: "above 24h"}
	}
	if err := access.ValidateKeyPrefix(r.KeyPrefix); err != nil {
		return &RulesError{Field: "KeyPrefix", Reason: err.Error(), Err: err}
	}
	if err := r.validateOIDC(); err != nil {
		return err
	}
	if err := r.validateRegistration(); err != nil {
		return err
	}
	return r.validateOrigin()
}

// originForm is the reason a value is not an origin Validate accepts.
const originForm = "not an https origin in its canonical form, https://host or https://host:port"

// validateOrigin is Validate's HTTPSOrigin and Origins check: their form.
func (r *Rules) validateOrigin() error {
	if r.HTTPSOrigin != "" && !isHTTPSOrigin(r.HTTPSOrigin) {
		return &RulesError{Field: "HTTPSOrigin", Reason: originForm}
	}
	for i, o := range r.Origins {
		if !isHTTPSOrigin(o) {
			return &RulesError{Field: "Origins", Reason: fmt.Sprintf("entry %d is %s", i, originForm)}
		}
	}
	return nil
}

// validateOIDC is Validate's OIDCAdmission, OIDCMultiFactor and
// Provisioning checks.
func (r *Rules) validateOIDC() error {
	if err := r.OIDCAdmission.Validate(); err != nil {
		return &RulesError{Field: "OIDCAdmission", Reason: err.Error(), Err: err}
	}
	if err := r.OIDCMultiFactor.Validate(); err != nil {
		return &RulesError{Field: fieldOIDCMultiFactor, Reason: err.Error(), Err: err}
	}
	if c := r.OIDCMultiFactor.Claim; c != "" && c != claimAMR && c != claimACR {
		return &RulesError{Field: fieldOIDCMultiFactor, Reason: "the Claim is not amr or acr"}
	}
	if err := r.Provisioning.Validate(); err != nil {
		return &RulesError{Field: fieldProvisioning, Reason: err.Error(), Err: err}
	}
	return nil
}

// fieldRegistration is the RulesError Field of every Registration refusal.
const fieldRegistration = "Registration"

const (
	fieldRegistrationRights = "RegistrationRights"
	fieldProvisioning       = "Provisioning"
)

// validateRegistration is Validate's Registration and
// MaxWaitingRegistrations checks.
func (r *Rules) validateRegistration() error {
	switch {
	case !r.Registration.valid():
		return &RulesError{Field: fieldRegistration, Reason: "unknown mode"}
	case r.MaxWaitingRegistrations < 0:
		return &RulesError{Field: "MaxWaitingRegistrations", Reason: "negative"}
	}
	return nil
}

// isHTTPSOrigin reports whether s is an https origin's canonical
// serialisation (RFC 6454 section 6.2): lowercase, with no default port, path,
// query or fragment.
func isHTTPSOrigin(s string) bool {
	o, err := access.ParseOrigin(s)
	return err == nil && o.Scheme() == "https" && o.String() == s
}

// withDefaults returns r with each zero field that has a default set to it.
func (r Rules) withDefaults() Rules {
	if r.RecentAuth == 0 {
		r.RecentAuth = defaultRecentAuth
	}
	if r.KeyRotationOverlap == 0 {
		r.KeyRotationOverlap = defaultKeyRotationOverlap
	}
	if r.MaxWaitingRegistrations == 0 {
		r.MaxWaitingRegistrations = DefaultMaxWaitingRegistrations
	}
	return r
}
