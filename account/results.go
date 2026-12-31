package account

import (
	"encoding/json"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/masked"
)

// SignedIn is a new session for a sign-in, a setup or an invite acceptance.
type SignedIn struct {
	User         *access.User
	Token        masked.Secret // the session cookie value
	DeviceCookie masked.Secret // set when non-zero
	// RecoveryCode is the recovery code the sign-in's binding issued, shown
	// only here; zero when it issued none.
	RecoveryCode masked.Secret
	Session      access.Session
	CloneWarning bool
}

// Waiting is an account a registration created under RegistrationApproval:
// disabled with WaitingApproval set, and no session, until an admin enables
// it.
type Waiting struct {
	User *access.User
	// RecoveryCode is the recovery code the registration's binding issued,
	// shown only here; zero when it issued none.
	RecoveryCode masked.Secret
}

// CredentialSet is a temporary password's replacement, written with no
// session: the person signs in with the new credential next.
type CredentialSet struct {
	User *access.User
	// DeviceCookie makes the browser one the account knows, so the sign-in that
	// follows is not held back by others who try passwords on the name.
	DeviceCookie masked.Secret
	// RecoveryCode is the recovery code the replacement's binding issued,
	// shown only here; zero when it issued none.
	RecoveryCode masked.Secret
}

// EnrolmentResult is a pending enrolment finish's answer: Waiting when it created
// an account that waits for approval, CredentialSet when it completed a
// temporary password's replacement, else SignedIn.
type EnrolmentResult struct {
	Waiting       *Waiting
	CredentialSet *CredentialSet
	SignedIn      SignedIn
}

// RegistrationResult is a password registration's answer: Pending under
// Rules.RequireSecondFactor, Waiting under RegistrationApproval, else
// SignedIn.
type RegistrationResult struct {
	Pending  *Pending
	Waiting  *Waiting
	SignedIn SignedIn
}

// Issued is a rotated or restricted session.
type Issued struct {
	Token        masked.Secret
	DeviceCookie masked.Secret // set after a step-up or a verified current password; zero otherwise
	Session      access.Session
}

// State is what an anonymous caller may learn: whether setup is needed, which
// sign-in methods the request's transport admits, and what HTTPS would add.
type State struct {
	// HTTPSOrigin is Rules.HTTPSOrigin on a plain request, else empty.
	HTTPSOrigin string
	// OIDCProvider is the provider's display name, the enforced
	// oidc.Config.Name, whenever single sign-on is wired and its provider
	// is built, on any transport; empty otherwise. It names the provider,
	// and HTTPSRequired says whether this transport offers it.
	OIDCProvider string
	// OIDCUnreachable is the name of a provider that is set up and cannot be reached
	// now, so that the page can say so in place of its button; empty otherwise.
	OIDCUnreachable string
	// HTTPSRequired is each offered feature the request's transport
	// withholds, in the HTTPSFeature constants' order; empty when secure.
	HTTPSRequired []HTTPSFeature
	// SSO is the stored SSO mode.
	SSO SSOMode
	// Registration is Rules.Registration, and RegistrationOff before owner
	// setup and under the stored mode SSOOnly, which refuse every
	// registration.
	Registration  RegistrationMode
	SetupRequired bool
	// Restored is, while SetupRequired, whether the accounts came from a backup:
	// everybody in it is off, and whoever sets the app up under an address of it
	// gets what belongs to that person.
	Restored bool
	// Passkeys is whether they are offered and admitted over the request's
	// transport, from a page the relying party accepts.
	Passkeys bool
	// LoginTask is whether a password sign-in from this address needs the proof of a
	// task now, whatever the name (SignInTask): the page solves one while the person types.
	LoginTask bool
	// OwnerPasswordsOnly is Rules.OwnerPasswordsOnly: the page puts the passkey
	// and single sign-on first and keeps the password form for the owner.
	OwnerPasswordsOnly bool
	// SingleUser is an app whose Policy admits one account: whoever cannot sign in has no
	// admin to ask, and helps themselves by a command on the server.
	SingleUser bool
	// PasswordLink is whether ForgotPassword sends a link now: the sign-in page
	// offers "Forgot your password?".
	PasswordLink bool
	// PasskeyLogin is whether the page has a use for a passkey sign-in button:
	// Passkeys, and somebody who may sign in with one holds one. It says nothing
	// of any name, and does not ask Rules.MethodUsable.
	PasskeyLogin bool
	// SetupTokenRequired is whether a setup from this client needs a setup
	// token, so its form shows the field; false once somebody has set the app
	// up.
	SetupTokenRequired bool
	// Secure is the request's Client.Secure.
	Secure bool
	// TOTP is whether somebody can set up an authenticator app: wired, its key not
	// Away, and Rules.DisableTOTP off.
	TOTP bool
}

// HTTPSFeature is a sign-in feature a plain request is refused.
type HTTPSFeature string

// The features, in State.HTTPSRequired's order.
const (
	HTTPSPassword HTTPSFeature = "password"
	HTTPSSetup    HTTPSFeature = "setup"
	HTTPSPasskeys HTTPSFeature = "passkeys"
	HTTPSOIDC     HTTPSFeature = "oidc"
)

// PendingCeremony is a begun WebAuthn ceremony: a sign-in's is sealed into
// its ID, and the service holds any other one until its finish takes it.
type PendingCeremony struct {
	ID string // opaque unpadded base64url, the X-Auth-Ceremony value: a sign-in's ceremony sealed, any other's 256 random bits in hex
	// Options is the dictionary the browser's parse*OptionsFromJSON reads
	// (WebAuthn L3 §5.1.8, §5.1.9): PublicKeyCredentialCreationOptionsJSON
	// for a registration, PublicKeyCredentialRequestOptionsJSON for a sign-in
	// or step-up, every binary member unpadded base64url. Hand it to the page
	// as it is; the page sets the mediation.
	Options json.RawMessage
}

// PendingLinkView is what PendingOIDC shows of the single sign-on identity
// a not-linked callback, or a link's, left in the pending cookie; it never
// holds the identity's subject.
type PendingLinkView struct {
	// Attempt names this identity; CreatePendingOIDC, LinkPendingOIDC,
	// LinkPendingOIDCByAdmin and OIDCStartConfirm act only on the attempt
	// they are given.
	Attempt PendingAttempt
	Issuer  string
	// UsernameHint is the name the provider sent: its verified email, else
	// its preferred_username; empty when it sent none a page can show.
	// Display only: it may be taken or refused.
	UsernameHint string
	// SuggestedUsername is the default name for CreatePendingOIDC, set only
	// when CanCreate; it may be taken too.
	SuggestedUsername string
	// CanCreate reports whether CreatePendingOIDC may create an account for
	// the identity: provisioning offered one at the callback and is on now.
	CanCreate bool
	// Fresh reports whether the identity's proof lets LinkPendingOIDC and
	// LinkPendingOIDCByAdmin link it now; when false, OIDCStartConfirm
	// renews it.
	Fresh bool
}

// OIDCOutcomeKind is which arm of an OIDCOutcome is set.
type OIDCOutcomeKind int

// The outcome kinds.
const (
	OutcomeSignedIn OIDCOutcomeKind = iota
	OutcomeNotLinked
	OutcomeLink
	OutcomeSteppedUp
	OutcomeConfirmed
)

// OIDCOutcome is what an OIDC callback did. OutcomeNotLinked, OutcomeLink and
// OutcomeConfirmed carry no more than their kind and redirect: the pending
// cookie holds the rest. OutcomeLink is a link that waits for the person to
// say yes to the identity PendingOIDC shows, with LinkPendingOIDC.
type OIDCOutcome struct {
	Redirect string   // the sealed redirect, already validated
	Issued   Issued   // OutcomeSteppedUp: the rotated session
	SignedIn SignedIn // OutcomeSignedIn
	Kind     OIDCOutcomeKind
}

// Registered is an enrolled passkey and the rotated session.
type Registered struct {
	// RecoveryCode is the recovery code the registration issued, shown
	// only here; zero when it issued none.
	RecoveryCode masked.Secret
	Issued       Issued
	Passkey      Passkey
}

// PasswordSet is SetPassword's answer: the rotated session, and the
// recovery code a first password issued, shown only here; zero when it
// issued none.
type PasswordSet struct {
	RecoveryCode masked.Secret
	Issued       Issued
}

// Passkey is one of a user's own passkeys, with whether RemovePasskey would
// remove it: false when the last-method or the second-factor guard would
// refuse.
type Passkey struct {
	Credential access.PasskeyCredential
	Removable  bool
}

// CreatedKey is a minted key; Plaintext is shown once.
type CreatedKey struct {
	Plaintext masked.Secret
	Key       access.Key
	Issued    Issued // zero for an out-of-band or a key actor
}

// RotatedKey is a key RotateAPIKey gave a new secret; Plaintext is shown
// once.
type RotatedKey struct {
	Plaintext masked.Secret
	Key       access.Key // PreviousUntil set, LastUsedAt zero
	Issued    Issued     // zero for an out-of-band actor
}

// IssuedToken is a minted invite token; Plaintext is shown once.
type IssuedToken struct {
	ExpiresAt time.Time     // the stored expiry, capped at an issuing key's
	Plaintext masked.Secret // zero for an invite that went by mail
	ID        string        // the token's ID, which RevokeInvite and SendInvite take
}

// Methods is what a user can sign in with.
type Methods struct {
	TOTP TOTPState
	// Locks are the methods the failure cap has locked for new browsers. A
	// known one goes on.
	Locks []access.Method
	// StepUp is every method the user can step a session up with now, by
	// each step-up operation's own checks, in this order: the password
	// (held, no second factor held), a passkey under
	// the relying party's current ID from a page origin it accepts, a linked
	// identity while single sign-on is on, and a usable code; all but single
	// sign-on only while the SSO mode leaves local methods live. Never nil.
	StepUp        []access.Method
	PasskeyCount  int // the passkeys held; 0 while Rules.Passkeys is unset
	HasPassword   bool
	OIDCLinked    bool
	OIDCAvailable bool
	// PasskeysAvailable is passkeys on and the request's page origin one the
	// relying party accepts, the check every passkey begin makes, as
	// State.Passkeys, Rules.MethodUsable allows the user one, and the stored
	// SSO mode keeps none of their local methods dormant: a passkey
	// registration begun from that page starts.
	PasskeysAvailable bool
	RecoveryCode      bool // a recovery code is stored
	// SecondFactorHeld is secondFactorHeld: adding or removing a passkey
	// needs a current second factor while it is true.
	SecondFactorHeld bool
	// StepUpWithCode is whether StepUpPassword takes the password with a code beside it
	// now: a full step-up for whoever has an authenticator app and no passkey.
	StepUpWithCode bool
}

// TOTPState is a user's TOTP record as their own view reads it.
type TOTPState struct {
	Since    time.Time // the record's CreatedAt; zero with none
	Enrolled bool      // a record is stored
	// Usable is whether its codes are taken: TOTP wired, its key not Away, and not
	// turned off by Rules.DisableTOTP.
	Usable bool
	// Removable is whether RemoveTOTP would remove it: false with no
	// record, and while the second-factor or the break-glass guard would
	// refuse.
	Removable bool
}

// CurrentSession is the caller's own session.
type CurrentSession struct {
	AuthTime, StepUpTime, IdleDeadline, AbsoluteDeadline time.Time
	ID                                                   string
	Method                                               access.Method
	TrustedDevice                                        bool
}

// Me is the signed-in user's own view.
type Me struct {
	User        *access.User
	Current     CurrentSession
	Methods     Methods
	CanLinkOIDC bool // OIDCAvailable and not OIDCLinked
	// SingleUser is the Policy's declaration as New kept it.
	SingleUser bool
	// SSOOnly is whether the user signs in by single sign-on alone: the stored
	// SSO mode keeps their local methods dormant, or the account is managed at the
	// provider, linked and with no password and no passkey of its own. Adding one
	// answers ErrSSOOnly, as does a step-up by either.
	SSOOnly bool
	// Mail is whether the app sends mail with links into it now, so that an invite can
	// go by mail.
	Mail bool
	// AddressWaiting is an address of theirs that digits are on their way to
	// (BeginAddress), asked for in this session; nil for none.
	AddressWaiting *AddressWaiting
}

// ListedUser is one row of the admin user list.
type ListedUser struct {
	// TemporaryPasswordExpiresAt is the expiry of the user's live temporary
	// password; zero when they hold none or it has expired.
	TemporaryPasswordExpiresAt time.Time
	User                       access.User
	// PasskeyCount is how many passkeys the user holds, read with the list,
	// 0 while Rules.Passkeys is unset; with User.PasswordHash and
	// User.OIDC it is the user's sign-in methods on the admin list.
	PasskeyCount int
	// LocalMethodsDormant is the stored SSO mode, read once for the list,
	// keeping the user's password and passkeys dormant.
	LocalMethodsDormant bool
	// RightsFromProvider is whether Rules.Provisioning.SyncRights, read once for
	// the list, sets the user's rights at each OIDC sign-in and step-up.
	RightsFromProvider bool
	// TOTP is whether the user holds a TOTP record.
	TOTP bool
	// PasswordTries is how many passwords in a row were wrong on browsers the user is not
	// known on, and until when none is looked at there; the zero value for none.
	PasswordTries FailedTries
	// NoWayIn is whether the user has nothing to sign in with: no password, no passkey,
	// no link to a provider and no live temporary password.
	NoWayIn bool
	// LinkMail is how the mail with the link that RemoveFactors sent is doing, while
	// NoWayIn is set; empty for none since the app was started.
	LinkMail InviteMail
	// Away is why the user's API keys and invitations rest now, empty while they
	// do not: User.Away, but for a user with a way in of the app's own by now, and in
	// an app without its provider.
	Away access.Away
}

// ListedKey is one row of the admin key list.
type ListedKey struct {
	Username string // the key's user's username; empty when its user row is gone
	// Counting are the rights of Key that count now (Service.CountingRights).
	Counting []string
	Key      access.Key
}

// ListedToken is one row of the admin token list.
type ListedToken struct {
	// IssuerLineage is the LineageIDs of the key named by Token.IssuedByKey,
	// read with the list; nil for a token no key issued.
	IssuerLineage []int64
	// Mail is how the mail of an invite is doing, empty for one by link.
	Mail  InviteMail
	Token access.OneTimeToken
}
