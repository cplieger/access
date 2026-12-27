package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// Every password or token field of a request is a string the handler wraps
// in access.NewSecret. A string every request needs carries
// `wire:"nonempty"`, an admin code `wire:"admincode"`, and a raw member
// `wire:"object"` or `wire:"choice"`, the rules decoding checks beside every
// other member. No request struct is printed, logged, stored or passed on.

// SetupPasswordRequest is authSetupPassword's body.
type SetupPasswordRequest struct {
	Token    string `json:"token,omitempty"` // required when the setup rule asks for one
	Username string `json:"username"`
	Password string `json:"password" wire:"nonempty"`
	// SetupChoice is passed unchanged to account.Config.FirstOwner: a JSON
	// object of at most 1 KiB, refused unknown with no hook.
	SetupChoice json.RawMessage `json:"setup_choice,omitempty" wire:"choice"`
}

// TokenRequest is authInviteAcceptOIDC's body.
type TokenRequest struct {
	Token string `json:"token" wire:"nonempty"`
}

// PendingAttemptRequest is authOIDCStartConfirm's and authOIDCLinkPending's
// body: the attempt authOIDCPending answered for the identity the page
// shows.
type PendingAttemptRequest struct {
	Attempt string `json:"attempt" wire:"nonempty"`
}

// PendingCreateRequest is authOIDCCreatePending's body.
type PendingCreateRequest struct {
	Attempt  string `json:"attempt" wire:"nonempty"`
	Username string `json:"username"`
}

// CodeRequest is a pending sign-in step's body: its ticket and a code, six
// digits once spaces are removed, or authLoginRecoveryCode's 16 symbols.
type CodeRequest struct {
	Ticket string `json:"ticket" wire:"nonempty"`
	Code   string `json:"code"`
}

// TicketRequest is the body of a pending sign-in's begin route.
type TicketRequest struct {
	Ticket string `json:"ticket" wire:"nonempty"`
}

// SetPasswordRequest is authLoginSetPassword's body: a set_credential
// ticket and the password its holder chose.
type SetPasswordRequest struct {
	Ticket   string `json:"ticket" wire:"nonempty"`
	Password string `json:"password" wire:"nonempty"`
}

// StepUpCodeRequest is authStepUpCode's body.
type StepUpCodeRequest struct {
	Code string `json:"code"`
}

// TOTPFinishRequest is authTOTPFinish's body. CurrentCode is the replaced
// authenticator's code, required when the user holds one.
type TOTPFinishRequest struct {
	Ticket      string `json:"ticket" wire:"nonempty"`
	Code        string `json:"code"`
	CurrentCode string `json:"current_code,omitempty"`
}

// SecondFactorProof is a current second factor sent with a change that
// needs one, in which exactly one arm is set: a code, or a ceremony from
// authStepUpPasskeyBegin with its assertion. An absent body, or {}, is no
// proof.
type SecondFactorProof struct {
	Code      string          `json:"code,omitempty" arm:"code"`
	Ceremony  string          `json:"ceremony,omitempty" arm:"passkey"`
	Assertion json.RawMessage `json:"assertion,omitempty" arm:"passkey" wire:"object"`
}

// FactorRemovalRequest is authTOTPRemove's and authPasskeyRemove's body: a
// SecondFactorProof, in which exactly one arm is set, beside
// EndOtherSessions, which ends every other session of the user in the
// removal's write. An absent body, or {}, is no proof.
type FactorRemovalRequest struct {
	Code             string          `json:"code,omitempty" arm:"code"`
	Ceremony         string          `json:"ceremony,omitempty" arm:"passkey"`
	Assertion        json.RawMessage `json:"assertion,omitempty" arm:"passkey" wire:"object"`
	EndOtherSessions bool            `json:"end_other_sessions,omitempty"`
}

// RegistrationResponseJSON is a passkey registration finish's body, the
// browser's PublicKeyCredential.toJSON() (WebAuthn Level 3 §5.1.8);
// binary members are base64url strings. Members access does not read are
// optional, and ClientExtensionResults is read only for credProps.rk.
type RegistrationResponseJSON struct {
	AuthenticatorAttachment string                               `json:"authenticatorAttachment,omitempty"`
	ID                      string                               `json:"id"`
	RawID                   string                               `json:"rawId"`
	Type                    string                               `json:"type"`
	ClientExtensionResults  json.RawMessage                      `json:"clientExtensionResults"`
	Response                AuthenticatorAttestationResponseJSON `json:"response"`
}

// AuthenticatorAttestationResponseJSON is RegistrationResponseJSON's
// response (WebAuthn Level 3 §5.1.8); access reads the attestation object,
// the client data and the transports.
type AuthenticatorAttestationResponseJSON struct {
	ClientDataJSON     string   `json:"clientDataJSON"`
	AuthenticatorData  string   `json:"authenticatorData,omitempty"`
	PublicKey          string   `json:"publicKey,omitempty"`
	AttestationObject  string   `json:"attestationObject"`
	Transports         []string `json:"transports,omitempty"`
	PublicKeyAlgorithm int64    `json:"publicKeyAlgorithm,omitempty"`
}

// AuthenticationResponseJSON is a passkey assertion finish's body, the
// browser's PublicKeyCredential.toJSON() (WebAuthn Level 3 §5.1.9); access
// reads none of its ClientExtensionResults.
type AuthenticationResponseJSON struct {
	Response                AuthenticatorAssertionResponseJSON `json:"response"`
	AuthenticatorAttachment string                             `json:"authenticatorAttachment,omitempty"`
	ID                      string                             `json:"id"`
	RawID                   string                             `json:"rawId"`
	Type                    string                             `json:"type"`
	ClientExtensionResults  json.RawMessage                    `json:"clientExtensionResults"`
}

// AuthenticatorAssertionResponseJSON is AuthenticationResponseJSON's
// response (WebAuthn Level 3 §5.1.9).
type AuthenticatorAssertionResponseJSON struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// AdminCodeRequest is the body of authLoginAdminCode and of
// authOIDCStartRecover, which takes a link code: an admin code as typed,
// ASCII hyphens and spaces dropped and ASCII letters read in either case.
type AdminCodeRequest struct {
	Code string `json:"code" wire:"admincode"`
}

// LoginRequest is authLoginPassword's body.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password" wire:"nonempty"`
}

// RegisterPasswordRequest is authRegisterPassword's body.
type RegisterPasswordRequest struct {
	Username string `json:"username"`
	Password string `json:"password" wire:"nonempty"`
}

// RegisterPasskeyBeginRequest is authRegisterPasskeyBegin's body.
type RegisterPasskeyBeginRequest struct {
	Username string `json:"username"`
}

// RedirectRequest is the OIDC sign-in, link and step-up starts' body.
type RedirectRequest struct {
	Redirect string `json:"redirect,omitempty"` // the app's return path, at most access.MaxOIDCRedirectBytes
}

// InviteAcceptRequest is authInviteAcceptPassword's body.
type InviteAcceptRequest struct {
	Token    string `json:"token" wire:"nonempty"`
	Password string `json:"password" wire:"nonempty"`
}

// ProfileRequest is authProfile's body.
type ProfileRequest struct {
	DisplayName string `json:"display_name"`
}

// PasswordRequest is authStepUpPassword's body.
type PasswordRequest struct {
	Password string `json:"password" wire:"nonempty"`
}

// PasswordChangeRequest is authPasswordSet's body. CurrentPassword is
// required when the user holds a password.
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password,omitempty"`
	Password        string `json:"password" wire:"nonempty"`
}

// PasswordRemoveRequest is authPasswordRemove's body: the password being
// removed.
type PasswordRemoveRequest struct {
	CurrentPassword string `json:"current_password" wire:"nonempty"`
}

// NameRequest renames a passkey, a session or an API key.
type NameRequest struct {
	Name string `json:"name"`
}

// NewKeyRequest is authKeyCreate's body.
type NewKeyRequest struct {
	Label         string   `json:"label"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expires_in_days,omitempty"` // 0 = never
}

// NewUserRequest is authAdminUserCreate's body. It takes no password: an
// admin never chooses one, and a member the strict decode does not know is
// refused unknown_field.
type NewUserRequest struct {
	Username string      `json:"username"`
	Role     access.Role `json:"role"`
}

// UserUpdateRequest is authAdminUserUpdate's body.
type UserUpdateRequest struct {
	Role     *access.Role `json:"role,omitempty"`
	Enabled  *bool        `json:"enabled,omitempty"`
	Username *string      `json:"username,omitempty"`
}

// OwnerRequest is authAdminOwner's body.
type OwnerRequest struct {
	Owner bool `json:"owner"`
}

// SSORequest is authAdminSSOApply's body.
type SSORequest struct {
	Mode account.SSOModeName `json:"mode"`
}

// SSOReadinessQuery is authAdminSSOReadiness's query.
type SSOReadinessQuery struct {
	Mode account.SSOModeName `json:"mode"`
}

// Readiness is account.Readiness: what a change of the SSO mode would do.
type Readiness struct {
	// Refusal is the state refusal authAdminSSOApply would answer, as its
	// error body would carry it; absent when the change would be made.
	Refusal            *ReadinessRefusal `json:"refusal,omitempty"`
	LockedOut          int               `json:"locked_out"`
	MethodsMadeDormant int               `json:"methods_made_dormant"`
	MethodsRestored    int               `json:"methods_restored"`
}

// ReadinessRefusal is a state refusal's code and reason.
type ReadinessRefusal struct {
	Code   access.Code `json:"code"`
	Reason string      `json:"reason,omitempty"`
}

// InviteRequest is authAdminInvite's body: the account the invite names.
type InviteRequest struct {
	Username string      `json:"username"`
	Role     access.Role `json:"role"`
	Hours    int         `json:"hours,omitempty"`
}

// StateResponse is authState's answer: account.State on the wire, and the
// password length bounds.
type StateResponse struct {
	HTTPSOrigin string `json:"https_origin,omitempty"`
	// OIDCProvider is account.State's; absent while single sign-on is
	// unwired or its provider is not built.
	OIDCProvider string              `json:"oidc_provider,omitempty"`
	SSO          account.SSOModeName `json:"sso"` // the stored SSO mode
	// Registration is account.State's: "off" in a single-user app, before
	// owner setup and under the stored mode SSOOnly.
	Registration  account.RegistrationModeName `json:"registration"`
	HTTPSRequired []account.HTTPSFeature       `json:"https_required"`
	// PasswordLength is the bounds [access.ValidatePasswordLength] enforces.
	PasswordLength PasswordLengthView `json:"password_length"`
	SetupRequired  bool               `json:"setup_required"`
	PasswordLogin  bool               `json:"password_login"`
	Passkeys       bool               `json:"passkeys"`
	Secure         bool               `json:"secure"`
	TOTP           bool               `json:"totp"` // the app offers TOTP
}

// PasswordLengthView is a password's least and greatest length in Unicode
// code points after NFC.
type PasswordLengthView struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// UserView is one user.
type UserView struct {
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Methods is the user's sign-in methods; set on the admin list only.
	Methods     *UserMethodsView `json:"methods,omitempty"`
	Username    string           `json:"username"`
	DisplayName string           `json:"display_name,omitempty"`
	// Email is the address the identity provider verified; absent for one
	// it did not and for a local account.
	Email string      `json:"email,omitempty"`
	Role  access.Role `json:"role"`
	// KeyLineage is account.ListedUser.KeyLineage; set on the admin list only.
	KeyLineage []int64 `json:"key_lineage,omitempty"`
	ID         int64   `json:"id"`
	Enabled    bool    `json:"enabled"`
	OIDCLinked bool    `json:"oidc_linked"`
	Owner      bool    `json:"owner"`
}

// UserMethodsView is a listed user's sign-in methods and the facts about
// them the admin list reads with the page.
type UserMethodsView struct {
	// AdminCode is account.ListedUser.AdminCode; absent with no live code.
	AdminCode           *AdminCodeView   `json:"admin_code,omitempty"`
	Locks               []MethodLockView `json:"locks"` // [] when none
	PasskeyCount        int              `json:"passkey_count"`
	Password            bool             `json:"password"`
	LocalMethodsDormant bool             `json:"local_methods_dormant"`
	RoleFromProvider    bool             `json:"role_from_provider"`
	TOTP                bool             `json:"totp"` // the user holds a TOTP record
	// WaitingApproval marks a registration no admin has approved; enabling
	// the user approves it.
	WaitingApproval bool `json:"waiting_approval"`
}

// AdminCodeView is a listed user's live admin code: its answer and expiry.
type AdminCodeView struct {
	ExpiresAt time.Time    `json:"expires_at"`
	Lost      account.Lost `json:"lost"`
}

// SignInOutcome is a sign-in step's answer, in which exactly one arm is set.
type SignInOutcome struct {
	SignedIn *SignedInResponse `json:"signed_in,omitempty"`
	Pending  *Pending          `json:"pending,omitempty"`
}

// Pending is account.Pending: the client continues with the newest
// ticket, which this body alone carries.
type Pending struct {
	Ticket    string          `json:"ticket"`
	Next      account.Next    `json:"next"`
	Methods   []PendingMethod `json:"methods"`             // what Next accepts on this transport
	Recovered bool            `json:"recovered,omitempty"` // the enrolment's finish completes a recovery
}

// PendingMethod is an access.Method a pending sign-in's step accepts; no
// other method, app-defined ones included, is ever one.
type PendingMethod string

// The pending methods, each the access.Method of its name.
const (
	PendingTOTP         PendingMethod = "totp"
	PendingPasskey      PendingMethod = "passkey"
	PendingRecoveryCode PendingMethod = "recovery_code"
	PendingPassword     PendingMethod = "password"
)

// SignedInResponse is the answer of every route that signs a user in.
type SignedInResponse struct {
	SessionID string `json:"session_id"`
	// RecoveryCode is the recovery code this sign-in's binding issued,
	// shown once; absent when it issued none.
	RecoveryCode string   `json:"recovery_code,omitempty"`
	User         UserView `json:"user"`
	CloneWarning bool     `json:"clone_warning,omitempty"`
}

// EnrolmentOutcome is a pending enrolment finish's and a passkey
// registration's answer, in which exactly one arm is set: signed_in, or
// waiting_approval for an account a registration made wait for approval,
// which holds no session.
type EnrolmentOutcome struct {
	SignedIn *SignedInResponse `json:"signed_in,omitempty"`
	// RecoveryCode is the recovery code the waiting account's binding
	// issued, shown once; absent when it issued none.
	RecoveryCode string `json:"recovery_code,omitempty" arm:"waiting_approval"`
	// WaitingApproval is always true in its arm.
	WaitingApproval bool `json:"waiting_approval,omitempty" arm:"waiting_approval"`
}

// RegistrationOutcome is a password registration's answer, in which exactly
// one arm is set: signed_in, pending under Rules.RequireSecondFactor, or
// waiting_approval, true, for an account that waits for approval with no
// session. A recovery code needs a second factor, which this answer never
// binds, so its waiting arm carries none.
type RegistrationOutcome struct {
	SignedIn        *SignedInResponse `json:"signed_in,omitempty"`
	Pending         *Pending          `json:"pending,omitempty"`
	WaitingApproval bool              `json:"waiting_approval,omitempty" arm:"waiting_approval"`
}

// AdminCodeOutcome is authLoginAdminCode's answer, in which exactly one arm
// is set: sign_in, the username this browser may now sign in as with its
// password; pending for the set-credential step; or sso, true, for a link
// code, which this route spends nothing of: the page posts the same code to
// authOIDCStartRecover.
type AdminCodeOutcome struct {
	Pending *Pending `json:"pending,omitempty"`
	SignIn  string   `json:"sign_in,omitempty" arm:"sign_in"`
	SSO     bool     `json:"sso,omitempty" arm:"sso"`
}

// CeremonyResponse is a begun WebAuthn ceremony.
type CeremonyResponse struct {
	Ceremony string `json:"ceremony"` // echoed in X-Auth-Ceremony on finish
	// PublicKey is account.PendingCeremony.Options, the bare WebAuthn L3
	// options dictionary; the page sets the mediation.
	PublicKey json.RawMessage `json:"public_key"`
}

// TOTPBeginResponse is a begun TOTP enrolment, shown once: the otpauth URI
// for a QR code, the secret as text, and the ticket authTOTPFinish takes.
type TOTPBeginResponse struct {
	URI    string `json:"uri"`
	Text   string `json:"text"`
	Ticket string `json:"ticket"`
}

// PendingTOTPBeginResponse is a TOTP enrolment begun inside a pending
// sign-in, shown once: the otpauth URI and the secret as text. The ticket
// keeps the secret for authPendingTOTPFinish.
type PendingTOTPBeginResponse struct {
	URI  string `json:"uri"`
	Text string `json:"text"`
}

// RecoveryCodeIssuedResponse is the answer of an Account change that may
// issue a recovery code, authTOTPFinish and authPasswordSet: the code, shown
// once; absent when it issued none.
type RecoveryCodeIssuedResponse struct {
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// RecoveryCodeResponse is authRecoveryCodeRegenerate's answer: the new
// recovery code, shown once.
type RecoveryCodeResponse struct {
	RecoveryCode string `json:"recovery_code"`
}

// PasskeyRegisteredResponse is authPasskeyRegisterFinish's answer: the new
// passkey, and the recovery code its registration issued, shown once;
// absent when it issued none.
type PasskeyRegisteredResponse struct {
	RecoveryCode string      `json:"recovery_code,omitempty"`
	Passkey      PasskeyView `json:"passkey"`
}

// OIDCStartResponse is every OIDC start's answer.
type OIDCStartResponse struct {
	URL string `json:"url"`
}

// PendingLinkResponse is the identity a pending link would attach.
type PendingLinkResponse struct {
	// Attempt names this identity; every write on it sends it back and is
	// refused not_found once a newer sign-in replaced it.
	Attempt      string `json:"attempt"`
	Issuer       string `json:"issuer"`
	UsernameHint string `json:"username_hint,omitempty"`
	Email        string `json:"email,omitempty"`
	// SuggestedUsername is set only with CanCreate, and may be absent then.
	SuggestedUsername string `json:"suggested_username,omitempty"`
	CanCreate         bool   `json:"can_create"`
	// Fresh is set while a link may use the identity's proof; when it is
	// not, authOIDCStartConfirm renews it first.
	Fresh bool `json:"fresh"`
}

// MethodLockView is one locked method, per trust context.
type MethodLockView struct {
	Method    access.Method `json:"method"`
	Untrusted bool          `json:"untrusted"`
	Trusted   bool          `json:"trusted"`
}

// MethodsView is what a user can sign in with.
type MethodsView struct {
	TOTP  TOTPView         `json:"totp"`
	Locks []MethodLockView `json:"locks"` // [] when none
	// StepUp is account.Methods.StepUp: what step-up may offer, in that
	// order, never null.
	StepUp            []access.Method `json:"step_up"`
	PasskeyCount      int             `json:"passkey_count"`
	Password          bool            `json:"password"`
	OIDCLinked        bool            `json:"oidc_linked"`
	OIDCAvailable     bool            `json:"oidc_available"`
	PasskeysAvailable bool            `json:"passkeys_available"`
	PasswordLogin     bool            `json:"password_login"`
	RecoveryCode      bool            `json:"recovery_code"` // a recovery code is stored
	// SecondFactorHeld is account.Methods.SecondFactorHeld: adding or
	// removing a passkey needs a current second factor.
	SecondFactorHeld bool `json:"second_factor_held"`
}

// TOTPView is account.TOTPState: the user's authenticator app.
type TOTPView struct {
	Since     time.Time `json:"since,omitzero"` // set while enrolled
	Enrolled  bool      `json:"enrolled"`
	Usable    bool      `json:"usable"`    // enrolled, and the app has authenticator apps on
	Removable bool      `json:"removable"` // authTOTPRemove would remove it
}

// CurrentSessionView is the caller's own session.
type CurrentSessionView struct {
	// AuthTime is absent for a single sign-on session whose provider stated
	// no sign-in time, which counts as not recent.
	AuthTime time.Time `json:"auth_time,omitzero"`
	// StepUpTime is the last step-up, an authenticator-app code's included;
	// absent for none. AuthTime is the last full sign-in.
	StepUpTime       time.Time     `json:"step_up_time,omitzero"`
	IdleDeadline     time.Time     `json:"idle_deadline"`
	AbsoluteDeadline time.Time     `json:"absolute_deadline"`
	ID               string        `json:"id"`
	Method           access.Method `json:"method"`
}

// MeResponse is the signed-in user's own view.
type MeResponse struct {
	Session     CurrentSessionView `json:"session"`
	Methods     MethodsView        `json:"methods"`
	User        UserView           `json:"user"`
	CanLinkOIDC bool               `json:"can_link_oidc"`
	// SSOOnly is account.Me.SSOOnly: the stored SSO mode keeps this user's
	// local methods dormant.
	SSOOnly    bool `json:"sso_only"`
	Owner      bool `json:"owner"`
	SingleUser bool `json:"single_user"`
}

// PasskeyView is one passkey.
type PasskeyView struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	Name       string    `json:"name"`
	// RPID is the relying-party ID the passkey was registered against; one
	// that differs from the current RP's ID cannot sign in.
	RPID string `json:"rp_id"`
	// Attachment and Transports are what the client reported at
	// registration (WebAuthn L3 §5.4.5, §5.8.4); each is absent when it
	// reported none.
	Attachment     access.AuthenticatorAttachment `json:"attachment,omitempty"`
	Transports     []string                       `json:"transports,omitempty"`
	ID             int64                          `json:"id"`
	BackupEligible bool                           `json:"backup_eligible"`
	BackedUp       bool                           `json:"backed_up"`
	CloneWarning   bool                           `json:"clone_warning,omitempty"`
	// Removable is whether authPasskeyRemove would remove it; false where
	// the last-method or the second-factor guard would refuse.
	Removable bool `json:"removable"`
}

// Signals is authWebAuthnSignals' answer: the Signal API payloads
// (WebAuthn L3 §5.1.10) as the passkey engine encoded them, sent unchanged.
type Signals json.RawMessage

// MarshalJSON answers s as it is.
func (s Signals) MarshalJSON() ([]byte, error) { return json.RawMessage(s).MarshalJSON() }

// PasskeyEndpointsResponse is authWellKnownPasskeyEndpoints' answer
// (W3C Passkey Endpoints §3.1).
type PasskeyEndpointsResponse struct {
	// Capabilities is absent when the relying party offers no algorithm.
	Capabilities *PasskeyCapabilities `json:"capabilities,omitempty"`
	Enroll       string               `json:"enroll,omitempty"`
	Manage       string               `json:"manage,omitempty"`
}

// PasskeyCapabilities is the relying party's WebAuthn capabilities.
type PasskeyCapabilities struct {
	// PubKeyCredParams are the algorithms a registration offers, in its
	// order (WebAuthn L3 §5.4 pubKeyCredParams).
	PubKeyCredParams []CredentialParameter `json:"pubKeyCredParams"`
}

// CredentialParameter is WebAuthn L3 §5.3's PublicKeyCredentialParameters.
type CredentialParameter struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

// SessionView is one session.
type SessionView struct {
	CreatedAt    time.Time `json:"created_at"`
	LastActivity time.Time `json:"last_activity"`
	// AuthTime is absent for a single sign-on session whose provider stated
	// no sign-in time, which counts as not recent.
	AuthTime time.Time `json:"auth_time,omitzero"`
	// StepUpTime is the last step-up, an authenticator-app code's included;
	// absent for none. AuthTime is the last full sign-in.
	StepUpTime time.Time `json:"step_up_time,omitzero"`
	// IdleDeadline and AbsoluteDeadline are access.SessionDeadlines of the
	// session under the Authenticator's timeouts.
	IdleDeadline     time.Time     `json:"idle_deadline"`
	AbsoluteDeadline time.Time     `json:"absolute_deadline"`
	ID               string        `json:"id"`
	Label            string        `json:"label,omitempty"`
	UserAgent        string        `json:"user_agent,omitempty"`
	LastIP           string        `json:"last_ip,omitempty"`
	Method           access.Method `json:"method"`
	Current          bool          `json:"current"`
}

// KeyView is one API key, never its secret or hash.
type KeyView struct {
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	// PreviousUntil is the overlap's bound, set only while the superseded
	// secret still verifies at the response's now.
	PreviousUntil time.Time `json:"previous_until,omitzero"`
	Username      string    `json:"username,omitempty"` // set on the admin list only
	Label         string    `json:"label"`
	Prefix        string    `json:"prefix"`
	Suffix        string    `json:"suffix"`
	Scopes        []string  `json:"scopes"`
	LineageIDs    []int64   `json:"lineage_ids"` // access.Key.LineageIDs
	ID            int64     `json:"id"`
	UserID        int64     `json:"user_id"`
	ParentKeyID   int64     `json:"parent_key_id,omitempty"` // Key.ParentKeyID()
}

// KeyCreatedResponse is a minted key.
type KeyCreatedResponse struct {
	Key     string  `json:"key"` // the plaintext, shown once
	Details KeyView `json:"details"`
}

// TokenResponse is a minted invite token.
type TokenResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"token"` // the plaintext, shown once
}

// TokenView is one live invite token on authAdminTokens. It
// carries neither the token nor its hash.
type TokenView struct {
	CreatedAt time.Time           `json:"created_at"`
	ExpiresAt time.Time           `json:"expires_at"`
	ID        string              `json:"id"`                 // the authAdminInviteRevoke path value
	Purpose   access.TokenPurpose `json:"purpose"`            // "invite"
	Role      access.Role         `json:"role,omitempty"`     // invite only
	Username  string              `json:"username,omitempty"` // invite only: the account it creates
	// IssuerLineage is the issuing key's LineageIDs, root first; omitted for
	// a token no key issued.
	IssuerLineage []int64 `json:"issuer_lineage,omitempty"`
	IssuedByKey   int64   `json:"issued_by_key,omitempty"`
	// IssuedByUser is the account whose session or key issued the invite;
	// omitted for an invite stored before tokens recorded it.
	IssuedByUser int64 `json:"issued_by_user,omitempty"`
}

// SecurityLogView is one authAdminSecurityLog page.
type SecurityLogView struct {
	Entries []LogEntryView `json:"entries"` // never null: an empty page is []
	Classes []LogClassView `json:"classes"` // one per account.LogClasses() value, in order
}

// LogClassView is one log class's entry count and cap evictions.
type LogClassView struct {
	Class   account.LogClass `json:"class"`
	Count   int64            `json:"count"`
	Evicted int64            `json:"evicted"` // removed by the size limit, ever
}

// LogEntryView is one security-log entry.
type LogEntryView struct {
	At         time.Time        `json:"at"`
	OccurredAt time.Time        `json:"occurred_at"` // Event.At
	Class      account.LogClass `json:"class"`
	Kind       string           `json:"kind"`
	IP         string           `json:"ip,omitempty"`
	Method     access.Method    `json:"method,omitempty"`
	Role       access.Role      `json:"role,omitempty"`
	Detail     string           `json:"detail,omitempty"`
	// SSOMode and PreviousSSOMode are an sso_mode_changed entry's new and
	// old mode; absent on every other kind.
	SSOMode         account.SSOModeName `json:"sso_mode,omitempty"`
	PreviousSSOMode account.SSOModeName `json:"previous_sso_mode,omitempty"`
	SessionIDs      []string            `json:"session_ids,omitempty"`
	Actor           LogActorView        `json:"actor"`
	Seq             int64               `json:"seq"`
	UserID          int64               `json:"user_id,omitempty"`
	KeyID           int64               `json:"key_id,omitempty"`
	PasskeyID       int64               `json:"passkey_id,omitempty"`
	Trusted         bool                `json:"trusted,omitempty"`
}

// LogActorView is who made a logged change, with the display data the
// change's Update snapshotted.
type LogActorView struct {
	SessionID string `json:"session_id,omitempty"`
	OutOfBand string `json:"out_of_band,omitempty"`
	Label     string `json:"label,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	KeySuffix string `json:"key_suffix,omitempty"`
	UserID    int64  `json:"user_id,omitempty"`
	KeyID     int64  `json:"key_id,omitempty"`
}

// A query struct's JSON names are its query keys (query.go).

// OIDCCallbackQuery is what the IdP sends on its redirect (RFC 6749
// sections 4.1.2 and 4.1.2.1); oidcCallback reads it as access.OIDCCallback.
type OIDCCallbackQuery struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// AdminUsersQuery is authAdminUsers' query.
type AdminUsersQuery struct {
	Key int64 `json:"key,omitempty"` // a positive decimal key ID, or absent
}

// AdminSecurityLogQuery is authAdminSecurityLog's query. Kinds is one
// repeated key per kind (kinds=a&kinds=b), OldestFirst is "true" or absent,
// and every other key is a positive decimal that appears at most once.
type AdminSecurityLogQuery struct {
	Kinds       []string `json:"kinds,omitempty"`        // LogFilter.Kinds
	User        int64    `json:"user,omitempty"`         // LogFilter.UserID
	Actor       int64    `json:"actor,omitempty"`        // LogFilter.ActorUserID
	ActorKey    int64    `json:"actor_key,omitempty"`    // LogFilter.ActorKeyID
	After       int64    `json:"after,omitempty"`        // LogFilter.AfterSeq
	Before      int64    `json:"before,omitempty"`       // LogFilter.BeforeSeq
	Limit       int64    `json:"limit,omitempty"`        // LogFilter.Limit
	OldestFirst bool     `json:"oldest_first,omitempty"` // LogFilter.OldestFirst
}

// writeJSON encodes a success body. The status line is already sent when
// encoding fails, so the error has no one to reach.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func userView(u *access.User) UserView {
	return UserView{
		ID:          u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Role:        u.Role,
		Enabled:     u.Enabled,
		OIDCLinked:  !u.OIDC.IsZero(),
		Owner:       u.Owner,
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
		Email:       u.Email,
	}
}

// listedUserView is an admin-list row: the user with its key lineage and
// sign-in methods, which no other UserView carries.
func listedUserView(l *account.ListedUser) UserView {
	v := userView(&l.User)
	v.KeyLineage = l.KeyLineage
	v.Methods = &UserMethodsView{
		Password: !l.User.PasswordHash.IsZero(), PasskeyCount: l.PasskeyCount, TOTP: l.TOTP, Locks: lockViews(l.Locks),
		LocalMethodsDormant: l.LocalMethodsDormant, RoleFromProvider: l.RoleFromProvider, WaitingApproval: l.User.WaitingApproval,
	}
	if l.AdminCode != nil {
		v.Methods.AdminCode = &AdminCodeView{ExpiresAt: l.AdminCode.ExpiresAt, Lost: l.AdminCode.Lost}
	}
	return v
}

func passkeyView(pk *account.Passkey) PasskeyView {
	p := &pk.Credential
	v := PasskeyView{
		ID: p.ID, Name: p.Name, RPID: p.RPID, CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt, Attachment: p.Attachment,
		BackupEligible: p.BackupEligible, BackedUp: p.BackupState, CloneWarning: p.CloneWarning, Removable: pk.Removable,
	}
	if p.Transport != "" {
		v.Transports = strings.Split(p.Transport, ",")
	}
	return v
}

// stateResponse is st on the wire; HTTPSRequired encodes as [] when empty.
func stateResponse(st *account.State) StateResponse {
	return StateResponse{
		SetupRequired: st.SetupRequired, PasswordLogin: st.PasswordLogin, Passkeys: st.Passkeys, Secure: st.Secure,
		HTTPSRequired: append([]account.HTTPSFeature{}, st.HTTPSRequired...), HTTPSOrigin: st.HTTPSOrigin, OIDCProvider: st.OIDCProvider, SSO: st.SSO.Name(),
		TOTP: st.TOTP, Registration: st.Registration.Name(),
		PasswordLength: PasswordLengthView{Min: access.PasswordMinLength, Max: access.PasswordMaxLength},
	}
}

// sessionView is s under t, Current when s is the caller's session.
func sessionView(s *access.Session, t access.SessionTimeouts, current string) SessionView {
	idle, absolute := access.SessionDeadlines(s, t)
	return SessionView{
		ID: s.ID, Label: s.Label, UserAgent: s.UserAgent, LastIP: s.LastIP, Method: s.AuthMethod,
		CreatedAt: s.CreatedAt, LastActivity: s.LastActivity, AuthTime: s.AuthTime, StepUpTime: s.StepUpTime,
		IdleDeadline: idle, AbsoluteDeadline: absolute, Current: s.ID == current,
	}
}

// keyView is k at now without its hashes; username is set on the admin list only.
func keyView(k *access.Key, username string, now time.Time) KeyView {
	v := KeyView{
		ID: k.ID, UserID: k.UserID, Username: username, Label: k.Label, Prefix: k.KeyPrefix, Suffix: k.KeySuffix,
		Scopes: append([]string{}, k.Scopes...), CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt,
		ParentKeyID: k.ParentKeyID(), LineageIDs: slices.Clone(k.LineageIDs),
	}
	if k.PreviousSecretUsable(now) {
		v.PreviousUntil = k.PreviousUntil
	}
	return v
}

// tokenView is a listed token without the token or its hash.
func tokenView(l *account.ListedToken) TokenView {
	t := &l.Token
	return TokenView{
		ID: t.ID, Purpose: t.Purpose, Role: t.Role, Username: t.Username, IssuedByUser: t.IssuedByUser, IssuedByKey: t.IssuedByKey,
		IssuerLineage: l.IssuerLineage, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
	}
}

// securityLogView is p on the wire, Entries never nil.
func securityLogView(p *account.LogPage) SecurityLogView {
	entries := make([]LogEntryView, 0, len(p.Entries))
	for i := range p.Entries {
		entries = append(entries, logEntryView(&p.Entries[i]))
	}
	classes := make([]LogClassView, 0, len(p.Classes))
	for _, c := range p.Classes {
		classes = append(classes, LogClassView{Class: c.Class, Count: int64(c.Count), Evicted: int64(c.Evicted)}) //nolint:gosec // G115: rule 22 bounds Evicted by Seq, at most 2^53 - 1
	}
	return SecurityLogView{Entries: entries, Classes: classes}
}

func logEntryView(e *account.LogEntry) LogEntryView {
	ev := &e.Event
	v := LogEntryView{
		Seq: int64(ev.Seq), At: e.At, OccurredAt: ev.At, Class: e.Class, Kind: string(ev.Kind), //nolint:gosec // G115: rule 22 bounds Seq at 2^53 - 1
		UserID: ev.UserID, SessionIDs: ev.SessionIDs, KeyID: ev.KeyID, PasskeyID: ev.PasskeyID,
		Method: ev.Method, Role: ev.Role, Trusted: ev.Trusted, Detail: e.Detail,
		Actor: LogActorView{
			UserID: ev.Actor.UserID, SessionID: ev.Actor.SessionID, KeyID: ev.Actor.KeyID, OutOfBand: ev.Actor.OutOfBand,
			Label: e.ActorLabel, UserAgent: e.ActorUserAgent, KeySuffix: e.ActorKeySuffix,
		},
	}
	if e.IP.IsValid() {
		v.IP = e.IP.String()
	}
	if ev.Kind == account.EventSSOModeChanged {
		v.SSOMode, v.PreviousSSOMode = ev.SSOMode.Name(), ev.PreviousSSOMode.Name()
	}
	return v
}

// lockViews is locks on the wire, [] for none.
func lockViews(locks []account.MethodLock) []MethodLockView {
	views := make([]MethodLockView, 0, len(locks))
	for _, l := range locks {
		views = append(views, MethodLockView{Method: l.Method, Untrusted: l.Untrusted, Trusted: l.Trusted})
	}
	return views
}

func methodsView(m *account.Methods) MethodsView {
	return MethodsView{
		Password:          m.HasPassword,
		PasskeyCount:      m.PasskeyCount,
		OIDCLinked:        m.OIDCLinked,
		OIDCAvailable:     m.OIDCAvailable,
		PasskeysAvailable: m.PasskeysAvailable,
		PasswordLogin:     m.PasswordLogin,
		RecoveryCode:      m.RecoveryCode,
		SecondFactorHeld:  m.SecondFactorHeld,
		StepUp:            append([]access.Method{}, m.StepUp...),
		Locks:             lockViews(m.Locks),
		TOTP:              TOTPView{Since: m.TOTP.Since, Enrolled: m.TOTP.Enrolled, Usable: m.TOTP.Usable, Removable: m.TOTP.Removable},
	}
}

func meResponse(m *account.Me) MeResponse {
	return MeResponse{
		User:    userView(m.User),
		Methods: methodsView(&m.Methods),
		Session: CurrentSessionView{
			ID: m.Current.ID, Method: m.Current.Method, AuthTime: m.Current.AuthTime, StepUpTime: m.Current.StepUpTime,
			IdleDeadline: m.Current.IdleDeadline, AbsoluteDeadline: m.Current.AbsoluteDeadline,
		},
		CanLinkOIDC: m.CanLinkOIDC,
		SSOOnly:     m.SSOOnly,
		Owner:       m.User.Owner,
		SingleUser:  m.SingleUser,
	}
}

// pendingView is p on the wire.
func pendingView(p *account.Pending) *Pending {
	methods := make([]PendingMethod, 0, len(p.Methods))
	for _, m := range p.Methods {
		methods = append(methods, PendingMethod(m))
	}
	return &Pending{Ticket: p.Ticket.Reveal(), Next: p.Next, Methods: methods, Recovered: p.Recovered}
}

func signedInResponse(s account.SignedIn) SignedInResponse { //nolint:gocritic // hugeParam: account's own result, read once
	return SignedInResponse{User: userView(s.User), SessionID: s.Session.ID, RecoveryCode: s.RecoveryCode.Reveal(), CloneWarning: s.CloneWarning}
}
