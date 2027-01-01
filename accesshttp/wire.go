package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/jsonx"
)

// Every password or token field of a request is a string the handler wraps
// in masked.NewSecret. A string every request needs carries
// `wire:"nonempty"` and a raw member `wire:"object"` or `wire:"choice"`,
// the rules decoding checks beside every other member. No request struct is
// printed, logged, stored or passed on.

// SetupPasswordRequest is authSetupPassword's body.
type SetupPasswordRequest struct {
	Token    string `json:"token,omitempty"` // required when the setup rule asks for one
	Username string `json:"username"`
	Password string `json:"password" wire:"nonempty"`
	// SetupChoice is passed unchanged to account.Config.FirstOwner: a JSON
	// object of at most 1 KiB, refused unknown with no hook.
	SetupChoice json.RawMessage `json:"setup_choice,omitempty" wire:"choice"`
}

// TokenRequest is authInviteAcceptOIDC's, authInviteAcceptPasskeyBegin's and
// authLoginLink's body.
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

// PendingLinkByAdminRequest is authOIDCLinkByAdmin's body: the attempt, the
// account's name and the temporary password an admin issued it.
type PendingLinkByAdminRequest struct {
	Attempt           string `json:"attempt" wire:"nonempty"`
	Username          string `json:"username"`
	TemporaryPassword string `json:"temporary_password" wire:"nonempty"`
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

// PasswordForgotRequest is authPasswordForgot's body: the address, which is the name.
type PasswordForgotRequest struct {
	Username string `json:"username"`
}

// SetPasswordRequest is authLoginSetPassword's body: a set_credential
// ticket and the password its holder chose.
type SetPasswordRequest struct {
	Ticket   string `json:"ticket" wire:"nonempty"`
	Password string `json:"password" wire:"nonempty"`
	// KeepKeys keeps the API keys and the invites that end with the old password
	// after a link by mail (Pending.ByLink).
	KeepKeys bool `json:"keep_keys,omitempty"`
}

// SetPasskeyBeginRequest is authLoginSetPasskeyBegin's body.
type SetPasskeyBeginRequest struct {
	Ticket string `json:"ticket" wire:"nonempty"`
	// KeepKeys is SetPasswordRequest's.
	KeepKeys bool `json:"keep_keys,omitempty"`
}

// AddressRequest is authAddressBegin's body: the address the user wants to have as their
// name, or the one they have.
type AddressRequest struct {
	Username string `json:"username"`
}

// AddressCodeRequest is authAddressFinish's body: the six digits from the mail.
type AddressCodeRequest struct {
	Code string `json:"code"`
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

// ForeignNames names the standard whose names the members have, for the
// generator of an app, which refuses every other name that is not ours.
func (RegistrationResponseJSON) ForeignNames() string { return "WebAuthn Level 3, section 5.1.8" }

// AuthenticatorAttestationResponseJSON is RegistrationResponseJSON's
// response (WebAuthn Level 3 §5.1.8); access reads the attestation object,
// the client data and the transports.
type AuthenticatorAttestationResponseJSON struct {
	ClientDataJSON     string   `json:"clientDataJSON"`
	AuthenticatorData  string   `json:"authenticatorData,omitempty"`
	PublicKey          string   `json:"publicKey,omitempty"`
	AttestationObject  string   `json:"attestationObject"`
	Transports         []string `json:"transports,omitempty"`
	PublicKeyAlgorithm int32    `json:"publicKeyAlgorithm,omitempty"`
}

// ForeignNames is as [RegistrationResponseJSON.ForeignNames].
func (AuthenticatorAttestationResponseJSON) ForeignNames() string {
	return "WebAuthn Level 3, section 5.1.8"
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

// ForeignNames is as [RegistrationResponseJSON.ForeignNames].
func (AuthenticationResponseJSON) ForeignNames() string { return "WebAuthn Level 3, section 5.1.9" }

// AuthenticatorAssertionResponseJSON is AuthenticationResponseJSON's
// response (WebAuthn Level 3 §5.1.9).
type AuthenticatorAssertionResponseJSON struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// ForeignNames is as [RegistrationResponseJSON.ForeignNames].
func (AuthenticatorAssertionResponseJSON) ForeignNames() string {
	return "WebAuthn Level 3, section 5.1.9"
}

// LoginRequest is authLoginPassword's body.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password" wire:"nonempty"`
	// SolvedTask is what solving authLoginTask's task gave, for this one try; absent while the
	// sign-in is not asked for one.
	SolvedTask string `json:"solved_task,omitempty"`
}

// LoginTaskResponse is authLoginTask's answer: 58 bytes in base64url without padding. They
// are a ticket of 42 bytes and the target of 16. The ticket holds two bytes, the cost and
// the number of steps, both of 4 bytes and big-endian, and what the server reads itself.
// The proof is the ticket and the counter of 4 bytes, below the number of steps, for which
// PBKDF2-HMAC-SHA-256 gives the target: the ticket is the password, the counter and 12
// zero bytes are the salt, and the cost is the number of iterations.
type LoginTaskResponse struct {
	Task string `json:"task"`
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

// PasswordRequest is authStepUpPassword's body. Code is one of the authenticator app,
// for whoever has one: the password alone is refused there
// (MethodsView.StepUpWithCode).
type PasswordRequest struct {
	Password string `json:"password" wire:"nonempty"`
	Code     string `json:"code,omitempty"`
}

// PasswordChangeRequest is authPasswordSet's body. CurrentPassword is
// required when the user holds a password.
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password,omitempty"`
	Password        string `json:"password" wire:"nonempty"`
	// KeepKeys keeps the user's API keys and the invites they gave, which end
	// otherwise.
	KeepKeys bool `json:"keep_keys,omitempty"`
}

// PasswordRemoveRequest is authPasswordRemove's body: the password being
// removed.
type PasswordRemoveRequest struct {
	CurrentPassword string `json:"current_password" wire:"nonempty"`
}

// Number is the number of a stored thing: a user, an API key, a passkey or an
// entry of the security log.
type Number int64

// Range is what a browser reads exactly.
func (Number) Range() (lo, hi int64) { return 1, jsonx.MaxSafeInteger }

func numbers(ns []int64) []Number {
	if ns == nil {
		return nil
	}
	out := make([]Number, len(ns))
	for i, n := range ns {
		out[i] = Number(n)
	}
	return out
}

// Count is how many there are of something, such as passkeys or milliseconds.
type Count int64

// Range is what a browser reads exactly.
func (Count) Range() (lo, hi int64) { return 0, jsonx.MaxSafeInteger }

// NameRequest renames a passkey, a session or an API key.
type NameRequest struct {
	Name string `json:"name"`
}

// NewKeyRequest is authKeyCreate's body.
type NewKeyRequest struct {
	Label         string   `json:"label"`
	Rights        []string `json:"rights"`
	ExpiresInDays Count    `json:"expires_in_days,omitempty"` // 0 = never
}

// KeyRightsRequest is authKeyRights' body: the whole new set.
type KeyRightsRequest struct {
	Rights []string `json:"rights"`
}

// NewUserRequest is authAdminUserCreate's body. It takes no password: an
// admin never chooses one, and a member the strict decode does not know is
// refused unknown_field.
type NewUserRequest struct {
	Username string   `json:"username"`
	Rights   []string `json:"rights"`
}

// UserUpdateRequest is authAdminUserUpdate's body.
type UserUpdateRequest struct {
	Rights   *[]string `json:"rights,omitempty"` // the whole new set
	Enabled  *bool     `json:"enabled,omitempty"`
	Username *string   `json:"username,omitempty"`
}

// OwnerRequest is authAdminOwner's body.
type OwnerRequest struct {
	Owner bool `json:"owner"`
}

// TemporaryPasswordRequest is authAdminTemporaryPassword's body.
type TemporaryPasswordRequest struct {
	// KeepKeys keeps the user's API keys, which end otherwise.
	KeepKeys bool `json:"keep_keys,omitempty"`
}

// TemporaryPasswordResponse is a temporary password, shown once: the person
// enters it on the sign-in form and then sets their own.
type TemporaryPasswordResponse struct {
	ExpiresAt         time.Time `json:"expires_at"`
	TemporaryPassword string    `json:"temporary_password"`
}

// FactorsView is account.Factors: what an account has beside a password, for the admin
// who helps somebody after a loss.
type FactorsView struct {
	Passkeys     []HeldPasskeyView `json:"passkeys"` // never null
	TOTP         bool              `json:"totp"`
	RecoveryCode bool              `json:"recovery_code"`
}

// HeldPasskeyView is one passkey of somebody else, by which they can say which one is lost.
type HeldPasskeyView struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	Name       string    `json:"name"`
	ID         Number    `json:"id"`
}

// LostRequest is authAdminFactorsRemove's body: what the person has lost. With nothing in
// it the way back is opened once more, for somebody who has none.
type LostRequest struct {
	Passkeys     []Number `json:"passkeys,omitempty"` // IDs of FactorsView
	TOTP         bool     `json:"totp,omitempty"`
	RecoveryCode bool     `json:"recovery_code,omitempty"`
	// KeepKeys keeps the person's API keys and the invites they gave, which end
	// otherwise.
	KeepKeys bool `json:"keep_keys,omitempty"`
}

// WayBackResponse is account.WayBack: how the person gets in again, by a mail or, where
// none can reach them, by a temporary password.
type WayBackResponse struct {
	// Mail is how the mail with a link to their address is doing.
	Mail              account.InviteMail         `json:"mail,omitempty"`
	TemporaryPassword *TemporaryPasswordResponse `json:"temporary_password,omitempty"` // to hand over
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
	Refusal                     *ReadinessRefusal `json:"refusal,omitempty"`
	LockedOut                   Count             `json:"locked_out"`
	MethodsMadeDormant          Count             `json:"methods_made_dormant"`
	MethodsRestored             Count             `json:"methods_restored"`
	TemporaryPasswordsWithdrawn Count             `json:"temporary_passwords_withdrawn"`
}

// ReadinessRefusal is a state refusal's code and reason.
type ReadinessRefusal struct {
	Code   errcode.Code `json:"code"`
	Reason string       `json:"reason,omitempty"`
}

// InviteRequest is authAdminInvite's body: the account the invite names.
type InviteRequest struct {
	Username string   `json:"username"`
	Rights   []string `json:"rights"`
	Hours    Count    `json:"hours,omitempty"`
	// Deliver is "link", as without it, for whoever gives the invite to hand over, or
	// "mail": it goes to the address, and the answer has no token.
	Deliver account.Delivery `json:"deliver,omitempty"`
}

// StateResponse is authState's answer: account.State on the wire, and the
// password length bounds.
type StateResponse struct {
	HTTPSOrigin string `json:"https_origin,omitempty"`
	// OIDCProvider is account.State's; absent while single sign-on is
	// unwired or its provider is not built.
	OIDCProvider string `json:"oidc_provider,omitempty"`
	// OIDCUnreachable is account.State's: the name of a provider that is set up
	// and cannot be reached now.
	OIDCUnreachable string              `json:"oidc_unreachable,omitempty"`
	SSO             account.SSOModeName `json:"sso"` // the stored SSO mode
	// Registration is account.State's: "off" in a single-user app, before
	// owner setup and under the stored mode SSOOnly.
	Registration  account.RegistrationModeName `json:"registration"`
	HTTPSRequired []account.HTTPSFeature       `json:"https_required"`
	// PasswordLength is the bounds [access.ValidatePasswordLength] enforces.
	PasswordLength PasswordLengthView `json:"password_length"`
	SetupRequired  bool               `json:"setup_required"`
	// SetupTokenRequired is account.State's: the setup form shows the field
	// for the setup token.
	SetupTokenRequired bool `json:"setup_token_required"`
	// Restored is account.State's: the setup may say that the backup is back and
	// ask for the address the person had.
	Restored bool `json:"restored"`
	// OwnerPasswordsOnly is account.State's: keep the password form for the owner.
	OwnerPasswordsOnly bool `json:"owner_passwords_only"`
	// SingleUser is account.State's: nobody else is there to ask for help.
	SingleUser bool `json:"single_user"`
	// PasswordLink is account.State's: the page offers a link by mail for a new
	// password.
	PasswordLink bool `json:"password_link"`
	// LoginTask is account.State's: fetch a task and solve it while the person types.
	LoginTask bool `json:"login_task"`
	Passkeys  bool `json:"passkeys"`
	// PasskeyLogin is account.State's: the page shows the passkey button.
	PasskeyLogin bool `json:"passkey_login"`
	Secure       bool `json:"secure"`
	TOTP         bool `json:"totp"` // the app offers TOTP
}

// PasswordLengthView is a password's least and greatest length in Unicode
// code points after NFC.
type PasswordLengthView struct {
	Min Count `json:"min"`
	Max Count `json:"max"`
}

// AccountView is the signed-in user's own account. What an admin sees of a user
// beside it is UserView's.
type AccountView struct {
	CreatedAt   time.Time `json:"created_at"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name,omitempty"`
	// OIDCName is what the login service called the linked account last, for
	// people to read: it proves nothing, and is absent when it gave none.
	OIDCName string `json:"oidc_name,omitempty"`
	// Rights are what the user may do now: for an owner every right of the
	// app.
	Rights []RightView `json:"rights"`
	ID     Number      `json:"id"`
	// AddressConfirmed is set once the user proved that mail to their
	// username reaches them.
	AddressConfirmed bool `json:"address_confirmed"`
	OIDCLinked       bool `json:"oidc_linked"`
	Owner            bool `json:"owner"`
}

// UserView is one user as an admin sees them.
type UserView struct {
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Methods is the user's sign-in methods; set on the admin list only.
	Methods     *UserMethodsView `json:"methods,omitempty"`
	Username    string           `json:"username"`
	DisplayName string           `json:"display_name,omitempty"`
	OIDCName    string           `json:"oidc_name,omitempty"` // AccountView.OIDCName's
	// Rights are what the user may do now: for an owner every right of the
	// app. A right the app has no more is there with Counts false.
	Rights []RightView `json:"rights"`
	// MadeBy is access.User.MadeBy: from the first to the one who made or invited
	// this user, each by number and by its name of then, also once it is gone; set
	// on the admin list only.
	MadeBy  []MakerView `json:"made_by,omitempty"`
	ID      Number      `json:"id"`
	Enabled bool        `json:"enabled"`
	// AddressConfirmed is set once the user proved that mail to their
	// username reaches them.
	AddressConfirmed bool `json:"address_confirmed"`
	OIDCLinked       bool `json:"oidc_linked"`
	Owner            bool `json:"owner"`
	// Self marks the caller's own row; set on the admin list only.
	Self bool `json:"self,omitempty"`
}

// MakerView is one step of UserView.MadeBy: a user, or a key of the user in the
// step before it.
type MakerView struct {
	Name string `json:"name,omitempty"` // access.Maker.Name
	User Number `json:"user,omitempty"`
	Key  Number `json:"key,omitempty"`
}

// DeleteRequest is what authAdminUsersDelete deletes: at least one user or key.
type DeleteRequest struct {
	Users []Number `json:"users,omitempty"`
	Keys  []Number `json:"keys,omitempty"` // each with every key below it
	// Whole is account.Deletion.Whole: everybody below them is listed too.
	Whole bool `json:"whole,omitempty"`
}

// DeletedResponse is what an authAdminUsersDelete deleted: the users, and the
// listed keys with those below them. What was gone before is not in it, and the
// other keys of a user are not named.
type DeletedResponse struct {
	Users []Number `json:"users"`
	Keys  []Number `json:"keys"`
}

// RightView is a right a user or a key was given, and whether it counts now: a
// key's only while its user has it too.
type RightView struct {
	Name   string `json:"name"`
	Counts bool   `json:"counts"`
}

// UserMethodsView is a listed user's sign-in methods and the facts about
// them the admin list reads with the page.
type UserMethodsView struct {
	// TemporaryPassword is the user's live temporary password; absent when
	// they hold none.
	TemporaryPassword   *TemporaryPasswordView `json:"temporary_password,omitempty"`
	PasskeyCount        Count                  `json:"passkey_count"`
	Password            bool                   `json:"password"`
	LocalMethodsDormant bool                   `json:"local_methods_dormant"`
	RightsFromProvider  bool                   `json:"rights_from_provider"`
	TOTP                bool                   `json:"totp"` // the user holds a TOTP record
	// WaitingApproval marks a registration no admin has approved; enabling
	// the user approves it.
	WaitingApproval bool `json:"waiting_approval"`
	// Away is why the user's API keys and invitations rest until the login
	// service lets them in again; absent while they do not.
	Away access.Away `json:"away,omitempty"`
	// NoWayIn marks somebody who has nothing to sign in with, and LinkMail how the
	// mail with their link is doing; absent when none went since the app was started.
	NoWayIn  bool               `json:"no_way_in"`
	LinkMail account.InviteMail `json:"link_mail,omitempty"`
	// PasswordTries is how many passwords in a row were wrong on browsers the account does
	// not know, and until when none is looked at there; absent when none was.
	PasswordTries *FailedTriesView `json:"password_tries,omitempty"`
}

// TemporaryPasswordView is a listed user's live temporary password.
type TemporaryPasswordView struct {
	ExpiresAt time.Time `json:"expires_at"`
}

// SignInOutcome is a sign-in step's answer, in which exactly one arm is set.
type SignInOutcome struct {
	SignedIn      *SignedInResponse      `json:"signed_in,omitempty"`
	Pending       *Pending               `json:"pending,omitempty"`
	CredentialSet *CredentialSetResponse `json:"credential_set,omitempty"`
}

// CredentialSetResponse is account.CredentialSet: a temporary password's
// replacement is written and no session is issued, so the person signs in
// with the new credential next.
type CredentialSetResponse struct {
	// RecoveryCode is the recovery code the replacement's binding issued,
	// shown once; absent when it issued none.
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// Pending is account.Pending: the client continues with the newest
// ticket, which this body alone carries.
type Pending struct {
	Ticket    string          `json:"ticket"`
	Next      account.Next    `json:"next"`
	Methods   []PendingMethod `json:"methods"`             // what Next accepts on this transport
	Recovered bool            `json:"recovered,omitempty"` // the enrolment's finish completes a recovery
	ByLink    *PendingByLink  `json:"by_link,omitempty"`   // a link by mail opened it
}

// PendingByLink is account.ByLink: whose new password the page asks for, and how many
// API keys and invites end with the old one unless keep_keys keeps them, both counted
// at set_credential and 0 before it.
type PendingByLink struct {
	Username string `json:"username"`
	APIKeys  Count  `json:"api_keys"`
	Invites  Count  `json:"invites"`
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

// SignedInResponse is a new session and whose it is.
type SignedInResponse struct {
	SessionID string      `json:"session_id"`
	User      AccountView `json:"user"`
}

// PasskeySignedInResponse is a sign-in with a passkey.
type PasskeySignedInResponse struct {
	SessionID string      `json:"session_id"`
	User      AccountView `json:"user"`
	// CloneWarning is set when the passkey may have been copied: its counter
	// went back (WebAuthn L3 sec. 6.1.1).
	CloneWarning bool `json:"clone_warning,omitempty"`
}

// EnrolledResponse is a sign-in that bound a second factor on its way.
type EnrolledResponse struct {
	SessionID string      `json:"session_id"`
	User      AccountView `json:"user"`
	// RecoveryCode is the recovery code the binding issued, shown once;
	// absent when it issued none.
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// PasskeyStepOutcome is a passkey's answer as a second factor, in which
// exactly one arm is set.
type PasskeyStepOutcome struct {
	SignedIn *PasskeySignedInResponse `json:"signed_in,omitempty"`
	Pending  *Pending                 `json:"pending,omitempty"`
}

// EnrolmentOutcome is a pending enrolment finish's and a passkey
// registration's answer, in which exactly one arm is set: signed_in,
// credential_set for a temporary password's replacement, or
// waiting_approval for an account a registration made wait for approval;
// the last two hold no session.
type EnrolmentOutcome struct {
	SignedIn      *EnrolledResponse      `json:"signed_in,omitempty"`
	CredentialSet *CredentialSetResponse `json:"credential_set,omitempty"`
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
	Attempt string `json:"attempt"`
	Issuer  string `json:"issuer"`
	// UsernameHint is what the provider sent as the name, for display: its
	// verified email address, else its name for the person.
	UsernameHint string `json:"username_hint,omitempty"`
	// SuggestedUsername is set only with CanCreate, and may be absent then.
	SuggestedUsername string `json:"suggested_username,omitempty"`
	CanCreate         bool   `json:"can_create"`
	// Fresh is set while a link may use the identity's proof; when it is
	// not, authOIDCStartConfirm renews it first.
	Fresh bool `json:"fresh"`
}

// MethodsView is what a user can sign in with.
type MethodsView struct {
	TOTP TOTPView `json:"totp"`
	// Locks are the methods locked for browsers the account does not know; []
	// when none.
	Locks []access.Method `json:"locks"`
	// StepUp is account.Methods.StepUp: what step-up may offer, in that
	// order, never null.
	StepUp            []access.Method `json:"step_up"`
	PasskeyCount      Count           `json:"passkey_count"`
	Password          bool            `json:"password"`
	OIDCLinked        bool            `json:"oidc_linked"`
	OIDCAvailable     bool            `json:"oidc_available"`
	PasskeysAvailable bool            `json:"passkeys_available"`
	RecoveryCode      bool            `json:"recovery_code"` // a recovery code is stored
	// SecondFactorHeld is account.Methods.SecondFactorHeld: adding or
	// removing a passkey needs a current second factor.
	SecondFactorHeld bool `json:"second_factor_held"`
	// StepUpWithCode is account.Methods.StepUpWithCode: authStepUpPassword takes
	// the password with a code beside it, which is a full step-up.
	StepUpWithCode bool `json:"step_up_with_code"`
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
	StepUpTime   time.Time `json:"step_up_time,omitzero"`
	IdleDeadline time.Time `json:"idle_deadline"`
	// AbsoluteDeadline is absent for a session with no fixed end.
	AbsoluteDeadline time.Time     `json:"absolute_deadline,omitzero"`
	ID               string        `json:"id"`
	Method           access.Method `json:"method"`
	TrustedDevice    bool          `json:"trusted_device"`
}

// MeResponse is the signed-in user's own view.
type MeResponse struct {
	Session     CurrentSessionView `json:"session"`
	Methods     MethodsView        `json:"methods"`
	User        AccountView        `json:"user"`
	CanLinkOIDC bool               `json:"can_link_oidc"`
	// SSOOnly is account.Me.SSOOnly: single sign-on is this user's only way in.
	SSOOnly    bool `json:"sso_only"`
	Owner      bool `json:"owner"`
	SingleUser bool `json:"single_user"`
	// Mail is account.Me.Mail: an invite can go by mail.
	Mail bool `json:"mail"`
	// AddressWaiting is account.Me.AddressWaiting: the page shows the field for the
	// digits, also after a reload.
	AddressWaiting *AddressWaitingView `json:"address_waiting,omitempty"`
}

// AddressWaitingView is an address that digits are on their way to, asked for in this
// session.
type AddressWaitingView struct {
	EndsAt   time.Time `json:"ends_at"`
	AgainAt  time.Time `json:"again_at"` // new digits can be asked for from then on
	Username string    `json:"username"`
	// TriesLeft is how many wrong tries are left before the digits end.
	TriesLeft Count `json:"tries_left"`
	// Failed is whether the mail never reached the address.
	Failed bool `json:"failed"`
}

// SessionRenewedResponse is authSessionRenew's answer. The cookie itself is
// HttpOnly, so the page learns from it alone what came.
type SessionRenewedResponse struct {
	// Renewed is whether another cookie came. The page then asks once more:
	// that request brings the new one, and the one before ends a minute later.
	Renewed bool `json:"renewed"`
	// NextMS is how long until another question can bring one.
	NextMS Count `json:"next_ms"`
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
	ID             Number                         `json:"id"`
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

// ForeignNames is as [RegistrationResponseJSON.ForeignNames].
func (PasskeyCapabilities) ForeignNames() string { return "WebAuthn Level 3, section 5.4" }

// CredentialParameter is WebAuthn L3 §5.3's PublicKeyCredentialParameters.
type CredentialParameter struct {
	Type string `json:"type"`
	Alg  int32  `json:"alg"`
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
	// session under the Authenticator's timeouts; AbsoluteDeadline is absent
	// for a session with no fixed end.
	IdleDeadline     time.Time     `json:"idle_deadline"`
	AbsoluteDeadline time.Time     `json:"absolute_deadline,omitzero"`
	ID               string        `json:"id"`
	Label            string        `json:"label,omitempty"`
	UserAgent        string        `json:"user_agent,omitempty"`
	LastIP           string        `json:"last_ip,omitempty"`
	Method           access.Method `json:"method"`
	Current          bool          `json:"current"`
	TrustedDevice    bool          `json:"trusted_device"`
	// BrowserID is the browser it was signed in on, absent for none. No
	// BrowserView has it once the account knows that browser no more.
	BrowserID string `json:"browser_id,omitempty"`
}

// BrowserView is one browser the account knows, never its cookie's hash.
type BrowserView struct {
	FirstUsed time.Time `json:"first_used"`
	// LastUsed is the last completed sign-in or step-up on it.
	LastUsed  time.Time `json:"last_used"`
	ID        string    `json:"id"`
	UserAgent string    `json:"user_agent,omitempty"`
	// LastIP is where that one came from.
	LastIP   string `json:"last_ip,omitempty"`
	SignedIn bool   `json:"signed_in"`
	Current  bool   `json:"current"`
}

// BrowserForgetRequest names the browser an admin ends somebody's sign-ins on, by its
// BrowserView.ID; without one it is every browser.
type BrowserForgetRequest struct {
	ID string `json:"id,omitempty"`
}

// KeyView is one API key, never its secret or hash.
type KeyView struct {
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	// PreviousUntil is the overlap's bound, set only while the superseded
	// secret still verifies at the response's now.
	PreviousUntil time.Time   `json:"previous_until,omitzero"`
	Username      string      `json:"username,omitempty"` // set on the admin list only
	Label         string      `json:"label"`
	Prefix        string      `json:"prefix"`
	Suffix        string      `json:"suffix"`
	Rights        []RightView `json:"rights"`
	LineageIDs    []Number    `json:"lineage_ids"` // access.Key.LineageIDs
	ID            Number      `json:"id"`
	UserID        Number      `json:"user_id"`
	ParentKeyID   Number      `json:"parent_key_id,omitempty"` // Key.ParentKeyID()
	Paused        bool        `json:"paused"`                  // switched off by itself
	PausedAbove   bool        `json:"paused_above"`            // off because a key above it is
}

// KeyCreatedResponse is a minted key.
type KeyCreatedResponse struct {
	Key     string  `json:"key"` // the plaintext, shown once
	Details KeyView `json:"details"`
}

// TokenResponse is a minted invite token.
type TokenResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"token"` // the plaintext, shown once; empty for an invite that went by mail
}

// TokenView is one live invite token on authAdminTokens. It
// carries neither the token nor its hash.
type TokenView struct {
	CreatedAt time.Time           `json:"created_at"`
	ExpiresAt time.Time           `json:"expires_at"`
	ID        string              `json:"id"`                 // the authAdminInviteRevoke path value
	Purpose   access.TokenPurpose `json:"purpose"`            // "invite"
	Rights    []string            `json:"rights,omitempty"`   // invite only
	Username  string              `json:"username,omitempty"` // invite only: the account it creates
	// IssuerLineage is the issuing key's LineageIDs, root first; omitted for
	// a token no key issued.
	IssuerLineage []Number `json:"issuer_lineage,omitempty"`
	IssuedByKey   Number   `json:"issued_by_key,omitempty"`
	IssuedByUser  Number   `json:"issued_by_user,omitempty"` // the user who issued it, or whose key did
	// Mail is how the mail of an invite is doing; absent for one by link.
	Mail account.InviteMail `json:"mail,omitempty"`
}

// SecurityLogView is one authAdminSecurityLog page.
type SecurityLogView struct {
	Entries []LogEntryView `json:"entries"` // never null: an empty page is []
	Classes []LogClassView `json:"classes"` // one per account.LogClasses() value, in order
}

// LogClassView is one log class's entry count and cap evictions.
type LogClassView struct {
	Class   account.LogClass `json:"class"`
	Count   Count            `json:"count"`
	Evicted Count            `json:"evicted"` // removed by the size limit, ever
}

// LogEntryView is one security-log entry.
type LogEntryView struct {
	At         time.Time        `json:"at"`
	OccurredAt time.Time        `json:"occurred_at"` // Event.At
	Class      account.LogClass `json:"class"`
	Kind       string           `json:"kind"`
	IP         string           `json:"ip,omitempty"`
	Method     access.Method    `json:"method,omitempty"`
	// Added and Removed are account.Event's: the rights the change gave and
	// took.
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	// SSOMode and PreviousSSOMode are an sso_mode_changed entry's new and
	// old mode; absent on every other kind.
	SSOMode         account.SSOModeName `json:"sso_mode,omitempty"`
	PreviousSSOMode account.SSOModeName `json:"previous_sso_mode,omitempty"`
	SessionIDs      []string            `json:"session_ids,omitempty"`
	// BrowserID is the browser of a signed_in, stepped_up or browser_forgotten
	// entry, as in BrowserView. NewBrowser is there where the account did not
	// know it before.
	BrowserID string       `json:"browser_id,omitempty"`
	Actor     LogActorView `json:"actor"`
	// Username is what the user was called at At, absent for an entry about
	// nobody. FormerName is, at user_renamed, the name until then.
	Username   string `json:"username,omitempty"`
	FormerName string `json:"former_name,omitempty"`
	Seq        Number `json:"seq"`
	UserID     Number `json:"user_id,omitempty"`
	KeyID      Number `json:"key_id,omitempty"`
	PasskeyID  Number `json:"passkey_id,omitempty"`
	NewBrowser bool   `json:"new_browser,omitempty"`
}

// LogActorView is who made a logged change, with the display data the
// change's Update snapshotted.
type LogActorView struct {
	SessionID string `json:"session_id,omitempty"`
	OutOfBand string `json:"out_of_band,omitempty"`
	Label     string `json:"label,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	KeySuffix string `json:"key_suffix,omitempty"`
	Username  string `json:"username,omitempty"` // as LogEntryView.Username
	UserID    Number `json:"user_id,omitempty"`
	KeyID     Number `json:"key_id,omitempty"`
}

// A query struct's JSON names are its query keys (query.go).

// OIDCCallbackQuery is what the IdP sends on its redirect (RFC 6749
// sections 4.1.2 and 4.1.2.1); oidcCallback reads it as access.OIDCCallback.
type OIDCCallbackQuery struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// AdminSecurityLogQuery is authAdminSecurityLog's query. Kind is one repeated
// key per kind (kind=a&kind=b), Sort is "-seq", the newest first and the order
// without it, or "seq", and every other key is a positive decimal that appears
// at most once.
type AdminSecurityLogQuery struct {
	Kind     []string `json:"kind,omitempty"`      // LogFilter.Kinds
	Sort     string   `json:"sort,omitempty"`      // LogFilter.OldestFirst
	User     int64    `json:"user,omitempty"`      // LogFilter.UserID
	Actor    int64    `json:"actor,omitempty"`     // LogFilter.ActorUserID
	ActorKey int64    `json:"actor_key,omitempty"` // LogFilter.ActorKeyID
	SeqFrom  int64    `json:"seq_from,omitempty"`  // the first Seq, one above LogFilter.AfterSeq
	SeqTo    int64    `json:"seq_to,omitempty"`    // the last Seq, one below LogFilter.BeforeSeq
	Limit    int64    `json:"limit,omitempty"`     // LogFilter.Limit
}

// ActivityQuery is authActivity's query: AdminSecurityLogQuery's without the
// keys that name somebody.
type ActivityQuery struct {
	Kind    []string `json:"kind,omitempty"`
	Sort    string   `json:"sort,omitempty"`
	SeqFrom int64    `json:"seq_from,omitempty"`
	SeqTo   int64    `json:"seq_to,omitempty"`
	Limit   int64    `json:"limit,omitempty"`
}

// ActivityView is a page of what happened on the account.
type ActivityView struct {
	Entries []ActivityEntryView `json:"entries"`
	// FailedTries are the methods with tries that failed in a row from browsers
	// the account does not know; [] when none.
	FailedTries []FailedTriesView `json:"failed_tries"`
}

// FailedTriesView is one method's failed tries.
type FailedTriesView struct {
	// WaitUntil is until when a password is not looked at on a browser the account does
	// not know, since too many were wrong; absent for no wait.
	WaitUntil time.Time `json:"wait_until,omitzero"`
	// LastAt is the time of the last one; absent for a count of 0.
	LastAt time.Time     `json:"last_at,omitzero"`
	Method access.Method `json:"method"`
	Count  Count         `json:"count"`
	Locked bool          `json:"locked"`
}

// ActivityEntryView is one entry about the caller's own account. IP, Label,
// UserAgent, KeySuffix and Detail are of the actor, and absent where By is
// "admin" or "server".
type ActivityEntryView struct {
	At         time.Time          `json:"at"`
	OccurredAt time.Time          `json:"occurred_at"` // Event.At
	Kind       string             `json:"kind"`
	By         account.ActivityBy `json:"by,omitempty"` // absent where nobody was signed in, or access acted itself
	IP         string             `json:"ip,omitempty"`
	Label      string             `json:"label,omitempty"`
	UserAgent  string             `json:"user_agent,omitempty"`
	KeySuffix  string             `json:"key_suffix,omitempty"`
	Detail     string             `json:"detail,omitempty"`
	FormerName string             `json:"former_name,omitempty"` // at user_renamed, the name until then
	Method     access.Method      `json:"method,omitempty"`
	Added      []string           `json:"added,omitempty"`
	Removed    []string           `json:"removed,omitempty"`
	SessionIDs []string           `json:"session_ids,omitempty"`
	BrowserID  string             `json:"browser_id,omitempty"` // LogEntryView.BrowserID's
	Seq        Number             `json:"seq"`
	KeyID      Number             `json:"key_id,omitempty"`
	PasskeyID  Number             `json:"passkey_id,omitempty"`
	NewBrowser bool               `json:"new_browser,omitempty"`
}

// The values of a log query's Sort.
const (
	sortNewest = "-seq"
	sortOldest = "seq"
)

// writeJSON encodes a success body. The status line is already sent when
// encoding fails, so the error has no one to reach.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// peoplesRights is app without what stands on API keys alone. A form sends back the
// rights that a UserView has, and nobody is given those.
func peoplesRights(app []account.Right) []account.Right {
	return slices.DeleteFunc(slices.Clone(app), func(r account.Right) bool { return r.KeysOnly })
}

// personRights is u's rights on the wire, in the order of the app's list.
func personRights(app []account.Right, u *access.User) []RightView {
	out := []RightView{}
	for i := range app {
		if u.May(app[i].Name) {
			out = append(out, RightView{Name: app[i].Name, Counts: true})
		}
	}
	for _, name := range u.Rights {
		if !slices.ContainsFunc(app, func(r account.Right) bool { return r.Name == name }) {
			out = append(out, RightView{Name: name})
		}
	}
	return out
}

// keyRights is k's rights on the wire, those in counting marked.
func keyRights(k *access.Key, counting []string) []RightView {
	out := make([]RightView, len(k.Rights))
	for i, name := range k.Rights {
		out[i] = RightView{Name: name, Counts: slices.Contains(counting, name)}
	}
	return out
}

func accountView(app []account.Right, u *access.User) AccountView {
	return AccountView{
		ID:               Number(u.ID),
		Username:         u.Username,
		DisplayName:      u.DisplayName,
		Rights:           personRights(app, u),
		OIDCLinked:       !u.OIDC.IsZero(),
		OIDCName:         u.OIDCName,
		Owner:            u.Owner,
		CreatedAt:        u.CreatedAt,
		AddressConfirmed: !u.ConfirmedAt.IsZero(),
	}
}

func userView(app []account.Right, u *access.User) UserView {
	return UserView{
		ID:               Number(u.ID),
		Username:         u.Username,
		DisplayName:      u.DisplayName,
		Rights:           personRights(peoplesRights(app), u),
		Enabled:          u.Enabled,
		OIDCLinked:       !u.OIDC.IsZero(),
		OIDCName:         u.OIDCName,
		Owner:            u.Owner,
		CreatedAt:        u.CreatedAt,
		UpdatedAt:        u.UpdatedAt,
		AddressConfirmed: !u.ConfirmedAt.IsZero(),
	}
}

// listedUserView is an admin-list row: the user with the way they came and
// their sign-in methods, which no other UserView carries.
func listedUserView(app []account.Right, l *account.ListedUser, self int64) UserView {
	v := userView(app, &l.User)
	v.Self = l.User.ID == self
	for _, m := range l.User.MadeBy {
		v.MadeBy = append(v.MadeBy, MakerView{Name: m.Name, User: Number(m.UserID), Key: Number(m.KeyID)})
	}
	v.Methods = &UserMethodsView{
		Password: !l.User.PasswordHash.IsZero(), PasskeyCount: Count(l.PasskeyCount), TOTP: l.TOTP,
		LocalMethodsDormant: l.LocalMethodsDormant, RightsFromProvider: l.RightsFromProvider, WaitingApproval: l.User.WaitingApproval, Away: l.Away, NoWayIn: l.NoWayIn, LinkMail: l.LinkMail,
	}
	if !l.TemporaryPasswordExpiresAt.IsZero() {
		v.Methods.TemporaryPassword = &TemporaryPasswordView{ExpiresAt: l.TemporaryPasswordExpiresAt}
	}
	if l.PasswordTries != (account.FailedTries{}) {
		tries := failedTriesView(l.PasswordTries)
		v.Methods.PasswordTries = &tries
	}
	return v
}

func failedTriesView(f account.FailedTries) FailedTriesView {
	return FailedTriesView{Method: f.Method, Count: Count(f.Count), Locked: f.Locked, WaitUntil: f.WaitUntil, LastAt: f.LastAt}
}

func passkeyView(pk *account.Passkey) PasskeyView {
	p := &pk.Credential
	v := PasskeyView{
		ID: Number(p.ID), Name: p.Name, RPID: p.RPID, CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt, Attachment: p.Attachment,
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
		SetupRequired: st.SetupRequired, SetupTokenRequired: st.SetupTokenRequired, Restored: st.Restored, OwnerPasswordsOnly: st.OwnerPasswordsOnly, SingleUser: st.SingleUser, PasswordLink: st.PasswordLink, LoginTask: st.LoginTask, Passkeys: st.Passkeys, PasskeyLogin: st.PasskeyLogin, Secure: st.Secure,
		HTTPSRequired: append([]account.HTTPSFeature{}, st.HTTPSRequired...), HTTPSOrigin: st.HTTPSOrigin, OIDCProvider: st.OIDCProvider, OIDCUnreachable: st.OIDCUnreachable, SSO: st.SSO.Name(),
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
		IdleDeadline: idle, AbsoluteDeadline: absolute, Current: s.ID == current, TrustedDevice: s.TrustedDevice,
		BrowserID: s.BrowserID,
	}
}

func browserView(b *account.ListedBrowser) BrowserView {
	return BrowserView{ID: b.ID, UserAgent: b.UserAgent, LastIP: b.LastIP, FirstUsed: b.FirstUsed, LastUsed: b.LastUsed, SignedIn: b.SignedIn, Current: b.Current}
}

// keyView is k at now without its hashes, counting its rights that count;
// username is set on the admin list only.
func keyView(k *access.Key, counting []string, username string, now time.Time) KeyView {
	v := KeyView{
		ID: Number(k.ID), UserID: Number(k.UserID), Username: username, Label: k.Label, Prefix: k.KeyPrefix, Suffix: k.KeySuffix,
		Rights: keyRights(k, counting), CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt,
		ParentKeyID: Number(k.ParentKeyID()), LineageIDs: numbers(k.LineageIDs), Paused: k.Paused, PausedAbove: k.PausedAbove,
	}
	if !k.Off() && k.PreviousSecretUsable(now) {
		v.PreviousUntil = k.PreviousUntil
	}
	return v
}

// tokenView is a listed token without the token or its hash.
func tokenView(l *account.ListedToken) TokenView {
	t := &l.Token
	return TokenView{
		ID: t.ID, Purpose: t.Purpose, Rights: t.Rights, Username: t.Username, IssuedByKey: Number(t.IssuedByKey), IssuedByUser: Number(t.IssuedByUser),
		IssuerLineage: numbers(l.IssuerLineage), CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, Mail: l.Mail,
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
		classes = append(classes, LogClassView{Class: c.Class, Count: Count(c.Count), Evicted: Count(c.Evicted)}) //nolint:gosec // G115: rule 22 bounds Evicted by Seq, at most 2^53 - 1
	}
	return SecurityLogView{Entries: entries, Classes: classes}
}

func logEntryView(e *account.LogEntry) LogEntryView {
	ev := &e.Event
	v := LogEntryView{
		Seq: Number(ev.Seq), At: e.At, OccurredAt: ev.At, Class: e.Class, Kind: string(ev.Kind), //nolint:gosec // G115: rule 22 bounds Seq at 2^53 - 1
		UserID: Number(ev.UserID), SessionIDs: ev.SessionIDs, KeyID: Number(ev.KeyID), PasskeyID: Number(ev.PasskeyID),
		BrowserID: ev.BrowserID, NewBrowser: ev.NewBrowser,
		Method: ev.Method, Added: ev.Added, Removed: ev.Removed, Detail: e.Detail, Username: e.Username, FormerName: e.FormerName,
		Actor: LogActorView{
			UserID: Number(ev.Actor.UserID), SessionID: ev.Actor.SessionID, KeyID: Number(ev.Actor.KeyID), OutOfBand: ev.Actor.OutOfBand,
			Label: e.ActorLabel, UserAgent: e.ActorUserAgent, KeySuffix: e.ActorKeySuffix, Username: e.ActorUsername,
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

func activityView(p *account.ActivityPage) ActivityView {
	v := ActivityView{Entries: make([]ActivityEntryView, len(p.Entries)), FailedTries: make([]FailedTriesView, len(p.FailedTries))}
	for i := range p.Entries {
		v.Entries[i] = activityEntryView(&p.Entries[i])
	}
	for i, f := range p.FailedTries {
		v.FailedTries[i] = failedTriesView(f)
	}
	return v
}

func activityEntryView(e *account.Activity) ActivityEntryView {
	ev := &e.Event
	v := ActivityEntryView{
		Seq: Number(ev.Seq), At: e.At, OccurredAt: ev.At, Kind: string(ev.Kind), By: e.By, //nolint:gosec // G115: rule 22 bounds Seq at 2^53 - 1
		Label: e.ActorLabel, UserAgent: e.ActorUserAgent, KeySuffix: e.ActorKeySuffix, Detail: e.Detail, FormerName: e.FormerName,
		Method: ev.Method, Added: ev.Added, Removed: ev.Removed, SessionIDs: ev.SessionIDs, KeyID: Number(ev.KeyID), PasskeyID: Number(ev.PasskeyID),
		BrowserID: ev.BrowserID, NewBrowser: ev.NewBrowser,
	}
	if e.IP.IsValid() {
		v.IP = e.IP.String()
	}
	return v
}

func methodsView(m *account.Methods) MethodsView {
	locks := append([]access.Method{}, m.Locks...)
	return MethodsView{
		Password:          m.HasPassword,
		PasskeyCount:      Count(m.PasskeyCount),
		OIDCLinked:        m.OIDCLinked,
		OIDCAvailable:     m.OIDCAvailable,
		PasskeysAvailable: m.PasskeysAvailable,
		RecoveryCode:      m.RecoveryCode,
		SecondFactorHeld:  m.SecondFactorHeld,
		StepUpWithCode:    m.StepUpWithCode,
		StepUp:            append([]access.Method{}, m.StepUp...),
		Locks:             locks,
		TOTP:              TOTPView{Since: m.TOTP.Since, Enrolled: m.TOTP.Enrolled, Usable: m.TOTP.Usable, Removable: m.TOTP.Removable},
	}
}

func meResponse(app []account.Right, m *account.Me) MeResponse {
	var waiting *AddressWaitingView
	if a := m.AddressWaiting; a != nil {
		waiting = &AddressWaitingView{Username: a.Address, EndsAt: a.EndsAt, AgainAt: a.AgainAt, TriesLeft: Count(a.TriesLeft), Failed: a.Failed}
	}
	return MeResponse{
		User:    accountView(app, m.User),
		Methods: methodsView(&m.Methods),
		Session: CurrentSessionView{
			ID: m.Current.ID, Method: m.Current.Method, AuthTime: m.Current.AuthTime, StepUpTime: m.Current.StepUpTime,
			IdleDeadline: m.Current.IdleDeadline, AbsoluteDeadline: m.Current.AbsoluteDeadline,
			TrustedDevice: m.Current.TrustedDevice,
		},
		CanLinkOIDC: m.CanLinkOIDC,
		SSOOnly:     m.SSOOnly,
		Owner:       m.User.Owner,
		SingleUser:  m.SingleUser,
		Mail:        m.Mail,

		AddressWaiting: waiting,
	}
}

// pendingView is p on the wire.
func pendingView(p *account.Pending) *Pending {
	methods := make([]PendingMethod, 0, len(p.Methods))
	for _, m := range p.Methods {
		methods = append(methods, PendingMethod(m))
	}
	out := &Pending{Ticket: p.Ticket.Reveal(), Next: p.Next, Methods: methods, Recovered: p.Recovered}
	if l := p.ByLink; l != nil {
		out.ByLink = &PendingByLink{Username: l.Username, APIKeys: Count(l.APIKeys), Invites: Count(l.Invites)}
	}
	return out
}

func signedInResponse(app []account.Right, s account.SignedIn) SignedInResponse {
	return SignedInResponse{User: accountView(app, s.User), SessionID: s.Session.ID}
}

func passkeySignedInResponse(app []account.Right, s account.SignedIn) PasskeySignedInResponse {
	return PasskeySignedInResponse{User: accountView(app, s.User), SessionID: s.Session.ID, CloneWarning: s.CloneWarning}
}
