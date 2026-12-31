package accesshttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/urlform"
)

// accountAPI is what the handlers call; *account.Service satisfies it, and
// a test stands a fake in its place to drive every sentinel on every route.
type accountAPI interface {
	Authenticator() *access.Authenticator
	Origins() []urlform.Origin
	Rights() []account.Right
	CountingRights(k *access.Key, u *access.User) []string
	OwnerCodes() []errcode.Code
	OnePerson() bool
	RequireRecentAuth(p access.Principal) error
	RequireRecentFullAuth(p access.Principal) error
	RequireKeyRight(p access.Principal, right string) error
	RequireRecentOrKeyRight(p access.Principal, right string) error

	State(ctx context.Context, c account.Client) (account.State, error)
	MethodReadiness(ctx context.Context) ([]account.MethodReady, error)
	RelyingParty(ctx context.Context, c account.Client) (account.RelyingParty, bool, error)
	SetupWithPassword(ctx context.Context, c account.Client, in account.SetupPassword) (account.LoginResult, error)
	SignInTask(ctx context.Context, c account.Client) (string, error)
	PasswordLogin(ctx context.Context, c account.Client, in account.Credentials) (account.LoginResult, error)
	SignInWithCode(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.LoginResult, error)
	SecondFactorPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingCeremony, error)
	SecondFactorPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.LoginResult, error)
	SignInWithRecoveryCode(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.LoginResult, error)
	PendingTOTPBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingTOTP, error)
	PendingTOTPFinish(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.EnrolmentResult, error)
	PendingPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingCeremony, error)
	PendingPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.EnrolmentResult, error)
	RegisterPassword(ctx context.Context, c account.Client, in account.Registration) (account.RegistrationResult, error)
	RegisterPasskeyBegin(ctx context.Context, c account.Client, in account.RegistrationPasskey) (account.PendingCeremony, error)
	RegisterPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.EnrolmentResult, error)
	ForgotPassword(ctx context.Context, c account.Client, name string) error
	OpenLink(ctx context.Context, c account.Client, secret masked.Secret) (account.LoginResult, error)
	SetCredentialPassword(ctx context.Context, c account.Client, ticket, password masked.Secret, keepKeys bool) (account.LoginResult, error)
	SetCredentialPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret, keepKeys bool) (account.PendingCeremony, error)
	SetCredentialPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.CredentialSet, error)
	PasskeyLoginBegin(ctx context.Context, c account.Client) (account.PendingCeremony, error)
	PasskeyLoginFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.SignedIn, error)
	OIDCStart(c account.Client, w http.ResponseWriter, r *http.Request, redirect string) (string, error)
	OIDCStartLink(c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error)
	OIDCStartStepUp(c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error)
	OIDCStartConfirm(c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt) (string, error)
	OIDCStartRecover(c account.Client, w http.ResponseWriter, r *http.Request) (string, error)
	OIDCFinish(ctx context.Context, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, cb access.OIDCCallback) (account.OIDCOutcome, string, error)
	PendingOIDC(c account.Client, r *http.Request) (account.PendingLinkView, error)
	EndPendingOIDC(w http.ResponseWriter)
	LinkPendingOIDC(ctx context.Context, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt) (account.Issued, account.Me, error)
	UnlinkOIDC(ctx context.Context, p access.Principal) error
	CreatePendingOIDC(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt, username string) (account.SignedIn, error)
	LinkPendingOIDCByAdmin(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt, username string, secret masked.Secret) (account.SignedIn, error)
	AcceptInviteOIDCBegin(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, token masked.Secret) (string, error)
	Logout(ctx context.Context, tokenHash access.Hash) error
	AcceptInvitePassword(ctx context.Context, c account.Client, in account.AcceptInvite) (account.LoginResult, error)
	AcceptInvitePasskeyBegin(ctx context.Context, c account.Client, token masked.Secret) (account.PendingCeremony, error)
	AcceptInvitePasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.SignedIn, error)
	StepUpPassword(ctx context.Context, c account.Client, p access.Principal, password masked.Secret, code string) (account.Issued, error)
	StepUpCode(ctx context.Context, c account.Client, p access.Principal, code string) (account.Issued, error)
	BeginTOTP(ctx context.Context, c account.Client, p access.Principal) (account.TOTPEnrolment, error)
	FinishTOTP(ctx context.Context, c account.Client, p access.Principal, in account.TOTPFinish) (account.Enrolled, error)
	RemoveTOTP(ctx context.Context, c account.Client, p access.Principal, rm account.Removal) error
	SetPassword(ctx context.Context, c account.Client, p access.Principal, ch account.PasswordChange) (account.PasswordSet, error)
	RegenerateRecoveryCode(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (masked.Secret, error)
	RemovePassword(ctx context.Context, c account.Client, p access.Principal, current masked.Secret) (account.Issued, error)
	Me(ctx context.Context, c account.Client, p access.Principal) (account.Me, error)
	BeginAddress(ctx context.Context, c account.Client, p access.Principal, name string) (account.Me, error)
	FinishAddress(ctx context.Context, c account.Client, p access.Principal, code string) (account.Me, error)
	UpdateProfile(ctx context.Context, c account.Client, p access.Principal, displayName string) (account.Me, error)
	StepUpPasskeyBegin(ctx context.Context, c account.Client, p access.Principal) (account.PendingCeremony, error)
	StepUpPasskeyFinish(ctx context.Context, c account.Client, p access.Principal, ceremonyID string, body io.Reader) (account.Issued, error)
	Passkeys(ctx context.Context, p access.Principal) ([]account.Passkey, error)
	PasskeyRegisterBegin(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (account.PendingCeremony, error)
	PasskeyRegisterFinish(ctx context.Context, p access.Principal, ceremonyID string, body io.Reader) (account.Registered, error)
	RenamePasskey(ctx context.Context, p access.Principal, id int64, name string) error
	RemovePasskey(ctx context.Context, c account.Client, p access.Principal, id int64, rm account.Removal) error
	WebAuthnSignals(ctx context.Context, p access.Principal) (json.RawMessage, error)
	Sessions(ctx context.Context, p access.Principal) ([]access.Session, error)
	RenameSession(ctx context.Context, p access.Principal, in account.SessionLabel) error
	RevokeSession(ctx context.Context, p access.Principal, id string) error
	RenewSession(ctx context.Context, p access.Principal, cookie masked.Secret) (account.Renewal, error)
	PagePresent(ctx context.Context, p access.Principal) error
	RevokeOtherSessions(ctx context.Context, p access.Principal) error
	Browsers(ctx context.Context, p access.Principal) ([]account.ListedBrowser, error)
	ForgetBrowser(ctx context.Context, p access.Principal, id string) (own bool, err error)
	ForgetOtherBrowsers(ctx context.Context, p access.Principal) error
	Activity(ctx context.Context, p access.Principal, f account.ActivityFilter) (account.ActivityPage, error)
	APIKeys(ctx context.Context, p access.Principal) ([]access.Key, error)
	CreateAPIKey(ctx context.Context, a account.Actor, userID int64, in account.NewKey) (account.CreatedKey, error)
	RenameAPIKey(ctx context.Context, p access.Principal, id int64, label string) error
	SetAPIKeyRights(ctx context.Context, p access.Principal, id int64, rights []string) error
	PauseAPIKey(ctx context.Context, p access.Principal, id int64) error
	ResumeAPIKey(ctx context.Context, p access.Principal, id int64) error
	RotateAPIKey(ctx context.Context, a account.Actor, id int64) (account.RotatedKey, error)
	KeySelf(ctx context.Context, p access.Principal) (access.Key, error)
	RevokeAPIKey(ctx context.Context, p access.Principal, id int64) error
	Users(ctx context.Context, p access.Principal) ([]account.ListedUser, error)
	CreateUser(ctx context.Context, a account.Actor, in account.NewUser) (*access.User, error)
	UpdateUser(ctx context.Context, p access.Principal, userID int64, ch account.UserChange) (*access.User, error)
	DeleteUsers(ctx context.Context, p access.Principal, d account.Deletion) (account.Deleted, error)
	Factors(ctx context.Context, p access.Principal, userID int64) (account.Factors, error)
	UserBrowsers(ctx context.Context, p access.Principal, userID int64) ([]account.ListedBrowser, error)
	ForgetUserBrowsers(ctx context.Context, p access.Principal, userID int64, id string) error
	RemoveFactors(ctx context.Context, p access.Principal, userID int64, lost account.Lost) (account.WayBack, error)
	GiveTemporaryPassword(ctx context.Context, p access.Principal, userID int64, keepKeys bool) (account.IssuedTemporaryPassword, error)
	SetOwner(ctx context.Context, a account.Actor, userID int64, owner bool) (*access.User, error)
	AdminUnlinkOIDC(ctx context.Context, a account.Actor, userID int64) error
	SSOReadiness(ctx context.Context, a account.Actor, mode account.SSOMode) (account.Readiness, error)
	ApplySSO(ctx context.Context, a account.Actor, mode account.SSOMode) error
	CreateInvite(ctx context.Context, p access.Principal, in account.NewUser, ttl time.Duration, how account.Delivery) (account.IssuedToken, error)
	SendInvite(ctx context.Context, p access.Principal, id string) (account.IssuedToken, error)
	RevokeInvite(ctx context.Context, p access.Principal, id string) error
	AllAPIKeys(ctx context.Context, a account.Actor) ([]account.ListedKey, error)
	RevokeAnyAPIKey(ctx context.Context, a account.Actor, id int64) error
	Tokens(ctx context.Context, p access.Principal) ([]account.ListedToken, error)
	SecurityLog(ctx context.Context, p access.Principal, f account.LogFilter) (account.LogPage, error)
}

var _ accountAPI = (*account.Service)(nil)
