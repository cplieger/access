package accesshttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// stubAccount answers every account operation, by its method name, with
// answer's error while answer says so, and passes it to the Service
// otherwise. The guard's calls (Authenticator, the rights and the Require
// helpers) always reach the Service.
type stubAccount struct {
	accountAPI
	answer func(op string) (stubbed bool, err error)
}

func stubbed[T any](s stubAccount, op string, next func() (T, error)) (T, error) {
	if ok, err := s.answer(op); ok {
		var zero T
		return zero, err
	}
	return next()
}

func stubbedErr(s stubAccount, op string, next func() error) error {
	if ok, err := s.answer(op); ok {
		return err
	}
	return next()
}

func (s stubAccount) State(ctx context.Context, c account.Client) (account.State, error) {
	return stubbed(s, "State", func() (account.State, error) { return s.accountAPI.State(ctx, c) })
}

func (s stubAccount) MethodReadiness(ctx context.Context) ([]account.MethodReady, error) {
	return stubbed(s, "MethodReadiness", func() ([]account.MethodReady, error) { return s.accountAPI.MethodReadiness(ctx) })
}

func (s stubAccount) RelyingParty(ctx context.Context, c account.Client) (account.RelyingParty, bool, error) {
	if ok, err := s.answer("RelyingParty"); ok {
		return account.RelyingParty{}, false, err
	}
	return s.accountAPI.RelyingParty(ctx, c)
}

func (s stubAccount) SetupWithPassword(ctx context.Context, c account.Client, in account.SetupPassword) (account.LoginResult, error) {
	return stubbed(s, "SetupWithPassword", func() (account.LoginResult, error) { return s.accountAPI.SetupWithPassword(ctx, c, in) })
}

func (s stubAccount) SignInTask(ctx context.Context, c account.Client) (string, error) {
	return stubbed(s, "SignInTask", func() (string, error) { return s.accountAPI.SignInTask(ctx, c) })
}

func (s stubAccount) PasswordLogin(ctx context.Context, c account.Client, in account.Credentials) (account.LoginResult, error) {
	return stubbed(s, "PasswordLogin", func() (account.LoginResult, error) { return s.accountAPI.PasswordLogin(ctx, c, in) })
}

func (s stubAccount) PasskeyLoginBegin(ctx context.Context, c account.Client) (account.PendingCeremony, error) {
	return stubbed(s, "PasskeyLoginBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.PasskeyLoginBegin(ctx, c)
	})
}

func (s stubAccount) PasskeyLoginFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.SignedIn, error) {
	return stubbed(s, "PasskeyLoginFinish", func() (account.SignedIn, error) {
		return s.accountAPI.PasskeyLoginFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) OIDCStart(c account.Client, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
	return stubbed(s, "OIDCStart", func() (string, error) { return s.accountAPI.OIDCStart(c, w, r, redirect) })
}

func (s stubAccount) OIDCStartLink(c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
	return stubbed(s, "OIDCStartLink", func() (string, error) { return s.accountAPI.OIDCStartLink(c, p, w, r, redirect) })
}

func (s stubAccount) OIDCStartStepUp(c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
	return stubbed(s, "OIDCStartStepUp", func() (string, error) { return s.accountAPI.OIDCStartStepUp(c, p, w, r, redirect) })
}

func (s stubAccount) OIDCStartConfirm(c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt) (string, error) {
	return stubbed(s, "OIDCStartConfirm", func() (string, error) { return s.accountAPI.OIDCStartConfirm(c, w, r, attempt) })
}

func (s stubAccount) OIDCStartRecover(c account.Client, w http.ResponseWriter, r *http.Request) (string, error) {
	return stubbed(s, "OIDCStartRecover", func() (string, error) { return s.accountAPI.OIDCStartRecover(c, w, r) })
}

func (s stubAccount) OIDCFinish(ctx context.Context, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, cb access.OIDCCallback) (account.OIDCOutcome, string, error) {
	if ok, err := s.answer("OIDCFinish"); ok {
		return account.OIDCOutcome{}, "", err
	}
	return s.accountAPI.OIDCFinish(ctx, c, p, w, r, cb)
}

func (s stubAccount) PendingOIDC(c account.Client, r *http.Request) (account.PendingLinkView, error) {
	return stubbed(s, "PendingOIDC", func() (account.PendingLinkView, error) { return s.accountAPI.PendingOIDC(c, r) })
}

func (s stubAccount) LinkPendingOIDC(ctx context.Context, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt) (account.Issued, account.Me, error) {
	if ok, err := s.answer("LinkPendingOIDC"); ok {
		return account.Issued{}, account.Me{}, err
	}
	return s.accountAPI.LinkPendingOIDC(ctx, c, p, w, r, attempt)
}

func (s stubAccount) AcceptInviteOIDCBegin(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, token masked.Secret) (string, error) {
	return stubbed(s, "AcceptInviteOIDCBegin", func() (string, error) { return s.accountAPI.AcceptInviteOIDCBegin(ctx, c, w, r, token) })
}

func (s stubAccount) CreatePendingOIDC(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt, username string) (account.SignedIn, error) {
	return stubbed(s, "CreatePendingOIDC", func() (account.SignedIn, error) {
		return s.accountAPI.CreatePendingOIDC(ctx, c, w, r, attempt, username)
	})
}

func (s stubAccount) LinkPendingOIDCByAdmin(ctx context.Context, c account.Client, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt, username string, secret masked.Secret) (account.SignedIn, error) {
	return stubbed(s, "LinkPendingOIDCByAdmin", func() (account.SignedIn, error) {
		return s.accountAPI.LinkPendingOIDCByAdmin(ctx, c, w, r, attempt, username, secret)
	})
}

func (s stubAccount) AdminUnlinkOIDC(ctx context.Context, a account.Actor, userID int64) error {
	return stubbedErr(s, "AdminUnlinkOIDC", func() error { return s.accountAPI.AdminUnlinkOIDC(ctx, a, userID) })
}

func (s stubAccount) UnlinkOIDC(ctx context.Context, p access.Principal) error {
	return stubbedErr(s, "UnlinkOIDC", func() error { return s.accountAPI.UnlinkOIDC(ctx, p) })
}

func (s stubAccount) Logout(ctx context.Context, tokenHash access.Hash) error {
	return stubbedErr(s, "Logout", func() error { return s.accountAPI.Logout(ctx, tokenHash) })
}

func (s stubAccount) AcceptInvitePassword(ctx context.Context, c account.Client, in account.AcceptInvite) (account.LoginResult, error) {
	return stubbed(s, "AcceptInvitePassword", func() (account.LoginResult, error) { return s.accountAPI.AcceptInvitePassword(ctx, c, in) })
}

func (s stubAccount) StepUpPassword(ctx context.Context, c account.Client, p access.Principal, password masked.Secret, code string) (account.Issued, error) {
	return stubbed(s, "StepUpPassword", func() (account.Issued, error) { return s.accountAPI.StepUpPassword(ctx, c, p, password, code) })
}

func (s stubAccount) SetPassword(ctx context.Context, c account.Client, p access.Principal, ch account.PasswordChange) (account.PasswordSet, error) {
	return stubbed(s, "SetPassword", func() (account.PasswordSet, error) { return s.accountAPI.SetPassword(ctx, c, p, ch) })
}

func (s stubAccount) RegenerateRecoveryCode(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (masked.Secret, error) {
	return stubbed(s, "RegenerateRecoveryCode", func() (masked.Secret, error) { return s.accountAPI.RegenerateRecoveryCode(ctx, c, p, proof) })
}

func (s stubAccount) RemovePassword(ctx context.Context, c account.Client, p access.Principal, current masked.Secret) (account.Issued, error) {
	return stubbed(s, "RemovePassword", func() (account.Issued, error) { return s.accountAPI.RemovePassword(ctx, c, p, current) })
}

func (s stubAccount) Me(ctx context.Context, c account.Client, p access.Principal) (account.Me, error) {
	return stubbed(s, "Me", func() (account.Me, error) { return s.accountAPI.Me(ctx, c, p) })
}

func (s stubAccount) UpdateProfile(ctx context.Context, c account.Client, p access.Principal, displayName string) (account.Me, error) {
	return stubbed(s, "UpdateProfile", func() (account.Me, error) { return s.accountAPI.UpdateProfile(ctx, c, p, displayName) })
}

func (s stubAccount) StepUpPasskeyBegin(ctx context.Context, c account.Client, p access.Principal) (account.PendingCeremony, error) {
	return stubbed(s, "StepUpPasskeyBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.StepUpPasskeyBegin(ctx, c, p)
	})
}

func (s stubAccount) StepUpPasskeyFinish(ctx context.Context, c account.Client, p access.Principal, ceremonyID string, body io.Reader) (account.Issued, error) {
	return stubbed(s, "StepUpPasskeyFinish", func() (account.Issued, error) {
		return s.accountAPI.StepUpPasskeyFinish(ctx, c, p, ceremonyID, body)
	})
}

func (s stubAccount) Passkeys(ctx context.Context, p access.Principal) ([]account.Passkey, error) {
	return stubbed(s, "Passkeys", func() ([]account.Passkey, error) { return s.accountAPI.Passkeys(ctx, p) })
}

func (s stubAccount) PasskeyRegisterBegin(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (account.PendingCeremony, error) {
	return stubbed(s, "PasskeyRegisterBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.PasskeyRegisterBegin(ctx, c, p, proof)
	})
}

func (s stubAccount) SignInWithCode(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.LoginResult, error) {
	return stubbed(s, "SignInWithCode", func() (account.LoginResult, error) { return s.accountAPI.SignInWithCode(ctx, c, ticket, code) })
}

func (s stubAccount) SecondFactorPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingCeremony, error) {
	return stubbed(s, "SecondFactorPasskeyBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.SecondFactorPasskeyBegin(ctx, c, ticket)
	})
}

func (s stubAccount) SignInWithRecoveryCode(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.LoginResult, error) {
	return stubbed(s, "SignInWithRecoveryCode", func() (account.LoginResult, error) {
		return s.accountAPI.SignInWithRecoveryCode(ctx, c, ticket, code)
	})
}

func (s stubAccount) BeginAddress(ctx context.Context, c account.Client, p access.Principal, name string) (account.Me, error) {
	return stubbed(s, "BeginAddress", func() (account.Me, error) { return s.accountAPI.BeginAddress(ctx, c, p, name) })
}

func (s stubAccount) FinishAddress(ctx context.Context, c account.Client, p access.Principal, code string) (account.Me, error) {
	return stubbed(s, "FinishAddress", func() (account.Me, error) { return s.accountAPI.FinishAddress(ctx, c, p, code) })
}

func (s stubAccount) ForgotPassword(ctx context.Context, c account.Client, name string) error {
	return stubbedErr(s, "ForgotPassword", func() error { return s.accountAPI.ForgotPassword(ctx, c, name) })
}

func (s stubAccount) OpenLink(ctx context.Context, c account.Client, secret masked.Secret) (account.LoginResult, error) {
	return stubbed(s, "OpenLink", func() (account.LoginResult, error) {
		return s.accountAPI.OpenLink(ctx, c, secret)
	})
}

func (s stubAccount) SetCredentialPassword(ctx context.Context, c account.Client, ticket, password masked.Secret, keepKeys bool) (account.LoginResult, error) {
	return stubbed(s, "SetCredentialPassword", func() (account.LoginResult, error) {
		return s.accountAPI.SetCredentialPassword(ctx, c, ticket, password, keepKeys)
	})
}

func (s stubAccount) SetCredentialPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret, keepKeys bool) (account.PendingCeremony, error) {
	return stubbed(s, "SetCredentialPasskeyBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.SetCredentialPasskeyBegin(ctx, c, ticket, keepKeys)
	})
}

func (s stubAccount) SetCredentialPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.CredentialSet, error) {
	return stubbed(s, "SetCredentialPasskeyFinish", func() (account.CredentialSet, error) {
		return s.accountAPI.SetCredentialPasskeyFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) PendingTOTPBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingTOTP, error) {
	return stubbed(s, "PendingTOTPBegin", func() (account.PendingTOTP, error) { return s.accountAPI.PendingTOTPBegin(ctx, c, ticket) })
}

func (s stubAccount) PendingTOTPFinish(ctx context.Context, c account.Client, ticket masked.Secret, code string) (account.EnrolmentResult, error) {
	return stubbed(s, "PendingTOTPFinish", func() (account.EnrolmentResult, error) { return s.accountAPI.PendingTOTPFinish(ctx, c, ticket, code) })
}

func (s stubAccount) PendingPasskeyBegin(ctx context.Context, c account.Client, ticket masked.Secret) (account.PendingCeremony, error) {
	return stubbed(s, "PendingPasskeyBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.PendingPasskeyBegin(ctx, c, ticket)
	})
}

func (s stubAccount) PendingPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.EnrolmentResult, error) {
	return stubbed(s, "PendingPasskeyFinish", func() (account.EnrolmentResult, error) {
		return s.accountAPI.PendingPasskeyFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) RegisterPassword(ctx context.Context, c account.Client, in account.Registration) (account.RegistrationResult, error) {
	return stubbed(s, "RegisterPassword", func() (account.RegistrationResult, error) { return s.accountAPI.RegisterPassword(ctx, c, in) })
}

func (s stubAccount) AcceptInvitePasskeyBegin(ctx context.Context, c account.Client, token masked.Secret) (account.PendingCeremony, error) {
	return stubbed(s, "AcceptInvitePasskeyBegin", func() (account.PendingCeremony, error) {
		return s.accountAPI.AcceptInvitePasskeyBegin(ctx, c, token)
	})
}

func (s stubAccount) AcceptInvitePasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.SignedIn, error) {
	return stubbed(s, "AcceptInvitePasskeyFinish", func() (account.SignedIn, error) {
		return s.accountAPI.AcceptInvitePasskeyFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) RegisterPasskeyBegin(ctx context.Context, c account.Client, in account.RegistrationPasskey) (account.PendingCeremony, error) {
	return stubbed(s, "RegisterPasskeyBegin", func() (account.PendingCeremony, error) { return s.accountAPI.RegisterPasskeyBegin(ctx, c, in) })
}

func (s stubAccount) RegisterPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.EnrolmentResult, error) {
	return stubbed(s, "RegisterPasskeyFinish", func() (account.EnrolmentResult, error) {
		return s.accountAPI.RegisterPasskeyFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) SecondFactorPasskeyFinish(ctx context.Context, c account.Client, ceremonyID string, body io.Reader) (account.LoginResult, error) {
	return stubbed(s, "SecondFactorPasskeyFinish", func() (account.LoginResult, error) {
		return s.accountAPI.SecondFactorPasskeyFinish(ctx, c, ceremonyID, body)
	})
}

func (s stubAccount) StepUpCode(ctx context.Context, c account.Client, p access.Principal, code string) (account.Issued, error) {
	return stubbed(s, "StepUpCode", func() (account.Issued, error) { return s.accountAPI.StepUpCode(ctx, c, p, code) })
}

func (s stubAccount) BeginTOTP(ctx context.Context, c account.Client, p access.Principal) (account.TOTPEnrolment, error) {
	return stubbed(s, "BeginTOTP", func() (account.TOTPEnrolment, error) { return s.accountAPI.BeginTOTP(ctx, c, p) })
}

func (s stubAccount) FinishTOTP(ctx context.Context, c account.Client, p access.Principal, in account.TOTPFinish) (account.Enrolled, error) {
	return stubbed(s, "FinishTOTP", func() (account.Enrolled, error) { return s.accountAPI.FinishTOTP(ctx, c, p, in) })
}

func (s stubAccount) RemoveTOTP(ctx context.Context, c account.Client, p access.Principal, rm account.Removal) error {
	return stubbedErr(s, "RemoveTOTP", func() error { return s.accountAPI.RemoveTOTP(ctx, c, p, rm) })
}

func (s stubAccount) PasskeyRegisterFinish(ctx context.Context, p access.Principal, ceremonyID string, body io.Reader) (account.Registered, error) {
	return stubbed(s, "PasskeyRegisterFinish", func() (account.Registered, error) {
		return s.accountAPI.PasskeyRegisterFinish(ctx, p, ceremonyID, body)
	})
}

func (s stubAccount) RenamePasskey(ctx context.Context, p access.Principal, id int64, name string) error {
	return stubbedErr(s, "RenamePasskey", func() error { return s.accountAPI.RenamePasskey(ctx, p, id, name) })
}

func (s stubAccount) RemovePasskey(ctx context.Context, c account.Client, p access.Principal, id int64, rm account.Removal) error {
	return stubbedErr(s, "RemovePasskey", func() error { return s.accountAPI.RemovePasskey(ctx, c, p, id, rm) })
}

func (s stubAccount) WebAuthnSignals(ctx context.Context, p access.Principal) (json.RawMessage, error) {
	return stubbed(s, "WebAuthnSignals", func() (json.RawMessage, error) { return s.accountAPI.WebAuthnSignals(ctx, p) })
}

func (s stubAccount) Sessions(ctx context.Context, p access.Principal) ([]access.Session, error) {
	return stubbed(s, "Sessions", func() ([]access.Session, error) { return s.accountAPI.Sessions(ctx, p) })
}

func (s stubAccount) RenameSession(ctx context.Context, p access.Principal, in account.SessionLabel) error {
	return stubbedErr(s, "RenameSession", func() error { return s.accountAPI.RenameSession(ctx, p, in) })
}

func (s stubAccount) RevokeSession(ctx context.Context, p access.Principal, id string) error {
	return stubbedErr(s, "RevokeSession", func() error { return s.accountAPI.RevokeSession(ctx, p, id) })
}

func (s stubAccount) PagePresent(ctx context.Context, p access.Principal) error {
	_, err := stubbed(s, "PagePresent", func() (struct{}, error) { return struct{}{}, s.accountAPI.PagePresent(ctx, p) })
	return err
}

func (s stubAccount) RenewSession(ctx context.Context, p access.Principal, cookie masked.Secret) (account.Renewal, error) {
	return stubbed(s, "RenewSession", func() (account.Renewal, error) { return s.accountAPI.RenewSession(ctx, p, cookie) })
}

func (s stubAccount) RevokeOtherSessions(ctx context.Context, p access.Principal) error {
	return stubbedErr(s, "RevokeOtherSessions", func() error { return s.accountAPI.RevokeOtherSessions(ctx, p) })
}

func (s stubAccount) Browsers(ctx context.Context, p access.Principal) ([]account.ListedBrowser, error) {
	return stubbed(s, "Browsers", func() ([]account.ListedBrowser, error) { return s.accountAPI.Browsers(ctx, p) })
}

func (s stubAccount) ForgetBrowser(ctx context.Context, p access.Principal, id string) (bool, error) {
	return stubbed(s, "ForgetBrowser", func() (bool, error) { return s.accountAPI.ForgetBrowser(ctx, p, id) })
}

func (s stubAccount) ForgetOtherBrowsers(ctx context.Context, p access.Principal) error {
	return stubbedErr(s, "ForgetOtherBrowsers", func() error { return s.accountAPI.ForgetOtherBrowsers(ctx, p) })
}

func (s stubAccount) Activity(ctx context.Context, p access.Principal, f account.ActivityFilter) (account.ActivityPage, error) {
	return stubbed(s, "Activity", func() (account.ActivityPage, error) { return s.accountAPI.Activity(ctx, p, f) })
}

func (s stubAccount) APIKeys(ctx context.Context, p access.Principal) ([]access.Key, error) {
	return stubbed(s, "APIKeys", func() ([]access.Key, error) { return s.accountAPI.APIKeys(ctx, p) })
}

func (s stubAccount) CreateAPIKey(ctx context.Context, a account.Actor, userID int64, in account.NewKey) (account.CreatedKey, error) {
	return stubbed(s, "CreateAPIKey", func() (account.CreatedKey, error) { return s.accountAPI.CreateAPIKey(ctx, a, userID, in) })
}

func (s stubAccount) RenameAPIKey(ctx context.Context, p access.Principal, id int64, label string) error {
	return stubbedErr(s, "RenameAPIKey", func() error { return s.accountAPI.RenameAPIKey(ctx, p, id, label) })
}

func (s stubAccount) SetAPIKeyRights(ctx context.Context, p access.Principal, id int64, rights []string) error {
	return stubbedErr(s, "SetAPIKeyRights", func() error { return s.accountAPI.SetAPIKeyRights(ctx, p, id, rights) })
}

func (s stubAccount) PauseAPIKey(ctx context.Context, p access.Principal, id int64) error {
	return stubbedErr(s, "PauseAPIKey", func() error { return s.accountAPI.PauseAPIKey(ctx, p, id) })
}

func (s stubAccount) ResumeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	return stubbedErr(s, "ResumeAPIKey", func() error { return s.accountAPI.ResumeAPIKey(ctx, p, id) })
}

func (s stubAccount) RotateAPIKey(ctx context.Context, a account.Actor, id int64) (account.RotatedKey, error) {
	return stubbed(s, "RotateAPIKey", func() (account.RotatedKey, error) { return s.accountAPI.RotateAPIKey(ctx, a, id) })
}

func (s stubAccount) KeySelf(ctx context.Context, p access.Principal) (access.Key, error) {
	return stubbed(s, "KeySelf", func() (access.Key, error) { return s.accountAPI.KeySelf(ctx, p) })
}

func (s stubAccount) RevokeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	return stubbedErr(s, "RevokeAPIKey", func() error { return s.accountAPI.RevokeAPIKey(ctx, p, id) })
}

func (s stubAccount) Users(ctx context.Context, p access.Principal) ([]account.ListedUser, error) {
	return stubbed(s, "Users", func() ([]account.ListedUser, error) { return s.accountAPI.Users(ctx, p) })
}

func (s stubAccount) CreateUser(ctx context.Context, a account.Actor, in account.NewUser) (*access.User, error) {
	return stubbed(s, "CreateUser", func() (*access.User, error) { return s.accountAPI.CreateUser(ctx, a, in) })
}

func (s stubAccount) UpdateUser(ctx context.Context, p access.Principal, userID int64, ch account.UserChange) (*access.User, error) {
	return stubbed(s, "UpdateUser", func() (*access.User, error) { return s.accountAPI.UpdateUser(ctx, p, userID, ch) })
}

func (s stubAccount) DeleteUsers(ctx context.Context, p access.Principal, d account.Deletion) (account.Deleted, error) {
	return stubbed(s, "DeleteUsers", func() (account.Deleted, error) { return s.accountAPI.DeleteUsers(ctx, p, d) })
}

func (s stubAccount) GiveTemporaryPassword(ctx context.Context, p access.Principal, userID int64, keepKeys bool) (account.IssuedTemporaryPassword, error) {
	return stubbed(s, "GiveTemporaryPassword", func() (account.IssuedTemporaryPassword, error) {
		return s.accountAPI.GiveTemporaryPassword(ctx, p, userID, keepKeys)
	})
}

func (s stubAccount) SetOwner(ctx context.Context, a account.Actor, userID int64, owner bool) (*access.User, error) {
	return stubbed(s, "SetOwner", func() (*access.User, error) { return s.accountAPI.SetOwner(ctx, a, userID, owner) })
}

func (s stubAccount) SSOReadiness(ctx context.Context, a account.Actor, mode account.SSOMode) (account.Readiness, error) {
	return stubbed(s, "SSOReadiness", func() (account.Readiness, error) { return s.accountAPI.SSOReadiness(ctx, a, mode) })
}

func (s stubAccount) ApplySSO(ctx context.Context, a account.Actor, mode account.SSOMode) error {
	return stubbedErr(s, "ApplySSO", func() error { return s.accountAPI.ApplySSO(ctx, a, mode) })
}

func (s stubAccount) CreateInvite(ctx context.Context, p access.Principal, in account.NewUser, ttl time.Duration, how account.Delivery) (account.IssuedToken, error) {
	return stubbed(s, "CreateInvite", func() (account.IssuedToken, error) {
		return s.accountAPI.CreateInvite(ctx, p, in, ttl, how)
	})
}

func (s stubAccount) Factors(ctx context.Context, p access.Principal, userID int64) (account.Factors, error) {
	return stubbed(s, "Factors", func() (account.Factors, error) { return s.accountAPI.Factors(ctx, p, userID) })
}

func (s stubAccount) UserBrowsers(ctx context.Context, p access.Principal, userID int64) ([]account.ListedBrowser, error) {
	return stubbed(s, "UserBrowsers", func() ([]account.ListedBrowser, error) { return s.accountAPI.UserBrowsers(ctx, p, userID) })
}

func (s stubAccount) ForgetUserBrowsers(ctx context.Context, p access.Principal, userID int64, id string) error {
	return stubbedErr(s, "ForgetUserBrowsers", func() error { return s.accountAPI.ForgetUserBrowsers(ctx, p, userID, id) })
}

func (s stubAccount) RemoveFactors(ctx context.Context, p access.Principal, userID int64, lost account.Lost) (account.WayBack, error) {
	return stubbed(s, "RemoveFactors", func() (account.WayBack, error) { return s.accountAPI.RemoveFactors(ctx, p, userID, lost) })
}

func (s stubAccount) SendInvite(ctx context.Context, p access.Principal, id string) (account.IssuedToken, error) {
	return stubbed(s, "SendInvite", func() (account.IssuedToken, error) { return s.accountAPI.SendInvite(ctx, p, id) })
}

func (s stubAccount) RevokeInvite(ctx context.Context, p access.Principal, id string) error {
	return stubbedErr(s, "RevokeInvite", func() error { return s.accountAPI.RevokeInvite(ctx, p, id) })
}

func (s stubAccount) AllAPIKeys(ctx context.Context, a account.Actor) ([]account.ListedKey, error) {
	return stubbed(s, "AllAPIKeys", func() ([]account.ListedKey, error) { return s.accountAPI.AllAPIKeys(ctx, a) })
}

func (s stubAccount) RevokeAnyAPIKey(ctx context.Context, a account.Actor, id int64) error {
	return stubbedErr(s, "RevokeAnyAPIKey", func() error { return s.accountAPI.RevokeAnyAPIKey(ctx, a, id) })
}

func (s stubAccount) Tokens(ctx context.Context, p access.Principal) ([]account.ListedToken, error) {
	return stubbed(s, "Tokens", func() ([]account.ListedToken, error) { return s.accountAPI.Tokens(ctx, p) })
}

func (s stubAccount) SecurityLog(ctx context.Context, p access.Principal, f account.LogFilter) (account.LogPage, error) {
	return stubbed(s, "SecurityLog", func() (account.LogPage, error) { return s.accountAPI.SecurityLog(ctx, p, f) })
}
