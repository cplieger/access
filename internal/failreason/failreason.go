// Package failreason carries why a refusal happened beside the public
// sentinel a client sees, so an audit event can name it, or accesshttp an
// error body, while every caller's errors.Is and error text stay the
// sentinel's.
package failreason

import "errors"

const (
	// MethodLocked is a password attempt on a record already locked by the
	// failure cap; the client still sees ErrInvalidCredentials.
	MethodLocked = "method_locked"
	// AccountLimited is a password sign-in the account's window of attempts
	// without a valid device cookie refused. The client sees
	// ErrInvalidCredentials after the same work, so the answer never tells
	// an anonymous caller that others failed on the name.
	AccountLimited = "account_limited"
	// AccountWaiting is a password sign-in on a name under attack, before its wait
	// is over. The client sees the same as for AccountLimited.
	AccountWaiting = "account_waiting"
	// FullSignIn is a recent-sign-in refusal that a step-up by a code alone
	// cannot cure; it is also the refusal's public Reason.
	FullSignIn = "full_sign_in"
	// KeyUnknown is a Bearer value no stored key has as either secret. The
	// verifiers' reasons are audit-only: the client sees the sentinel, so a
	// refusal never tells a key holder which keys exist.
	KeyUnknown = "key_unknown"
	// KeyExpired is a key at or past its ExpiresAt.
	KeyExpired = "key_expired"
	// KeyPaused is a key its user switched off for a while.
	KeyPaused = "key_paused"
	// KeyRetired is a rotated key's previous secret once it no longer
	// verifies.
	KeyRetired = "key_retired"
	// AccountDisabled is a credential whose user is missing or disabled.
	AccountDisabled = "account_disabled"
	// ProviderWithdrew is a credential whose user the login service lets in no
	// more.
	ProviderWithdrew = "provider_withdrew"
	// SessionExpired is a session cookie past its idle or absolute limit.
	SessionExpired = "session_expired"
	// OldCookie is a session cookie that was replaced, presented after the new
	// one was in use: two hold copies of it. It is also the refusal's public
	// Reason.
	OldCookie = "old_cookie"
	// SessionUnknown is a session cookie no stored session has.
	SessionUnknown = "session_unknown"
	// SecondFactorRule is a session whose sign-in proved no second factor
	// while the app requires one.
	SecondFactorRule = "second_factor_rule"
	// KeyManages is an API key that may manage people, API keys or backups, or set up
	// the sign-in, sent in clear. It is the refusal's public Reason.
	KeyManages = "key_manages"
	// SecretInClear is an API key sent in clear for a call that takes a secret. It is the
	// refusal's public Reason.
	SecretInClear = "secret_in_clear"
	// CredentialInvalid is a custom verifier's refusal.
	CredentialInvalid = "credential_invalid" //nolint:gosec // G101: a refusal reason, not a credential
)

type reasoned struct {
	err    error
	reason string
}

func (r *reasoned) Error() string { return r.err.Error() }
func (r *reasoned) Unwrap() error { return r.err }

// Wrap returns err carrying reason. The result matches err under errors.Is
// and has err's Error text.
func Wrap(err error, reason string) error { return &reasoned{err: err, reason: reason} }

// Of returns the reason err carries, or "" for none.
func Of(err error) string {
	if r, ok := errors.AsType[*reasoned](err); ok {
		return r.reason
	}
	return ""
}

type about struct {
	err    error
	userID int64
}

func (a *about) Error() string { return a.err.Error() }
func (a *about) Unwrap() error { return a.err }

// About returns err carrying the user a refused sign-in named, 0 for nobody, as
// Wrap carries a reason, and nil for nil. The type is the same for both, so an
// app that logs it tells nothing of who has an account.
func About(err error, userID int64) error {
	if err == nil {
		return nil
	}
	return &about{err: err, userID: userID}
}

// User returns the user err carries, or 0 for none.
func User(err error) int64 {
	if a, ok := errors.AsType[*about](err); ok {
		return a.userID
	}
	return 0
}
