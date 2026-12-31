package accesstest

import (
	"context"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// DirectStore is an [account.Store] that also offers every [account.Tx]
// method outside a transaction, for a test that seeds or inspects a store
// one call at a time.
type DirectStore interface {
	account.Store
	account.Tx
}

// Direct returns s as a [DirectStore]: each Tx method runs as its own
// transaction on s, a read in one View and a write in one Update, and
// Update, View and the Sweeper methods pass through to s.
func Direct(s account.Store) DirectStore {
	if d, ok := s.(direct); ok {
		return d
	}
	return direct{s}
}

// direct lists each method itself and embeds neither Tx nor Store, so a Tx
// method added to account does not compile here until it runs through a
// transaction.
type direct struct{ s account.Store }

type runTx func(ctx context.Context, fn func(account.Tx) error) error

// call1 and call2 run f in one transaction of run and return its last
// run's results, since Update may run its callback more than once (rule 5).
func call1[A any](ctx context.Context, run runTx, f func(account.Tx) (A, error)) (A, error) {
	var a A
	err := run(ctx, func(tx account.Tx) error {
		var err error
		a, err = f(tx)
		return err
	})
	return a, err
}

func call2[A, B any](ctx context.Context, run runTx, f func(account.Tx) (A, B, error)) (a A, b B, err error) {
	err = run(ctx, func(tx account.Tx) error {
		var ferr error
		a, b, ferr = f(tx)
		return ferr
	})
	return a, b, err
}

func (d direct) Update(ctx context.Context, fn func(tx account.Tx) error) error {
	return d.s.Update(ctx, fn)
}

func (d direct) View(ctx context.Context, fn func(tx account.Tx) error) error {
	return d.s.View(ctx, fn)
}

func (d direct) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	return d.s.CleanupExpiredSessions(ctx, now, timeouts, limit)
}

func (d direct) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error) {
	return d.s.CleanupExpiredOneTimeTokens(ctx, now)
}

func (d direct) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	return d.s.ClearRetiredAPIKeySecrets(ctx, now, limit)
}

func (d direct) CreateUser(ctx context.Context, user *access.User) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreateUser(ctx, user) })
}

func (d direct) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.User, bool, error) { return tx.UserByID(ctx, id) })
}

func (d direct) UserByUsername(ctx context.Context, canonical string) (*access.User, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.User, bool, error) { return tx.UserByUsername(ctx, canonical) })
}

func (d direct) UserByOIDC(ctx context.Context, id access.OIDCIdentity) (*access.User, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.User, bool, error) { return tx.UserByOIDC(ctx, id) })
}

func (d direct) UserByWebAuthnHandle(ctx context.Context, handle []byte) (*access.User, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.User, bool, error) { return tx.UserByWebAuthnHandle(ctx, handle) })
}

func (d direct) ListUsers(ctx context.Context) ([]access.User, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.User, error) { return tx.ListUsers(ctx) })
}

func (d direct) UpdateUser(ctx context.Context, user *access.User) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateUser(ctx, user) })
}

func (d direct) DeleteUser(ctx context.Context, id int64) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteUser(ctx, id) })
}

func (d direct) UserCount(ctx context.Context) (int, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) (int, error) { return tx.UserCount(ctx) })
}

func (d direct) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.User, error) { return tx.UsersWaiting(ctx, limit) })
}

func (d direct) CreateSession(ctx context.Context, sess *access.Session) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreateSession(ctx, sess) })
}

func (d direct) SessionByHash(ctx context.Context, tokenHash access.Hash) (*access.Session, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.Session, bool, error) { return tx.SessionByHash(ctx, tokenHash) })
}

func (d direct) SessionsByUserID(ctx context.Context, userID int64) ([]access.Session, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.Session, error) { return tx.SessionsByUserID(ctx, userID) })
}

func (d direct) UpdateSessionActivity(ctx context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateSessionActivity(ctx, tokenHash, act) })
}

func (d direct) SettleSession(ctx context.Context, tokenHash, renewal access.Hash, until time.Time) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SettleSession(ctx, tokenHash, renewal, until) })
}

func (d direct) RotateSession(ctx context.Context, rot account.Rotation) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.RotateSession(ctx, rot) })
}

func (d direct) UpdateSessionLabel(ctx context.Context, ref access.SessionRef, label string) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateSessionLabel(ctx, ref, label) })
}

func (d direct) DeleteSession(ctx context.Context, ref access.SessionRef) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteSession(ctx, ref) })
}

func (d direct) DeleteSessionByHash(ctx context.Context, tokenHash access.Hash) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteSessionByHash(ctx, tokenHash) })
}

func (d direct) DeleteUserSessions(ctx context.Context, userID int64, exceptID string) ([]string, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) ([]string, error) { return tx.DeleteUserSessions(ctx, userID, exceptID) })
}

func (d direct) CreateBrowser(ctx context.Context, b access.Browser) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreateBrowser(ctx, b) })
}

func (d direct) BrowserByHash(ctx context.Context, tokenHash access.Hash) (access.Browser, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.Browser, bool, error) { return tx.BrowserByHash(ctx, tokenHash) })
}

func (d direct) BrowserByID(ctx context.Context, ref access.BrowserRef) (access.Browser, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.Browser, bool, error) { return tx.BrowserByID(ctx, ref) })
}

func (d direct) BrowsersByUserID(ctx context.Context, userID int64) ([]access.Browser, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.Browser, error) { return tx.BrowsersByUserID(ctx, userID) })
}

func (d direct) UpdateBrowser(ctx context.Context, b access.Browser) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateBrowser(ctx, b) })
}

func (d direct) DeleteBrowser(ctx context.Context, ref access.BrowserRef) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteBrowser(ctx, ref) })
}

func (d direct) EndedBrowsers(ctx context.Context, now time.Time, limit int) ([]access.Browser, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.Browser, error) { return tx.EndedBrowsers(ctx, now, limit) })
}

func (d direct) CreatePasskey(ctx context.Context, cred *access.PasskeyCredential) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreatePasskey(ctx, cred) })
}

func (d direct) AnyPasskey(ctx context.Context, rpID string, mode account.SSOMode) (bool, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) (bool, error) { return tx.AnyPasskey(ctx, rpID, mode) })
}

func (d direct) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.PasskeyCredential, error) { return tx.PasskeysByUserID(ctx, userID) })
}

func (d direct) UpdatePasskeyAfterLogin(ctx context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdatePasskeyAfterLogin(ctx, userID, credID, upd) })
}

func (d direct) RenamePasskey(ctx context.Context, ref access.PasskeyRef, name string) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.RenamePasskey(ctx, ref, name) })
}

func (d direct) DeletePasskey(ctx context.Context, ref access.PasskeyRef) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeletePasskey(ctx, ref) })
}

func (d direct) DeleteUserPasskeys(ctx context.Context, userID int64) ([]int64, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) ([]int64, error) { return tx.DeleteUserPasskeys(ctx, userID) })
}

func (d direct) CreateAPIKey(ctx context.Context, key *access.Key) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreateAPIKey(ctx, key) })
}

func (d direct) APIKeyByHash(ctx context.Context, hash access.Hash) (*access.Key, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.Key, bool, error) { return tx.APIKeyByHash(ctx, hash) })
}

func (d direct) APIKeyByID(ctx context.Context, id int64) (*access.Key, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (*access.Key, bool, error) { return tx.APIKeyByID(ctx, id) })
}

func (d direct) ListAPIKeysByUserID(ctx context.Context, userID int64) ([]access.Key, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.Key, error) { return tx.ListAPIKeysByUserID(ctx, userID) })
}

func (d direct) ListAPIKeys(ctx context.Context) ([]access.Key, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.Key, error) { return tx.ListAPIKeys(ctx) })
}

func (d direct) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteAPIKey(ctx, ref) })
}

func (d direct) DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) ([]int64, error) { return tx.DeleteUserAPIKeys(ctx, userID) })
}

func (d direct) TouchAPIKey(ctx context.Context, keyID int64, hash access.Hash, at time.Time) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.TouchAPIKey(ctx, keyID, hash, at) })
}

func (d direct) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, s access.KeySecret) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateAPIKeySecret(ctx, ref, s) })
}

func (d direct) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateAPIKeyLabel(ctx, ref, label) })
}

func (d direct) UpdateAPIKeyUse(ctx context.Context, ref access.KeyRef, use access.KeyUse) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.UpdateAPIKeyUse(ctx, ref, use) })
}

func (d direct) CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.CreateOneTimeToken(ctx, tok) })
}

func (d direct) OneTimeTokenByHash(ctx context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.OneTimeToken, bool, error) { return tx.OneTimeTokenByHash(ctx, hash) })
}

func (d direct) ConsumeOneTimeToken(ctx context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	return call2(ctx, d.s.Update, func(tx account.Tx) (access.OneTimeToken, bool, error) { return tx.ConsumeOneTimeToken(ctx, hash, now) })
}

func (d direct) DeleteOneTimeTokens(ctx context.Context, purpose access.TokenPurpose) (int, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) (int, error) { return tx.DeleteOneTimeTokens(ctx, purpose) })
}

func (d direct) DeleteOneTimeToken(ctx context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) (access.OneTimeToken, error) { return tx.DeleteOneTimeToken(ctx, id, purpose) })
}

func (d direct) LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.OneTimeToken, error) { return tx.LiveOneTimeTokens(ctx, purposes, now) })
}

func (d direct) DeleteOneTimeTokensIssuedBy(ctx context.Context, keyIDs []int64) (int, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) (int, error) { return tx.DeleteOneTimeTokensIssuedBy(ctx, keyIDs) })
}

func (d direct) TOTPByUserID(ctx context.Context, userID int64) (access.TOTP, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.TOTP, bool, error) { return tx.TOTPByUserID(ctx, userID) })
}

func (d direct) SetTOTP(ctx context.Context, rec access.TOTP) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetTOTP(ctx, rec) })
}

func (d direct) DeleteTOTP(ctx context.Context, userID int64) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteTOTP(ctx, userID) })
}

func (d direct) ListTOTP(ctx context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]access.TOTP, error) { return tx.ListTOTP(ctx, afterUserID, limit) })
}

func (d direct) RecoveryCodeByUserID(ctx context.Context, userID int64) (access.RecoveryCode, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.RecoveryCode, bool, error) { return tx.RecoveryCodeByUserID(ctx, userID) })
}

func (d direct) SetRecoveryCode(ctx context.Context, rec access.RecoveryCode) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetRecoveryCode(ctx, rec) })
}

func (d direct) DeleteRecoveryCode(ctx context.Context, userID int64) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteRecoveryCode(ctx, userID) })
}

func (d direct) TemporaryPasswordByUserID(ctx context.Context, userID int64) (access.TemporaryPassword, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (access.TemporaryPassword, bool, error) {
		return tx.TemporaryPasswordByUserID(ctx, userID)
	})
}

func (d direct) SetTemporaryPassword(ctx context.Context, rec access.TemporaryPassword) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetTemporaryPassword(ctx, rec) })
}

func (d direct) DeleteTemporaryPassword(ctx context.Context, userID int64) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteTemporaryPassword(ctx, userID) })
}

func (d direct) ProviderCheckByUserID(ctx context.Context, userID int64) (account.ProviderCheck, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (account.ProviderCheck, bool, error) {
		return tx.ProviderCheckByUserID(ctx, userID)
	})
}

func (d direct) SetProviderCheck(ctx context.Context, rec account.ProviderCheck) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetProviderCheck(ctx, rec) })
}

func (d direct) SilentProviderChecks(ctx context.Context, asked, silent time.Time) (people int, since time.Time, err error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (int, time.Time, error) { return tx.SilentProviderChecks(ctx, asked, silent) })
}

func (d direct) DeleteProviderCheck(ctx context.Context, userID int64) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteProviderCheck(ctx, userID) })
}

func (d direct) SSOMode(ctx context.Context) (account.SSOMode, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (account.SSOMode, bool, error) { return tx.SSOMode(ctx) })
}

func (d direct) SetSSOMode(ctx context.Context, mode account.SSOMode) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetSSOMode(ctx, mode) })
}

func (d direct) SessionPolicy(ctx context.Context) (account.SessionPolicy, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (account.SessionPolicy, bool, error) { return tx.SessionPolicy(ctx) })
}

func (d direct) SetSessionPolicy(ctx context.Context, p account.SessionPolicy) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetSessionPolicy(ctx, p) })
}

func (d direct) FactorOff(ctx context.Context) (account.FactorOff, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) (account.FactorOff, error) { return tx.FactorOff(ctx) })
}

func (d direct) SetFactorOff(ctx context.Context, f account.FactorOff) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.SetFactorOff(ctx, f) })
}

func (d direct) AuthFailure(ctx context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	return call2(ctx, d.s.View, func(tx account.Tx) (account.FailureCount, bool, error) { return tx.AuthFailure(ctx, ref) })
}

func (d direct) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.PutAuthFailure(ctx, f) })
}

func (d direct) UnreportedFailures(ctx context.Context) ([]account.FailureCount, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]account.FailureCount, error) { return tx.UnreportedFailures(ctx) })
}

func (d direct) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteAuthFailure(ctx, ref) })
}

func (d direct) DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.DeleteAuthFailures(ctx, name, methods) })
}

func (d direct) PruneAuthFailures(ctx context.Context, keep []string) (int64, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) (int64, error) { return tx.PruneAuthFailures(ctx, keep) })
}

func (d direct) AppendLog(ctx context.Context, e *account.LogEntry) error {
	return d.s.Update(ctx, func(tx account.Tx) error { return tx.AppendLog(ctx, e) })
}

func (d direct) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]account.LogEntry, error) { return tx.ListLog(ctx, r) })
}

func (d direct) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	return call1(ctx, d.s.Update, func(tx account.Tx) (int, error) { return tx.PruneLog(ctx, p) })
}

func (d direct) LogStats(ctx context.Context) ([]account.LogClassStats, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) ([]account.LogClassStats, error) { return tx.LogStats(ctx) })
}

func (d direct) LogHead(ctx context.Context) (account.LogHead, error) {
	return call1(ctx, d.s.View, func(tx account.Tx) (account.LogHead, error) { return tx.LogHead(ctx) })
}
