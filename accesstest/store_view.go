package accesstest

import (
	"context"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// readTx is View's tx: the reads of the tx it holds, over the published
// snapshot, which a write would change in place, so every write is refused
// here.
type readTx struct{ account.Tx }

var _ account.Tx = readTx{}

func (readTx) CreateUser(context.Context, *access.User) error { return errReadOnly }
func (readTx) UpdateUser(context.Context, *access.User) error { return errReadOnly }
func (readTx) DeleteUser(context.Context, int64) error        { return errReadOnly }

func (readTx) CreateSession(context.Context, *access.Session) error { return errReadOnly }
func (readTx) UpdateSessionActivity(context.Context, access.Hash, access.SessionActivity) error {
	return errReadOnly
}
func (readTx) RotateSession(context.Context, account.Rotation) error { return errReadOnly }
func (readTx) SettleSession(context.Context, access.Hash, access.Hash, time.Time) error {
	return errReadOnly
}

func (readTx) UpdateSessionLabel(context.Context, access.SessionRef, string) error {
	return errReadOnly
}
func (readTx) DeleteSession(context.Context, access.SessionRef) error { return errReadOnly }
func (readTx) DeleteSessionByHash(context.Context, access.Hash) error { return errReadOnly }
func (readTx) DeleteUserSessions(context.Context, int64, string) ([]string, error) {
	return nil, errReadOnly
}

func (readTx) CreateBrowser(context.Context, access.Browser) error    { return errReadOnly }
func (readTx) UpdateBrowser(context.Context, access.Browser) error    { return errReadOnly }
func (readTx) DeleteBrowser(context.Context, access.BrowserRef) error { return errReadOnly }

func (readTx) CreatePasskey(context.Context, *access.PasskeyCredential) error { return errReadOnly }
func (readTx) UpdatePasskeyAfterLogin(context.Context, int64, []byte, access.PasskeyLoginUpdate) error {
	return errReadOnly
}
func (readTx) RenamePasskey(context.Context, access.PasskeyRef, string) error { return errReadOnly }
func (readTx) DeletePasskey(context.Context, access.PasskeyRef) error         { return errReadOnly }
func (readTx) DeleteUserPasskeys(context.Context, int64) ([]int64, error)     { return nil, errReadOnly }

func (readTx) CreateAPIKey(context.Context, *access.Key) error { return errReadOnly }

func (readTx) DeleteAPIKey(context.Context, access.KeyRef) error { return errReadOnly }

func (readTx) DeleteUserAPIKeys(context.Context, int64) ([]int64, error) { return nil, errReadOnly }

func (readTx) TouchAPIKey(context.Context, int64, access.Hash, time.Time) error { return errReadOnly }

func (readTx) UpdateAPIKeySecret(context.Context, access.KeyRef, access.KeySecret) error {
	return errReadOnly
}
func (readTx) UpdateAPIKeyLabel(context.Context, access.KeyRef, string) error { return errReadOnly }
func (readTx) UpdateAPIKeyUse(context.Context, access.KeyRef, access.KeyUse) error {
	return errReadOnly
}

func (readTx) CreateOneTimeToken(context.Context, access.OneTimeToken) error { return errReadOnly }
func (readTx) ConsumeOneTimeToken(context.Context, access.Hash, time.Time) (access.OneTimeToken, bool, error) {
	return access.OneTimeToken{}, false, errReadOnly
}

func (readTx) DeleteOneTimeTokens(context.Context, access.TokenPurpose) (int, error) {
	return 0, errReadOnly
}

func (readTx) DeleteOneTimeToken(context.Context, string, access.TokenPurpose) (access.OneTimeToken, error) {
	return access.OneTimeToken{}, errReadOnly
}

func (readTx) DeleteOneTimeTokensIssuedBy(context.Context, []int64) (int, error) {
	return 0, errReadOnly
}

func (readTx) SetTOTP(context.Context, access.TOTP) error                 { return errReadOnly }
func (readTx) DeleteTOTP(context.Context, int64) error                    { return errReadOnly }
func (readTx) SetRecoveryCode(context.Context, access.RecoveryCode) error { return errReadOnly }
func (readTx) DeleteRecoveryCode(context.Context, int64) error            { return errReadOnly }
func (readTx) SetTemporaryPassword(context.Context, access.TemporaryPassword) error {
	return errReadOnly
}
func (readTx) DeleteTemporaryPassword(context.Context, int64) error { return errReadOnly }
func (readTx) SetProviderCheck(context.Context, account.ProviderCheck) error {
	return errReadOnly
}
func (readTx) DeleteProviderCheck(context.Context, int64) error { return errReadOnly }

func (readTx) SetSSOMode(context.Context, account.SSOMode) error             { return errReadOnly }
func (readTx) SetSessionPolicy(context.Context, account.SessionPolicy) error { return errReadOnly }
func (readTx) SetFactorOff(context.Context, account.FactorOff) error         { return errReadOnly }
func (readTx) PutAuthFailure(context.Context, account.FailureCount) error    { return errReadOnly }
func (readTx) DeleteAuthFailure(context.Context, account.FailureRef) error   { return errReadOnly }
func (readTx) DeleteAuthFailures(context.Context, string, []access.Method) error {
	return errReadOnly
}
func (readTx) PruneAuthFailures(context.Context, []string) (int64, error) { return 0, errReadOnly }

func (readTx) AppendLog(context.Context, *account.LogEntry) error      { return errReadOnly }
func (readTx) PruneLog(context.Context, account.LogPrune) (int, error) { return 0, errReadOnly }
