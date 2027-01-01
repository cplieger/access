package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// UserStore holds the user records.
type UserStore interface {
	// CreateUser assigns user.ID. Errors: ErrUsernameTaken, ErrOIDCIdentityTaken.
	CreateUser(ctx context.Context, user *access.User) error
	UserByID(ctx context.Context, id int64) (user *access.User, found bool, err error)
	UserByUsername(ctx context.Context, canonical string) (user *access.User, found bool, err error)
	UserByOIDC(ctx context.Context, id access.OIDCIdentity) (user *access.User, found bool, err error)
	UserByWebAuthnHandle(ctx context.Context, handle []byte) (user *access.User, found bool, err error)
	ListUsers(ctx context.Context) ([]access.User, error)
	// UpdateUser errors: ErrNotFound, ErrUsernameTaken, ErrOIDCIdentityTaken.
	UpdateUser(ctx context.Context, user *access.User) error
	// DeleteUser removes the user and, in the same transaction, every
	// session, browser, passkey and key of the user, and the user's TOTP, RecoveryCode,
	// TemporaryPassword and ProviderCheck. ErrNotFound when no user has id.
	DeleteUser(ctx context.Context, id int64) error
	UserCount(ctx context.Context) (int, error)
	// UsersWaiting returns at most limit users whose WaitingApproval is
	// set, oldest CreatedAt first and equal times in ascending ID (rule 25).
	UsersWaiting(ctx context.Context, limit int) ([]access.User, error)
}

// SessionStore holds the session records.
type SessionStore interface {
	CreateSession(ctx context.Context, sess *access.Session) error
	SessionByHash(ctx context.Context, tokenHash access.Hash) (sess *access.Session, found bool, err error)
	SessionsByUserID(ctx context.Context, userID int64) ([]access.Session, error)
	// UpdateSessionActivity changes an existing session only; for a hash
	// no session has, it writes nothing and returns nil (rule 19). It
	// stores act's LastActivity and LastIP only when act.At is after the
	// stored LastActivity, atomically; an older or equal At writes nothing,
	// LastIP included, and returns nil (rule 21).
	UpdateSessionActivity(ctx context.Context, tokenHash access.Hash, act access.SessionActivity) error
	// SettleSession sets PreviousUntil to until on the session stored under
	// tokenHash while its Renewal equals renewal, its RenewedAt is set and
	// its PreviousUntil is not, atomically; in any other case it writes
	// nothing and returns nil (rule 29).
	SettleSession(ctx context.Context, tokenHash, renewal access.Hash, until time.Time) error
	// RotateSession writes rot.Next over the session (rot.UserID, rot.ID),
	// atomically; Next keeps that ID and user and may keep its TokenHash,
	// and the stored LastActivity and LastIP stay when the stored
	// LastActivity is after Next's (rule 21). ErrNotFound when no session
	// of that user has that ID, or when ExpectHash is non-zero and not
	// Equal to the session's TokenHash.
	RotateSession(ctx context.Context, rot Rotation) error
	UpdateSessionLabel(ctx context.Context, ref access.SessionRef, label string) error
	DeleteSession(ctx context.Context, ref access.SessionRef) error
	DeleteSessionByHash(ctx context.Context, tokenHash access.Hash) error // idempotent
	// DeleteUserSessions removes every session of userID but exceptID and
	// returns the IDs it removed.
	DeleteUserSessions(ctx context.Context, userID int64, exceptID string) ([]string, error)
}

// Rotation is one [SessionStore.RotateSession] call.
type Rotation struct {
	ID         string
	ExpectHash access.Hash `json:"-"` // optional compare-and-swap on the current hash
	// Next is the session after rotation; account copies it from the
	// current session and changes only the fields the operation names.
	Next   access.Session
	UserID int64
}

// BrowserStore holds the browsers people have signed in on (rule 31).
type BrowserStore interface {
	// CreateBrowser stores b. An ID or a TokenHash another browser has is an
	// error.
	CreateBrowser(ctx context.Context, b access.Browser) error
	BrowserByHash(ctx context.Context, tokenHash access.Hash) (b access.Browser, found bool, err error)
	BrowserByID(ctx context.Context, ref access.BrowserRef) (b access.Browser, found bool, err error)
	BrowsersByUserID(ctx context.Context, userID int64) ([]access.Browser, error)
	// UpdateBrowser writes b over the browser of b.UserID whose ID is b.ID.
	// ErrNotFound when there is none.
	UpdateBrowser(ctx context.Context, b access.Browser) error
	DeleteBrowser(ctx context.Context, ref access.BrowserRef) error
	// EndedBrowsers returns at most limit browsers [access.Browser.Known]
	// refuses at now.
	EndedBrowsers(ctx context.Context, now time.Time, limit int) ([]access.Browser, error)
}

// PasskeyStore holds the passkey credentials.
type PasskeyStore interface {
	// CreatePasskey assigns cred.ID and refuses a credential ID registered
	// to any user with ErrDuplicateCredential (WebAuthn L3 §7.1 step 26).
	CreatePasskey(ctx context.Context, cred *access.PasskeyCredential) error
	PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error)
	// AnyPasskey reports whether an enabled user whose own methods mode leaves
	// working holds a passkey for the relying party rpID (rule 30). State asks
	// it for every page before a sign-in.
	AnyPasskey(ctx context.Context, rpID string, mode SSOMode) (bool, error)
	UpdatePasskeyAfterLogin(ctx context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error
	RenamePasskey(ctx context.Context, ref access.PasskeyRef, name string) error
	DeletePasskey(ctx context.Context, ref access.PasskeyRef) error
	// DeleteUserPasskeys returns the IDs it removed.
	DeleteUserPasskeys(ctx context.Context, userID int64) ([]int64, error)
}

// KeyStore holds the API keys.
type KeyStore interface {
	// CreateAPIKey assigns key.ID and appends it to key.LineageIDs, which
	// account sets to the minting key's path, or leaves empty for a key a
	// session or an out-of-band actor mints (rule 17).
	CreateAPIKey(ctx context.Context, key *access.Key) error
	// APIKeyByHash finds the key whose KeyHash, or whose non-zero
	// PreviousHash, equals hash, as its current record; a zero hash finds
	// nothing (rule 23).
	APIKeyByHash(ctx context.Context, hash access.Hash) (key *access.Key, found bool, err error)
	// APIKeyByID finds the key whose ID is id, as its current record; an ID
	// no key has, zero included, finds nothing (rule 23).
	APIKeyByID(ctx context.Context, id int64) (key *access.Key, found bool, err error)
	ListAPIKeysByUserID(ctx context.Context, userID int64) ([]access.Key, error)
	ListAPIKeys(ctx context.Context) ([]access.Key, error) // every user's
	DeleteAPIKey(ctx context.Context, ref access.KeyRef) error
	DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) // the IDs removed
	// TouchAPIKey sets LastUsedAt to at only when the stored KeyHash equals
	// hash, at is after the stored LastUsedAt and the key is not
	// [access.Key.Off], atomically; otherwise, an
	// unknown key included, it writes nothing and returns nil (rules 19
	// and 21).
	TouchAPIKey(ctx context.Context, keyID int64, hash access.Hash, at time.Time) error
	// UpdateAPIKeySecret writes s's five fields over the key ref names and
	// zeroes its LastUsedAt, in one atomic write (rules 21 and 23).
	// ErrNotFound when no key of ref.UserID has ref.ID (rule 6).
	UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, s access.KeySecret) error
	// UpdateAPIKeyLabel writes label over the key ref names and nothing
	// else. ErrNotFound when no key of ref.UserID has ref.ID (rule 6).
	UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error
	// UpdateAPIKeyUse writes use over the key ref names and nothing else. ErrNotFound when no key of ref.UserID has ref.ID (rule 6).
	UpdateAPIKeyUse(ctx context.Context, ref access.KeyRef, use access.KeyUse) error
}

// TokenStore holds the one-time tokens.
type TokenStore interface {
	CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error
	OneTimeTokenByHash(ctx context.Context, hash access.Hash) (tok access.OneTimeToken, found bool, err error)
	// ConsumeOneTimeToken reads and deletes in one step. An expired token is
	// deleted and reported as not found.
	ConsumeOneTimeToken(ctx context.Context, hash access.Hash, now time.Time) (tok access.OneTimeToken, found bool, err error)
	DeleteOneTimeTokens(ctx context.Context, purpose access.TokenPurpose) (int, error)
	// DeleteOneTimeToken removes the token whose ID is id and whose Purpose
	// is purpose, expired or not, and returns it as stored. ErrNotFound when
	// no token of that purpose has id, and then it deletes nothing (rule 6).
	DeleteOneTimeToken(ctx context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error)
	// LiveOneTimeTokens returns every token whose Purpose is in purposes
	// and whose ExpiresAt is after now, in any order.
	LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error)
	// DeleteOneTimeTokensIssuedBy removes every token whose IssuedByKey is
	// in keyIDs, of any purpose, and never one whose
	// IssuedByKey is 0.
	DeleteOneTimeTokensIssuedBy(ctx context.Context, keyIDs []int64) (int, error)
}

// SecondFactorStore holds each user's TOTP record and recovery code, at
// most one of each, keyed by UserID (rule 24).
type SecondFactorStore interface {
	TOTPByUserID(ctx context.Context, userID int64) (rec access.TOTP, found bool, err error)
	// SetTOTP writes rec over any record rec.UserID holds.
	SetTOTP(ctx context.Context, rec access.TOTP) error
	DeleteTOTP(ctx context.Context, userID int64) error // idempotent
	// ListTOTP returns at most limit records whose UserID is above
	// afterUserID, in ascending UserID.
	ListTOTP(ctx context.Context, afterUserID int64, limit int) ([]access.TOTP, error)
	RecoveryCodeByUserID(ctx context.Context, userID int64) (rec access.RecoveryCode, found bool, err error)
	// SetRecoveryCode writes rec over any code rec.UserID holds.
	SetRecoveryCode(ctx context.Context, rec access.RecoveryCode) error
	DeleteRecoveryCode(ctx context.Context, userID int64) error // idempotent
}

// TemporaryPasswordStore holds each user's temporary password, at most one,
// keyed by UserID (rule 24).
type TemporaryPasswordStore interface {
	TemporaryPasswordByUserID(ctx context.Context, userID int64) (rec access.TemporaryPassword, found bool, err error)
	// SetTemporaryPassword writes rec over any record rec.UserID holds.
	SetTemporaryPassword(ctx context.Context, rec access.TemporaryPassword) error
	DeleteTemporaryPassword(ctx context.Context, userID int64) error // idempotent
}

// ProviderCheck is what a [Service] keeps of asking the login service whether one
// user is still there: with what, and what it heard.
type ProviderCheck struct {
	// Key is the login service's lasting key, sealed, empty for none, which it
	// takes from KeyFrom until KeyUntil, each zero for no bound.
	Key      string
	KeyFrom  time.Time
	KeyUntil time.Time
	// SignedInAt is the user's last sign-in through the login service, and
	// GoodAt when it last said that they are there, that sign-in included.
	SignedInAt time.Time
	GoodAt     time.Time
	// AskedAt is the last question since that sign-in, or the last look at a record
	// without a Key, and SilentSince the first of the last questions in a row that
	// got no answer; each zero for none.
	AskedAt     time.Time
	SilentSince time.Time
	// NamelessSince is the first of the last answers in a row that stated no name
	// of the user, zero for none.
	NamelessSince time.Time
	UserID        int64
	// Sent is whether Key has left for the login service before.
	Sent bool
	// Tried is whether a question since Key's sign-in got a good answer.
	Tried bool
}

// ProviderCheckStore holds each user's one ProviderCheck, keyed by UserID
// (rule 24).
type ProviderCheckStore interface {
	ProviderCheckByUserID(ctx context.Context, userID int64) (rec ProviderCheck, found bool, err error)
	// SetProviderCheck writes rec over any record rec.UserID holds.
	SetProviderCheck(ctx context.Context, rec ProviderCheck) error
	DeleteProviderCheck(ctx context.Context, userID int64) error // idempotent
	// SilentProviderChecks answers how many records have an AskedAt after asked
	// while the later one of GoodAt and SilentSince is not after silent, and the
	// earliest of these, zero for none.
	SilentProviderChecks(ctx context.Context, asked, silent time.Time) (people int, since time.Time, err error)
}

// SSOModeStore holds the one stored [SSOMode] and whether it was ever set
// (rule 26).
type SSOModeStore interface {
	// SSOMode answers SSOAlongside and set false until a SetSSOMode
	// commits.
	SSOMode(ctx context.Context) (mode SSOMode, set bool, err error)
	SetSSOMode(ctx context.Context, mode SSOMode) error
}

// SessionPolicy is the session policy a [Service] last applied to the
// store's sessions: the timeouts every live session's idle cap is at or below,
// and whether the second-factor rule was on. access writes it; no setting of
// the app carries it.
type SessionPolicy struct {
	Timeouts            access.SessionTimeouts
	RequireSecondFactor bool
}

// SessionPolicyStore holds the one stored [SessionPolicy] and whether one
// was ever set (rule 27).
type SessionPolicyStore interface {
	// SessionPolicy answers the zero SessionPolicy and set false until a
	// SetSessionPolicy commits.
	SessionPolicy(ctx context.Context) (p SessionPolicy, set bool, err error)
	SetSessionPolicy(ctx context.Context, p SessionPolicy) error
}

// FactorOff is since when nobody has to have a second factor, zero while everybody has
// to, and the uses from outside the home network since then. access writes it.
type FactorOff struct {
	Since time.Time
	// First and Last are the first and the last use from outside, with never thirty days
	// between two of them; zero for none. UserID is whose the last was.
	First, Last time.Time
	UserID      int64
}

// FactorOffStore holds the one stored [FactorOff] (rule 32).
type FactorOffStore interface {
	// FactorOff answers the zero FactorOff until a SetFactorOff commits.
	FactorOff(ctx context.Context) (FactorOff, error)
	SetFactorOff(ctx context.Context, f FactorOff) error
}

// FailureRef names one failure record. The tries of a known browser are not in
// it ([access.Browser.Failures]).
type FailureRef struct {
	// Name is the ID of the user the attempts were on, in decimal digits. Where no user has
	// the typed username it is a hash of it under a key of this run, 64 hex digits, since
	// such a name can be a password in the wrong field. No name is stored in the clear.
	Name   string
	Method access.Method
}

// FailureCount is one record: consecutive failed attempts, counted before
// verification, for one name and method.
type FailureCount struct {
	LockedAt time.Time // set with Locked; the time the lock was reached
	LastAt   time.Time // the time of the last failure Count holds
	FailureRef
	Count int
	// Revision changes on every count account writes, one that adds
	// nothing to Count included, so no count write equals the stored record.
	// A store keeps it like every other field (rule 20).
	Revision uint64
	Locked   bool // Count reached the failure cap; the record stays locked until account deletes it (a binding of the method, or an operation that removes it)
	// Unreported is set with Locked, and when a password has failed often enough to wait
	// (waitAfter); the sweep reports it when Name is a user's, and clears it.
	Unreported bool
}

// FailureStore holds the failure records.
type FailureStore interface {
	AuthFailure(ctx context.Context, ref FailureRef) (f FailureCount, found bool, err error)
	PutAuthFailure(ctx context.Context, f FailureCount) error // upsert
	// UnreportedFailures returns every record whose Unreported is set.
	UnreportedFailures(ctx context.Context) ([]FailureCount, error)
	// DeleteAuthFailure removes ref's one record; an absent one is skipped.
	DeleteAuthFailure(ctx context.Context, ref FailureRef) error
	// DeleteAuthFailures removes name's records for each listed method; an
	// absent record is skipped.
	DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error
	// PruneAuthFailures removes every record whose Name is not in keep and
	// returns how many it removed.
	PruneAuthFailures(ctx context.Context, keep []string) (int64, error)
}

// LogStore holds the append-only security log ([LogEntry]). It has no
// update; entries leave only through PruneLog.
type LogStore interface {
	// AppendLog assigns e.Event.Seq and stores a deep copy (rule 22).
	AppendLog(ctx context.Context, e *LogEntry) error
	// ListLog returns the entries with r.AfterSeq < Seq, and Seq <
	// r.BeforeSeq when r.BeforeSeq is non-zero, in ascending Seq, or
	// descending when r.Descending, at most r.Limit of them (rule 22).
	ListLog(ctx context.Context, r LogRange) ([]LogEntry, error)
	// PruneLog removes entries of p.Class, lowest Seq first: with p.Keep
	// set, each beyond the newest p.Keep of that class, adding the number
	// removed to the class's Evicted; with p.Before set, each with At
	// before p.Before. Exactly one of the two is set, else it returns an
	// error. It removes at most p.Limit and returns how many (rule 22).
	PruneLog(ctx context.Context, p LogPrune) (int, error)
	// LogStats returns one LogClassStats per class that has ever held an
	// entry, in [LogClasses] order (rule 22).
	LogStats(ctx context.Context) ([]LogClassStats, error)
	// LogHead returns how far the log has come (rule 22).
	LogHead(ctx context.Context) (LogHead, error)
}

// LogHead is the state of a log for somebody who follows it. Under another
// Epoch than the one they know, the accounts are other people's. Under
// another History they are the same people's in an older state, so a Seq they
// know says nothing, and what ended since that state is not in the log.
type LogHead struct {
	Epoch   string // drawn once for these accounts; a backup carries it
	History string // drawn again whenever an older state takes the place of a newer one
	Seq     uint64 // the highest ever assigned under History, its entry pruned or not; 0 before the first
}

// LogClassStats is one class's entry count and cap evictions.
type LogClassStats struct {
	Class   LogClass
	Count   int    // entries the class holds now
	Evicted uint64 // entries Keep prunes have removed, ever; never lowered
}

// LogRange is one [LogStore.ListLog] call: an open Seq range, 0 BeforeSeq
// being unbounded, of the entries whose Event.UserID is UserID, 0 being every
// entry. Keep an index by user: a person's own log asks for one page at a time.
type LogRange struct {
	UserID              int64
	AfterSeq, BeforeSeq uint64
	Limit               int
	Descending          bool
}

// LogPrune is one [LogStore.PruneLog] call, with exactly one of Keep (a
// positive cap) and Before (a non-zero age bound) set.
type LogPrune struct {
	Before time.Time
	Class  LogClass
	Keep   int
	Limit  int
}

// Tx is the view of the store inside one transaction. It is valid only
// until the Update callback returns.
type Tx interface {
	UserStore
	SessionStore
	BrowserStore
	PasskeyStore
	KeyStore
	TokenStore
	SecondFactorStore
	TemporaryPasswordStore
	ProviderCheckStore
	SSOModeStore
	SessionPolicyStore
	FactorOffStore
	FailureStore
	LogStore
}

// Sweeper holds the three cleanups the background sweep calls, each a
// single-call write outside Update. They are not on Tx: inside a
// transaction, "exactly the refs it deleted, in one atomic step" cannot
// hold, since the Update may roll back or run again.
type Sweeper interface {
	// CleanupExpiredSessions deletes, in one atomic step, at most limit of
	// the sessions access.ValidateSession refuses at now under timeouts, and
	// returns the ref of each session it deleted; fewer than limit refs
	// means none such is left (rule 14). A store may refuse a limit below 1
	// or a zero timeouts with an error.
	CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error)
	// CleanupExpiredOneTimeTokens deletes every token whose ExpiresAt is not
	// after now and returns how many it deleted.
	CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error)
	// ClearRetiredAPIKeySecrets zeroes PreviousHash and PreviousUntil, in
	// one atomic step, on at most limit keys whose previous secret no
	// longer verifies: PreviousHash set, and PreviousUntil not after now or
	// LastUsedAt non-zero. It evaluates that predicate in its own write,
	// never writes KeyHash, and returns how many keys it cleared; fewer
	// than limit means none such is left (rule 23). A store may refuse a
	// limit below 1 with an error.
	ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error)
}

// Store is everything account reads and writes.
type Store interface {
	Sweeper
	// Update runs fn in one serialisable read-write transaction. fn's nil
	// return stages its writes, and Update's nil return confirms them, all
	// durable at once; an error or a panic in fn discards every write, and a
	// panic is re-raised after the rollback. A store may serve concurrently
	// pending Updates with one durable commit, so a burst of counted
	// sign-ins costs one publish, not one each; fn may then run more than
	// once, and only its last run's writes count (rule 5).
	Update(ctx context.Context, fn func(tx Tx) error) error
	// View runs fn in one read-only transaction over a snapshot of the
	// last committed state and returns fn's error; a write through tx
	// fails and changes nothing (rule 28).
	View(ctx context.Context, fn func(tx Tx) error) error
}
