package access

import (
	"context"
	"time"
)

// The read roles below keep the store contract of the account package's
// documentation: absence travels as found, and a lookup returns a value the
// caller owns. Ownership makes concurrent verification of one session safe:
// the session verifier reads the returned session while a sibling
// verification may be calling UpdateSessionActivity, so a store returning an
// alias it mutates races.

// SessionReader finds session data.
type SessionReader interface {
	// SessionByHash finds the session whose TokenHash, or whose non-zero
	// PreviousHash, equals tokenHash, as its current record; a zero hash
	// finds nothing.
	SessionByHash(ctx context.Context, tokenHash Hash) (sess *Session, found bool, err error)
	// SessionByID finds the session ref names, by ID and user.
	SessionByID(ctx context.Context, ref SessionRef) (sess *Session, found bool, err error)
}

// SessionActivityUpdater writes an active verified request's activity back
// to its session. For a hash no session has, it writes nothing and returns
// nil. It stores act's LastActivity and LastIP only when act.At is after the
// stored LastActivity, atomically; an older or equal At writes nothing,
// LastIP included, and returns nil.
type SessionActivityUpdater interface {
	UpdateSessionActivity(ctx context.Context, tokenHash Hash, act SessionActivity) error
	// SettleSession sets PreviousUntil to until on the session ref names,
	// while its TokenHash equals tokenHash, it has a PreviousHash and its
	// PreviousUntil is zero, comparing and writing in one atomic step.
	// Otherwise it writes nothing and returns nil.
	SettleSession(ctx context.Context, ref SessionRef, tokenHash Hash, until time.Time) error
}

// --- User storage ---

// UserReader retrieves user records for authentication.
type UserReader interface {
	UserByID(ctx context.Context, id int64) (user *User, found bool, err error)
}

// --- API Key storage ---

// APIKeyReader validates API keys (looked up by hash).
type APIKeyReader interface {
	// APIKeyByHash finds the key whose KeyHash, or whose non-zero
	// PreviousHash, equals hash, as its current record; a zero hash finds
	// nothing.
	APIKeyByHash(ctx context.Context, hash Hash) (key *Key, found bool, err error)
}

// APIKeyToucher records a use of a key's current secret as its LastUsedAt.
type APIKeyToucher interface {
	// TouchAPIKey sets LastUsedAt to at only when the stored KeyHash equals
	// hash, at is after the stored LastUsedAt and the key is not [Key.Off],
	// comparing and writing in
	// one atomic step. Otherwise, an ID no key has included, it writes
	// nothing and returns nil, so a touch sampled before a rotation, which
	// carries the superseded hash, never ends the new overlap.
	TouchAPIKey(ctx context.Context, keyID int64, hash Hash, at time.Time) error
}
