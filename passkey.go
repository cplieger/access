package access

import (
	"errors"
	"time"
)

const (
	// PasskeyCeremonyTimeout is how long a passkey ceremony stays open after
	// its begin: the options' timeout member and the ceremony's expiry.
	PasskeyCeremonyTimeout = 5 * time.Minute
	// MaxPasskeyResponseBytes is the largest authenticator response a passkey
	// finish reads; a larger one is [ErrPasskeyResponseTooLarge].
	MaxPasskeyResponseBytes = 64 << 10
)

// Errors of passkey ceremonies.
var (
	// ErrPasskeyResponseTooLarge reports an authenticator response longer
	// than [MaxPasskeyResponseBytes]. At most MaxPasskeyResponseBytes+1 bytes
	// are read to decide it.
	ErrPasskeyResponseTooLarge = errors.New("access: the authenticator response is larger than MaxPasskeyResponseBytes")
	// ErrNotDiscoverable reports a registration whose client stated the new
	// credential is not client-side discoverable, so a caller can tell the
	// user their authenticator cannot store a passkey.
	ErrNotDiscoverable = errors.New("access: authenticator did not create a discoverable credential")
	// ErrUnknownCredential reports an assertion of a credential the relying
	// party has no record of, which is what a passkey deleted server-side
	// looks like from the client, so a caller can signal the client to forget
	// it. It wraps nothing.
	ErrUnknownCredential = errors.New("access: the asserted credential is not registered")
	// ErrCeremonyInvalid reports a passkey ceremony that is unknown, spent,
	// expired, of another kind or begun for another user.
	ErrCeremonyInvalid = errors.New("access: ceremony unknown, expired or of another kind")
)
