package account

import (
	"context"
	"fmt"
)

// KeyState is the first check a key fails, in the order the Authenticator
// checks a presented key, or KeyStateLive when it fails none. The zero
// value is no state.
type KeyState int

const (
	// KeyStateLive is a stored key, unexpired, whose user exists and is
	// enabled: its current secret verifies.
	KeyStateLive KeyState = iota + 1
	// KeyStateMissing is an ID no stored key has.
	KeyStateMissing
	// KeyStateExpired is a key whose ExpiresAt is not after now.
	KeyStateExpired
	// KeyStatePaused is a key its user paused, or a key above it. It may be resumed, so whatever
	// hangs on it waits and is not deleted.
	KeyStatePaused
	// KeyStateOwnerMissing is a key whose user is no longer stored.
	KeyStateOwnerMissing
	// KeyStateOwnerDisabled is a key whose user is disabled.
	KeyStateOwnerDisabled
)

var keyStateNames = [...]string{
	KeyStateLive:          "live",
	KeyStateMissing:       "missing",
	KeyStateExpired:       "expired",
	KeyStatePaused:        "paused",
	KeyStateOwnerMissing:  "owner_missing",
	KeyStateOwnerDisabled: "owner_disabled",
}

// String is the state's snake_case name, and "KeyState(n)" for a value
// outside the states.
func (k KeyState) String() string {
	if k >= KeyStateLive && int(k) < len(keyStateNames) {
		return keyStateNames[k]
	}
	return fmt.Sprintf("KeyState(%d)", int(k))
}

// KeyLiveness is what [Service.KeyLive] answers for one key ID. It carries
// no hash, prefix, suffix or secret.
type KeyLiveness struct {
	// Rights are the key's rights that its user has as well, the ones that
	// count now; nil for a key that is not live.
	Rights []string
	// State is the first check the key fails, or KeyStateLive.
	State KeyState
	// UserID is the key's user; 0 for KeyStateMissing.
	UserID int64
	// PreviousLive reports that the key is live and its previous secret,
	// kept through a rotation's overlap, also verifies now
	// ([access.Key.PreviousSecretUsable]).
	PreviousLive bool
}

// KeyLive answers whether key id would verify now, or the first check it
// fails, with its user and the rights that count, read through tx: the Store, or the app's
// own Update, so a decision the app writes in that Update cannot race a
// revoke, an expiry or a disable. It takes no Actor and serves no route.
// ErrServiceClosed after Shutdown, else the store's error.
func (s *Service) KeyLive(ctx context.Context, tx Tx, id int64) (KeyLiveness, error) {
	if s.closed.Load() {
		return KeyLiveness{}, ErrServiceClosed
	}
	key, found, err := tx.APIKeyByID(ctx, id)
	if err != nil {
		return KeyLiveness{}, err
	}
	if !found {
		return KeyLiveness{State: KeyStateMissing}, nil
	}
	out := KeyLiveness{UserID: key.UserID}
	now := s.now()
	if keyExpired(key, now) {
		out.State = KeyStateExpired
		return out, nil
	}
	if key.Off() {
		out.State = KeyStatePaused
		return out, nil
	}
	holder, found, err := tx.UserByID(ctx, key.UserID)
	switch {
	case err != nil:
		return KeyLiveness{}, err
	case !found:
		out.State = KeyStateOwnerMissing
	case !holder.Enabled:
		out.State = KeyStateOwnerDisabled
	default:
		out.State, out.PreviousLive = KeyStateLive, key.PreviousSecretUsable(now)
		out.Rights = s.CountingRights(key, holder)
	}
	return out, nil
}
