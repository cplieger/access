package account

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

const loginSealPurpose = "access/passkey-login"

// maxSpentPerUser bounds the used sign-in ceremonies one user's keys hold,
// so one account's sign-ins take no other account's place.
const maxSpentPerUser = 100

// The refusals of a sealed sign-in ceremony, each an access.ErrCeremonyInvalid.
var (
	errLoginUnsealed = fmt.Errorf("%w: account: the passkey sign-in ceremony does not open", access.ErrCeremonyInvalid)
	errLoginSpent    = fmt.Errorf("%w: account: the passkey sign-in ceremony was used", access.ErrCeremonyInvalid)
	errLoginExpired  = fmt.Errorf("%w: account: the passkey sign-in ceremony expired before its use", access.ErrCeremonyInvalid)
)

// loginCeremonies hands out passkey sign-in ceremonies without holding any:
// a begin seals its engine's state into the ceremony ID, and a verified use
// is kept with the key that sealed it, so no flood of begins voids a
// ceremony already handed out, and an ID can open only while its use is
// kept, whatever the clock does. The keys are this process's own: a
// restart voids every ID and its uses together.
type loginCeremonies struct {
	// gens[0] seals, from sealedSince; gens[1] is the key before it, which
	// only opens. Each key seals for at least one ceremony lifetime, far
	// below the 2^32 random GCM nonces a key may take.
	gens        [2]*loginKey
	sealedSince time.Time
	mu          sync.Mutex
}

// loginKey is one sealing key and the uses of the ceremonies it sealed.
type loginKey struct {
	sealer *access.Sealer
	used   map[[sha256.Size]byte]struct{}
	byUser map[int64]int
}

// seal is the ceremony ID of state, a sign-in ceremony begun at now, open
// for access.PasskeyCeremonyTimeout. A key that has sealed for one lifetime
// is replaced, and the key before it goes with its uses.
func (l *loginCeremonies) seal(state []byte, now time.Time) string {
	l.mu.Lock()
	if l.gens[0] == nil || !now.Before(l.sealedSince.Add(access.PasskeyCeremonyTimeout)) {
		l.gens[1] = l.gens[0]
		l.gens[0] = &loginKey{sealer: access.NewEphemeralSealer(), used: make(map[[sha256.Size]byte]struct{}), byUser: make(map[int64]int)}
		l.sealedSince = now
	}
	sealer := l.gens[0].sealer
	l.mu.Unlock()
	id, _ := sealer.Seal(loginSealPurpose, state, now.Add(access.PasskeyCeremonyTimeout)) // BeginLogin's state has one size, far below access.MaxSealPayload
	return id
}

// open answers the state id seals at now, the key that sealed it and its
// key among that key's uses: errLoginUnsealed for an id no kept key opens,
// errLoginSpent for one whose ceremony was used.
func (l *loginCeremonies) open(id string, now time.Time) (state []byte, k *loginKey, use [sha256.Size]byte, err error) {
	l.mu.Lock()
	gens := l.gens
	l.mu.Unlock()
	err = errLoginUnsealed
	for _, g := range gens {
		if g == nil {
			continue
		}
		if state, err = g.sealer.Open(loginSealPurpose, id, now); !errors.Is(err, access.ErrSealInvalid) {
			k = g
			break
		}
	}
	if err != nil {
		return nil, nil, use, errLoginUnsealed
	}
	use = sha256.Sum256(state)
	l.mu.Lock()
	_, used := k.used[use]
	l.mu.Unlock()
	if used {
		return nil, nil, use, errLoginSpent
	}
	return state, k, use, nil
}

// spend records user's verified use, at now, of the ceremony k sealed,
// which expires at expires. An earlier use is errLoginSpent, a use at or
// after expires errLoginExpired, and one after k went errLoginUnsealed; a
// user holding maxSpentPerUser uses is a *ratelimit.RefusedError retrying
// once their oldest key can go.
func (l *loginCeremonies) spend(k *loginKey, use [sha256.Size]byte, user int64, expires, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch _, used := k.used[use]; {
	case k != l.gens[0] && k != l.gens[1]:
		return errLoginUnsealed
	case used:
		return errLoginSpent
	case !now.Before(expires):
		return errLoginExpired
	case l.heldLocked(user) >= maxSpentPerUser:
		return &ratelimit.RefusedError{Dimension: pendingDimension, RetryAfter: l.retryLocked(user, now)}
	}
	k.used[use] = struct{}{}
	k.byUser[user]++
	return nil
}

// heldLocked is the uses user's ceremonies hold in both keys.
func (l *loginCeremonies) heldLocked(user int64) int {
	n := 0
	for _, g := range l.gens {
		if g != nil {
			n += g.byUser[user]
		}
	}
	return n
}

// retryLocked is how long until a begin may replace the key holding user's
// oldest uses: the sealing key's lifetime ends, and a use the previous key
// does not hold waits one lifetime more.
func (l *loginCeremonies) retryLocked(user int64, now time.Time) time.Duration {
	next := l.sealedSince.Add(access.PasskeyCeremonyTimeout)
	if l.gens[1] == nil || l.gens[1].byUser[user] == 0 {
		next = next.Add(access.PasskeyCeremonyTimeout)
	}
	return max(next.Sub(now), reservedRetry)
}
