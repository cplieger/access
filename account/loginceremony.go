package account

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/sealed"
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
	// keys[1] is the newest key and keys[0] the one before it: a key seals
	// only for one ceremony lifetime from its start, so no more are kept.
	keys   [2]*loginKey
	nextID uint64
	mu     sync.Mutex
}

// loginKey seals for one ceremony lifetime from since, far below the 2^32
// random GCM nonces a key may take, and goes with its uses at retires.
type loginKey struct {
	since  time.Time
	sealer *sealed.Sealer
	used   map[[sha256.Size]byte]struct{}
	byUser map[int64]int
	id     uint64
}

func (k *loginKey) seals(now time.Time) bool {
	return now.Before(k.since.Add(access.PasskeyCeremonyTimeout))
}

// retires is one ceremony lifetime after k's last seal, when every
// ceremony it sealed has expired.
func (k *loginKey) retires() time.Time {
	return k.since.Add(2 * access.PasskeyCeremonyTimeout)
}

// loginUse names a ceremony's use among the uses of the key that sealed it.
type loginUse struct {
	digest [sha256.Size]byte
	key    uint64
}

func (l *loginCeremonies) retireLocked(now time.Time) {
	for i, k := range l.keys {
		if k != nil && !now.Before(k.retires()) {
			l.keys[i] = nil
		}
	}
}

// seal is the ceremony ID of state, a sign-in ceremony begun at now, open
// for access.PasskeyCeremonyTimeout. Once the newest key no longer seals, a
// new key takes its place, and the key before it, dropped, is due by then.
func (l *loginCeremonies) seal(state []byte, now time.Time) string {
	l.mu.Lock()
	l.retireLocked(now)
	if l.keys[1] == nil || !l.keys[1].seals(now) {
		l.nextID++
		l.keys = [2]*loginKey{l.keys[1], {since: now, sealer: sealed.NewEphemeral(), used: make(map[[sha256.Size]byte]struct{}), byUser: make(map[int64]int), id: l.nextID}}
	}
	sealer := l.keys[1].sealer
	l.mu.Unlock()
	ends := now.Add(access.PasskeyCeremonyTimeout).UnixNano()
	id, _ := sealer.SealAtRest(loginSealPurpose, append(binary.BigEndian.AppendUint64(nil, uint64(ends)), state...)) //nolint:gosec // G115: open reads the same bits back. BeginLogin's state has one size, far below what a Sealer takes
	return id
}

// open answers the state id seals at now and its use: errLoginUnsealed for
// an id no kept key opens before its expiry, errLoginSpent for one whose
// ceremony was used.
func (l *loginCeremonies) open(id string, now time.Time) ([]byte, loginUse, error) {
	l.mu.Lock()
	keys := l.keys
	l.mu.Unlock()
	for _, k := range keys {
		if k == nil {
			continue
		}
		plain, _, err := k.sealer.OpenAtRest(loginSealPurpose, id)
		if err != nil || now.UnixNano() >= int64(binary.BigEndian.Uint64(plain)) { //nolint:gosec // G115: as seal wrote them
			continue
		}
		state := plain[8:]
		use := loginUse{digest: sha256.Sum256(state), key: k.id}
		l.mu.Lock()
		_, used := k.used[use.digest]
		l.mu.Unlock()
		if used {
			return nil, use, errLoginSpent
		}
		return state, use, nil
	}
	return nil, loginUse{}, errLoginUnsealed
}

// spend records user's verified use at now: errLoginSpent for an earlier
// use and errLoginUnsealed once its key went. A user holding
// maxSpentPerUser uses is a *ratelimit.RefusedError retrying when the
// oldest key holding them goes.
func (l *loginCeremonies) spend(use loginUse, user int64, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.retireLocked(now)
	var sealed, oldest *loginKey
	held := 0
	for _, k := range l.keys {
		if k == nil {
			continue
		}
		if k.id == use.key {
			sealed = k
		}
		if n := k.byUser[user]; n > 0 {
			held += n
			if oldest == nil {
				oldest = k
			}
		}
	}
	if sealed == nil {
		return errLoginUnsealed
	}
	if _, used := sealed.used[use.digest]; used {
		return errLoginSpent
	}
	if held >= maxSpentPerUser {
		return &ratelimit.RefusedError{Dimension: pendingDimension, RetryAfter: oldest.retires().Sub(now)}
	}
	sealed.used[use.digest] = struct{}{}
	sealed.byUser[user]++
	return nil
}
