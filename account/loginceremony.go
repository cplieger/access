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

// loginSealPurpose is the purpose every passkey sign-in ceremony is sealed
// for.
const loginSealPurpose = "access/passkey-login"

// maxSpentPerUser bounds one user's share of the used sign-in ceremonies,
// so one credential holder's sign-ins cannot fill the set for everyone.
const maxSpentPerUser = 100

// The refusals of a sealed sign-in ceremony, each an access.ErrCeremonyInvalid.
var (
	errLoginUnsealed = fmt.Errorf("%w: account: the passkey sign-in ceremony does not open", access.ErrCeremonyInvalid)
	errLoginSpent    = fmt.Errorf("%w: account: the passkey sign-in ceremony was used", access.ErrCeremonyInvalid)
)

// loginCeremonies hands out passkey sign-in ceremonies without holding any:
// a begin seals its engine's state into the ceremony ID, and only a
// verified use is kept, until its ceremony can no longer open, so no flood
// of begins voids a ceremony already handed out. The keys are this
// process's own and the used set is in memory, so a restart voids both
// together. A key seals for one ceremony lifetime and opens for one more:
// far below the 2^32 random GCM nonces a key may take.
type loginCeremonies struct {
	cur, prev   *access.Sealer
	sealedSince time.Time
	used        map[[sha256.Size]byte]struct{}
	byUser      map[int64]int
	order       []usedLogin // oldest use first
	max         int
	mu          sync.Mutex
}

// usedLogin is one verified use of a sealed ceremony, kept until drop.
type usedLogin struct {
	drop time.Time
	user int64
	key  [sha256.Size]byte
}

// newLoginCeremonies keeps at most maxUsed used ceremonies at a time.
func newLoginCeremonies(maxUsed int) *loginCeremonies {
	return &loginCeremonies{
		cur:    access.NewEphemeralSealer(),
		prev:   access.NewEphemeralSealer(),
		used:   make(map[[sha256.Size]byte]struct{}),
		byUser: make(map[int64]int),
		max:    maxUsed,
	}
}

// seal is the ceremony ID of state, a sign-in ceremony begun at now, open
// for access.PasskeyCeremonyTimeout.
func (l *loginCeremonies) seal(state []byte, now time.Time) string {
	l.mu.Lock()
	if !now.Before(l.sealedSince.Add(access.PasskeyCeremonyTimeout)) {
		l.prev, l.cur, l.sealedSince = l.cur, access.NewEphemeralSealer(), now
	}
	cur := l.cur
	l.mu.Unlock()
	id, _ := cur.Seal(loginSealPurpose, state, now.Add(access.PasskeyCeremonyTimeout)) // a sign-in's state has one size, far below access.MaxSealPayload
	return id
}

// open answers the state id seals at now and its key in the used set:
// errLoginUnsealed for an id that does not open, errLoginSpent for one
// whose ceremony was used.
func (l *loginCeremonies) open(id string, now time.Time) ([]byte, [sha256.Size]byte, error) {
	l.mu.Lock()
	cur, prev := l.cur, l.prev
	l.mu.Unlock()
	state, err := cur.Open(loginSealPurpose, id, now)
	if errors.Is(err, access.ErrSealInvalid) {
		state, err = prev.Open(loginSealPurpose, id, now)
	}
	if err != nil {
		return nil, [sha256.Size]byte{}, errLoginUnsealed
	}
	key := sha256.Sum256(state)
	l.mu.Lock()
	_, used := l.used[key]
	l.mu.Unlock()
	if used {
		return nil, key, errLoginSpent
	}
	return state, key, nil
}

// spend records user's verified use, at now, of the ceremony under key,
// which expires at expires, and keeps it until the later of expires and one
// ceremony lifetime after now, so the ID can never open unused again. An
// earlier use of key is errLoginSpent; a full set, or user's full share of
// it, is a *ratelimit.RefusedError retrying when the earliest use it
// counts drops.
func (l *loginCeremonies) spend(key [sha256.Size]byte, user int64, expires, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	if _, used := l.used[key]; used {
		return errLoginSpent
	}
	switch {
	case len(l.order) >= l.max:
		return &ratelimit.RefusedError{Dimension: "pending", RetryAfter: l.order[0].drop.Sub(now)}
	case l.byUser[user] >= maxSpentPerUser:
		return &ratelimit.RefusedError{Dimension: "pending", RetryAfter: l.firstOfLocked(user).Sub(now)}
	}
	drop := now.Add(access.PasskeyCeremonyTimeout)
	if expires.After(drop) {
		drop = expires
	}
	l.used[key] = struct{}{}
	l.byUser[user]++
	l.order = append(l.order, usedLogin{drop: drop, user: user, key: key})
	return nil
}

// firstOfLocked is when user's earliest kept use drops.
func (l *loginCeremonies) firstOfLocked(user int64) time.Time {
	for _, u := range l.order {
		if u.user == user {
			return u.drop
		}
	}
	return time.Time{}
}

// prune drops every use whose time is up at now.
func (l *loginCeremonies) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
}

// pruneLocked walks the uses from the oldest and stops at the first one
// still kept: a later one whose drop is earlier waits behind it, which
// only keeps it longer.
func (l *loginCeremonies) pruneLocked(now time.Time) {
	n := 0
	for ; n < len(l.order) && !now.Before(l.order[n].drop); n++ {
		u := l.order[n]
		delete(l.used, u.key)
		if l.byUser[u.user]--; l.byUser[u.user] == 0 {
			delete(l.byUser, u.user)
		}
	}
	l.order = l.order[n:]
}
