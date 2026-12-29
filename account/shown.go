package account

import (
	"maps"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/totp"
)

// maxShown bounds shownSecrets. A begin finds no room there and remembers
// nothing; it is never refused.
const maxShown = 10000

// shownSecrets remembers which TOTP secret a browser was shown, so that a page
// opened anew shows it again: a phone drops a page, or ends an app, while its
// person is in the authenticator app. A cookie of that browser alone names the
// entry. It opens nothing: a begin asks what it asks without one. The session's
// cookie does not do for it, since whoever holds a copy could read the secret
// unnoticed and know it after they were cut off.
type shownSecrets struct {
	byName  map[string]shownSecret
	byOwner map[enrollee]string
	mu      sync.Mutex
}

type shownSecret struct {
	until  time.Time // ticketLifetime from the first begin, however often it is shown again
	secret access.Secret
	owner  enrollee
	// generation is the user's RecoveryGeneration then: a password changed or an
	// account recovered since cuts off whoever saw the secret before.
	generation uint64
}

// enrollee is whom a TOTP secret is for: an account, or one that does not exist
// yet, known by its invite, or in the app's first setup by its address. The zero
// value, an open registration's, is nobody a second begin could be told to be.
type enrollee struct {
	invite access.HashKey
	setup  string
	user   int64
}

func enrolleeOf(entry *pending) enrollee {
	d := entry.ticket.draft
	switch {
	case d == nil:
		return enrollee{user: entry.user.ID}
	case d.via == ViaInvite:
		return enrollee{invite: d.token.Key()}
	case d.via == ViaSetup:
		return enrollee{setup: entry.user.Username}
	}
	return enrollee{}
}

func newShownSecrets() *shownSecrets {
	return &shownSecrets{byName: map[string]shownSecret{}, byOwner: map[enrollee]string{}}
}

// begin is the secret an enrolment of who, at their RecoveryGeneration, starts
// with: the one named shows live for both, or a new one. named is then the name to give the browser, zero
// where it has it or nothing is remembered.
func (t *shownSecrets) begin(who enrollee, generation uint64, named access.Secret, now time.Time) (secret []byte, name access.Secret) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.byName[named.Reveal()]; ok && who != (enrollee{}) && e.owner == who && e.generation == generation && now.Before(e.until) {
		return []byte(e.secret.Reveal()), access.Secret{}
	}
	secret = totp.NewSecret()
	t.forgetLocked(who)
	if who == (enrollee{}) || !t.roomLocked(now) {
		return secret, access.Secret{}
	}
	id := newPendingID()
	t.byName[id] = shownSecret{secret: access.NewSecret(string(secret)), owner: who, generation: generation, until: now.Add(ticketLifetime)}
	t.byOwner[who] = id
	return secret, access.NewSecret(id)
}

// forget ends who's entry: they have finished, or signed out.
func (t *shownSecrets) forget(who enrollee) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.forgetLocked(who)
}

func (t *shownSecrets) forgetLocked(who enrollee) {
	delete(t.byName, t.byOwner[who])
	delete(t.byOwner, who)
}

func (t *shownSecrets) roomLocked(now time.Time) bool {
	if len(t.byName) >= maxShown {
		t.pruneLocked(now)
	}
	return len(t.byName) < maxShown
}

func (t *shownSecrets) prune(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
}

func (t *shownSecrets) pruneLocked(now time.Time) {
	over := func(e shownSecret) bool { return !now.Before(e.until) }
	maps.DeleteFunc(t.byOwner, func(_ enrollee, id string) bool { return over(t.byName[id]) })
	maps.DeleteFunc(t.byName, func(_ string, e shownSecret) bool { return over(e) })
}
