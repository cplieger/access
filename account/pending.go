package account

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// pendingDimension is the RefusedError dimension of every full in-memory
// table.
const pendingDimension = "pending"

const (
	defaultMaxPending = 10000
	// maxPendingSignIns bounds the pending sign-ins of existing users,
	// which only a correct first factor creates.
	maxPendingSignIns = 10000
	// maxEnrolments bounds the TOTP enrolments begun from a session.
	maxEnrolments = 10000
	// maxDrafts bounds the drafts of setup and invite acceptance, which
	// only a token holder creates.
	maxDrafts = 1000
	// maxRegistrationDrafts bounds the drafts of registration, which anyone
	// creates, in a list of their own so they fill no token holder's.
	maxRegistrationDrafts = 1000
	// ticketLifetime is a pending sign-in's and an enrolment's life; it
	// covers installing an authenticator app.
	ticketLifetime = 10 * time.Minute
)

// pendingPurpose is the begin call or step an entry came from; a later
// call takes only an entry of its own purpose.
type pendingPurpose int

const (
	purposeAddPasskey pendingPurpose = iota + 1
	purposeStepUp
	purposeSignIn       // a pending sign-in of an existing user
	purposeSecondFactor // a passkey assertion as a pending sign-in's second step
	purposeEnrolTOTP    // a TOTP enrolment a session began
	purposeEnrolPasskey // a passkey registration as a pending sign-in's enrolment
	purposeDraft        // a pending sign-in of an account setup or an invite creates at its finish
	purposeSetPasskey   // a passkey registration as a NextSetCredential step
	// purposeRegistration is the passkey ceremony of a registration.
	purposeRegistration
	// purposeRegistrationDraft is a pending sign-in of an account a
	// registration creates at its finish.
	purposeRegistrationDraft
)

// pendingList is one of the cache's lists. Each has one lifetime, so its
// oldest entry is at its head, and its own cap, and refuses a newcomer
// while full, so no one's entry is lost to another's begins. An owned list
// holds one entry per owner and purpose.
type pendingList int

const (
	// listRegistration is anonymous (passkey registration begins); the
	// per-IP Request limit bounds how fast one address fills it.
	listRegistration pendingList = iota
	listOwnedCeremony
	listSignIn
	listEnrolment
	listDraft
	// listRegistrationDraft is anonymous, as listRegistration is.
	listRegistrationDraft
	numLists
)

func (p pendingPurpose) list() pendingList {
	switch p {
	case purposeAddPasskey, purposeStepUp:
		return listOwnedCeremony
	case purposeSignIn:
		return listSignIn
	case purposeEnrolTOTP:
		return listEnrolment
	case purposeDraft:
		return listDraft
	case purposeRegistrationDraft:
		return listRegistrationDraft
	default: // purposeRegistration; a ticket's ceremony is in no list
		return listRegistration
	}
}

// owner is whom an owned list's entry belongs to: its user, or for a draft
// the token it spends, zero for a setup that asked for none, of which only
// one is in flight at a time.
type owner struct {
	token   access.HashKey
	user    int64
	purpose pendingPurpose
}

// ownerOf is v's owner when p's list is owned.
func (p pendingPurpose) ownerOf(v *pending) (owner, bool) {
	switch p {
	case purposeSignIn, purposeEnrolTOTP, purposeAddPasskey, purposeStepUp:
		return owner{purpose: p, user: v.user.ID}, true
	case purposeDraft:
		return owner{purpose: p, token: v.ticket.draft.token.Key()}, true
	default:
		return owner{}, false
	}
}

// isTicket reports whether p's entries are pending sign-ins, which a
// ticket names and every step reads.
func (p pendingPurpose) isTicket() bool {
	return p == purposeSignIn || p == purposeDraft || p == purposeRegistrationDraft
}

// pending is what a begin call or a step leaves for the next.
type pending struct {
	ceremony wiring.Ceremony
	enrol    enrolment
	// ticketID is the pending sign-in a second-factor ceremony was begun
	// for.
	ticketID access.Secret
	// proof is what an add-passkey ceremony's begin proved, nil when it
	// took no proof.
	proof *heldProof
	// sessionID is the session a session's own entry was begun on: a TOTP
	// enrolment, adding a passkey or a passkey step-up.
	sessionID string
	user      access.User // the ceremony's user, or the ticket's user (a draft's has ID zero)
	ticket    ticket
}

// ownedBy reports whether v is p's own session's entry, which alone
// finishes it.
func (v *pending) ownedBy(p *access.Principal) bool {
	return v.user.ID == p.User.ID && v.sessionID == p.SessionID
}

// enrolment is a TOTP enrolment's state between its begin and its finish,
// from a session or inside a pending sign-in.
type enrolment struct {
	issued time.Time
	secret access.Secret
}

type pendingEntry struct {
	expires    time.Time
	prev, next *pendingEntry
	// ceremony is a pending sign-in's one passkey ceremony, and parent that
	// ceremony's ticket: it is in no list, and it ends with its ticket.
	ceremony, parent *pendingEntry
	id               string
	value            pending
	owner            owner
	purpose          pendingPurpose
	owned            bool
}

// entryList is one list, oldest first, threaded through its entries.
// reserved counts the places pendingSlots hold for owners with no entry
// listed, which count toward max.
type entryList struct {
	head, tail       *pendingEntry
	lifetime         time.Duration
	n, max, reserved int
}

func (l *entryList) full() bool { return l.n+l.reserved >= l.max }

// refusal is a full list's answer at now: retry when its earliest entry
// expires, or after reservedRetry when it holds no entry, only reserved
// places.
func (l *entryList) refusal(now time.Time) error {
	retry := reservedRetry
	if l.head != nil {
		retry = l.head.expires.Sub(now)
	}
	return &ratelimit.RefusedError{Dimension: pendingDimension, RetryAfter: retry}
}

// pendingCache holds the begun ceremonies and the pending sign-ins, one
// list per pendingList, with an owned list's entries indexed by owner, so a
// begin finds its owner's earlier entry and a credential change drops a
// user's pending sign-in without a scan.
type pendingCache struct {
	byID    map[string]*pendingEntry
	byOwner map[owner]*pendingEntry
	// holds is each owner's one live pendingSlot.
	holds map[owner]*pendingSlot
	lists [numLists]entryList
	mu    sync.Mutex
}

// newPendingCache bounds each ceremony list at maxCeremonies.
func newPendingCache(maxCeremonies int) *pendingCache {
	c := &pendingCache{byID: make(map[string]*pendingEntry), byOwner: make(map[owner]*pendingEntry), holds: make(map[owner]*pendingSlot)}
	c.lists[listRegistration] = entryList{lifetime: access.PasskeyCeremonyTimeout, max: maxCeremonies}
	c.lists[listOwnedCeremony] = entryList{lifetime: access.PasskeyCeremonyTimeout, max: maxCeremonies}
	c.lists[listSignIn] = entryList{lifetime: ticketLifetime, max: maxPendingSignIns}
	c.lists[listEnrolment] = entryList{lifetime: ticketLifetime, max: maxEnrolments}
	c.lists[listDraft] = entryList{lifetime: ticketLifetime, max: maxDrafts}
	c.lists[listRegistrationDraft] = entryList{lifetime: ticketLifetime, max: maxRegistrationDrafts}
	return c
}

// newPendingID is a fresh 256-bit random entry ID.
func newPendingID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+); it crashes the program instead
	return hex.EncodeToString(b)
}

// put stores v under a new ID for its list's lifetime from now, after
// that list's expired entries go. In an owned list v replaces its owner's
// earlier entry of purpose or takes the place its owner's slot holds. A
// newcomer to a full list is refused with a *ratelimit.RefusedError
// retrying when the earliest entry expires.
func (c *pendingCache) put(purpose pendingPurpose, v pending, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.putLocked(purpose, v, now)
}

// resume is put, but the live entry of purpose that v's owner began on v's
// session is the answer, with a lifetime of its own from now: a phone drops a
// page while its person is in another app, and the page then begins again. It is
// not once the owner has another password: whoever was cut off by that change may
// have begun it with a copy of the session's cookie, and would know the secret.
func (c *pendingCache) resume(purpose pendingPurpose, v pending, now time.Time) (string, pending, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := purpose.list()
	c.pruneListLocked(l, now)
	o, _ := purpose.ownerOf(&v)
	if e := c.byOwner[o]; e != nil && e.value.sessionID == v.sessionID && e.value.user.PasswordHash.Equal(v.user.PasswordHash) {
		c.unlinkLocked(e)
		e.expires = now.Add(c.lists[l].lifetime)
		c.linkLocked(e)
		return e.id, e.value, nil
	}
	id, err := c.putLocked(purpose, v, now)
	return id, v, err
}

func (c *pendingCache) putLocked(purpose pendingPurpose, v pending, now time.Time) (string, error) {
	l := purpose.list()
	e := newEntry(purpose, v, now, c.lists[l].lifetime)
	c.pruneListLocked(l, now)
	list := &c.lists[l]
	switch earlier, mine := c.byOwner[e.owner]; {
	case e.owned && mine:
		c.unlinkLocked(earlier)
	case e.owned && c.holds[e.owner] != nil: // e takes the place its owner's slot holds
	case list.full():
		return "", list.refusal(now)
	}
	c.linkLocked(e)
	return e.id, nil
}

// newEntry is v's entry of purpose under a new ID, expiring lifetime after
// now.
func newEntry(purpose pendingPurpose, v pending, now time.Time, lifetime time.Duration) *pendingEntry {
	e := &pendingEntry{id: newPendingID(), purpose: purpose, value: v, expires: now.Add(lifetime)}
	e.owner, e.owned = purpose.ownerOf(&e.value)
	return e
}

// linkLocked keeps e's list in expiry order: pruning and a full list's
// refusal read its head as the earliest expiry.
func (c *pendingCache) linkLocked(e *pendingEntry) {
	list := &c.lists[e.purpose.list()]
	if e.owned {
		c.byOwner[e.owner] = e
		c.shareLocked(e, true)
	}
	c.byID[e.id] = e
	after := list.tail
	for after != nil && after.expires.After(e.expires) {
		after = after.prev
	}
	e.prev = after
	if after != nil {
		e.next, after.next = after.next, e
	} else {
		e.next, list.head = list.head, e
	}
	if e.next != nil {
		e.next.prev = e
	} else {
		list.tail = e
	}
	list.n++
}

// pendingSlot is the place held in an owned list for one owner's entry, so
// a step spends a single-use credential only once its entry is sure to fit.
// An owner holds one slot at a time. While the owner's entry is listed the
// slot shares its place, since the fill replaces that entry; otherwise it
// counts a place of its own (counted). fill or release ends it; a nil
// slot's release does nothing.
type pendingSlot struct {
	c       *pendingCache
	owner   owner
	held    bool
	counted bool
}

// reservedRetry is the refusal's RetryAfter while every place in a list is
// held and none filled, or while the owner's own slot is held: a place is
// held only for its step's one Update.
const reservedRetry = time.Second

// reserve holds the place of userID's entry of purpose in its owned list.
// It refuses with a *ratelimit.RefusedError a second slot of the same owner
// while the first is held, retrying after reservedRetry, and a newcomer
// while the list is full, retrying when its earliest entry expires.
func (c *pendingCache) reserve(purpose pendingPurpose, userID int64, now time.Time) (*pendingSlot, error) {
	l := purpose.list()
	key := owner{purpose: purpose, user: userID}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneListLocked(l, now)
	list := &c.lists[l]
	_, mine := c.byOwner[key]
	switch {
	case c.holds[key] != nil:
		return nil, &ratelimit.RefusedError{Dimension: pendingDimension, RetryAfter: reservedRetry}
	case !mine && list.full():
		return nil, list.refusal(now)
	}
	sl := &pendingSlot{c: c, owner: key, held: true, counted: !mine}
	if sl.counted {
		list.reserved++
	}
	c.holds[key] = sl
	return sl, nil
}

// fill stores v, the entry sl was held for, under a new ID and ends sl. It
// replaces v's owner's earlier entry and never refuses: the held place
// counted toward the cap since reserve.
func (sl *pendingSlot) fill(v pending, now time.Time) string {
	e := newEntry(sl.owner.purpose, v, now, sl.c.lists[sl.owner.purpose.list()].lifetime)
	c := sl.c
	c.mu.Lock()
	defer c.mu.Unlock()
	sl.endLocked()
	if earlier, mine := c.byOwner[e.owner]; mine {
		c.unlinkLocked(earlier)
	}
	c.linkLocked(e)
	return e.id
}

// release gives sl's place back unless fill used it.
func (sl *pendingSlot) release() {
	if sl == nil {
		return
	}
	sl.c.mu.Lock()
	defer sl.c.mu.Unlock()
	sl.endLocked()
}

func (sl *pendingSlot) endLocked() {
	if !sl.held {
		return
	}
	sl.held = false
	delete(sl.c.holds, sl.owner)
	if sl.counted {
		sl.c.lists[sl.owner.purpose.list()].reserved--
	}
}

// shareLocked moves the held slot of e's owner, if any, onto e's place, or
// back to a place of its own when shares is false and e was the owner's
// entry: an owner's entry and slot together count one place.
func (c *pendingCache) shareLocked(e *pendingEntry, shares bool) {
	sl := c.holds[e.owner]
	if sl == nil || sl.counted != shares {
		return
	}
	sl.counted = !shares
	if shares {
		c.lists[e.purpose.list()].reserved--
	} else {
		c.lists[e.purpose.list()].reserved++
	}
}

// replace stores v in place of oldID's live pending sign-in, whose purpose
// and owner v keeps; the old entry goes with its ceremony. false, storing
// nothing, when oldID's has ended, so a ticket a credential change or a new
// step 1 ended is never brought back. A full list never refuses it.
func (c *pendingCache) replace(oldID string, v pending, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.byID[oldID]
	if !ok || !old.purpose.isTicket() || !now.Before(old.expires) {
		return "", false
	}
	e := newEntry(old.purpose, v, now, c.lists[old.purpose.list()].lifetime)
	c.unlinkLocked(old)
	c.linkLocked(e)
	return e.id, true
}

// putOnTicket stores v, a passkey ceremony of purpose begun for ticketID's
// live pending sign-in, as that ticket's one ceremony, replacing an earlier
// one; false when the ticket is gone. The ceremony lasts
// access.PasskeyCeremonyTimeout from now and never past its ticket's expiry,
// and it ends with its ticket, so the ticket lists bound it.
func (c *pendingCache) putOnTicket(ticketID string, purpose pendingPurpose, v pending, now time.Time) (string, bool) {
	e := &pendingEntry{id: newPendingID(), purpose: purpose, value: v, expires: now.Add(access.PasskeyCeremonyTimeout)}
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.byID[ticketID]
	if !ok || !t.purpose.isTicket() || !now.Before(t.expires) {
		return "", false
	}
	if t.expires.Before(e.expires) {
		e.expires = t.expires
	}
	if t.ceremony != nil {
		c.unlinkLocked(t.ceremony)
	}
	e.parent, t.ceremony = t, e
	c.byID[e.id] = e
	return e.id, true
}

// take removes id's entry of purpose and returns it when it has not expired
// at now, so every ceremony ID is used once. An entry of another purpose,
// and a pending sign-in, is left in place.
func (c *pendingCache) take(id string, purpose pendingPurpose, now time.Time) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byID[id]
	if !ok || e.purpose != purpose || e.purpose.isTicket() {
		return pending{}, false
	}
	c.unlinkLocked(e)
	if !now.Before(e.expires) {
		return pending{}, false
	}
	return e.value, true
}

// peek returns id's entry when it is of purpose and not expired at now,
// leaving it in place. A pending sign-in comes back with its own copy of
// the methods.
func (c *pendingCache) peek(id string, purpose pendingPurpose, now time.Time) (pending, bool) {
	return c.peekIf(id, now, func(p pendingPurpose) bool { return p == purpose })
}

// peekTicket is peek of id's pending sign-in, of an existing user or a
// draft.
func (c *pendingCache) peekTicket(id string, now time.Time) (pending, bool) {
	return c.peekIf(id, now, pendingPurpose.isTicket)
}

func (c *pendingCache) peekIf(id string, now time.Time, of func(pendingPurpose) bool) (pending, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byID[id]
	if !ok || !of(e.purpose) || !now.Before(e.expires) {
		return pending{}, false
	}
	v := e.value
	v.ticket.methods = slices.Clone(v.ticket.methods)
	return v, true
}

// enrolOnTicket is the enrolment of id's live pending sign-in: the one begun
// before, as resume keeps a session's, or else e. ok reports a live one.
func (c *pendingCache) enrolOnTicket(id string, e enrolment, now time.Time) (begun enrolment, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.byID[id]
	if !ok || !entry.purpose.isTicket() || !now.Before(entry.expires) {
		return enrolment{}, false
	}
	if entry.value.enrol.secret.IsZero() {
		entry.value.enrol = e
	}
	return entry.value.enrol, true
}

// drop removes id's entry, if any.
func (c *pendingCache) drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byID[id]; ok {
		c.unlinkLocked(e)
	}
}

// markFailed records that id's pending sign-in met its first refused
// second step, reporting whether this call is the first; false for an
// entry that is gone.
func (c *pendingCache) markFailed(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byID[id]
	if !ok || e.purpose != purposeSignIn || e.value.ticket.failed {
		return false
	}
	e.value.ticket.failed = true
	return true
}

// unmarkFailed undoes markFailed when the security log refused its entry,
// so the next refusal journals it.
func (c *pendingCache) unmarkFailed(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byID[id]; ok && e.purpose == purposeSignIn {
		e.value.ticket.failed = false
	}
}

// dropUser removes userID's pending sign-in, if any.
func (c *pendingCache) dropUser(userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byOwner[owner{purpose: purposeSignIn, user: userID}]; ok {
		c.unlinkLocked(e)
	}
}

// prune drops every entry expired at now.
func (c *pendingCache) prune(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for l := range numLists {
		c.pruneListLocked(l, now)
	}
}

// pruneListLocked walks l from its head, where the earliest expiry is
// (linkLocked), so the first live entry ends the walk.
func (c *pendingCache) pruneListLocked(l pendingList, now time.Time) {
	for h := c.lists[l].head; h != nil && !now.Before(h.expires); h = c.lists[l].head {
		c.unlinkLocked(h)
	}
}

// unlinkLocked removes e, and a ticket's ceremony with it.
func (c *pendingCache) unlinkLocked(e *pendingEntry) {
	delete(c.byID, e.id)
	if e.parent != nil {
		e.parent.ceremony, e.parent = nil, nil
		return
	}
	if e.ceremony != nil {
		c.unlinkLocked(e.ceremony)
	}
	list := &c.lists[e.purpose.list()]
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		list.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		list.tail = e.prev
	}
	e.prev, e.next = nil, nil
	list.n--
	if e.owned && c.byOwner[e.owner] == e {
		delete(c.byOwner, e.owner)
		c.shareLocked(e, false)
	}
}
