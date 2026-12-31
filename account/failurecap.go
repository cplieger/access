package account

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// hashing is the part of *access.Hasher account reaches, only through
// hashShares. It is an interface so a test can count or stall the hasher's
// work at its boundary.
type hashing interface {
	Hash(ctx context.Context, password string) (access.Hash, error)
	HashAnonymous(ctx context.Context, password string) (access.Hash, error)
	Reserve(ctx context.Context) (hashPermit, error)
	ReserveAnonymous(ctx context.Context) (hashPermit, error)
}

// hashPermit is the part of *access.HashPermit the operations call: every
// compare runs under one.
type hashPermit interface {
	Verify(password string, encoded access.Hash) (ok, needsRehash bool, err error)
	Release()
}

// hasherOf adapts *access.Hasher to hashing. Its methods name a
// reservation's results before passing them on: accesshttp's error census
// reads explicit arguments only and refuses a spread call.
type hasherOf struct{ *access.Hasher }

func (h hasherOf) Reserve(ctx context.Context) (hashPermit, error) {
	p, err := h.Hasher.Reserve(ctx)
	return permitOf(p, err)
}

func (h hasherOf) ReserveAnonymous(ctx context.Context) (hashPermit, error) {
	p, err := h.Hasher.ReserveAnonymous(ctx)
	return permitOf(p, err)
}

// permitOf is a reservation's answer as a hashPermit: on an error, a nil
// interface, which a nil *access.HashPermit in it would not be.
func permitOf(p *access.HashPermit, err error) (hashPermit, error) {
	if err != nil {
		return nil, err
	}
	return p, nil
}

// backing is the protected share's admission: the success value of the check
// that admits the work (a session, a known browser, a verified password or
// proof, a token or ticket, a named pending identity, an operator). backs
// reports only that the value is set, so a zero value backs nothing, and a
// value set anywhere but its check would back work no check admitted.
type backing interface{ backs() bool }

// errUnbacked is the protected share's answer to a nil or unset backing.
var errUnbacked = errors.New("account: protected hash work without a check backing it")

// hashShares is the hasher as account's operations reach it: the anonymous
// share for work no check backs, the protected share only for a backing.
type hashShares struct{ h hashing }

// anonymous is a compare's permit in the anonymous share.
func (h hashShares) anonymous(ctx context.Context) (hashPermit, error) {
	return h.h.ReserveAnonymous(ctx)
}

// deriveAnonymous hashes password in the anonymous share.
func (h hashShares) deriveAnonymous(ctx context.Context, password string) (access.Hash, error) {
	hash, err := h.h.HashAnonymous(ctx, password)
	return derived(ctx, hash, err)
}

// backed is a compare's permit in the protected share for the work b backs,
// waiting as access.Hasher.Reserve does, or errUnbacked.
func (h hashShares) backed(ctx context.Context, b backing) (hashPermit, error) {
	if !backs(b) {
		return nil, errUnbacked
	}
	return h.h.Reserve(ctx)
}

// derive hashes password for the work b backs in the protected share, as
// access.Hasher.Hash does: a derivation runs Params alone, so it takes
// their cost, not a compare's share, which a heavier Previous set raises.
// Absent backing is errUnbacked.
func (h hashShares) derive(ctx context.Context, b backing, password string) (access.Hash, error) {
	if !backs(b) {
		return access.Hash{}, errUnbacked
	}
	hash, err := h.h.Hash(ctx, password)
	return derived(ctx, hash, err)
}

// derived is a derivation's answer: one whose ctx ended while it ran is
// access.ErrHashBusy wrapping that end, the answer the hasher gives a ctx
// ended before it, so no hash a gone client asked for reaches a write.
func derived(ctx context.Context, hash access.Hash, err error) (access.Hash, error) {
	if ctxErr := ctx.Err(); err == nil && ctxErr != nil {
		return access.Hash{}, fmt.Errorf("%w: %w", access.ErrHashBusy, ctxErr)
	}
	return hash, err
}

func backs(b backing) bool { return b != nil && b.backs() }

// untrustedRetry is the Retry-After of a refusal for a spent allowance: the
// woken prune refills it within about one store commit.
const untrustedRetry = time.Second

// passwordAttempt is one failure-counted password check, shared by
// sign-in, step-up and the current-password checks. It carries the durable
// count's result into the comparison and the success Update.
type passwordAttempt struct {
	// user is a's user as the count Update read it (userIn); nil for none.
	user *access.User
	res  *ratelimit.Reservation
	// anonymous is the anonymous hash permit nameAttempt took for a new
	// device's sign-in, which the comparison verifies under; nil for a known
	// browser and every other check, whose protected permit by backs.
	anonymous hashPermit
	by        backing
	verified  access.Hash // the stored hash the comparison verified
	rehash    access.Hash // the new hash at the hasher's parameters; zero for none
	// lockedAt is the LockedAt this attempt's own count set; zero when its
	// count set no lock.
	lockedAt time.Time
	tally
	// name is the canonical name a sign-in's count reads its user by.
	name string
	// temporary is user's live temporary password as the count read it, and
	// viaTemporary whether the compare verified it rather than PasswordHash.
	temporary access.TemporaryPassword
	// userID is its user's ID as read before the limiter, 0 for no user:
	// the attempt's key, which the count Update re-checks.
	userID int64
	// replaces is set when the success Update replaces or removes the hash,
	// so a rehash of the verified password would be derived for nothing.
	replaces bool
	// dormant is the stored SSO mode keeping user's local methods dormant, or a
	// password that rests under ownerOnly (Rules.OwnerPasswordsOnly), at the
	// count, which refuses the success Update and so its rehash.
	dormant, ownerOnly bool
	// signIn marks a password sign-in's step 1, which compares a live
	// temporary password before PasswordHash; no other check reads the record.
	signIn, liveTemp, viaTemporary bool
	// waiting is a sign-in on a name whose wait is not over: it counts nothing, and only a
	// live temporary password lets it in.
	waiting bool
	// stood marks a password whose own effects are committed already (resetVerified).
	stood bool
}

// newAttempt names res's record for the user whose ID is userID, as
// canonical resolved before the limiter, or for canonical when userID is 0:
// the password's tally.
func (s *Service) newAttempt(res *ratelimit.Reservation, userID int64, canonical string) *passwordAttempt {
	return &passwordAttempt{res: res, userID: userID, name: canonical, tally: s.tallyOf(res, userID, canonical, access.MethodPassword)}
}

// verifyCounted admits, counts and compares a's attempt, with an allowance
// slot when slot is set, then rehashes an old hash. nil means password
// verified against a.verified, and the caller's success Update settles
// a.res. Every other answer has settled a.res: Cancel before the count and
// when the store holds none of it (the standard's rule 12.2), Fail once the
// store may hold it. A panic settles by the same rule (countHold.end); one
// past the verified compare is the caller's, whose deferred Cancel acts.
func (s *Service) verifyCounted(ctx context.Context, a *passwordAttempt, password masked.Secret, slot bool) error {
	held := a.anonymous
	if held == nil {
		var err error
		if held, err = s.protectedFor(ctx, a.res, a.by); err != nil {
			return err
		}
	}
	permit, err := s.admitCount(ctx, a.res, slot, held)
	if err != nil {
		return err
	}
	defer permit.end()
	lockedBefore, unconfirmed, err := s.count(ctx, a, &permit.counted)
	switch {
	case unconfirmed:
		a.fail()
		return err
	case err != nil:
		permit.refund()
		a.res.Cancel()
		return err
	}
	hash, text, viaTemporary := a.compared(lockedBefore, password)
	if s.hooks.beforeVerify != nil {
		s.hooks.beforeVerify(ctx)
	}
	ok, needsRehash, err := permit.Verify(text, hash)
	switch {
	case errors.Is(err, access.ErrHashBusy):
		a.fail()
		return err
	case err != nil:
		s.reportUnverifiable("access.password.hash_unknown", a.user.ID, err)
		a.fail()
		return ErrInvalidCredentials
	case !ok:
		a.fail()
		return a.wrongPassword(lockedBefore)
	}
	a.verified, a.viaTemporary = hash, viaTemporary
	permit.handOff()
	if s.hooks.afterVerify != nil {
		s.hooks.afterVerify(ctx)
	}
	if needsRehash && !a.dormant && !viaTemporary {
		s.rehash(ctx, a, text)
	}
	return nil
}

// fail settles a's reservation as a failure, in the account's window too unless its name
// waits.
func (a *passwordAttempt) fail() {
	if a.waiting {
		a.res.FailUncounted()
		return
	}
	a.res.Fail()
}

// wrongPassword is a's answer for a password that did not verify:
// ErrInvalidCredentials, carrying for the audit why no password could
// verify when the account's window refused, the record was locked before or its name
// waits.
func (a *passwordAttempt) wrongPassword(lockedBefore bool) error {
	switch {
	case a.waiting:
		return failreason.Wrap(ErrInvalidCredentials, failreason.AccountWaiting)
	case a.res.Masked():
		return failreason.Wrap(ErrInvalidCredentials, failreason.AccountLimited)
	case lockedBefore:
		return failreason.Wrap(ErrInvalidCredentials, failreason.MethodLocked)
	}
	return ErrInvalidCredentials
}

// compared is the one hash a's compare verifies, with the text it
// verifies: a live temporary password's, against password in its normalised
// form; else PasswordHash, password as typed; else the
// zero hash, which fails after the same derivations. A masked or waiting attempt
// compares no other password, and neither does a sign-in with a
// dormant one, or a right one would take longer to be refused than a wrong one. The
// temporary password works all the same: it is drawn at random, so nobody guesses it, and
// an admin gives it to somebody whom an attack keeps out.
func (a *passwordAttempt) compared(lockedBefore bool, password masked.Secret) (hash access.Hash, text string, viaTemporary bool) {
	text = password.Reveal()
	u := a.user
	switch {
	case u == nil || !u.Enabled || lockedBefore:
		return access.Hash{}, text, false
	case a.liveTemp:
		return a.temporary.Hash, crockford.Normalize(text), true
	case a.res.Masked() || a.waiting || a.signIn && a.dormant:
		return access.Hash{}, text, false
	}
	return u.PasswordHash, text, false
}

// unverifiableKey is one ERROR reportUnverifiable logs: its message and
// the user whose stored hash it names.
type unverifiableKey struct {
	msg    string
	userID int64
}

// reportUnverifiable logs msg at ERROR for userID's stored hash of a set
// the hasher does not run, once per message and user in the Service's
// life: a write on every such attempt would time that arm apart from a
// wrong secret's (the standard's rule 1.7).
func (s *Service) reportUnverifiable(msg string, userID int64, err error) {
	if _, seen := s.unverifiable.LoadOrStore(unverifiableKey{msg: msg, userID: userID}, struct{}{}); !seen {
		s.logger().Error(msg, "user_id", userID, "error", err, "detail", "the hasher does not know the settings this hash was made with; list them in HasherConfig.Previous until the person has a new one")
	}
}

// rehash derives a's verified password at the hasher's parameters for the
// success Update, unless that Update replaces the hash anyway. A busy
// budget or an ended ctx skips it; the next sign-in retries.
func (s *Service) rehash(ctx context.Context, a *passwordAttempt, password string) {
	if a.replaces {
		return
	}
	var err error
	if a.rehash, err = s.hashes.derive(ctx, a, password); err != nil {
		s.logger().Debug("access.password.rehash_skipped", "error_type", errclass.Of(err), "detail", "the next sign-in tries again")
	}
}

// backs reports whether a's password verified (verifyCounted), which backs
// its rehash and the replacement a change derives.
func (a *passwordAttempt) backs() bool { return a != nil && !a.verified.IsZero() }

// countHold is what a counted check holds from its admission to its
// answer: the hash permit, the allowance slot an untrusted attempt took,
// which refund gives back when the store holds none of the count, and the
// reservation, which end settles unless handOff passed it on.
type countHold struct {
	hashPermit
	res       *ratelimit.Reservation
	allowance *allowance
	gen       uint64
	slot      bool
	counted   bool // the store may hold the check's count (countUpdate)
	handed    bool
}

// end releases h's permit and settles h's reservation unless handOff passed
// it on: Fail once the store may hold the count, else Cancel with the slot
// given back, as before a count. Every answer settles the reservation and
// the slot first, so only a panic leaves end anything to do.
func (h *countHold) end() {
	h.Release()
	switch {
	case h.handed:
	case h.counted:
		h.res.Fail()
	default:
		h.refund()
		h.res.Cancel()
	}
}

// handOff passes h's reservation to the caller once the check verified: a
// panic from then on settles as the caller's Cancel, and its success Update
// settles it otherwise.
func (h *countHold) handOff() { h.handed = true }

// refund gives h's allowance slot back, once: the interval's budget bounds
// counted attempts, and this one counted nothing. A nil h holds none.
func (h *countHold) refund() {
	if h != nil && h.slot {
		h.slot = false
		h.allowance.give(h.gen)
	}
}

// protectedFor is a protected hash permit, which b backs, for res's
// counted check; a refusal cancels res, counting nothing.
func (s *Service) protectedFor(ctx context.Context, res *ratelimit.Reservation, b backing) (hashPermit, error) {
	permit, err := s.hashes.backed(ctx, b)
	if err != nil {
		res.Cancel()
		return nil, err
	}
	return permit, nil
}

// admitCount holds permit, the compare's hash permit its caller took, then
// an allowance slot when slot is set, refusing before anything is written.
// Only a ctx still live once both are held keeps them; every other exit, a
// panic included, releases permit, gives back a slot it took and cancels
// res.
func (s *Service) admitCount(ctx context.Context, res *ratelimit.Reservation, slot bool, permit hashPermit) (*countHold, error) {
	h := &countHold{hashPermit: permit, res: res, allowance: s.allowance}
	handed := false
	defer func() {
		if !handed {
			h.refund()
			permit.Release()
			res.Cancel()
		}
	}()
	if slot {
		gen, ok := s.allowance.take()
		if !ok {
			return nil, &ratelimit.RefusedError{Dimension: "untrusted", RetryAfter: untrustedRetry}
		}
		h.gen, h.slot = gen, true
	}
	if s.hooks.admitted != nil {
		s.hooks.admitted(ctx)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, busy(ctxErr)
	}
	handed = true
	return h, nil
}

// busy is a counted attempt ctx ended before its compare: access.ErrHashBusy
// carrying ctx's error, as a wait for the hash budget answers.
func busy(ctxErr error) error { return fmt.Errorf("%w: %w", access.ErrHashBusy, ctxErr) }

// count is one countUpdate reading a's user (userIn), the stored SSO mode, at
// a sign-in the user's temporary password, and a's record, then writing the
// record with its Revision advanced, so every arm makes the same calls and
// a write no store can skip as unchanged. Only an unmasked attempt
// on the user a was keyed on, whose name waits for nothing, adds one, locking at FailureCap; a sign-in
// whose name now resolves to another user, a rename meanwhile, keeps no user and
// so compares as none. A known browser's adds one on the browser instead. It
// reports whether the record was already locked, or the browser ended;
// *counted is countUpdate's.
func (s *Service) count(ctx context.Context, a *passwordAttempt, counted *bool) (lockedBefore, unconfirmed bool, err error) {
	unconfirmed, err = s.countUpdate(ctx, counted, func(tx Tx) error {
		a.user, a.lockedAt, a.dormant, a.waiting, a.began, lockedBefore = nil, time.Time{}, false, false, false, false
		a.temporary, a.liveTemp = access.TemporaryPassword{}, false
		u, found, readErr := a.userIn(ctx, tx)
		if readErr != nil {
			return readErr
		}
		mode, rec, readErr := s.countReads(ctx, tx, a, u, found)
		if readErr != nil {
			return readErr
		}
		if a.known() {
			lockedBefore, readErr = s.countOnBrowser(ctx, tx, a, u, mode)
			return readErr
		}
		rec.FailureRef = a.ref
		rec.Revision++
		if idOf(u, found) != a.userID {
			return tx.PutAuthFailure(ctx, rec)
		}
		lockedBefore = rec.Locked
		a.waiting = a.signIn && !rec.waitUntil(s.now()).IsZero()
		if !a.res.Masked() && !a.waiting {
			s.addTo(a, &rec)
		}
		if found {
			a.user, a.dormant = u, a.rests(u, mode)
		}
		return tx.PutAuthFailure(ctx, rec)
	})
	return lockedBefore, unconfirmed, err
}

// addTo adds a's one failure to rec, locking it at FailureCap. The first one that begins a
// wait is for the sweep to report.
func (s *Service) addTo(a *passwordAttempt, rec *FailureCount) {
	rec.Count++
	rec.LastAt = s.stamp()
	if rec.Count == attackFrom && !rec.Locked && !rec.Unreported {
		rec.Unreported, a.began = true, true
	}
	if rec.Count >= FailureCap && !rec.Locked {
		rec.Locked, rec.LockedAt, rec.Unreported = true, s.stamp(), true
		a.lockedAt = rec.LockedAt
	}
}

// countOnBrowser is count's one try on a's known browser, on u unless a's user
// goes by another name now. It reports whether the browser has just ended.
func (s *Service) countOnBrowser(ctx context.Context, tx Tx, a *passwordAttempt, u *access.User, mode SSOMode) (ended bool, err error) {
	if u == nil || u.ID != a.userID {
		return false, nil
	}
	a.user, a.dormant = u, a.rests(u, mode)
	stands, err := s.tryIn(ctx, tx, &a.tally)
	return !stands, err
}

// rests is a.dormant for u under the stored mode.
func (a *passwordAttempt) rests(u *access.User, mode SSOMode) bool {
	return mode.dormantFor(u) || a.ownerOnly && !isOwner(u)
}

// userIn is the count's read of a's user inside tx: a sign-in's by the name
// typed, an own check's by its ID, so a rename meanwhile keeps an own check
// on its user.
func (a *passwordAttempt) userIn(ctx context.Context, tx Tx) (*access.User, bool, error) {
	if a.signIn {
		return userByName(ctx, tx, a.name)
	}
	return tx.UserByID(ctx, a.userID)
}

// countUpdate runs a count's fn in one Update, as update does. *counted
// is set once fn's last run returned nil: from then on the store may hold
// fn's writes, which a panic in that run's fn never staged (rule 5).
// unconfirmed reports an error after that, when the store may have
// published them (storage rule 10).
func (s *Service) countUpdate(ctx context.Context, counted *bool, fn func(tx Tx) error) (unconfirmed bool, err error) {
	err = s.update(ctx, func(tx Tx) error {
		*counted = false
		fnErr := fn(tx)
		*counted = fnErr == nil
		return fnErr
	})
	return err != nil && *counted, err
}

// countReads is count's reads after the name's user u: at a sign-in its
// temporary password, the stored SSO mode and a's record, zero when none.
func (s *Service) countReads(ctx context.Context, tx Tx, a *passwordAttempt, u *access.User, found bool) (SSOMode, FailureCount, error) {
	if err := s.readTemporary(ctx, tx, a, u, found); err != nil {
		return 0, FailureCount{}, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return 0, FailureCount{}, err
	}
	rec, err := failureIn(ctx, tx, a.ref)
	return mode, rec, err
}

// failureIn is ref's record in tx, zero when the store found none: rule 1
// pins found alone, not the value beside it.
func failureIn(ctx context.Context, tx Tx, ref FailureRef) (FailureCount, error) {
	rec, found, err := tx.AuthFailure(ctx, ref)
	if !found {
		return FailureCount{}, err
	}
	return rec, err
}

// readTemporary reads, at a sign-in, the live temporary password of the
// name's user u, user ID 0 when found is false, so an unknown name costs the
// same read.
func (s *Service) readTemporary(ctx context.Context, tx Tx, a *passwordAttempt, u *access.User, found bool) error {
	if !a.signIn {
		return nil
	}
	var id int64
	if found {
		id = u.ID
	}
	rec, held, err := tx.TemporaryPasswordByUserID(ctx, id)
	if err != nil {
		return err
	}
	a.temporary, a.liveTemp = rec, held && rec.ExpiresAt.After(s.now())
	return nil
}

// resetFailures is every counted method's reset, inside a correct secret's
// success Update. A known browser's takes back its own try alone (takeBackIn),
// and never the count new browsers share (OWASP, "Slow Down Online Guessing
// Attacks with Device Cookies"). That record goes when unlocked or locked at
// lockedAt, the LockedAt the step's own count stamped; another attempt's
// lock stays, at Count 0. It reports an own lock the sweep had reported,
// which the caller journals through addReenabled.
func resetFailures(ctx context.Context, tx Tx, t *tally, lockedAt time.Time) (reenabled bool, err error) {
	if t.known() {
		return false, takeBackIn(ctx, tx, t)
	}
	ref := t.ref
	rec, found, err := tx.AuthFailure(ctx, ref)
	switch {
	case err != nil || !found:
		return false, err
	case rec.Locked && (lockedAt.IsZero() || !rec.LockedAt.Equal(lockedAt)):
		rec.FailureRef, rec.Count, rec.LastAt = ref, 0, time.Time{}
		return false, tx.PutAuthFailure(ctx, rec)
	}
	if rec.Unreported && !rec.Locked && !t.began {
		// Its person has not heard of the attack yet, and the right password may be from
		// whoever tried them all.
		rec.FailureRef, rec.Count = ref, 0
		return false, tx.PutAuthFailure(ctx, rec)
	}
	return rec.Locked && !rec.Unreported, tx.DeleteAuthFailure(ctx, ref)
}

// addReenabled journals, when reenabled, the EventMethodReenabled of the
// reported lock resetFailures cleared from ref, by actor at at.
func (j *journal) addReenabled(reenabled bool, ref FailureRef, at time.Time, actor EventActor) {
	if reenabled {
		j.add(Event{Kind: EventMethodReenabled, At: at, UserID: actor.UserID, Method: ref.Method, Actor: actor})
	}
}

// signInActor is the time and actor of an entry a sign-in journals for u:
// its session sess, or u alone at now when no session was written.
func (s *Service) signInActor(u *access.User, sess *access.Session) (time.Time, EventActor) {
	if sess == nil {
		return s.now(), EventActor{UserID: u.ID}
	}
	return sess.CreatedAt, EventActor{UserID: u.ID, SessionID: sess.ID}
}

// commitVerified is the head of every verified password's success Update:
// it goes on only while a's user is still stored, enabled and holding the
// verified hash (else ErrInvalidCredentials, writing nothing), writes the
// rehash, and runs resetFailures on a's record, both unless resetVerified has. It
// returns the user as stored and resetFailures' answer.
func commitVerified(ctx context.Context, tx Tx, a *passwordAttempt) (*access.User, bool, error) {
	u, found, err := tx.UserByID(ctx, a.user.ID)
	switch {
	case err != nil:
		return nil, false, err
	case !found || !u.Enabled || !u.PasswordHash.Equal(a.verified):
		return nil, false, refuse(ErrInvalidCredentials)
	case a.stood:
		return u, false, nil
	}
	if !a.rehash.IsZero() {
		u.PasswordHash = a.rehash
		if updateErr := tx.UpdateUser(ctx, u); updateErr != nil {
			return nil, false, updateErr
		}
	}
	reenabled, err := resetFailures(ctx, tx, &a.tally, a.lockedAt)
	if err != nil {
		return nil, false, err
	}
	return u, reenabled, nil
}
