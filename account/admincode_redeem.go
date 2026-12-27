package account

import (
	"context"
	"errors"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/ratelimit"
)

// AdminCodeResult is a redeemed admin code's answer, by the code's answer
// and the account as the redemption read it: Link, or the account's
// Username with the set-credential step or none.
type AdminCodeResult struct {
	// Pending is the set-credential step a LostEverything code opens, and a
	// LostSecondFactor code of an account left with no password; nil with
	// Link false is the password sign-in as Username on this browser.
	Pending *Pending
	// DeviceCookie is the granted cookie to set; zero with Link false keeps
	// the browser's own, already the account's.
	DeviceCookie access.Secret
	// Username is the redeemed account's name.
	Username string
	// Link is a link code: nothing was spent, and its one use is its single
	// sign-on recovery.
	Link bool
}

// RedeemAdminCode redeems code over a secure c. A value that is no code is
// a *MalformedError, counting nothing; a miss, an expired or a spent code
// access.ErrTokenInvalid, or past its IP key's misses AdminCodeMiss's refusal.
// A link code answers Link, spending nothing, whatever single sign-on's state
// (its recovery start judges that). Any other code is redeemed under its
// user's lock (redeemLocked): a full pending table keeps it; a miss in its
// Update (answerIn) is charged as a lookup miss and keeps it, unless the
// code's kind decided it; a store error once that write staged spends it.
func (s *Service) RedeemAdminCode(ctx context.Context, c Client, code access.Secret) (AdminCodeResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return AdminCodeResult{}, err
	}
	digest, ok := admincode.Parse(code.Reveal())
	if !ok {
		return AdminCodeResult{}, &MalformedError{Field: fieldCode}
	}
	hit := s.codes.find(digest, s.now())
	switch {
	case hit == nil:
		return AdminCodeResult{}, s.codeMiss(c)
	case hit.link:
		return AdminCodeResult{Link: true}, nil
	}
	return s.redeemLocked(ctx, &box, c, r, &redemption{code: *hit, page: pageOrigin(c)})
}

// redemption is one redemption: the code found, the page it came from, and
// what its write's last run read and decided.
type redemption struct {
	entry *pending // the set-credential step's ticket; nil for the name's sign-in
	page  access.Origin
	user  access.User
	code  adminCode
}

// lockCode waits for userID's per-user lock (Service.codeLocks), which
// orders the user's issues and redemptions, until ctx ends; unlock
// releases it.
func (s *Service) lockCode(ctx context.Context, userID int64) (unlock func(), err error) {
	if s.hooks.codeLockWait != nil {
		s.hooks.codeLockWait(ctx, userID)
	}
	return s.codeLocks.Lock(ctx, userID)
}

// lockHeld takes c's user's per-user lock while the table still holds c
// unexpired, so a redemption that takes it after another one spent c, or
// after an issue replaced c, misses: access.ErrTokenInvalid. Every exit but
// the hand-over releases the lock, a panic included.
func (s *Service) lockHeld(ctx context.Context, c *adminCode) (unlock func(), err error) {
	release, err := s.lockCode(ctx, c.user)
	if err != nil {
		return nil, err
	}
	defer func() {
		if unlock == nil {
			release()
		}
	}()
	if s.codes.find(c.digest, s.now()) == nil {
		return nil, access.ErrTokenInvalid
	}
	return release, nil
}

// codeMiss charges one admin-code miss to c's IP key and answers it:
// access.ErrTokenInvalid, or the limiter's refusal past its window.
func (s *Service) codeMiss(c Client) error { //nolint:gocritic // hugeParam: the request's Client
	if err := s.limiter.AdminCodeMiss(ratelimit.IPKey(c.IP())); err != nil {
		return err
	}
	return access.ErrTokenInvalid
}

// redeemLocked is red's redemption under its user's per-user lock while the
// table holds its code (lockHeld): the pending place the set-credential
// step may need (a full table refuses), redeemIn's write committed into
// box, then the cookie c's browser keeps or is granted, the step's place
// filled and its ticket bound to that cookie. A write the store may hold
// spends the code, a panic after it included (storage rule 10), as does
// the Update's kindError; any other refusal keeps it. A place no ticket
// fills goes back.
func (s *Service) redeemLocked(ctx context.Context, box *outbox, c Client, r opRules, red *redemption) (out AdminCodeResult, err error) { //nolint:gocritic // hugeParam: the request's Client and the operation's one Rules value
	unlock, err := s.lockHeld(ctx, &red.code)
	switch {
	case errors.Is(err, access.ErrTokenInvalid):
		return AdminCodeResult{}, s.codeMiss(c)
	case err != nil:
		return AdminCodeResult{}, err
	}
	defer unlock()
	var slot *pendingSlot
	if red.code.lost != LostNothing {
		if slot, err = s.pending.reserve(purposeSignIn, red.code.user, s.now()); err != nil {
			return AdminCodeResult{}, err
		}
	}
	defer slot.release()
	var written outcome
	defer func() {
		if written.held() {
			s.codes.spend(red.code.user, red.code.digest)
		}
	}()
	err = s.commitFrom(ctx, box, addressOf(c), &written, func(tx Tx, j *journal) error { return s.redeemIn(ctx, tx, j, r, red) })
	if kindRefused(err) != nil {
		s.codes.spend(red.code.user, red.code.digest)
	}
	switch {
	case errors.Is(err, access.ErrTokenInvalid):
		return AdminCodeResult{}, s.codeMiss(c)
	case err != nil:
		return AdminCodeResult{}, err
	}
	cookie, binding := s.limiter.GrantedCookie(ratelimit.UserKey(red.user.ID), red.user.DeviceGeneration, c.Device)
	out = AdminCodeResult{Username: red.user.Username, DeviceCookie: cookie}
	if red.entry != nil {
		red.entry.ticket.binding = binding
		out.Pending = red.entry.answer(slot.fill(*red.entry, s.now()))
	}
	return out, nil
}

// redeemIn is a redemption's deciding write: red's user read in tx and
// answerIn's test, whose refusal it answers; then EventAdminCodeRedeemed
// and, for a code that opens the set-credential step, its ticket, which
// carries the code's digest and the user's RecoveryGeneration.
func (s *Service) redeemIn(ctx context.Context, tx Tx, j *journal, r opRules, red *redemption) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	red.entry = nil
	u, found, err := tx.UserByID(ctx, red.code.user)
	switch {
	case err != nil:
		return err
	case !found:
		return refuse(access.ErrTokenInvalid)
	}
	methods, err := s.answerIn(ctx, tx, r, &red.code, codeUse{user: u, offered: r.passkeyOffered(red.page)})
	if err != nil {
		return err
	}
	j.addDetail(Event{Kind: EventAdminCodeRedeemed, At: s.now(), UserID: u.ID}, string(red.code.lost))
	red.user = *u
	if !red.code.signsIn(u) {
		t := ticket{next: NextSetCredential, methods: methods, digest: u.PasswordHash.Key(), code: red.code.digest, generation: u.RecoveryGeneration, page: red.page}
		red.entry = &pending{user: *u, ticket: t}
	}
	return nil
}
