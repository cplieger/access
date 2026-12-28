package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/holds"
)

// Hold registers a held request (a wait, a stream, a WebSocket) acting as
// p, checks it as [Authenticator.Recheck] does, or for a [HoldLifetimer]'s
// lifetime, and runs admit, the route's required check, at once and every
// [Config.HoldRecheck], writing nothing; serve it as q, what the first
// check answered. held, ctx's child, ends with a cause matching
// [ErrHoldEnded], wrapping the refusal, or alone once a recheck answers
// another role, owner flag or scope set, or the session's cookie changed since
// and the one of this request is over, so the page connects again with its new
// one; a registration a change ends is
// retried once, unless its check cannot see that change: then the request
// has to authenticate again. release, safe to repeat, frees its [Config.MaxHolds] place.
func (a *Authenticator) Hold(ctx context.Context, p Principal, admit func(Principal) error) (held context.Context, q Principal, release func(), err error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if admit == nil {
		return nil, Principal{}, nil, errors.New("access: Hold: nil admit")
	}
	if p.since == 0 { // built by the app: a change from here on counts
		p.since = a.holds.Now()
	}
	h, q, err := a.register(ctx, p, admit)
	if errors.Is(err, ErrHoldEnded) && ctx.Err() == nil {
		// The change committed before its scan, so this check reads it, or
		// the registry refuses what no check reads.
		h, q, err = a.register(ctx, p, admit)
	}
	if err != nil {
		return nil, Principal{}, nil, err
	}
	return h.held, q, h.release, nil
}

// register is one registration of p: its hold and the principal its check
// answered, or the refusal, which is the held context's cause once that is
// done, so a scan's end outranks the store read it cut short.
func (a *Authenticator) register(ctx context.Context, p Principal, admit func(Principal) error) (*hold, Principal, error) { //nolint:gocritic // hugeParam: as Hold
	until, done := a.lifetimeOf(&p)
	h := &hold{a: a, admit: admit, lifetime: done != nil}
	h.held, h.cancel = context.WithCancelCause(ctx)
	h.entry = &holds.Entry{
		Cancel: h.cancel, Credential: holdCredential(&p), UserID: userOf(&p), ViaPrevious: p.viaPrevious,
		Since: p.since, Unchecked: p.source == sourceExternal,
	}
	if refused := a.holds.Register(h.entry, a.cfg.MaxHolds); refused != holds.Registered {
		h.cancel(nil)
		if refused == holds.Ended {
			return nil, Principal{}, ErrHoldEnded
		}
		return nil, Principal{}, ErrTooManyHolds
	}
	context.AfterFunc(h.held, h.release) // a scan ends held alone; the timer must stop with it
	q, err := h.check(p)
	if err == nil && q.viaPrevious != p.viaPrevious {
		// Rotated since p was granted. Checked once more behind the mark, so a
		// first use of the new secret either finds the mark or is read here.
		a.holds.Mark(h.entry, q.viaPrevious)
		q, err = h.check(q)
	}
	if err == nil && h.lifetime && !until.IsZero() && (q.AbsoluteDeadline.IsZero() || until.Before(q.AbsoluteDeadline)) {
		q.AbsoluteDeadline = until
	}
	if err == nil {
		err = h.admits(&q, done)
	}
	if cause := context.Cause(h.held); cause != nil {
		err = cause
	}
	if err != nil {
		h.release()
		return nil, Principal{}, err
	}
	h.mu.Lock()
	h.p = q // q is the caller's to change, so the rechecks compare with copies
	h.p.User, h.p.Rights = q.User.Clone(), slices.Clone(q.Rights)
	h.arm(a.sessions.now())
	h.mu.Unlock()
	if h.lifetime {
		go h.endOn(done)
	}
	return h, q, nil
}

// isClosed reports whether done is closed; a nil one never is.
func isClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// EndHolds ends every hold acting as user userID before it returns, with the
// cause [ErrHoldEnded] alone, which [ErrorFor] does not map. Call it after
// the commit that narrows your own authorization of that user. A request that
// authenticated before the call, and so may have read your rule before it, is
// not held after it. It waits on no handler. The bypass acts as user 0.
func (a *Authenticator) EndHolds(userID int64) { a.holds.EndUser(userID, true, ErrHoldEnded) }

// lifetimeOf is the HoldLifetimer lifetime of a custom principal no
// Rechecker checks, or a nil done, so that Recheck checks p or refuses it
// with ErrNotRecheckable. A Rechecker is asked first.
func (a *Authenticator) lifetimeOf(p *Principal) (until time.Time, done <-chan struct{}) {
	if p.source != sourceExternal {
		return time.Time{}, nil
	}
	if _, ok := a.cfg.Verifier.(Rechecker); ok {
		return time.Time{}, nil
	}
	hl, ok := a.cfg.Verifier.(HoldLifetimer)
	if !ok {
		return time.Time{}, nil
	}
	if until, done, ok = hl.HoldLifetime(*p); !ok {
		return time.Time{}, nil
	}
	return until, done
}

// hold is one held request and the one timer that checks it again or ends
// it at its next deadline.
type hold struct {
	held   context.Context
	a      *Authenticator
	entry  *holds.Entry
	admit  func(Principal) error
	cancel context.CancelCauseFunc
	timer  *time.Timer
	p      Principal
	mu     sync.Mutex
	done   bool
	// lifetime marks a principal held for its verifier's lifetime, which
	// nothing rechecks.
	lifetime bool
}

// admits is the refusal of q, checked and about to be held for h's user and,
// when done is not nil, for the lifetime it ends.
func (h *hold) admits(q *Principal, done <-chan struct{}) error {
	if q.cookieOver { // since the request was let in
		return ErrHoldEnded
	}
	if err := lapse(q, h.a.sessions.now(), true); err != nil {
		return err
	}
	if err := h.admit(*q); err != nil {
		return err
	}
	if userOf(q) != h.entry.UserID || isClosed(done) {
		return holdEnded(ErrUnauthenticated)
	}
	return nil
}

// check is p checked again: by Recheck, or for a lifetime hold by grant
// alone. It takes at most one HoldRecheck and never outlasts p's absolute
// deadline, so a store that does not answer keeps no hold open.
func (h *hold) check(p Principal) (Principal, error) { //nolint:gocritic // hugeParam: p is the caller's copy, as Recheck takes it
	if h.lifetime {
		return h.a.grant(p)
	}
	now := h.a.sessions.now()
	end := now.Add(h.a.cfg.HoldRecheck)
	if !p.AbsoluteDeadline.IsZero() && p.AbsoluteDeadline.Before(end) {
		end = p.AbsoluteDeadline
	}
	ctx, cancel := context.WithTimeout(h.held, end.Sub(now))
	defer cancel()
	q, err := h.a.Recheck(ctx, p)
	if err != nil {
		if lapsed := lapse(&p, h.a.sessions.now(), false); lapsed != nil {
			err = lapsed
		}
	}
	return q, err
}

// endOn ends the hold once done closes, and returns once the hold is over.
func (h *hold) endOn(done <-chan struct{}) {
	select {
	case <-done:
		h.end(holdEnded(ErrUnauthenticated))
	case <-h.held.Done():
	}
}

func (h *hold) release() {
	h.mu.Lock()
	h.done = true
	if h.timer != nil {
		h.timer.Stop()
	}
	h.mu.Unlock()
	h.a.holds.Release(h.entry)
	h.cancel(nil)
}

// end ends the hold with cause.
func (h *hold) end(cause error) {
	h.cancel(cause)
	h.release()
}

// holdEnded is the cause a hold ends with: ErrHoldEnded wrapping refusal.
func holdEnded(refusal error) error { return fmt.Errorf("%w: %w", ErrHoldEnded, refusal) }

// fire is the timer's run: past the absolute deadline it ends the hold from
// the deadline it holds; otherwise it rechecks, ends a hold whose view
// changed, and re-arms from after the recheck's reads.
func (h *hold) fire() {
	now := h.a.sessions.now()
	h.mu.Lock()
	p, done := h.p, h.done
	h.mu.Unlock()
	if done {
		return
	}
	if err := lapse(&p, now, false); err != nil {
		h.end(holdEnded(err))
		return
	}
	q, err := h.check(p)
	if err == nil {
		err = lapse(&q, h.a.sessions.now(), true)
	}
	if err == nil {
		err = h.admit(q)
	}
	if err != nil {
		h.end(holdEnded(err))
		return
	}
	if !sameView(&p, &q) {
		h.end(ErrHoldEnded)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.p = q
	h.arm(h.a.sessions.now())
}

// sameView reports whether granted q is granted p's user, with p's owner flag
// and rights, the inputs of what a held request may show its reader, over a
// cookie that still works: a copy of an old one keeps no stream.
func sameView(p, q *Principal) bool {
	return !q.cookieOver && p.User.ID == q.User.ID && p.User.Owner == q.User.Owner && sameRights(p.User.Rights, q.User.Rights) && sameRights(p.Rights, q.Rights)
}

// arm sets the timer for the earliest of the next recheck and h.p's
// deadlines; h.mu is held.
func (h *hold) arm(now time.Time) {
	if h.done {
		return
	}
	next := now.Add(h.a.cfg.HoldRecheck)
	for _, d := range []time.Time{h.p.IdleDeadline, h.p.AbsoluteDeadline} {
		if !d.IsZero() && d.Before(next) {
			next = d
		}
	}
	h.timer = time.AfterFunc(next.Sub(now), h.fire)
}

// lapse is p's refusal at now once its absolute deadline, or with idle its
// idle one, is reached, or nil. A recheck passes a session at its idle
// deadline itself, which would re-arm the timer at the same instant.
func lapse(p *Principal, now time.Time, idle bool) error {
	switch {
	case !p.AbsoluteDeadline.IsZero() && !now.Before(p.AbsoluteDeadline):
	case idle && !p.IdleDeadline.IsZero() && !now.Before(p.IdleDeadline):
	default:
		return nil
	}
	switch p.source {
	case sourceSession:
		return failreason.Wrap(errSessionExpired, failreason.SessionExpired)
	case sourceAPIKey:
		reason := failreason.KeyExpired
		if p.viaPrevious && p.AbsoluteDeadline.Equal(p.keyOverlapUntil) {
			reason = failreason.KeyRetired
		}
		return keyRefusal(p.KeyID, ErrInvalidAPIKey, reason)
	default:
		return ErrUnauthenticated
	}
}

// holdCredential names what p's holds count against: its session, its key
// whichever secret was presented, the bypass, or a custom principal's method
// and user.
func holdCredential(p *Principal) string {
	switch p.source {
	case sourceSession:
		return holds.SessionCredential(p.SessionID)
	case sourceAPIKey:
		return holds.KeyCredential(p.KeyID)
	case sourceBypass:
		return "b"
	default:
		return "x:" + string(p.Method) + ":" + strconv.FormatInt(userOf(p), 10)
	}
}

// userOf is the ID of the user p acts as, or 0 for none.
func userOf(p *Principal) int64 {
	if p.User == nil {
		return 0
	}
	return p.User.ID
}
