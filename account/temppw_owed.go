package account

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/cplieger/access"
)

// owedRetry is how long Shutdown waits between two rounds of settling the
// owed cancellations, so a store that is recovering is not hammered.
const owedRetry = 250 * time.Millisecond

// owedCancels holds, per user, the cancellation of a temporary password
// sent over plain HTTP whose Update did not commit. While an entry is held
// no step redeems that secret; oweCancel's own Update, the user's next
// step 1 or admin link (owedHeadIn, settleOwedNamed), the sweep or Shutdown
// settles it (settleOwedIn). It is process memory, so a restart forgets an
// entry no settlement committed. Every put and drop of a user's entry runs
// under its name's lock (Service.names); without it a settlement's drop
// could remove a newer failure's entry.
type owedCancels struct {
	m  map[int64]owedCancel
	mu sync.Mutex
}

// owedCancel is one user's owed cancellation: the hash of the record the
// failed Update would have deleted, and the canonical name whose lock
// (Service.names) a settlement holds.
type owedCancel struct {
	hash access.Hash
	name string
}

// put records userID's owed cancellation, replacing an older one.
func (o *owedCancels) put(userID int64, e owedCancel) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[int64]owedCancel{}
	}
	o.m[userID] = e
}

// get answers userID's owed cancellation.
func (o *owedCancels) get(userID int64) (owedCancel, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	e, ok := o.m[userID]
	return e, ok
}

// named answers the owed cancellation of the user named canonical.
func (o *owedCancels) named(canonical string) (int64, owedCancel, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id, e := range o.m {
		if e.name == canonical {
			return id, e, true
		}
	}
	return 0, owedCancel{}, false
}

// drop drops userID's entry.
func (o *owedCancels) drop(userID int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.m, userID)
}

// entries is a copy of every entry.
func (o *owedCancels) entries() map[int64]owedCancel {
	o.mu.Lock()
	defer o.mu.Unlock()
	return maps.Clone(o.m)
}

// cancels is answer, the refusal of a's step whose Update deletes rec and,
// when resets, clears a's failure record; on a plain c it marks that
// deletion as owed should the Update fail.
func (a *passwordAttempt) cancels(c Client, rec *access.TemporaryPassword, answer error, resets bool) error { //nolint:gocritic // hugeParam: the request's Client
	if !c.Secure {
		a.cancelling, a.cancelAnswer, a.cancelResets = rec.Hash, answer, resets
	}
	return answer
}

// oweCancel is PasswordLogin's answer when the Update that cancelled a's
// temporary password over plain HTTP failed with cause, for a caller
// holding canonical's lock: the cancellation is owed and settled at once
// in an Update of its own, which writes what the failed one would have and
// whose commit answers what the step would have. A failed settlement
// answers cause and logs one ERROR naming the account.
func (s *Service) oweCancel(ctx context.Context, c Client, canonical string, a *passwordAttempt, cause error) error { //nolint:gocritic // hugeParam: the request's Client
	e := owedCancel{hash: a.cancelling, name: canonical}
	s.owed.put(a.user.ID, e)
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		if err := s.settleOwedIn(ctx, tx, j, a.user.ID, e.hash); err != nil || !a.cancelResets {
			return err
		}
		return a.resetIn(ctx, tx, j, s.now())
	})
	if err != nil {
		s.logger().Error("account: a temporary password sent over plain HTTP could not be cancelled; it is refused from now on, "+
			"but a restart before a store write settles it leaves it live: issue a new temporary password", "user_id", a.user.ID, "err", err)
		return cause
	}
	return a.cancelAnswer
}

// pendStep1Temporary is pendTemporary behind owedHeadIn, for u whose
// temporary password rec verified: a refusal of an owed cancellation
// answers first and clears a's failure record, as the cancellation it
// stands for does; reenabled is resetFailures' answer.
func (s *Service) pendStep1Temporary(ctx context.Context, tx Tx, j *journal, r opRules, c Client, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword, full error) (entry *pending, refused error, reenabled bool, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	if refused, err = s.owedHeadIn(ctx, tx, j, u.ID, rec.Hash); err != nil {
		return nil, nil, false, err
	}
	if refused != nil {
		reenabled, err = resetFailures(ctx, tx, a.ref, a.lockedAt)
		return nil, refused, reenabled, err
	}
	return s.pendTemporary(ctx, tx, j, r, c, a, u, rec, full)
}

// owedAfterStep1 is PasswordLogin's answer to step 1 for canonical, which
// answered err; a is nil when the step held no lock. For a caller still
// holding canonical's lock, a plain cancellation whose Update failed
// answers oweCancel, and any other answer settles the name's owed
// cancellation still held, if any, in an Update of its own.
func (s *Service) owedAfterStep1(ctx context.Context, c Client, canonical string, a *passwordAttempt, err error) error { //nolint:gocritic // hugeParam: the request's Client
	switch {
	case a == nil:
		return err
	case !a.cancelling.IsZero() && errors.Is(err, access.ErrAuthBackend):
		return s.oweCancel(ctx, c, canonical, a, err)
	}
	s.settleOwedNamed(ctx, byClient(Actor{}, c), canonical)
	return err
}

// resetIn is resetFailures on a's record inside tx, journalling an own
// reported lock it cleared as of at.
func (a *passwordAttempt) resetIn(ctx context.Context, tx Tx, j *journal, at time.Time) error {
	reenabled, err := resetFailures(ctx, tx, a.ref, a.lockedAt)
	if err != nil {
		return err
	}
	j.addReenabled(reenabled, a.ref, at, EventActor{UserID: a.user.ID})
	return nil
}

// owedHeadIn is the head of the success Update of a step 1 or admin link
// for userID that verified the temporary password of hash temporary: it
// settles userID's owed cancellation in that Update, and answers
// ErrTemporaryPasswordExposed when the owed one is temporary's own, which
// the step cancels and never redeems.
func (s *Service) owedHeadIn(ctx context.Context, tx Tx, j *journal, userID int64, temporary access.Hash) (refused, err error) {
	e, ok := s.owed.get(userID)
	if !ok {
		return nil, nil
	}
	if err := s.settleOwedIn(ctx, tx, j, userID, e.hash); err != nil {
		return nil, err
	}
	if temporary.Equal(e.hash) {
		return ErrTemporaryPasswordExposed, nil
	}
	return nil, nil
}

// settleOwedIn is the write of userID's owed cancellation of hash: a record
// still holding hash is deleted, and with it or with no record
// EventTemporaryPasswordUsed (Plain) is journalled. With no record left the
// entry is the one write, and its commit makes durable a delete the store
// published without confirming (store rule 10). A record holding another
// hash, as after a new issue, or no user writes nothing. The entry goes
// once tx commits.
func (s *Service) settleOwedIn(ctx context.Context, tx Tx, j *journal, userID int64, hash access.Hash) error {
	j.afterCommit(func() { s.owed.drop(userID) })
	_, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found {
		return err
	}
	rec, held, err := tx.TemporaryPasswordByUserID(ctx, userID)
	switch {
	case err != nil:
		return err
	case held && !rec.Hash.Equal(hash):
		return nil
	case held:
		if err := tx.DeleteTemporaryPassword(ctx, userID); err != nil {
			return err
		}
	}
	j.add(Event{Kind: EventTemporaryPasswordUsed, At: s.now(), UserID: userID, Plain: true})
	return nil
}

// settleOwed settles e, userID's owed cancellation, in an Update of its own
// made by o, for a caller holding e.name's lock.
func (s *Service) settleOwed(ctx context.Context, o origin, userID int64, e owedCancel) error { //nolint:gocritic // hugeParam: the change's one origin
	return s.change(ctx, o, func(tx Tx, j *journal) error { return s.settleOwedIn(ctx, tx, j, userID, e.hash) })
}

// settleOwedNamed settles the owed cancellation of the user named
// canonical, if any, for a caller holding that name's lock; a failure is
// logged and stays owed.
func (s *Service) settleOwedNamed(ctx context.Context, o origin, canonical string) { //nolint:gocritic // hugeParam: the change's one origin
	id, e, ok := s.owed.named(canonical)
	if !ok {
		return
	}
	if err := s.settleOwed(ctx, o, id, e); err != nil && ctx.Err() == nil {
		s.logger().Warn("account: settling a temporary password's owed cancellation failed; it stays refused and is retried", "user_id", id, "err", err)
	}
}

// sweepOwedCancels is the sweep's owed-cancellation leg: each entry is
// settled under its name's lock in an Update of its own, and a failure
// ends the leg for this tick.
func (s *Service) sweepOwedCancels(ctx context.Context) {
	if _, err := s.settleOwedRound(ctx); err != nil && ctx.Err() == nil {
		s.logger().Warn("account: settling an owed temporary-password cancellation failed; retrying next tick", "err", err)
	}
}

// settleOwedRound settles each owed cancellation under its name's lock, in
// an Update of its own, stopping at the first failure or a done ctx. It
// answers how many stay owed and the failure.
func (s *Service) settleOwedRound(ctx context.Context) (left int, err error) {
	for id := range s.owed.entries() {
		if err := s.settleOwedLocked(ctx, id); err != nil {
			return len(s.owed.entries()), err
		}
	}
	return len(s.owed.entries()), nil
}

// settleOwedLocked takes userID's name lock and settles the entry owed then,
// the newest, if any.
func (s *Service) settleOwedLocked(ctx context.Context, userID int64) error {
	e, ok := s.owed.get(userID)
	if !ok {
		return nil
	}
	unlock, err := s.lockName(ctx, e.name)
	if err != nil {
		return err
	}
	defer unlock()
	if e, ok = s.owed.get(userID); !ok {
		return nil
	}
	return s.settleOwed(ctx, origin{}, userID, e)
}

// settleOwedAtShutdown settles every owed cancellation, a round every
// owedRetry, until none is left, or until ctx ends, which logs one ERROR
// per account still owed and answers ctx's error.
func (s *Service) settleOwedAtShutdown(ctx context.Context) error {
	for {
		if left, _ := s.settleOwedRound(ctx); left == 0 {
			return nil
		}
		t := time.NewTimer(owedRetry)
		select {
		case <-ctx.Done():
			t.Stop()
			s.logOwedLeft()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// logOwedLeft logs one ERROR per account whose cancellation is still owed.
func (s *Service) logOwedLeft() {
	for _, id := range slices.Sorted(maps.Keys(s.owed.entries())) {
		s.logger().Error("account: Shutdown left a cancellation owed: a temporary password sent over plain HTTP stays live after a restart; "+
			"issue a new temporary password", "user_id", id)
	}
}
