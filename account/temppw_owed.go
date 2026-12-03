package account

import (
	"context"
	"crypto/rand"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cplieger/access"
)

// owedRetry is how long Shutdown waits between two rounds of settling the
// owed cancellations, so a store that is recovering is not hammered.
const owedRetry = 250 * time.Millisecond

// owedCancels holds, per user, the cancellation of a temporary password a
// plain step 1 verified (oweVerified), until a write deleting that record
// commits; while held, no step redeems that secret. oweCancel, the user's
// next step 1 or admin link (owedHeadIn, settleOwedNamed), the sweep or
// Shutdown settles it (settleOwedIn); a restart forgets it. Every put and
// drop runs under the name's lock (Service.names), or a settlement's drop
// could remove a newer comparison's entry.
type owedCancels struct {
	m  map[int64]owedCancel
	mu sync.Mutex
}

// owedCancel is one user's owed cancellation: the hash of the verified
// record, the canonical name whose lock (Service.names) a settlement holds,
// and the occurrence its entry records whichever request settles it: a
// random operation ID, which finds an entry an unconfirmed write stored
// (LogStore.LogEntryByOperation), and the verifying request's time,
// address and user agent.
type owedCancel struct {
	at        time.Time
	hash      access.Hash
	ip        netip.Addr
	name      string
	op        string
	userAgent string
}

// put records userID's owed cancellation, replacing an older one.
func (o *owedCancels) put(userID int64, e *owedCancel) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[int64]owedCancel{}
	}
	o.m[userID] = *e
}

// holds reports whether userID's entry owes hash.
func (o *owedCancels) holds(userID int64, hash access.Hash) bool {
	e, ok := o.get(userID)
	return ok && e.hash.Equal(hash)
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

// dropIf drops userID's entry while it owes hash, so a write deleting an
// older record never drops a newer comparison's entry.
func (o *owedCancels) dropIf(userID int64, hash access.Hash) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if e, ok := o.m[userID]; ok && e.hash.Equal(hash) {
		delete(o.m, userID)
	}
}

// entries is a copy of every entry.
func (o *owedCancels) entries() map[int64]owedCancel {
	o.mu.Lock()
	defer o.mu.Unlock()
	return maps.Clone(o.m)
}

// verifyStep1 is verifyCounted for a's step 1 on c, then oweVerified.
func (s *Service) verifyStep1(ctx context.Context, c Client, a *passwordAttempt, canonical string, password access.Secret) error { //nolint:gocritic // hugeParam: the request's Client
	if err := s.verifyCounted(ctx, a, canonical, password, !a.res.Trusted()); err != nil {
		return err
	}
	s.oweVerified(a, c, canonical)
	return nil
}

// oweVerified is the head of a step 1 whose compare verified a's temporary
// password, for a caller holding canonical's lock: it keeps in a.prior the
// entry owed before this step, which owedHeadIn settles, and on a plain c
// owes a.verified's cancellation from here on, so an exit short of a
// committed deletion (an error, a panic, an ended ctx) leaves it refused.
func (s *Service) oweVerified(a *passwordAttempt, c Client, canonical string) { //nolint:gocritic // hugeParam: the request's Client
	if !a.viaTemporary {
		return
	}
	a.prior, a.priorOwed = s.owed.get(a.user.ID)
	if !c.Secure {
		a.owing = owedCancel{at: s.now(), hash: a.verified, ip: c.IP(), name: canonical, op: rand.Text(), userAgent: sanitizeUserAgent(c.UserAgent)}
		s.owed.put(a.user.ID, &a.owing)
	}
}

// burned is answer, the refusal of a's plain step whose Update deletes the
// verified temporary password and, when resets, clears a's failure record;
// oweCancel answers it should that Update fail and a settlement commit.
func (a *passwordAttempt) burned(answer error, resets bool) error {
	a.burnAnswer, a.burnResets = answer, resets
	return answer
}

// oweCancel is PasswordLogin's answer cause when a's plain step ended with
// its cancellation still owed, for a caller holding the name's lock: it is
// settled at once in an Update of its own, whose commit answers the burn's
// refusal (burned) if the step decided one, else cause. A failed settlement
// answers cause and logs one ERROR naming the account.
func (s *Service) oweCancel(ctx context.Context, c Client, a *passwordAttempt, cause error) error { //nolint:gocritic // hugeParam: the request's Client
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		if err := s.settleOwedIn(ctx, tx, j, a.user.ID, &a.owing); err != nil || !a.burnResets {
			return err
		}
		return a.resetIn(ctx, tx, j, s.now())
	})
	if err != nil {
		s.logger().Error("account: a temporary password verified over plain HTTP could not be cancelled; it is refused from now on, "+
			"but a restart before a store write settles it leaves it live: issue a new temporary password", "user_id", a.user.ID, "err_class", errClass(err))
		return cause
	}
	if a.burnAnswer != nil {
		return a.burnAnswer
	}
	return cause
}

// pendStep1Temporary is pendTemporary behind owedHeadIn of a.prior, for u
// whose temporary password rec verified: a refusal of an owed cancellation
// answers first and clears a's failure record, as the cancellation it
// stands for does; reenabled is resetFailures' answer.
func (s *Service) pendStep1Temporary(ctx context.Context, tx Tx, j *journal, r opRules, c Client, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword, full error) (entry *pending, refused error, reenabled bool, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	if refused, err = s.owedHeadIn(ctx, tx, j, u.ID, rec.Hash, &a.prior, a.priorOwed); err != nil {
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
// holding canonical's lock, a step whose own owed cancellation no commit
// dropped answers oweCancel, and any other answer settles the name's owed
// cancellation still held, if any, in an Update of its own.
func (s *Service) owedAfterStep1(ctx context.Context, c Client, canonical string, a *passwordAttempt, err error) error { //nolint:gocritic // hugeParam: the request's Client
	switch {
	case a == nil:
		return err
	case !a.owing.hash.IsZero() && s.owed.holds(a.user.ID, a.owing.hash):
		return s.oweCancel(ctx, c, a, err)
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
// settles e, userID's cancellation owed before the step when ok, in that
// Update, and answers ErrTemporaryPasswordExposed when e is temporary's
// own, which the step cancels and never redeems.
func (s *Service) owedHeadIn(ctx context.Context, tx Tx, j *journal, userID int64, temporary access.Hash, e *owedCancel, ok bool) (refused, err error) {
	if !ok {
		return nil, nil
	}
	if err := s.settleOwedIn(ctx, tx, j, userID, e); err != nil {
		return nil, err
	}
	if temporary.Equal(e.hash) {
		return ErrTemporaryPasswordExposed, nil
	}
	return nil, nil
}

// settleOwedIn is the write of e, userID's owed cancellation. It always
// journals one entry of e's occurrence (journal.addOwed, kind from
// owedEntryIn), so its commit makes durable whatever the store published
// without confirming (store rule 10). The entry goes once tx commits,
// unless a newer comparison owes another hash by then.
func (s *Service) settleOwedIn(ctx context.Context, tx Tx, j *journal, userID int64, e *owedCancel) error {
	hash := e.hash
	j.afterCommit(func() { s.owed.dropIf(userID, hash) })
	kind, err := owedEntryIn(ctx, tx, userID, e)
	if err != nil {
		return err
	}
	j.addOwed(Event{Kind: kind, At: e.at, UserID: userID, Plain: true}, e)
	return nil
}

// owedEntryIn deletes the record holding e's hash and answers the kind of
// the entry that records e's settlement: EventTemporaryPasswordUsed for that
// deletion, or with no record left and no entry of e's operation stored;
// else EventTemporaryPasswordReconciled (another hash, as after a new
// issue; no user; the use entry already stored).
func owedEntryIn(ctx context.Context, tx Tx, userID int64, e *owedCancel) (EventKind, error) {
	_, found, err := tx.UserByID(ctx, userID)
	switch {
	case err != nil:
		return "", err
	case !found:
		return EventTemporaryPasswordReconciled, nil
	}
	rec, held, err := tx.TemporaryPasswordByUserID(ctx, userID)
	switch {
	case err != nil:
		return "", err
	case held && !rec.Hash.Equal(e.hash):
		return EventTemporaryPasswordReconciled, nil
	case held:
		return EventTemporaryPasswordUsed, tx.DeleteTemporaryPassword(ctx, userID)
	}
	_, logged, err := tx.LogEntryByOperation(ctx, e.op)
	switch {
	case err != nil:
		return "", err
	case logged:
		return EventTemporaryPasswordReconciled, nil
	}
	return EventTemporaryPasswordUsed, nil
}

// settleOwed settles e, userID's owed cancellation, in an Update of its own
// made by o, for a caller holding e.name's lock.
func (s *Service) settleOwed(ctx context.Context, o origin, userID int64, e *owedCancel) error { //nolint:gocritic // hugeParam: the change's one origin
	return s.change(ctx, o, func(tx Tx, j *journal) error { return s.settleOwedIn(ctx, tx, j, userID, e) })
}

// settleOwedNamed settles the owed cancellation of the user named
// canonical, if any, for a caller holding that name's lock; a failure is
// logged and stays owed.
func (s *Service) settleOwedNamed(ctx context.Context, o origin, canonical string) { //nolint:gocritic // hugeParam: the change's one origin
	id, e, ok := s.owed.named(canonical)
	if !ok {
		return
	}
	if err := s.settleOwed(ctx, o, id, &e); err != nil && ctx.Err() == nil {
		s.logger().Warn("account: settling a temporary password's owed cancellation failed; it stays refused and is retried", "user_id", id, "err_class", errClass(err))
	}
}

// sweepOwedCancels is the sweep's owed-cancellation leg: settleOwedRound,
// whose first failure it logs.
func (s *Service) sweepOwedCancels(ctx context.Context) {
	if _, err := s.settleOwedRound(ctx); err != nil && ctx.Err() == nil {
		s.logger().Warn("account: settling an owed temporary-password cancellation failed; retrying next tick", "err_class", errClass(err))
	}
}

// settleOwedRound settles each owed cancellation under its name's lock, in
// an Update of its own, in user ID order; one account's failure stops none
// of the others, and a done ctx ends the round. It answers how many stay
// owed and the first failure.
func (s *Service) settleOwedRound(ctx context.Context) (left int, err error) {
	for _, id := range slices.Sorted(maps.Keys(s.owed.entries())) {
		if ctx.Err() != nil {
			break
		}
		if settleErr := s.settleOwedLocked(ctx, id); settleErr != nil && err == nil {
			err = settleErr
		}
	}
	return len(s.owed.entries()), err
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
	return s.settleOwed(ctx, origin{}, userID, &e)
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
		s.logger().Error("account: Shutdown left a cancellation owed: a temporary password verified over plain HTTP may remain live after a restart; "+
			"issue a new temporary password", "user_id", id)
	}
}
