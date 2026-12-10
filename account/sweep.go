package account

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
)

// run is the cleanup sweep: one pass every interval, and the failure leg
// alone whenever the untrusted allowance is spent, until Shutdown cancels
// ctx, which keeps New's values for every store call.
func (s *Service) run(ctx context.Context) {
	defer close(s.done)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pass(ctx, s.sweep)
		case <-s.allowance.wake:
			s.pass(ctx, s.wokenFailures)
		}
	}
}

// pass runs one pass of the sweep, ending it at a panic from the app's
// store with one ERROR naming the panic (panicAttrs), so the next tick runs
// again: a panic no deferred call recovers ends the program (The Go
// Programming Language Specification, "Handling panics").
func (s *Service) pass(ctx context.Context, legs func(context.Context)) {
	defer func() {
		if v := recover(); v != nil {
			s.logger().Error("account: a sweep pass panicked and was ended; the next tick runs it again", panicAttrs(v)...)
		}
	}()
	legs(ctx)
}

// wokenFailures is the failure leg run alone on a spent allowance.
func (s *Service) wokenFailures(ctx context.Context) {
	s.logger().Info("account: untrusted allowance spent; failure-record sweep started")
	if s.sweepFailuresLogged(ctx) {
		s.logger().Info("account: failure-record sweep finished; untrusted allowance refilled")
	}
}

// sweep runs each leg on the tick's one now. A leg's store error is logged
// and retried on the next tick; Shutdown ends the pass between legs.
func (s *Service) sweep(ctx context.Context) {
	now := s.now()
	s.logger().Info("account: sweep started")
	sessions, _ := s.sweepSessions(ctx, now) // logged inside; a tick retries
	if ctx.Err() != nil {
		return
	}
	weak := s.sweepWeakSessions(ctx)
	if ctx.Err() != nil {
		return
	}
	tokens, err := s.store.CleanupExpiredOneTimeTokens(ctx, now)
	if err != nil {
		s.logger().Warn("account: expired-token sweep failed; retrying next tick", "err_class", errclass.Of(err))
	}
	s.pending.prune(now)
	if ctx.Err() != nil {
		return
	}
	keys := s.sweepRetiredKeySecrets(ctx, now)
	if ctx.Err() != nil {
		return
	}
	s.sweepFailuresLogged(ctx)
	if ctx.Err() != nil {
		return
	}
	registrations := s.sweepRegistrations(ctx, now)
	if ctx.Err() != nil {
		return
	}
	s.sweepLog(ctx, now)
	s.logger().Info("account: sweep finished", "sessions", sessions, "second_factor_sessions", weak, "tokens", tokens, "keys", keys, "registrations", registrations)
}

// sweepRegistrations deletes the accounts that have waited for approval
// longer than WaitingRegistrationLifetime at now, oldest first, each in its
// own Update through DeleteUser's cascade, journalling
// EventRegistrationExpired, so their names free up. It reads at most
// MaxSweepBatch at a time, again while a full read deleted some and ctx is
// live; a failed call ends the leg for this tick. It returns how many
// it deleted.
func (s *Service) sweepRegistrations(ctx context.Context, now time.Time) int {
	cutoff := now.Add(-WaitingRegistrationLifetime)
	deleted := 0
	for {
		waiting, err := s.store.UsersWaiting(ctx, MaxSweepBatch)
		if err != nil {
			s.logger().Warn("account: waiting-registration sweep failed; retrying next tick", "err_class", errclass.Of(err))
			return deleted
		}
		n, more := s.expireRegistrations(ctx, waiting, cutoff)
		deleted += n
		if !more || n == 0 || len(waiting) < MaxSweepBatch {
			return deleted
		}
	}
}

// expireRegistrations is one read's part of sweepRegistrations: it deletes
// waiting's accounts created before cutoff, oldest first, and reports how
// many it deleted and whether the leg may read again: false once it meets a
// younger account, a failed call or a done ctx.
func (s *Service) expireRegistrations(ctx context.Context, waiting []access.User, cutoff time.Time) (deleted int, more bool) {
	for i := range waiting {
		if !waiting[i].CreatedAt.Before(cutoff) {
			return deleted, false
		}
		gone, err := s.expireRegistration(ctx, waiting[i].ID, cutoff)
		if err != nil {
			s.logger().Warn("account: waiting-registration sweep failed; retrying next tick", "user_id", waiting[i].ID, "err_class", errclass.Of(err))
			return deleted, false
		}
		if gone {
			deleted++
		}
		if ctx.Err() != nil {
			return deleted, false
		}
	}
	return deleted, true
}

// expireRegistration deletes userID in one Update when it still waits for
// approval and was created before cutoff, reporting whether it did: an
// approval or a delete since the read leaves it alone.
func (s *Service) expireRegistration(ctx context.Context, userID int64, cutoff time.Time) (bool, error) {
	var gone bool
	err := s.change(ctx, origin{}, func(tx Tx, j *journal) error {
		gone = false
		u, found, err := tx.UserByID(ctx, userID)
		if err != nil || !found || !u.WaitingApproval || u.Enabled || !u.CreatedAt.Before(cutoff) {
			return err
		}
		if _, _, err := deleteUserCascade(ctx, tx, userID); err != nil {
			return err
		}
		j.add(Event{Kind: EventRegistrationExpired, At: s.now(), UserID: userID})
		gone = true
		return nil
	})
	if err == nil && gone {
		s.pending.dropUser(userID)
	}
	return gone, err
}

// sweepRetiredKeySecrets clears the previous secrets that no longer verify
// at now in calls of at most MaxSweepBatch, again while a call clears a
// full batch and ctx is live; a failed call ends the leg for this tick. It
// returns how many keys it cleared.
func (s *Service) sweepRetiredKeySecrets(ctx context.Context, now time.Time) int {
	cleared := 0
	for {
		n, err := s.store.ClearRetiredAPIKeySecrets(ctx, now, MaxSweepBatch)
		if err != nil {
			s.logger().Warn("account: retired key-secret sweep failed; retrying next tick", "err_class", errclass.Of(err))
			return cleared
		}
		cleared += n
		if n < MaxSweepBatch || ctx.Err() != nil {
			return cleared
		}
	}
}

// sweepSessions deletes the sessions expired at now in calls of at most
// MaxSweepBatch, reading Authenticator.Timeouts() before each call so a
// timeout lowered during a long drain applies from the next call, and emits
// each call's EventSessionsExpired before the next call. It calls again
// while a call returns a full batch; a failed call or an ended ctx ends the
// leg, earlier calls' events standing. It returns how many sessions it
// deleted, and the store's or ctx's error when it ended before a short batch.
func (s *Service) sweepSessions(ctx context.Context, now time.Time) (int, error) {
	deleted := 0
	for {
		refs, err := s.store.CleanupExpiredSessions(ctx, now, s.authn.Timeouts(), MaxSweepBatch)
		if err != nil {
			s.logger().Warn("account: expired-session sweep failed; retrying next tick", "err_class", errclass.Of(err))
			return deleted, err
		}
		deleted += len(refs)
		events := sessionsExpired(refs, now)
		for i := range events {
			s.deliver(events[i])
		}
		if len(refs) < MaxSweepBatch {
			return deleted, nil
		}
		if s.hooks.betweenSessionCalls != nil {
			s.hooks.betweenSessionCalls(ctx)
		}
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
	}
}

// sweepExpired is the expired-session leg on its own, which the
// Authenticator runs before it applies a raised timeout: ErrServiceClosed
// once Shutdown began, else sweepSessions' error.
func (s *Service) sweepExpired(ctx context.Context) error {
	if s.closed.Load() {
		return ErrServiceClosed
	}
	_, err := s.sweepSessions(ctx, s.now())
	return err
}

// sweepWeakSessions ends, while Rules.RequireSecondFactor holds, every
// session whose sign-in proved no second factor, in one Update per user
// holding one, which re-reads the rule and the sessions and journals
// EventUserSessionsRevoked with LogDetailSecondFactorRule. A failed call
// ends the leg for this tick. It returns how many sessions it ended.
func (s *Service) sweepWeakSessions(ctx context.Context) int {
	if !s.secondFactorRequired() {
		return 0
	}
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		s.logger().Warn("account: second-factor session sweep failed; retrying next tick", "err_class", errclass.Of(err))
		return 0
	}
	ended := 0
	for i := range users {
		sessions, err := s.store.SessionsByUserID(ctx, users[i].ID)
		if err == nil && slices.ContainsFunc(sessions, weakSession) {
			var n int
			n, err = s.endWeakSessions(ctx, users[i].ID)
			ended += n
		}
		if err != nil {
			s.logger().Warn("account: second-factor session sweep failed; retrying next tick", "user_id", users[i].ID, "err_class", errclass.Of(err))
			return ended
		}
		if ctx.Err() != nil {
			return ended
		}
	}
	return ended
}

// endWeakSessions is sweepWeakSessions' Update for userID.
func (s *Service) endWeakSessions(ctx context.Context, userID int64) (int, error) {
	var ended []string
	err := s.change(ctx, origin{}, func(tx Tx, j *journal) error {
		ended = nil
		if !s.secondFactorRequired() {
			return nil
		}
		sessions, err := tx.SessionsByUserID(ctx, userID)
		if err != nil {
			return err
		}
		for i := range sessions {
			if !weakSession(sessions[i]) {
				continue
			}
			if err := tx.DeleteSession(ctx, access.SessionRef{ID: sessions[i].ID, UserID: userID}); err != nil {
				return err
			}
			ended = append(ended, sessions[i].ID)
		}
		if len(ended) > 0 {
			j.addDetail(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ended}, LogDetailSecondFactorRule)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(ended), nil
}

// weakSession reports whether sess's sign-in proved no second factor.
func weakSession(sess access.Session) bool { return !sess.MultiFactor } //nolint:gocritic // hugeParam: slices.ContainsFunc's element

// sweepFailuresLogged is sweepFailures with its error logged at ERROR; it
// reports whether the leg committed.
func (s *Service) sweepFailuresLogged(ctx context.Context) bool {
	if err := s.sweepFailures(ctx); err != nil {
		s.logger().Error("account: failure-record sweep failed; once the untrusted allowance is spent, "+
			"untrusted password sign-in is refused until a sweep commits; retrying next tick", "err_class", errclass.Of(err))
		return false
	}
	return true
}

// sweepFailures runs the failure-record leg in one Update: it names every
// user's records, reports each unreported lock of a user (clearing its
// Unreported), and prunes every record whose name is no user's. Reading the
// users and pruning in one transaction keeps a user created meanwhile from
// losing a count. Each reported lock's EventMethodLocked is appended in the
// same Update that clears its mark, so a failed append leaves it to the
// next sweep. After the commit it refills the untrusted allowance, so a
// failed prune leaves it spent.
func (s *Service) sweepFailures(ctx context.Context) error {
	if s.hooks.failureSweep != nil {
		s.hooks.failureSweep(ctx)
	}
	err := s.change(ctx, origin{}, func(tx Tx, j *journal) error {
		users, err := tx.ListUsers(ctx)
		if err != nil {
			return err
		}
		mac := s.failureMAC()
		keep := make([]string, 0, len(users))
		userOf := make(map[string]int64, len(users))
		for i := range users {
			name := failureName(mac, users[i].Username)
			keep = append(keep, name)
			userOf[name] = users[i].ID
		}
		if reportErr := reportLocks(ctx, tx, j, userOf); reportErr != nil {
			return reportErr
		}
		_, err = tx.PruneAuthFailures(ctx, keep)
		return err
	})
	if err != nil {
		return err
	}
	s.allowance.reset()
	return nil
}

// reportLocks clears Unreported on every unreported lock of a user's name
// and adds one EventMethodLocked, at the lock time, per lock it cleared.
func reportLocks(ctx context.Context, tx Tx, j *journal, userOf map[string]int64) error {
	locks, err := tx.UnreportedLocks(ctx)
	if err != nil {
		return err
	}
	for i := range locks {
		lock := locks[i]
		userID, ok := userOf[lock.Name]
		if !ok {
			continue
		}
		lock.Unreported = false
		if err := tx.PutAuthFailure(ctx, lock); err != nil {
			return err
		}
		j.add(Event{
			Kind: EventMethodLocked, At: lock.LockedAt, UserID: userID,
			Method: lock.Method, Trusted: lock.Trusted,
		})
	}
	return nil
}

// sweepLog is the log leg: each class's entries older than LogMaxAge at
// now, in calls of MaxSweepBatch. A class's store error is logged and
// retried on the next tick; the cap holds at append and needs no pass.
func (s *Service) sweepLog(ctx context.Context, now time.Time) {
	for _, class := range LogClasses() {
		err := s.pruneLog(ctx, LogPrune{Class: class, Before: now.Add(-s.logMaxAge), Limit: MaxSweepBatch})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.logger().Warn("account: security-log age prune failed; retrying next tick", "class", class, "err_class", errclass.Of(err))
		}
	}
}

// drainLog prunes every class to its cap, then to LogMaxAge, before New
// returns: each append's trim removes at most what it added, so a cap
// lowered since the last run is applied here and never in a request.
func (s *Service) drainLog(ctx context.Context) error {
	before := s.now().Add(-s.logMaxAge)
	for _, class := range LogClasses() {
		for _, p := range []LogPrune{
			{Class: class, Keep: s.logCap(class), Limit: MaxSweepBatch},
			{Class: class, Before: before, Limit: MaxSweepBatch},
		} {
			if err := s.pruneLog(ctx, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// pruneLog runs p in Updates of its own until one removes fewer than
// p.Limit. A ctx that ends with entries left is an error, so New never
// returns over a log past its bound.
func (s *Service) pruneLog(ctx context.Context, p LogPrune) error {
	for {
		var n int
		err := s.update(ctx, func(tx Tx) error {
			var err error
			n, err = tx.PruneLog(ctx, p)
			return err
		})
		switch {
		case err != nil, n < p.Limit:
			return err
		case ctx.Err() != nil:
			return storeErr(ctx.Err())
		}
	}
}

// failureMAC is a fresh HMAC-SHA256 under the failure key, for one caller's
// names only: a cached one would hold the key's pads (RFC 2104 §2).
func (s *Service) failureMAC() hash.Hash {
	return hmac.New(sha256.New, []byte(s.failureKey.Reveal()))
}

// failureName is the record name of a canonical username: the hex of its
// HMAC under mac's key, so the name itself is never stored.
func failureName(mac hash.Hash, canonical string) string {
	mac.Reset()
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}
