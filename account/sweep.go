package account

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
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
	s.held.Store(nil)
	sessions := s.sweepSessions(ctx, now)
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
	s.logger().Info("account: sweep finished", "sessions", sessions, "tokens", tokens, "keys", keys, "registrations", registrations)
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
	err := s.changeFrom(ctx, address{}, func(tx Tx, j *journal) error {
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
// MaxSweepBatch, applying the configured session policy before each call so
// a timeout lowered during a long drain applies from the next call, and emits
// each call's EventSessionsExpired before the next call. It calls again
// while a call returns a full batch; a failed call or an ended ctx ends the
// leg, earlier calls' events standing, and a failed call is logged for the
// next tick to retry. It returns how many sessions it deleted.
func (s *Service) sweepSessions(ctx context.Context, now time.Time) int {
	deleted := 0
	for {
		n, err := s.sweepSessionCall(ctx, now)
		if err != nil {
			s.logger().Warn("account: expired-session sweep failed; retrying next tick", "err_class", errclass.Of(err))
			return deleted
		}
		deleted += n
		if n < MaxSweepBatch {
			return deleted
		}
		if s.hooks.betweenSessionCalls != nil {
			s.hooks.betweenSessionCalls(ctx)
		}
		if ctx.Err() != nil {
			return deleted
		}
	}
}

// sweepSessionCall is one call of sweepSessions: the configured policy
// applied, then one CleanupExpiredSessions call, the events of both
// delivered on every exit. It returns how many sessions the call deleted.
func (s *Service) sweepSessionCall(ctx context.Context, now time.Time) (int, error) {
	var box outbox
	defer s.send(&box)
	p := s.applyPolicyLogged(ctx, &box, true)
	refs, err := s.store.CleanupExpiredSessions(ctx, now, p.Timeouts, MaxSweepBatch)
	if err != nil {
		return 0, err
	}
	box.expired(refs, now)
	return len(refs), nil
}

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
// Unreported), and prunes every record whose name is no user's, the marker
// failureKeysMoved kept. Reading the users and pruning in one transaction
// keeps a user created meanwhile from losing a count. Each reported lock's
// EventMethodLocked is appended in the same Update that clears its mark, so
// a failed append leaves it to the next sweep. After the commit it refills
// the untrusted allowance, so a failed prune leaves it spent.
func (s *Service) sweepFailures(ctx context.Context) error {
	if s.hooks.failureSweep != nil {
		s.hooks.failureSweep(ctx)
	}
	err := s.changeFrom(ctx, address{}, func(tx Tx, j *journal) error {
		users, err := tx.ListUsers(ctx)
		if err != nil {
			return err
		}
		mac := s.failureMAC()
		keep := make([]string, 0, len(users)+1)
		keep = append(keep, failureKeysMoved.Name)
		userOf := make(map[string]int64, len(users))
		for i := range users {
			name := failureName(mac, users[i].ID, "")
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

// failureKeysMoved is the record that marks the store's failure records
// as moved to their user-ID names (moveFailureKeys). No record name equals
// it, since a name is hex; every prune keeps it.
var failureKeysMoved = FailureRef{Name: "moved:user-id-names", Method: access.MethodPassword}

// errFailureMoveUnconfirmed refuses a start whose store did not confirm
// the move of the failure records to their user-ID names: it may have kept
// it (storage rule 10), and a later successful start reads the marker. It names
// no user and quotes no store text.
var errFailureMoveUnconfirmed = errors.New("account: could not confirm the move of the failure records to their user-ID names; New refuses to start rather than lose a lock")

// moveFailureKeys moves, once per store, every user's failure records from
// the legacyFailureName of its username to its ID name, keeping each count,
// lock and trust context, in one Update with the marker failureKeysMoved:
// a store holds every old record or every moved one, and a later start
// reads the marker alone. An unconfirmed move is errFailureMoveUnconfirmed,
// since a lock never expires: joined with ctx's error once ctx has ended, whatever the
// store answered, else with access.ErrAuthBackend. The sweep prunes a
// record whose old name is no user's.
func (s *Service) moveFailureKeys(ctx context.Context) error {
	err := s.changeFrom(ctx, address{}, func(tx Tx, _ *journal) error {
		if _, moved, err := tx.AuthFailure(ctx, failureKeysMoved); err != nil || moved {
			return err
		}
		users, err := tx.ListUsers(ctx)
		if err != nil {
			return err
		}
		mac := s.failureMAC()
		for i := range users {
			if err := moveUserFailures(ctx, tx, legacyFailureName(mac, users[i].Username), failureName(mac, users[i].ID, "")); err != nil {
				return err
			}
		}
		return tx.PutAuthFailure(ctx, FailureCount{FailureRef: failureKeysMoved})
	})
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", errFailureMoveUnconfirmed, ctx.Err())
	}
	return backend(errFailureMoveUnconfirmed)
}

// moveUserFailures moves one user's records from the name from to the name
// to, for every counted method in both trust contexts.
func moveUserFailures(ctx context.Context, tx Tx, from, to string) error {
	for _, m := range countedMethods {
		for _, trusted := range []bool{false, true} {
			if err := moveFailure(ctx, tx, FailureRef{Name: from, Method: m, Trusted: trusted}, to); err != nil {
				return err
			}
		}
	}
	return nil
}

// moveFailure moves ref's record, if any, to the name to, keeping the
// stronger of it and a record already there: a lock, else the higher
// count.
func moveFailure(ctx context.Context, tx Tx, ref FailureRef, to string) error {
	rec, found, err := tx.AuthFailure(ctx, ref)
	if err != nil || !found {
		return err
	}
	dst := FailureRef{Name: to, Method: ref.Method, Trusted: ref.Trusted}
	if cur, has, err := tx.AuthFailure(ctx, dst); err != nil {
		return err
	} else if has && (cur.Locked && !rec.Locked || cur.Locked == rec.Locked && cur.Count >= rec.Count) {
		rec = cur
	}
	rec.FailureRef = dst
	if err := tx.PutAuthFailure(ctx, rec); err != nil {
		return err
	}
	return tx.DeleteAuthFailure(ctx, ref)
}

// legacyFailureName is the record name a release before user-ID names
// gave the user whose canonical username is canonical.
func legacyFailureName(mac hash.Hash, canonical string) string {
	mac.Reset()
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// failureName is the record name of the user whose ID is userID, or, for
// userID 0, of canonical, a name no user holds: the hex of an HMAC under
// mac's key, so no name is ever stored. A user's records follow its ID, so
// a rename keeps them and a new user given a freed name inherits none.
func failureName(mac hash.Hash, userID int64, canonical string) string {
	mac.Reset()
	if userID != 0 {
		mac.Write(binary.BigEndian.AppendUint64([]byte{'u'}, uint64(userID))) //nolint:gosec // G115: the ID's bits, not its value
	} else {
		mac.Write(append([]byte{'n'}, canonical...))
	}
	return hex.EncodeToString(mac.Sum(nil))
}
