package account

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"log/slog"
	"net/netip"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/go/core/slogx"
)

// run is the cleanup sweep: one pass every interval, and the failure leg
// alone whenever the untrusted allowance is spent, until Shutdown cancels
// ctx, which keeps New's values for every store call.
func (s *Service) run(ctx context.Context) {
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
// store with one ERROR naming the panic (slogx.PanicAttrs), so the next tick runs
// again: a panic no deferred call recovers ends the program (The Go
// Programming Language Specification, "Handling panics").
func (s *Service) pass(ctx context.Context, legs func(context.Context)) {
	defer func() {
		if v := recover(); v != nil {
			s.logger().LogAttrs(ctx, slog.LevelError, "access.sweep.panicked", append(slogx.PanicAttrs(v), slog.String("detail", "the next pass tries again"))...)
		}
	}()
	legs(ctx)
}

// wokenFailures is the failure leg run alone on a spent allowance.
func (s *Service) wokenFailures(ctx context.Context) {
	s.logger().Info("access.sweep.failures_started", "detail", "too many failed sign-ins from strangers since the last pass")
	if s.sweepFailuresLogged(ctx) {
		s.logger().Info("access.sweep.failures_finished", "detail", "sign-ins from unknown browsers are taken again")
	}
}

// sweep runs each leg on the tick's one now. A leg's store error is logged
// and retried on the next tick; Shutdown ends the pass between legs.
func (s *Service) sweep(ctx context.Context) {
	now := s.now()
	s.logger().Info("access.sweep.started")
	s.held.Store(nil)
	sessions := s.sweepSessions(ctx, now)
	if ctx.Err() != nil {
		return
	}
	tokens, err := s.store.CleanupExpiredOneTimeTokens(ctx, now)
	if err != nil {
		s.logger().Warn("access.sweep.tokens_failed", "error_type", errclass.Of(err), "detail", "the next pass tries again")
	}
	s.pending.prune(now)
	s.shown.prune(now)
	s.links.prune(now)
	s.digits.prune(now)
	s.notes.prune(now)
	s.inviteMails.prune(now)
	s.linkMails.prune(now)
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
	browsers := s.sweepBrowsers(ctx, now)
	if ctx.Err() != nil {
		return
	}
	s.sweepLog(ctx, now)
	s.logger().Info("access.sweep.finished", "sessions", sessions, "browsers", browsers, "tokens", tokens, "keys", keys, "registrations", registrations)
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
		waiting, err := read(ctx, s, func(tx Tx) ([]access.User, error) { return tx.UsersWaiting(ctx, MaxSweepBatch) })
		if err != nil {
			s.logger().Warn("access.sweep.registrations_failed", "error_type", errclass.Of(err), "detail", "the next pass tries again")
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
			s.logger().Warn("access.sweep.registrations_failed", "user_id", waiting[i].ID, "error_type", errclass.Of(err), "detail", "the next pass tries again")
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
	err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		gone = false
		u, found, err := tx.UserByID(ctx, userID)
		if err != nil || !found || !u.WaitingApproval || u.Enabled || !u.CreatedAt.Before(cutoff) {
			return err
		}
		if _, _, err := deleteUserCascade(ctx, tx, userID); err != nil {
			return err
		}
		j.names[userID] = u.Username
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
			s.logger().Warn("access.sweep.key_secrets_failed", "error_type", errclass.Of(err), "detail", "the next pass tries again")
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
		p := s.applyPolicyLogged(ctx, true)
		refs, err := s.store.CleanupExpiredSessions(ctx, now, p.Timeouts, MaxSweepBatch)
		if err != nil {
			s.logger().Warn("access.sweep.sessions_failed", "error_type", errclass.Of(err), "detail", "the next pass tries again")
			return deleted
		}
		deleted += len(refs)
		s.committed(s.unloggedEntries(ctx, sessionsExpired(refs, now), netip.Addr{}), nil)
		if len(refs) < MaxSweepBatch {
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

// sweepFailuresLogged is sweepFailures with its error logged at ERROR; it
// reports whether the leg committed.
func (s *Service) sweepFailuresLogged(ctx context.Context) bool {
	if err := s.sweepFailures(ctx); err != nil {
		s.logger().Error("access.sweep.failures_failed", "error_type", errclass.Of(err), "detail", "once too many strangers have failed, unknown browsers are refused with a password until a pass succeeds; the next pass tries again")
		return false
	}
	return true
}

// sweepFailures runs the failure-record leg in one Update: it names every
// user's records, reports each unreported lock and attack of a user (clearing its
// Unreported), and prunes every record whose name is no user's. Reading the users and pruning in one transaction
// keeps a user created meanwhile from losing a count. Each reported lock's
// EventMethodLocked is appended in the same Update that clears its mark, so
// a failed append leaves it to the next sweep. After the commit it refills
// the untrusted allowance, so a failed prune leaves it spent.
func (s *Service) sweepFailures(ctx context.Context) error {
	if s.hooks.failureSweep != nil {
		s.hooks.failureSweep(ctx)
	}
	err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		users, err := tx.ListUsers(ctx)
		if err != nil {
			return err
		}
		mac := s.failureMAC()
		keep := make([]string, 0, len(users))
		userOf := make(map[string]int64, len(users))
		for i := range users {
			name := failureName(mac, users[i].ID, "")
			keep = append(keep, name)
			userOf[name] = users[i].ID
		}
		if reportErr := s.reportFailures(ctx, tx, j, userOf); reportErr != nil {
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

// heard takes the mark off rec, and rec with it where it stood for the mark alone.
func heard(ctx context.Context, tx Tx, rec FailureCount) error { //nolint:gocritic // hugeParam: PutAuthFailure's own form
	if rec.Count == 0 && !rec.Locked {
		return tx.DeleteAuthFailure(ctx, rec.FailureRef)
	}
	rec.Unreported = false
	return tx.PutAuthFailure(ctx, rec)
}

// reportFailures clears Unreported on every such record of a user's name and adds one
// entry for each: EventMethodLocked at the time of the lock, or EventPasswordAttacked at
// that of the last failure. A tenth try from the last minute may still be compared, and
// be right, so it is for the next sweep.
func (s *Service) reportFailures(ctx context.Context, tx Tx, j *journal, userOf map[string]int64) error {
	unreported, err := tx.UnreportedFailures(ctx)
	if err != nil {
		return err
	}
	for i := range unreported {
		rec := unreported[i]
		userID, ok := userOf[rec.Name]
		if ago := s.now().Sub(rec.LastAt); !ok || !rec.Locked && rec.Count == attackFrom && ago >= 0 && ago < time.Minute {
			continue
		}
		if err := heard(ctx, tx, rec); err != nil {
			return err
		}
		e := Event{Kind: EventMethodLocked, At: rec.LockedAt, UserID: userID, Method: rec.Method}
		if !rec.Locked {
			e.Kind, e.At = EventPasswordAttacked, rec.LastAt
		}
		j.add(e)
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
			s.logger().Warn("access.sweep.log_failed", "class", class, "error_type", errclass.Of(err), "detail", "the next pass tries again")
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
