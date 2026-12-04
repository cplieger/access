package accesstest

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// attemptKey is a pending attempt's Key for name.
func attemptKey(name string) access.Hash { return access.NewHash(access.HexSHA256("key " + name)) }

// newPendingAttempt is a distinct attempt under name's Key, expiring at
// expires.
func newPendingAttempt(name string, expires time.Time) account.PendingAttempt {
	return account.PendingAttempt{Key: attemptKey(name), Attempt: access.NewHash(fresh("attempt")), ExpiresAt: expires}
}

// expectAttempt fails t unless key's record on s reads as want, or as
// nothing when want is nil.
func expectAttempt(t *testing.T, s account.PendingAttemptStore, when string, key access.Hash, want *account.PendingAttempt) {
	t.Helper()
	got, found, err := s.PendingAttemptByKey(t.Context(), key)
	switch {
	case err != nil:
		t.Errorf("%s: PendingAttemptByKey = %v", when, err)
	case want == nil && found:
		t.Errorf("%s: PendingAttemptByKey found a record, want none", when)
	case want != nil && !found:
		t.Errorf("%s: PendingAttemptByKey found nothing, want the record", when)
	case want != nil && (!got.Key.Equal(want.Key) || !got.Attempt.Equal(want.Attempt) || !got.ExpiresAt.Equal(want.ExpiresAt)):
		t.Errorf("%s: the record does not read back as written", when)
	}
}

// pendingAttempts: rule 27.
func (c *contract) pendingAttempts(t *testing.T) {
	for _, cs := range []struct {
		run  func(t *testing.T)
		name string
	}{
		{c.attemptPerKey, "one_per_key"},
		{c.attemptLapsed, "lapsed_reads_back"},
		{c.attemptRollsBack, "rolls_back"},
		{c.attemptCleanup, "cleanup"},
		{c.attemptReopen, "reopen"},
	} {
		if !c.viaTx || !storeOnly["rule_27_pending_attempts/"+cs.name] {
			t.Run(cs.name, cs.run)
		}
	}
}

func (c *contract) attemptPerKey(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	later := epoch.Add(time.Hour)
	kept := newPendingAttempt("bystander", later)
	check(t, "set the bystander's attempt", s.SetPendingAttempt(ctx, kept))
	expectAttempt(t, s, "before any write", attemptKey("holder"), nil)
	first, second := newPendingAttempt("holder", later), newPendingAttempt("holder", later.Add(time.Minute))
	check(t, "first set", s.SetPendingAttempt(ctx, first))
	expectAttempt(t, s, "after the first set", first.Key, &first)
	check(t, "second set", s.SetPendingAttempt(ctx, second))
	expectAttempt(t, s, "after a second set over the first", first.Key, &second)
	expectAttempt(t, s, "the bystander after the holder's writes", kept.Key, &kept)
	check(t, "delete", s.DeletePendingAttempt(ctx, first.Key))
	expectAttempt(t, s, "after delete", first.Key, nil)
	expectAttempt(t, s, "the bystander after the holder's delete", kept.Key, &kept)
	if err := s.DeletePendingAttempt(ctx, first.Key); err != nil {
		t.Errorf("a second delete = %v, want nil", err)
	}
}

func (c *contract) attemptLapsed(t *testing.T) {
	s := c.store(t)
	lapsed := newPendingAttempt("lapsed", epoch.Add(-time.Hour))
	check(t, "set", s.SetPendingAttempt(t.Context(), lapsed))
	expectAttempt(t, s, "a lapsed attempt", lapsed.Key, &lapsed)
}

func (c *contract) attemptRollsBack(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	first := newPendingAttempt("holder", epoch.Add(time.Hour))
	check(t, "set", s.SetPendingAttempt(ctx, first))
	for _, w := range []struct {
		write func(account.Tx) error
		name  string
	}{
		{func(tx account.Tx) error { return tx.SetPendingAttempt(ctx, newPendingAttempt("holder", epoch)) }, "set"},
		{func(tx account.Tx) error { return tx.DeletePendingAttempt(ctx, first.Key) }, "delete"},
	} {
		err := s.Update(ctx, func(tx account.Tx) error {
			if err := w.write(tx); err != nil {
				return err
			}
			return errContract
		})
		if !errors.Is(err, errContract) {
			t.Errorf("Update(%s) = %v, want the callback's error", w.name, err)
		}
		expectAttempt(t, s, "after a rolled-back "+w.name, first.Key, &first)
	}
}

func (c *contract) attemptCleanup(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	now := epoch.Add(time.Hour)
	at, before, after := newPendingAttempt("at", now), newPendingAttempt("before", now.Add(-time.Second)), newPendingAttempt("after", now.Add(time.Second))
	for _, a := range []account.PendingAttempt{at, before, after} {
		check(t, "set", s.SetPendingAttempt(ctx, a))
	}
	if n, err := s.CleanupExpiredPendingAttempts(ctx, now); err != nil || n != 2 {
		t.Errorf("CleanupExpiredPendingAttempts = (%d, %v), want (2, nil): the attempt expiring at now and the one before it", n, err)
	}
	expectAttempt(t, s, "the attempt expiring at now", at.Key, nil)
	expectAttempt(t, s, "the attempt expiring before now", before.Key, nil)
	expectAttempt(t, s, "the attempt expiring after now", after.Key, &after)
	if n, err := s.CleanupExpiredPendingAttempts(ctx, now); err != nil || n != 0 {
		t.Errorf("a second CleanupExpiredPendingAttempts = (%d, %v), want (0, nil)", n, err)
	}
}

func (c *contract) attemptReopen(t *testing.T) {
	c.needReopen(t, "rule 27 (an attempt across a reopen)")
	s := c.store(t)
	a := newPendingAttempt("durable", epoch.Add(time.Hour))
	check(t, "set", s.SetPendingAttempt(t.Context(), a))
	expectAttempt(t, c.reopen(t, "rule 27", s), "after a reopen", a.Key, &a)
}
