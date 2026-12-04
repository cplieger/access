package accesstest

import (
	"context"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// attemptVariants are the broken stores for rule 27.
var attemptVariants = map[string]variant{
	"attempt-set-keeps-first": {
		make:  memVariant(func(m *MemStore) account.Store { return &attemptKeepsFirstStore{m} }),
		fails: []string{"rule_27_pending_attempts/one_per_key"}, only: true,
	},
	"attempt-delete-keeps-record": {
		make:  memVariant(func(m *MemStore) account.Store { return &attemptDeleteNoopStore{m} }),
		fails: []string{"rule_27_pending_attempts/one_per_key"}, only: true,
	},
	"attempt-cleanup-spares-now": {
		make:  memVariant(func(m *MemStore) account.Store { return &attemptCleanupStrictStore{m} }),
		fails: []string{"rule_27_pending_attempts/cleanup"}, only: true,
	},
	"attempt-cleanup-ignores-expiry": {
		make:  memVariant(func(m *MemStore) account.Store { return &attemptCleanupAllStore{m} }),
		fails: []string{"rule_27_pending_attempts/cleanup"}, only: true,
	},
	"attempt-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropAttempts }),
		fails: []string{"rule_27_pending_attempts/reopen", "via_tx/rule_27_pending_attempts/reopen"}, only: true,
	},
	"tx-attempt-read-blind": {
		make: txBlindVariant(blindPendingAttempt),
		fails: []string{
			"via_tx/rule_27_pending_attempts/one_per_key", "via_tx/rule_27_pending_attempts/lapsed_reads_back",
			"via_tx/rule_27_pending_attempts/rolls_back",
		}, only: true,
	},
}

// attemptKeepsFirstStore writes an attempt only where its Key holds none.
type attemptKeepsFirstStore struct{ *MemStore }

func (s *attemptKeepsFirstStore) SetPendingAttempt(ctx context.Context, a account.PendingAttempt) error {
	if _, found, err := s.PendingAttemptByKey(ctx, a.Key); found || err != nil {
		return err
	}
	return s.MemStore.SetPendingAttempt(ctx, a)
}

// attemptDeleteNoopStore never deletes an attempt.
type attemptDeleteNoopStore struct{ *MemStore }

func (*attemptDeleteNoopStore) DeletePendingAttempt(context.Context, access.Hash) error { return nil }

// attemptCleanupStrictStore spares an attempt expiring at now.
type attemptCleanupStrictStore struct{ *MemStore }

func (s *attemptCleanupStrictStore) CleanupExpiredPendingAttempts(ctx context.Context, now time.Time) (int64, error) {
	return s.MemStore.CleanupExpiredPendingAttempts(ctx, now.Add(-time.Nanosecond))
}

// attemptCleanupAllStore deletes every attempt, live ones included.
type attemptCleanupAllStore struct{ *MemStore }

func (s *attemptCleanupAllStore) CleanupExpiredPendingAttempts(ctx context.Context, _ time.Time) (int64, error) {
	return s.MemStore.CleanupExpiredPendingAttempts(ctx, time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))
}

// dropAttempts is a medium that never wrote the pending attempts to disk.
func dropAttempts(committed *state) *state {
	s := committed.clone()
	s.attempts = map[access.HashKey]account.PendingAttempt{}
	return s
}
