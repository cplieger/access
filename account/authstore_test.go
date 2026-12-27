package account_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// lostWrites is a store whose every Update applies and then cannot tell
// whether it committed.
type lostWrites struct{ account.Store }

func (s lostWrites) Update(ctx context.Context, fn func(account.Tx) error) error {
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	return fmt.Errorf("lost: %w", account.ErrOutcomeUnknown)
}

// TestAuthStoreActivityNeverOutcomeUnknown: a lost activity write fails as
// a store failure the Authenticator answers auth_unavailable, which a
// client may retry, never as outcome_unknown: the request's own operation
// has not run.
func TestAuthStoreActivityNeverOutcomeUnknown(t *testing.T) {
	t.Parallel()
	as := account.AuthStore(lostWrites{accesstest.NewMemStore()})
	for name, err := range map[string]error{
		"TouchAPIKey":           as.TouchAPIKey(t.Context(), 1, access.Hash{}, time.Now()),
		"UpdateSessionActivity": as.UpdateSessionActivity(t.Context(), access.Hash{}, access.SessionActivity{At: time.Now()}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err == nil || errors.Is(err, access.ErrOutcomeUnknown) {
				t.Errorf("err = %v, want a store error that is not access.ErrOutcomeUnknown", err)
			}
		})
	}
}
