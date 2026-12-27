package account_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestOutcomeUnknownAnsweredOnce: an Update the store cannot tell committed
// is the operation's access.ErrOutcomeUnknown, still a backend failure,
// after that one Update and no other, with no event fired.
func TestOutcomeUnknownAnsweredOnce(t *testing.T) {
	t.Parallel()
	ops := []struct {
		run  func(t *testing.T, f *pwFixture) error
		name string
	}{
		{name: "CreateUser", run: func(t *testing.T, f *pwFixture) error {
			_, err := f.svc.CreateUser(t.Context(), account.OutOfBand("socket"), account.NewUser{Username: "bob"})
			return err
		}},
		{name: "SetPassword", run: func(t *testing.T, f *pwFixture) error {
			pr := f.sessionPrincipal(t, mustUser(t, f.mem, "alice", access.RoleUser), time.Now())
			_, err := f.svc.SetPassword(t.Context(), localClient, pr, access.Secret{}, access.NewSecret(goodPassword))
			return err
		}},
	}
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newPW(t, pwOptions{store: fs})
			fired := len(f.events.all())
			var before int64
			fs.mu.Lock()
			fs.beforeUpdate = func(_ context.Context, n int) {
				if before == 0 {
					before = int64(n)
					fs.unknownAfterApply()
				}
			}
			fs.mu.Unlock()
			err := op.run(t, f)
			if !errors.Is(err, access.ErrOutcomeUnknown) || !errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("err = %v, want access.ErrOutcomeUnknown matching access.ErrAuthBackend", err)
			}
			if got := fs.updates.Load(); got != before {
				t.Errorf("Updates after the unknown commit = %d, want none past Update %d", got, before)
			}
			if got := len(f.events.all()); got != fired {
				t.Errorf("events fired = %d, want none", got-fired)
			}
		})
	}
}
