package account_test

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access/account"
)

// docs/configuration.md, account.New, and CWE-367 (time-of-check,
// time-of-use): New takes one Rules value, so a reload during New never
// validates one value and starts under another. first answers New's read
// and later every read after it.
func TestNewReadsRulesOnce(t *testing.T) {
	t.Parallel()
	t.Run("later_turns_password_off", func(t *testing.T) {
		t.Parallel()
		var reads atomic.Int32
		rules := func() account.Rules {
			if reads.Add(1) == 1 {
				return account.Rules{SecondFactorOptional: true}
			}
			return account.Rules{DisablePasswordLogin: true, SecondFactorOptional: true}
		}
		f := newFixture(t, options{rules: rules})
		st, err := f.svc.State(t.Context(), localClient)
		if err != nil || st.PasswordLogin {
			t.Errorf("State after New = password login %t, %v; want the later value read by the operation", st.PasswordLogin, err)
		}
	})
	// New validates the value it read: a later valid one does not start it.
	t.Run("first_invalid_refuses_new", func(t *testing.T) {
		t.Parallel()
		var reads atomic.Int32
		cfg := newFixture(t, options{}).cfg
		cfg.Rules = func() account.Rules {
			if reads.Add(1) == 1 {
				return account.Rules{}
			}
			return account.Rules{SecondFactorOptional: true}
		}
		var re *account.RulesError
		if _, err := account.New(t.Context(), otherProcess(t, cfg)); !errors.As(err, &re) || re.Field != "SecondFactorOptional" || reads.Load() != 1 {
			t.Errorf("New = %v after %d reads, want one read refused with a RulesError on SecondFactorOptional", err, reads.Load())
		}
	})
	// Guard: an operation after New reads the source again, so a value that
	// turns invalid later refuses there.
	t.Run("later_invalid_refuses_at_use", func(t *testing.T) {
		t.Parallel()
		var reads atomic.Int32
		rules := func() account.Rules {
			if reads.Add(1) == 1 {
				return account.Rules{SecondFactorOptional: true}
			}
			return account.Rules{}
		}
		f := newFixture(t, options{rules: rules})
		var re *account.RulesError
		if _, err := f.svc.State(t.Context(), localClient); !errors.As(err, &re) || re.Field != "SecondFactorOptional" {
			t.Errorf("State under the later value = %v, want a RulesError on SecondFactorOptional", err)
		}
	})
}
