package account

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// firstOf is err's RefusedError.First; it fails the test for any other err.
func firstOf(t *testing.T, err error) bool {
	t.Helper()
	ref, ok := errors.AsType[*ratelimit.RefusedError](err)
	if !ok {
		t.Fatalf("err = %v, want a *ratelimit.RefusedError", err)
	}
	return ref.First
}

// TestOwnTablesReportFirst checks that account's own full tables refuse with
// ratelimit.RefusedError.First set once per burst, as the limiter's windows
// do, so a caller recording refusals writes one per burst whichever refused.
func TestOwnTablesReportFirst(t *testing.T) {
	t.Parallel()
	t.Run("pending_list", func(t *testing.T) {
		t.Parallel()
		c, now := newPendingCache(1), time.Now()
		c.lists[listSignIn].max = 1
		if _, err := c.reserve(purposeSignIn, 1, now); err != nil {
			t.Fatalf("reserve into an empty list = %v", err)
		}
		_, first := c.reserve(purposeSignIn, 2, now)
		_, second := c.reserve(purposeSignIn, 3, now)
		if !firstOf(t, first) || firstOf(t, second) {
			t.Errorf("First over two refusals of a full list = %v, %v, want true, false", firstOf(t, first), firstOf(t, second))
		}
		c.lists[listSignIn].max = 2
		if _, err := c.reserve(purposeSignIn, 4, now); err != nil {
			t.Fatalf("reserve once a place freed = %v", err)
		}
		if _, err := c.reserve(purposeSignIn, 5, now); !firstOf(t, err) {
			t.Error("the first refusal after an admission has First false, want true")
		}
	})
	t.Run("pending_put", func(t *testing.T) {
		t.Parallel()
		c, now := newPendingCache(1), time.Now()
		c.lists[listSignIn].max = 1
		signIn := func(id int64) error {
			_, err := c.put(purposeSignIn, pending{user: access.User{ID: id}}, now)
			return err
		}
		if err := signIn(1); err != nil {
			t.Fatalf("put into an empty list = %v", err)
		}
		if err := signIn(2); !firstOf(t, err) {
			t.Error("the first refusal of a full list has First false, want true")
		}
		c.lists[listSignIn].max = 2
		if err := signIn(3); err != nil {
			t.Fatalf("put once a place freed = %v", err)
		}
		if err := signIn(4); !firstOf(t, err) {
			t.Error("the first refusal after a put has First false, want true")
		}
	})
	t.Run("untrusted_allowance", func(t *testing.T) {
		t.Parallel()
		a := newAllowance()
		if !a.firstRefusal() || a.firstRefusal() {
			t.Error("firstRefusal within one generation, want true once")
		}
		a.reset()
		if !a.firstRefusal() {
			t.Error("firstRefusal after a reset = false, want true")
		}
	})
}
