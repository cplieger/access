package account

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type driverFault struct{}

func (driverFault) Error() string { return "driver: secret text" }

// errClass's contract: a context error by name, else the Go type of the last
// link of the chain, whatever wraps it, and never the error's text.
func TestErrClass(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"store_error", storeErr(driverFault{}), "account.driverFault"},
		{"wrapped_twice", fmt.Errorf("op: %w", storeErr(fmt.Errorf("tx: %w", driverFault{}))), "account.driverFault"},
		{"joined_last", errors.Join(errors.New("first"), driverFault{}), "account.driverFault"},
		{"bare", driverFault{}, "account.driverFault"},
		{"canceled", storeErr(fmt.Errorf("query: %w", context.Canceled)), "context_canceled"},
		{"deadline", storeErr(context.DeadlineExceeded), "context_deadline_exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := errClass(tc.err); got != tc.want {
				t.Errorf("errClass(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
