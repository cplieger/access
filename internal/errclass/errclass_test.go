package errclass

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type driverFault struct{}

func (driverFault) Error() string { return "driver: secret text" }

// wrapped is a store's own wrapper around its driver's error.
type wrapped struct{ err error }

func (w wrapped) Error() string { return "store: " + w.err.Error() }
func (w wrapped) Unwrap() error { return w.err }

// OWASP Logging Cheat Sheet, "Data to exclude": a log line names an error
// by its class, a context error by name, else the Go type of the last link
// of the chain, whatever wraps it, and never the error's text.
func TestOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"store_error", wrapped{driverFault{}}, "errclass.driverFault"},
		{"wrapped_twice", fmt.Errorf("op: %w", wrapped{fmt.Errorf("tx: %w", driverFault{})}), "errclass.driverFault"},
		{"joined_last", errors.Join(errors.New("first"), driverFault{}), "errclass.driverFault"},
		{"bare", driverFault{}, "errclass.driverFault"},
		{"canceled", wrapped{fmt.Errorf("query: %w", context.Canceled)}, "context_canceled"},
		{"deadline", wrapped{context.DeadlineExceeded}, "context_deadline_exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Of(tc.err)
			if got != tc.want || strings.Contains(got, "secret") {
				t.Errorf("Of(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
