package account

import (
	"context"
	"errors"
	"fmt"
	"runtime"
)

// errClass is err's class for a log line: the context error it carries, or
// the Go type of the error it wraps last, the store's own in a storeErr.
// Never its text, which a store's driver fills with connection strings and
// record data (OWASP Logging Cheat Sheet, "Data to exclude").
func errClass(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context_deadline_exceeded"
	}
	for {
		switch w := err.(type) { //nolint:errorlint // walks the chain by hand to reach its last link
		case interface{ Unwrap() []error }:
			if errs := w.Unwrap(); len(errs) > 0 {
				err = errs[len(errs)-1]
				continue
			}
		case interface{ Unwrap() error }:
			if next := w.Unwrap(); next != nil {
				err = next
				continue
			}
		}
		return fmt.Sprintf("%T", err)
	}
}

// panicAttrs are the log attributes of a panic v recovered by the deferred
// call that calls it: v's type and the function names on the panicking
// stack, never v itself or a frame's arguments, which hold the app's data.
func panicAttrs(v any) []any {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var names []string
	for {
		f, more := frames.Next()
		names = append(names, f.Function)
		if !more {
			return []any{"panic_type", fmt.Sprintf("%T", v), "frames", names}
		}
	}
}
