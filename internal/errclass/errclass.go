// Package errclass names an error for a log line without its text, which a
// store's driver, an HTTP client or a breach checker fills with connection
// strings, URLs and record data (OWASP Logging Cheat Sheet, "Data to
// exclude").
package errclass

import (
	"context"
	"errors"
	"fmt"
)

// Of is err's class: the context error it carries, by name, or the Go type
// of the error it wraps last. Never its text.
func Of(err error) string {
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
