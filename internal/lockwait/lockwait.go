// Package lockwait marks a request that ended while account waited for a
// lock it takes before judging any credential the request carries.
package lockwait

// Error is such a wait's end; Unwrap answers the context's own error.
type Error struct{ Err error }

func (e *Error) Error() string { return e.Err.Error() }

func (e *Error) Unwrap() error { return e.Err }
