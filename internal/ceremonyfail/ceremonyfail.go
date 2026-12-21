// Package ceremonyfail marks a WebAuthn finish's refusal of the response it
// verified, so a finish route answers its ceremony's code for that refusal
// alone and treats any other error as a contract break.
package ceremonyfail

// Error is a finish's refusal; Unwrap answers the engine's own error, so a
// sentinel inside it keeps its own code.
type Error struct{ Err error }

func (e *Error) Error() string { return e.Err.Error() }

func (e *Error) Unwrap() error { return e.Err }

// Wrap answers err as a finish's refusal, and nil for nil.
func Wrap(err error) error {
	if err == nil {
		return nil
	}
	return &Error{Err: err}
}
