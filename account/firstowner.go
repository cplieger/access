package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/nilcheck"
	"github.com/cplieger/go/errcode"
)

// FirstOwner is a hook first setup runs around the write that creates the
// first owner, once every check of the setup has passed and its IP attempt
// is reserved. Owner receives the request's setup_choice bytes, nil when it
// has none, and commit, which runs that write at most once, before Owner
// returns, and answers the new owner's PersonID. Owner answering nil or
// commit's error itself, unwrapped and unjoined, answers commit's outcome;
// any other error, or a second commit, is an *OwnerError. A refusal carries an *access.Error
// whose Code OwnerCodes lists; OwnerCodes declares at least one.
type FirstOwner interface {
	Owner(ctx context.Context, choice []byte, commit func(context.Context) (string, error)) error
	OwnerCodes() []errcode.Code
}

// OwnerError is a setup's answer when Config.FirstOwner's Owner refused,
// Err being Owner's error, or broke its contract: answered nil without
// running commit, or ran it twice. The owner exists whenever a commit
// succeeded, also when Owner then refused or ran it again. Its text names
// a broken contract and is otherwise fixed, since Owner's error may quote
// the request's setup_choice.
type OwnerError struct {
	Err error
	// committed is a commit that succeeded before Owner answered: the owner
	// exists.
	committed bool
}

func (e *OwnerError) Error() string {
	for _, broke := range []error{errOwnerSkipped, errCommitTwice, errCommitLate} {
		if errors.Is(e.Err, broke) {
			return broke.Error()
		}
	}
	return "account: FirstOwner.Owner refused the setup"
}

func (e *OwnerError) Unwrap() error { return e.Err }

var (
	errOwnerSkipped = errors.New("account: FirstOwner.Owner answered nil without running commit")
	errCommitTwice  = errors.New("account: FirstOwner.Owner ran commit twice")
	errCommitLate   = errors.New("account: FirstOwner.Owner's commit ran after Owner returned")
)

// commitError is commit's error as Owner receives it. owned compares
// Owner's answer with it by identity, so an error that wraps or joins it is
// Owner's own (an *OwnerError) and never loses what Owner added.
type commitError struct{ err error }

func (e *commitError) Error() string { return e.err.Error() }

func (e *commitError) Unwrap() error { return e.err }

// PersonID is the person ID of the user whose ID is userID: its decimal
// form, the one FirstOwner's commit answers.
func PersonID(userID int64) string { return strconv.FormatInt(userID, 10) }

// PersonReader answers, from the app's principal source, the PersonID of
// the signed-in person a request's session principal names. A key, a
// custom verifier's or the bypass's principal, and no principal, answer
// "", false.
func PersonReader(principal func(context.Context) (access.Principal, bool)) func(context.Context) (id string, ok bool) {
	return func(ctx context.Context) (string, bool) {
		p, ok := principal(ctx)
		if !ok || !p.IsSession() || p.User == nil {
			return "", false
		}
		return PersonID(p.User.ID), true
	}
}

// OwnerCodes is the codes Config.FirstOwner's OwnerCodes declared, none
// without a hook.
func (s *Service) OwnerCodes() []access.Code {
	if s.firstOwner == nil {
		return nil
	}
	codes := s.firstOwner.OwnerCodes()
	out := make([]access.Code, len(codes))
	for i, c := range codes {
		out[i] = access.Code(c)
	}
	return out
}

// checkFirstOwner refuses a typed nil hook, and one declaring no code, a
// code outside errcode's grammar, or one twice; no hook passes.
func checkFirstOwner(h FirstOwner) error {
	if h == nil {
		return nil
	}
	if nilcheck.Is(h) {
		return errors.New("account: Config.FirstOwner is a nil value; leave it unset to run setup with no hook")
	}
	codes := h.OwnerCodes()
	if len(codes) == 0 {
		return errors.New("account: Config.FirstOwner.OwnerCodes declares no code")
	}
	for i, c := range codes {
		switch {
		case !c.Valid():
			return fmt.Errorf("account: Config.FirstOwner.OwnerCodes: %q is not a code of a-z, 0-9 and _", c)
		case slices.Contains(codes[:i], c):
			return fmt.Errorf("account: Config.FirstOwner.OwnerCodes: %q is listed twice", c)
		}
	}
	return nil
}

// owned runs write, the Update that creates the first owner, as the
// commit Config.FirstOwner's Owner calls with choice, committed answering
// the person ID once write succeeded. A second commit is an *OwnerError
// whatever Owner answers. Otherwise its error is write's, also when Owner
// answers commit's own error unchanged with no declared code on it, or else
// an *OwnerError when Owner refused or skipped commit.
func (s *Service) owned(ctx context.Context, choice []byte, write func(context.Context) error, committed func() (string, error)) error {
	var (
		mu            sync.Mutex // held across write, so a concurrent commit waits for its answer
		ran, returned bool
		twice         bool // commit ran again, refused errCommitTwice
		writeErr      error
		failed        *commitError // nil while commit succeeded or has not run
	)
	hookErr := s.firstOwner.Owner(ctx, choice, func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case returned:
			return "", errCommitLate
		case ran:
			twice = true
			return "", errCommitTwice
		}
		ran = true
		var person string
		err := write(ctx)
		if writeErr = err; err == nil {
			person, err = committed()
		}
		if err != nil {
			failed = &commitError{err: err}
			return "", failed
		}
		return person, nil
	})
	mu.Lock()
	defer mu.Unlock()
	returned = true
	wrote := ran && failed == nil
	switch {
	case twice:
		return &OwnerError{Err: errCommitTwice, committed: wrote}
	case failed != nil && hookErr == error(failed) && !s.declared(hookErr):
		return writeErr
	case hookErr != nil:
		return &OwnerError{Err: hookErr, committed: wrote}
	case !ran:
		return &OwnerError{Err: errOwnerSkipped}
	}
	return writeErr
}

// declared reports an *access.Error on err's chain whose Code
// Config.FirstOwner's OwnerCodes lists.
func (s *Service) declared(err error) bool {
	ae, ok := errors.AsType[*access.Error](err)
	return ok && slices.Contains(s.firstOwner.OwnerCodes(), errcode.Code(ae.Code))
}

// CheckSetupToken reports whether token is the live setup token, spending
// nothing: CheckSetupTokenTx with a View of its own.
func (s *Service) CheckSetupToken(ctx context.Context, c Client, token access.Secret) (bool, error) {
	return s.checkSetupToken(ctx, c, token, func(peek func(tx Tx) error) error { return s.view(ctx, peek) })
}

// CheckSetupTokenTx reports whether token is the live setup token, read in
// tx (a View, or the caller's own Update), spending nothing. A wrong,
// expired or empty token answers false and charges c one IP attempt, as
// setup's refusals do. Errors: a refused reservation's
// *ratelimit.RefusedError, access.ErrHTTPSRequired, ErrServiceClosed, the
// store's. The charge is per call and outside tx, so a callback the store
// runs more than once (Store.Update's rule 5) charges per run: call it from
// a read transaction or a callback that runs once.
func (s *Service) CheckSetupTokenTx(ctx context.Context, tx Tx, c Client, token access.Secret) (bool, error) {
	return s.checkSetupToken(ctx, c, token, func(peek func(tx Tx) error) error { return answer(peek(tx)) })
}

// checkSetupToken is both checks, the token read in the transaction in opens:
// the charge stays outside it, since a store may run a callback again.
func (s *Service) checkSetupToken(ctx context.Context, c Client, token access.Secret, in func(peek func(tx Tx) error) error) (bool, error) {
	if _, err := s.beginOver(c.Secure); err != nil {
		return false, err
	}
	res, err := s.ipAttempt(c)()
	if err != nil {
		return false, err
	}
	defer res.Cancel() // only a reservation's first settle acts
	switch err := in(func(tx Tx) error { return peekSetupToken(ctx, tx, token, s.now()) }); {
	case err == nil:
		return true, nil
	case errors.Is(err, access.ErrTokenInvalid), errors.Is(err, ErrSetupTokenRequired):
		res.Fail()
		return false, nil
	default:
		return false, err
	}
}
