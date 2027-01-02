package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/nilcheck"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// FirstOwner is a hook first setup runs inside the write that creates the first
// owner, as its last step: what Save writes through tx, such as the app's
// address, is there with the owner or not at all. A store may run a write again,
// so Save changes nothing outside tx. tx is the one store that holds the
// accounts: what an app keeps in another cannot be saved with them. Its error
// undoes the setup and is answered as an *OwnerError; a refusal carries an
// *access.Error whose Code OwnerCodes lists. With none listed the hook
// refuses nothing by a code of its own, and setup takes no choice.
type FirstOwner interface {
	Save(ctx context.Context, tx Tx, first FirstSetup) error
	OwnerCodes() []errcode.Code
}

// FirstSetup is the setup that creates the first owner.
type FirstSetup struct {
	Owner access.User // as stored, its ID set
	// Client is the client of the request that creates the owner: the setup's,
	// or under Rules.RequireSecondFactor the enrolment's that finishes it.
	Client Client
	// Choice is the setup request's setup_choice bytes, nil when it had none.
	Choice []byte
}

// OwnerError is a setup's answer when Config.FirstOwner refused it, Err being
// Save's error. No owner exists. Its text is fixed, since Save's error may quote
// the request's setup_choice.
type OwnerError struct{ Err error }

func (*OwnerError) Error() string { return "account: Config.FirstOwner refused the setup" }

func (e *OwnerError) Unwrap() error { return e.Err }

// PersonID is the person ID of the user whose ID is userID: its decimal
// form.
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

// OwnerCodes is the codes Config.FirstOwner's OwnerCodes declared: nil without
// a hook, and an empty slice for a hook that declares none.
func (s *Service) OwnerCodes() []errcode.Code {
	if s.firstOwner == nil {
		return nil
	}
	return append([]errcode.Code{}, s.firstOwner.OwnerCodes()...)
}

// checkFirstOwner refuses a typed nil hook, and one declaring a code outside
// errcode's grammar, or one twice; no hook passes.
func checkFirstOwner(h FirstOwner) error {
	if h == nil {
		return nil
	}
	if nilcheck.Is(h) {
		return errors.New("account: Config.FirstOwner is a nil value; leave it unset to run setup with no hook")
	}
	codes := h.OwnerCodes()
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

// saveFirst runs Config.FirstOwner inside tx for op's setup of u from c, its
// error an *OwnerError; nothing for any other operation, and with no hook.
func (s *Service) saveFirst(ctx context.Context, tx Tx, c Client, op *sessionOp, u *access.User) error {
	if op.setup == nil || s.firstOwner == nil {
		return nil
	}
	if err := s.firstOwner.Save(ctx, tx, FirstSetup{Owner: *u.Clone(), Client: c, Choice: op.setup.choice}); err != nil {
		return refuse(&OwnerError{Err: err})
	}
	return nil
}

// CheckSetupToken reports whether token is the live setup token, spending
// nothing: CheckSetupTokenTx with a View of its own.
func (s *Service) CheckSetupToken(ctx context.Context, c Client, token masked.Secret) (bool, error) {
	return s.checkSetupToken(ctx, c, token, func(peek func(tx Tx) error) error { return s.view(ctx, peek) })
}

// AdmitSetup admits a call of the app's own that belongs to the first setup,
// such as bringing a backup in: nil while nobody has set the app up and token is
// the live setup token, which it does not spend. It asks for the token whatever
// Rules.SetupTokenRequired says, since such a call may show or replace what
// others left. Refusals, in order: access.ErrHTTPSRequired; ErrSetupComplete;
// ErrSetupTokenRequired for none; c's IP attempt limit
// (*ratelimit.RefusedError), which a wrong token counts against;
// access.ErrTokenInvalid.
func (s *Service) AdmitSetup(ctx context.Context, c Client, token masked.Secret) error {
	if _, err := s.beginOver(c.Secure); err != nil {
		return err
	}
	var live bool
	err := s.view(ctx, func(tx Tx) error {
		if err := s.requireToSetUp(ctx, tx); err != nil {
			return err
		}
		if token.IsZero() {
			return refuse(ErrSetupTokenRequired)
		}
		var err error
		live, err = s.CheckSetupTokenTx(ctx, tx, c, token)
		return err
	})
	if err == nil && !live {
		err = access.ErrTokenInvalid
	}
	return err
}

// CheckSetupTokenTx reports whether token is the live setup token, read in
// tx (a View, or the caller's own Update), spending nothing. A wrong,
// expired or empty token answers false and charges c one IP attempt, as
// setup's refusals do. Errors: a refused reservation's
// *ratelimit.RefusedError, access.ErrHTTPSRequired, ErrServiceClosed, the
// store's. The charge is per call and outside tx, so a callback the store
// runs more than once (Store.Update's rule 5) charges per run: call it from
// a read transaction or a callback that runs once.
func (s *Service) CheckSetupTokenTx(ctx context.Context, tx Tx, c Client, token masked.Secret) (bool, error) {
	return s.checkSetupToken(ctx, c, token, func(peek func(tx Tx) error) error { return answer(peek(tx)) })
}

// checkSetupToken is both checks, the token read in the transaction in opens:
// the charge stays outside it, since a store may run a callback again.
func (s *Service) checkSetupToken(ctx context.Context, c Client, token masked.Secret, in func(peek func(tx Tx) error) error) (bool, error) {
	if _, err := s.beginOver(c.Secure); err != nil {
		return false, err
	}
	res, err := s.ipAttempt(c)()
	if err != nil {
		return false, err
	}
	defer res.Cancel() // only a reservation's first settle acts
	if token.IsZero() {
		res.Fail()
		return false, nil
	}
	switch err := in(func(tx Tx) error { return peekSetupToken(ctx, tx, token, s.now()) }); {
	case err == nil:
		return true, nil
	case errors.Is(err, access.ErrTokenInvalid):
		res.Fail()
		return false, nil
	default:
		return false, err
	}
}
