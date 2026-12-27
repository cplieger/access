package account

import (
	"context"
	"fmt"
	"slices"

	"github.com/cplieger/access"
)

// RPIDError is CheckRPID's refusal: counting passkeys under RPID leaves each
// owner in Owners, ascending, no way to sign in. It matches ErrLastMethod.
type RPIDError struct {
	RPID   string
	Owners []int64
}

func (e *RPIDError) Error() string {
	return fmt.Sprintf("account: moving passkeys to relying party %q leaves owners %v no way to sign in", e.RPID, e.Owners)
}

// Is reports ErrLastMethod.
func (*RPIDError) Is(target error) bool { return target == ErrLastMethod }

// CheckRPID refuses a change of the relying-party ID to rpID, "" for
// passkeys off, that strands an owner: an enabled owner who signs in under
// the published Rules, relying party and provider, and would not with
// passkeys counted under rpID, as UsableMethods counts. It reads through tx,
// the app's own Update that saves the change. The refusal is an *RPIDError;
// else ErrServiceClosed, the Rules' error, or the store's.
func (s *Service) CheckRPID(ctx context.Context, tx Tx, rpID string) error {
	r, err := s.begin()
	if err != nil {
		return err
	}
	now := MethodState{Rules: r.Rules, RPID: r.rpID()}
	if set, offErr := r.oidcOps(); offErr == nil {
		now.OIDCIssuer = set.Issuer
	}
	if now.RPID == rpID {
		return nil
	}
	moved := now
	moved.RPID = rpID
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	var stranded []int64
	for i := range users {
		u := &users[i]
		if !isOwner(u) {
			continue
		}
		before, err := s.signsInUnder(ctx, tx, now, u)
		if err != nil {
			return err
		}
		after, err := s.signsInUnder(ctx, tx, moved, u)
		if err != nil {
			return err
		}
		if before && !after {
			stranded = append(stranded, u.ID)
		}
	}
	if len(stranded) == 0 {
		return nil
	}
	slices.Sort(stranded)
	return &RPIDError{RPID: rpID, Owners: stranded}
}

// signsInUnder reports whether u, as tx read it, holds a way to sign in
// under st.
func (s *Service) signsInUnder(ctx context.Context, tx Tx, st MethodState, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the check's one MethodState value
	avail, err := s.signInAvailability(ctx, tx, st, u, credential{})
	return avail.HasPassword || avail.PasskeyCount > 0 || avail.OIDCEnabled && avail.OIDCLinked, err
}
