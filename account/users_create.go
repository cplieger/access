package account

import (
	"cmp"
	"context"
	"fmt"

	"github.com/cplieger/access"
)

// NewUser is the account CreateUser creates or CreateInvite names.
type NewUser struct {
	Username string
	Rights   []string // names of Config.Rights, at least one
}

// CreateUser creates a user with no sign-in method, which SetTemporaryPassword
// then gives a way in, for a principal with access.RightUsers or an
// out-of-band actor; a plain principal is access.ErrHTTPSRequired. The rules
// on names and rights and Policy (OpCreateUser, ViaActor) on the user set read
// inside the creating Update apply to all three. A session is re-read inside
// the Update (ErrSessionGone). A key is re-read there too (key_not_current),
// and needs its current secret (key_retiring). The user's MadeBy names the
// actor's user and key, nobody for an out-of-band actor. The rights are bounded
// as UpdateUser bounds them. Before the first setup it is ErrNoOwner.
func (s *Service) CreateUser(ctx context.Context, a Actor, in NewUser) (*access.User, error) {
	r, err := s.beginOver(a.secure())
	if err != nil {
		return nil, err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return nil, admitErr
	}
	username, err := canonicalAddress(in.Username)
	if err != nil {
		return nil, err
	}
	rights, err := s.pickPeoplesRights(in.Rights)
	if err != nil {
		return nil, err
	}
	now := s.now()
	base := access.User{
		Username: username, Rights: rights, Enabled: true,
		WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now,
	}
	var user access.User
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		user = base
		if createErr := s.createUserIn(ctx, tx, j, r, a, &user); createErr != nil {
			return createErr
		}
		j.add(Event{Kind: EventUserCreated, At: now, UserID: user.ID, Added: user.Rights, Actor: eventActor(a)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user.Clone(), nil
}

// errNobodySetUp is CreateUser's refusal before the first setup.
var errNobodySetUp = fmt.Errorf("%w yet: first setup makes the first account", ErrNoOwner)

// createUserIn is CreateUser's Update: a's authority, the Policy on the
// user set read in tx, and the user.
func (s *Service) createUserIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, user *access.User) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpCreateUser, a)
	if err != nil {
		return err
	}
	p, _ := a.Principal()
	if keyErr := requireCurrentSecret(OpCreateUser, ua.key, p); keyErr != nil {
		return keyErr
	}
	// Somebody else first would stand in an app that has no owner and takes no
	// setup any more.
	if open, setErr := s.toSetUp(ctx, tx); setErr != nil || open {
		return cmp.Or(setErr, refuse(errNobodySetUp))
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: OpCreateUser, Via: ViaActor, Actor: ua.actor, Rights: user.Rights, Users: users}); polErr != nil {
		return refuse(polErr)
	}
	if maker, person := ua.actor.user(); person {
		if user.MadeBy, err = wayOf(ctx, tx, maker, ua.key); err != nil {
			return err
		}
	}
	return refusedBy(tx.CreateUser(ctx, user), ErrUsernameTaken)
}
