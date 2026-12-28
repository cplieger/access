package account

import (
	"context"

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
// needs its current secret (key_retiring), and appends a created attribution
// with its LineageIDs. The rights are bounded as UpdateUser bounds them.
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
	rights, err := s.pickRights(in.Rights)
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

// createUserIn is CreateUser's Update: a's authority, the Policy on the
// user set read in tx, the user, and a key's
// created attribution.
func (s *Service) createUserIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, user *access.User) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpCreateUser, a)
	if err != nil {
		return err
	}
	p, _ := a.Principal()
	if keyErr := requireCurrentSecret(OpCreateUser, ua.key, p); keyErr != nil {
		return keyErr
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: OpCreateUser, Via: ViaActor, Actor: ua.actor, Rights: user.Rights, Users: users}); polErr != nil {
		return refuse(polErr)
	}
	if err := refusedBy(tx.CreateUser(ctx, user), ErrUsernameTaken); err != nil {
		return err
	}
	if ua.key == nil {
		return nil
	}
	return s.attribute(ctx, tx, user.ID, access.AttributionCreated, ua.key)
}
