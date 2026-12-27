package account

import (
	"context"

	"github.com/cplieger/access"
)

// NewUser is the account CreateUser creates or CreateInvite names.
type NewUser struct {
	Username string
	Role     access.Role // empty is access.RoleUser
}

// CreateUser creates a user with no sign-in method, which IssueAdminCode
// then gives a way in, for an admin principal, a ManageUsersScope key or an
// out-of-band actor; a plain principal is access.ErrHTTPSRequired. The
// username rule and Policy (OpCreateUser, ViaActor) on the user set read
// inside the creating Update apply to all three. A session is re-read inside
// the Update (ErrSessionGone). A key is re-read there too (key_not_current), needs its current secret (key_retiring), creates
// a RoleUser only (admin_target), and appends a created attribution with its
// LineageIDs.
func (s *Service) CreateUser(ctx context.Context, a Actor, in NewUser) (*access.User, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return nil, err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return nil, admitErr
	}
	username, err := canonicalUsername(in.Username)
	if err != nil {
		return nil, err
	}
	role := in.Role
	if role == "" {
		role = access.RoleUser
	}
	now := s.now()
	base := access.User{
		Username: username, Role: role, Enabled: true,
		WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now,
	}
	var user access.User
	err = s.change(ctx, by(a).recent(r.RecentAuth), func(tx Tx, j *journal, w writeActor) error {
		user = base
		if createErr := s.createUserIn(ctx, tx, j, w, &user); createErr != nil {
			return createErr
		}
		j.add(Event{Kind: EventUserCreated, At: now, UserID: user.ID, Role: user.Role, Actor: eventActor(w.Actor)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user.Clone(), nil
}

// createUserIn is CreateUser's Update: w's authority, the Policy on the
// user set read in tx, the admin-target rule, the user, and a key's
// created attribution.
func (s *Service) createUserIn(ctx context.Context, tx Tx, j *journal, w writeActor, user *access.User) error { //nolint:gocritic // hugeParam: writeActor is passed by value like the Actor it holds
	ua, err := s.userAdminIn(ctx, tx, j, OpCreateUser, w)
	if err != nil {
		return err
	}
	p, _ := w.Principal()
	if keyErr := requireCurrentSecret(OpCreateUser, ua.key, p); keyErr != nil {
		return keyErr
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	if polErr := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaActor, Actor: ua.actor, Role: user.Role, Users: users}); polErr != nil {
		return refuse(polErr)
	}
	if ruleErr := ua.target(OpCreateUser, user.Role); ruleErr != nil {
		return ruleErr
	}
	if err := refusedBy(tx.CreateUser(ctx, user), ErrUsernameTaken); err != nil {
		return err
	}
	if ua.key == nil {
		return nil
	}
	return s.attribute(ctx, tx, user.ID, access.AttributionCreated, ua.key)
}
