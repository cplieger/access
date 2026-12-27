package account

import (
	"context"

	"github.com/cplieger/access"
)

// UserPasskeys returns userID's passkeys as stored, each with whether
// RemoveUserPasskey would remove it, for the actors and under the checks
// UserSessions has, the Policy deciding OpManagePasskeys. It works with
// passkeys off or unwired, as Passkeys does, and writes nothing.
func (s *Service) UserPasskeys(ctx context.Context, a Actor, userID int64) ([]Passkey, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.admitAdminActor(a)
	if err != nil {
		return nil, err
	}
	var out []Passkey
	err = s.update(ctx, func(tx Tx) error {
		target, targetErr := s.adminReadIn(ctx, tx, OpManagePasskeys, a, userID)
		if targetErr != nil {
			return targetErr
		}
		creds, readErr := tx.PasskeysByUserID(ctx, userID)
		if readErr != nil {
			return readErr
		}
		out = make([]Passkey, len(creds))
		for i := range creds {
			out[i].Credential = creds[i]
			gone := credential{method: access.MethodPasskey, passkeyID: creds[i].ID}
			if out[i].Removable, readErr = s.removable(ctx, tx, r, target, gone); readErr != nil {
				return readErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RemoveUserPasskey removes userID's passkey passkeyID, with passkeys on or
// not, for the actors and under the checks RevokeUserSessions has, the
// Policy deciding OpManagePasskeys, then RemovePasskey's guards in the same
// Update: a passkey userID does not hold is ErrNotFound, a removal that
// leaves no method able to sign userID in now ErrLastMethod, and one the
// second-factor guard refuses ErrLastSecondFactor, each writing nothing. It
// asks no second-factor proof, since the actor is not the user. Its
// EventPasskeyRemoved names a.
func (s *Service) RemoveUserPasskey(ctx context.Context, a Actor, userID, passkeyID int64) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return admitErr
	}
	return s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, targetErr := s.adminWriteIn(ctx, tx, j, OpManagePasskeys, a, userID)
		if targetErr != nil {
			return targetErr
		}
		gone := credential{method: access.MethodPasskey, passkeyID: passkeyID}
		if guardErr := s.removalGuards(ctx, tx, r, target, gone); guardErr != nil {
			return guardErr
		}
		if delErr := tx.DeletePasskey(ctx, access.PasskeyRef{ID: passkeyID, UserID: userID}); delErr != nil {
			return delErr
		}
		j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: userID, PasskeyID: passkeyID, Actor: eventActor(a)})
		return nil
	})
}
