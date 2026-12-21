package account

import (
	"context"

	"github.com/cplieger/access"
)

// maxDisplayRunes bounds a display name, a key label and a passkey name.
const maxDisplayRunes = 128

// UpdateProfile sets p's own display name to the
// [access.NormalizeDisplayName] form of displayName, at most 128 code points
// (*TextError); a name that maps to empty clears it. p must be a full session
// (ErrSessionRequired); a user deleted since p was verified is
// ErrSessionGone. It returns p's Me view from c as committed, read inside
// the same Update, so a failed read rolls the name back.
func (s *Service) UpdateProfile(ctx context.Context, c Client, p access.Principal, displayName string) (Me, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, beginErr := s.beginOver(c.Secure && p.Secure)
	if beginErr != nil {
		return Me{}, beginErr
	}
	if _, err := requireSession(p); err != nil {
		return Me{}, err
	}
	displayName, textErr := checkName(TextFieldDisplayName, displayName, maxDisplayRunes)
	if textErr != nil {
		return Me{}, textErr
	}
	var me Me
	err := s.update(ctx, func(tx Tx) error {
		u, found, err := tx.UserByID(ctx, p.User.ID)
		switch {
		case err != nil:
			return err
		case !found:
			return refuse(ErrSessionGone)
		}
		u.DisplayName, u.UpdatedAt = displayName, s.now()
		if updErr := tx.UpdateUser(ctx, u); updErr != nil {
			return updErr
		}
		me, err = s.meIn(ctx, tx, r, c, u.Clone(), p)
		return err
	})
	if err != nil {
		return Me{}, err
	}
	return me, nil
}
