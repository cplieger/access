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
// (ErrSessionRequired), live when the name is written (ErrSessionGone). It
// logs no event and returns p's Me view from c as committed, read inside
// the same Update, so a failed read rolls the name back.
func (s *Service) UpdateProfile(ctx context.Context, c Client, p access.Principal, displayName string) (Me, error) {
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
	err := s.change(ctx, byClient(As(p), c), func(tx Tx, _ *journal) error {
		u, err := ownUserIn(ctx, tx, p)
		if err != nil {
			return err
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
