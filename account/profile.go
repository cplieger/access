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
// (ErrSessionRequired), and it writes only on p's live session
// (ErrSessionGone). It returns p's Me view from c as committed, read inside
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
	err := s.change(ctx, byClient(As(p), c), func(tx Tx, _ *journal, w writeActor) error {
		wp, _ := w.Principal()
		u := wp.User
		u.DisplayName, u.UpdatedAt = displayName, s.now()
		if updErr := tx.UpdateUser(ctx, u); updErr != nil {
			return updErr
		}
		var err error
		me, err = s.meIn(ctx, tx, r, c, u.Clone(), wp)
		return err
	})
	if err != nil {
		return Me{}, err
	}
	return me, nil
}
