package account

import (
	"cmp"
	"context"

	"github.com/cplieger/access"
)

// FindUser is the user a command on the server names, for an out-of-band actor
// only: any other is refused before any store call. It reads username as a
// sign-in does. The empty username is the one enabled owner, ErrNotSingleUser where
// there are several, and ErrNotSetUp before the first setup. Nobody is ErrNotFound.
func (s *Service) FindUser(ctx context.Context, a Actor, username string) (*access.User, error) {
	if !a.isOutOfBand() {
		return nil, refuse(&PolicyError{Reason: ReasonOutOfBandOnly})
	}
	if username == "" {
		return s.onlyOwner(ctx)
	}
	name, err := canonicalUsername(username)
	if err != nil {
		return nil, err
	}
	u, found, err := lookup(ctx, s, func(tx Tx) (*access.User, bool, error) { return userByName(ctx, tx, name) })
	if err == nil && !found {
		err = ErrNotFound
	}
	return u, err
}

func (s *Service) onlyOwner(ctx context.Context) (*access.User, error) {
	users, err := read(ctx, s, func(tx Tx) ([]access.User, error) {
		if open, err := s.toSetUp(ctx, tx); err != nil || open {
			return nil, cmp.Or(err, refuse(ErrNotSetUp))
		}
		return tx.ListUsers(ctx)
	})
	if err != nil {
		return nil, err
	}
	var owner *access.User
	for i := range users {
		switch u := &users[i]; {
		case !u.Owner || !u.Enabled:
		case owner != nil:
			return nil, ErrNotSingleUser
		default:
			owner = u
		}
	}
	if owner == nil {
		return nil, ErrNotFound
	}
	return owner.Clone(), nil
}
