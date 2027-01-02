package account

import (
	"cmp"
	"context"
	"slices"

	"github.com/cplieger/access"
)

// currentKeyActor is keyAuthority for the key a change acts as. On success
// it caches the key's Label and Suffix in j from this read, so every entry
// the change logs with the key as its actor carries them.
func (s *Service) currentKeyActor(ctx context.Context, tx Tx, j *journal, op Operation, ref access.KeyRef, right string) (Actor, *access.Key, error) {
	actor, key, err := s.keyAuthority(ctx, tx, op, ref, right)
	if err != nil {
		return Actor{}, nil, err
	}
	j.keys[key.ID] = shown{label: key.Label, keySuffix: key.KeySuffix}
	return actor, key, nil
}

// keyAuthority decides a key's authority inside the caller's Update from
// the stored records alone, never from the request's Principal. ref names a
// principal's key by user and ID, or a token issuer by ID alone. The key
// must exist, be unexpired at Config.Now, not be paused and have right, and its user must
// exist, be enabled, not be away (restsIn) and have right too; any failure is a refused
// key_not_current, and a store error is returned as it is, for the caller's
// Update. The Actor is rebuilt with the user as stored.
func (s *Service) keyAuthority(ctx context.Context, tx Tx, op Operation, ref access.KeyRef, right string) (Actor, *access.Key, error) {
	notCurrent := refuse(&PolicyError{Op: op, Reason: ReasonKeyNotCurrent})
	if ref.ID == 0 {
		return Actor{}, nil, notCurrent
	}
	key, found, err := tx.APIKeyByID(ctx, ref.ID)
	if err != nil {
		return Actor{}, nil, err
	}
	if !found ||
		(ref.UserID != 0 && key.UserID != ref.UserID) ||
		keyExpired(key, s.now()) || key.Off() ||
		!s.hasRight(right) || !slices.Contains(key.Rights, right) {
		return Actor{}, nil, notCurrent
	}
	holder, err := s.keyHolderIn(ctx, tx, key.UserID, right)
	if err != nil || holder == nil {
		return Actor{}, nil, cmp.Or(err, notCurrent)
	}
	return As(access.Principal{
		User:             holder,
		Method:           access.MethodAPIKey,
		KeyID:            key.ID,
		KeyLabel:         key.Label,
		Rights:           s.orderRights(key.Rights),
		AbsoluteDeadline: key.ExpiresAt,
	}), key, nil
}

// keyHolderIn is the user userID as the app counts their rights, nil for one who backs no
// key now: gone, switched off, without right, or away (restsIn).
func (s *Service) keyHolderIn(ctx context.Context, tx Tx, userID int64, right string) (*access.User, error) {
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found || !u.Enabled || !s.counted(u).May(right) {
		return nil, err
	}
	if u.Away != "" {
		r, err := s.loadRulesIn(ctx, tx)
		if err != nil {
			return nil, refuse(err)
		}
		if rests, err := restsIn(ctx, tx, &r, u); err != nil || rests {
			return nil, err
		}
	}
	return s.counted(u), nil
}

// requireCurrentSecret is the rule on an operation that creates or restores
// a way in: p, the Principal the request authenticated as, must present
// key's current secret, else a refused key_retiring. key is the key as the
// operation's Update re-read it, and nil, for an actor with no key, passes.
func requireCurrentSecret(op Operation, key *access.Key, p access.Principal) error {
	if key == nil || p.KeyHash().Equal(key.KeyHash) {
		return nil
	}
	return refuse(&PolicyError{Op: op, Reason: ReasonKeyRetiring})
}

// wayOf is the User.MadeBy of somebody u makes or invites, by key when it is
// not nil: u's own way, u, and the key's LineageIDs, each with its name as tx has it.
func wayOf(ctx context.Context, tx Tx, u *access.User, key *access.Key) ([]access.Maker, error) {
	way := append(slices.Clone(u.MadeBy), access.Maker{UserID: u.ID, Name: u.Username})
	if key == nil {
		return way, nil
	}
	for _, id := range key.LineageIDs {
		k := key
		if id != key.ID {
			above, found, err := tx.APIKeyByID(ctx, id)
			if err != nil {
				return nil, err
			}
			if k = above; !found {
				k = &access.Key{}
			}
		}
		way = append(way, access.Maker{KeyID: id, Name: k.Label})
	}
	return way, nil
}
