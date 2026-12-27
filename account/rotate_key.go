package account

import (
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
)

// RotateAPIKey gives key id a new secret and keeps the rest of it. The old secret
// verifies for Rules.KeyRotationOverlap or until the new one's first use, and a
// rotation while it still verifies keeps it and its deadline. a is OutOfBand,
// reaching every key, or a full session within a recent full sign-in
// (RequireRecentFullAuth), reaching its own user's keys and rotating into Issued; a plain one is access.ErrHTTPSRequired and any
// other actor ErrSessionRequired before any read. An unreachable key is ErrNotFound;
// then Policy (OpRotateKey) decides on the key's user as stored, an expired key is
// a refused key_expired, and one EventKeyRotated follows the commit.
func (s *Service) RotateAPIKey(ctx context.Context, a Actor, id int64) (RotatedKey, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, session, err := s.admitRotation(a)
	if err != nil {
		return RotatedKey{}, err
	}
	gen, err := access.GenerateAPIKey(r.KeyPrefix)
	if err != nil {
		return RotatedKey{}, err
	}
	now := s.now()
	var (
		key access.Key
		rot rotated
	)
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		rot = rotated{}
		var findErr error
		if key, findErr = s.keyToRotate(ctx, tx, a, session, id, now); findErr != nil {
			return findErr
		}
		sec := access.KeySecret{
			KeyHash: gen.Hash, KeyPrefix: gen.DisplayPrefix, KeySuffix: gen.DisplaySuffix,
			PreviousHash: key.KeyHash, PreviousUntil: now.Add(r.KeyRotationOverlap),
		}
		// The current secret was never used, so the clients still hold the
		// previous one; superseding it would cut them all off at once.
		if key.PreviousSecretUsable(now) {
			sec.PreviousHash, sec.PreviousUntil = key.PreviousHash, key.PreviousUntil
		}
		if writeErr := tx.UpdateAPIKeySecret(ctx, access.KeyRef{ID: key.ID, UserID: key.UserID}, sec); writeErr != nil {
			return writeErr
		}
		key.KeyHash, key.KeyPrefix, key.KeySuffix = sec.KeyHash, sec.KeyPrefix, sec.KeySuffix
		key.PreviousHash, key.PreviousUntil, key.LastUsedAt = sec.PreviousHash, sec.PreviousUntil, time.Time{}
		j.add(Event{Kind: EventKeyRotated, At: now, UserID: key.UserID, KeyID: key.ID, KeyLabel: key.Label, Actor: eventActor(a)})
		if !session.IsSession() {
			return nil
		}
		var rotErr error
		rot, rotErr = s.rotate(ctx, tx, session, session.User.ID, "")
		return rotErr
	})
	if err != nil {
		return RotatedKey{}, err
	}
	rotatedKey := RotatedKey{Plaintext: gen.Plaintext, Key: key}
	if session.IsSession() {
		rotatedKey.Issued = Issued{Token: rot.token, Session: rot.session}
	}
	return rotatedKey, nil
}

// admitRotation is RotateAPIKey's actor check, before any store call: the
// operation's Rules, and for a principal a full session within a recent
// full sign-in, which it returns; an out-of-band actor gets the zero
// Principal.
func (s *Service) admitRotation(a Actor) (opRules, access.Principal, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return opRules{}, access.Principal{}, err
	}
	if a.isOutOfBand() {
		return r, access.Principal{}, nil
	}
	p, _ := a.Principal()
	if sessErr := requireSession(p); sessErr != nil {
		return opRules{}, access.Principal{}, sessErr
	}
	if authErr := s.recentFullAuth(r, p); authErr != nil {
		return opRules{}, access.Principal{}, authErr
	}
	return r, p, nil
}

// keyToRotate reads key id inside tx among the keys a reaches: session's
// own user's for a session, every user's otherwise. A key a cannot reach,
// or whose user tx lacks, is a refused ErrNotFound; then the Policy
// decides on the key's user, and an expired key is a refused key_expired.
func (s *Service) keyToRotate(ctx context.Context, tx Tx, a Actor, session access.Principal, id int64, now time.Time) (access.Key, error) { //nolint:gocritic // hugeParam: the operation's Actor and Principal
	var (
		keys []access.Key
		err  error
	)
	if session.IsSession() {
		keys, err = tx.ListAPIKeysByUserID(ctx, session.User.ID)
	} else {
		keys, err = tx.ListAPIKeys(ctx)
	}
	if err != nil {
		return access.Key{}, err
	}
	i := slices.IndexFunc(keys, func(k access.Key) bool { return k.ID == id })
	if i < 0 {
		return access.Key{}, refuse(ErrNotFound)
	}
	key := keys[i]
	holder, found, err := tx.UserByID(ctx, key.UserID)
	switch {
	case err != nil:
		return access.Key{}, err
	case !found:
		return access.Key{}, refuse(ErrNotFound)
	}
	if polErr := s.authorize(ctx, Decision{Op: OpRotateKey, Actor: a, Target: holder}); polErr != nil {
		return access.Key{}, refuse(polErr)
	}
	if keyExpired(&key, now) {
		return access.Key{}, refuse(&PolicyError{Op: OpRotateKey, Reason: ReasonKeyExpired})
	}
	return key, nil
}
