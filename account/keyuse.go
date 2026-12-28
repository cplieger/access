package account

import (
	"cmp"
	"context"
	"slices"

	"github.com/cplieger/access"
)

// SetAPIKeyRights changes what p's own key id may do, without a new secret,
// for a full session within Rules.RecentAuth signed in with every factor
// (RequireRecentFullAuth) under the Policy's OpCreateOwnKey, since it gives a
// key rights as making one does. A key never changes its own rights or
// another's.
// The rights follow CreateAPIKey's rule: the app's (ErrUnknownRight,
// ErrNoRights) and at most those its user has, and its parent's for a key a
// key minted (right_not_held). A key below it loses what it loses. One
// EventKeyRightsChanged per changed key follows the commit and ends that key's
// held requests. A key of another user, or none, is ErrNotFound.
func (s *Service) SetAPIKeyRights(ctx context.Context, p access.Principal, id int64, rights []string) error {
	r, err := s.admitKeyUse(p)
	if err != nil {
		return err
	}
	if rights, err = s.pickRights(rights); err != nil {
		return err
	}
	return s.change(ctx, by(As(p)).within(s.recentFullAuth, r), func(tx Tx, j *journal) error {
		actor, keys, err := s.ownSubtreeIn(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if err := s.mayUseKeyIn(ctx, actor, keys.parent, rights); err != nil {
			return err
		}
		for i := range keys.under {
			k, next := &keys.under[i], rights
			if k.ID != id {
				next = slices.DeleteFunc(slices.Clone(k.Rights), func(right string) bool { return !slices.Contains(rights, right) })
			}
			if err := s.setKeyRightsIn(ctx, tx, j, p, k, next); err != nil {
				return err
			}
		}
		return nil
	})
}

// mayUseKeyIn decides giving rights to a key of actor's own: the Policy, then
// what actor's user and the key's parent have.
func (s *Service) mayUseKeyIn(ctx context.Context, actor Actor, parent *access.Key, rights []string) error {
	holder, _ := actor.user()
	if polErr := s.authorize(ctx, Decision{Op: OpCreateOwnKey, Actor: actor, Target: holder}); polErr != nil {
		return refuse(polErr)
	}
	if err := onlyHeld(OpCreateOwnKey, rights, holder.May); err != nil || parent == nil {
		return err
	}
	return onlyHeld(OpCreateOwnKey, rights, func(right string) bool { return slices.Contains(parent.Rights, right) })
}

// setKeyRightsIn writes rights to k inside tx and journals what changed.
func (s *Service) setKeyRightsIn(ctx context.Context, tx Tx, j *journal, p access.Principal, k *access.Key, rights []string) error {
	added, removed := changedRights(k.Rights, rights)
	if len(added)+len(removed) == 0 {
		return nil
	}
	if err := tx.UpdateAPIKeyUse(ctx, access.KeyRef{ID: k.ID, UserID: k.UserID}, access.KeyUse{Rights: rights, Paused: k.Paused, PausedAbove: k.PausedAbove}); err != nil {
		return err
	}
	j.add(Event{Kind: EventKeyRightsChanged, At: s.now(), UserID: k.UserID, KeyID: k.ID, Added: added, Removed: removed, Actor: eventActor(As(p))})
	return nil
}

// PauseAPIKey switches p's own key id off, and every key below it with it, for
// a full session: no secret of theirs verifies until ResumeAPIKey, and nothing
// is forgotten. One EventKeyPaused per key that stops follows the commit and
// ends that key's held requests. A key of another user, or none, is
// ErrNotFound.
func (s *Service) PauseAPIKey(ctx context.Context, p access.Principal, id int64) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		_, keys, err := s.ownSubtreeIn(ctx, tx, p, id)
		if err != nil {
			return err
		}
		return s.setPausedIn(ctx, tx, j, p, &keys, id, true)
	})
}

// ResumeAPIKey takes PauseAPIKey back for p's own key id, for a session
// RequireRecentFullAuth admits, under the Policy's OpRotateKey, since it gives
// a way in back. A key below it that was paused by itself stays so, and so
// does one with another paused key above it: id's own, too. One
// EventKeyResumed per key that works again follows the commit.
func (s *Service) ResumeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	r, err := s.admitKeyUse(p)
	if err != nil {
		return err
	}
	return s.change(ctx, by(As(p)).within(s.recentFullAuth, r), func(tx Tx, j *journal) error {
		actor, keys, err := s.ownSubtreeIn(ctx, tx, p, id)
		if err != nil {
			return err
		}
		holder, _ := actor.user()
		if polErr := s.authorize(ctx, Decision{Op: OpRotateKey, Actor: actor, Target: holder}); polErr != nil {
			return refuse(polErr)
		}
		return s.setPausedIn(ctx, tx, j, p, &keys, id, false)
	})
}

// setPausedIn writes, inside tx, Paused to the key id and what follows from it
// to each key below, and journals each key that stops or works again.
func (s *Service) setPausedIn(ctx context.Context, tx Tx, j *journal, p access.Principal, keys *keyTree, id int64, paused bool) error {
	off := map[int64]bool{} // whether each key is off, those above before those below
	if keys.parent != nil {
		off[keys.parent.ID] = keys.parent.Off()
	}
	slices.SortStableFunc(keys.under, func(a, b access.Key) int { return cmp.Compare(len(a.LineageIDs), len(b.LineageIDs)) })
	for i := range keys.under {
		k := &keys.under[i]
		use := access.KeyUse{Rights: k.Rights, Paused: k.Paused, PausedAbove: off[k.ParentKeyID()]}
		if k.ID == id {
			use.Paused = paused
		}
		off[k.ID] = use.Paused || use.PausedAbove
		if use.Paused == k.Paused && use.PausedAbove == k.PausedAbove {
			continue
		}
		if err := tx.UpdateAPIKeyUse(ctx, access.KeyRef{ID: k.ID, UserID: k.UserID}, use); err != nil {
			return err
		}
		if off[k.ID] == k.Off() {
			continue
		}
		kind := EventKeyResumed
		if off[k.ID] {
			kind = EventKeyPaused
		}
		j.add(Event{Kind: kind, At: s.now(), UserID: k.UserID, KeyID: k.ID, Actor: eventActor(As(p))})
	}
	return nil
}

// admitKeyUse is the head of a change that gives a key more, before any store
// call: a full session within a recent full sign-in.
func (s *Service) admitKeyUse(p access.Principal) (opRules, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return opRules{}, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return opRules{}, sessErr
	}
	return r, s.recentFullAuth(r, p)
}

// keyTree is a key with every key below it, and the key it was minted by, nil
// for none.
type keyTree struct {
	parent *access.Key
	under  []access.Key
}

// ownSubtreeIn reads p's user as stored and that user's key id with its tree,
// from tx: a key of another user, or none, is a refused ErrNotFound.
func (s *Service) ownSubtreeIn(ctx context.Context, tx Tx, p access.Principal, id int64) (Actor, keyTree, error) {
	actor, err := s.liveActorIn(ctx, tx, As(p))
	if err != nil {
		return Actor{}, keyTree{}, err
	}
	keys, err := tx.ListAPIKeysByUserID(ctx, p.User.ID)
	if err != nil {
		return Actor{}, keyTree{}, err
	}
	var tree keyTree
	for i := range keys {
		if keys[i].ID == id || slices.Contains(keys[i].LineageIDs, id) {
			tree.under = append(tree.under, keys[i])
		}
	}
	at := slices.IndexFunc(tree.under, func(k access.Key) bool { return k.ID == id })
	if at < 0 {
		return Actor{}, keyTree{}, refuse(ErrNotFound)
	}
	if parent := tree.under[at].ParentKeyID(); parent != 0 {
		if i := slices.IndexFunc(keys, func(k access.Key) bool { return k.ID == parent }); i >= 0 {
			tree.parent = &keys[i]
		}
	}
	tree.under = byID(tree.under)
	return actor, tree, nil
}
