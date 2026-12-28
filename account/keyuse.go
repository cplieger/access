package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// SetAPIKeyRights changes what p's own key id may do, without a new secret,
// for a full session within Rules.RecentAuth signed in with every factor
// (RequireRecentFullAuth) under the Policy's OpRotateKey: a key never changes
// its own rights or another's.
// The rights follow CreateAPIKey's rule: the app's (ErrUnknownRight,
// ErrNoRights) and at most those its user has, and its parent's for a key a
// key minted (right_not_held). A key below it loses what it loses. One
// EventKeyRightsChanged per changed key follows the commit and ends that key's
// held requests. A key of another user, or none, is ErrNotFound.
func (s *Service) SetAPIKeyRights(ctx context.Context, p access.Principal, id int64, rights []string) error {
	r, err := s.admitKeyUse(p, true)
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
		holder, _ := actor.user()
		if polErr := s.authorize(ctx, Decision{Op: OpRotateKey, Actor: actor, Target: holder}); polErr != nil {
			return refuse(polErr)
		}
		if err := onlyHeld(OpRotateKey, rights, holder.May); err != nil {
			return err
		}
		if parent := keys.parent; parent != nil {
			if err := onlyHeld(OpRotateKey, rights, func(right string) bool { return slices.Contains(parent.Rights, right) }); err != nil {
				return err
			}
		}
		for _, k := range keys.under {
			next := rights
			if k.ID != id {
				next = slices.DeleteFunc(slices.Clone(k.Rights), func(right string) bool { return !slices.Contains(rights, right) })
			}
			added, removed := changedRights(k.Rights, next)
			if len(added)+len(removed) == 0 {
				continue
			}
			if err := tx.UpdateAPIKeyUse(ctx, access.KeyRef{ID: k.ID, UserID: k.UserID}, next, k.Paused); err != nil {
				return err
			}
			j.add(Event{Kind: EventKeyRightsChanged, At: s.now(), UserID: k.UserID, KeyID: k.ID, Added: added, Removed: removed, Actor: eventActor(As(p))})
		}
		return nil
	})
}

// PauseAPIKey switches p's own key id off, with every key below it, for a full
// session: neither secret verifies until ResumeAPIKey, and nothing is
// forgotten. A key paused already stays so. One EventKeyPaused per key
// follows the commit and ends that key's held requests. A key of another user,
// or none, is ErrNotFound.
func (s *Service) PauseAPIKey(ctx context.Context, p access.Principal, id int64) error {
	return s.pauseKeys(ctx, p, id, true)
}

// ResumeAPIKey switches p's own key id on again, with every key below it, for a
// session RequireRecentFullAuth admits, under the Policy's OpRotateKey, since
// it gives a way in back. A key
// whose parent is paused is refused (parent_paused): the parent is resumed
// first. One EventKeyResumed per key follows the commit.
func (s *Service) ResumeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	return s.pauseKeys(ctx, p, id, false)
}

func (s *Service) pauseKeys(ctx context.Context, p access.Principal, id int64, paused bool) error {
	r, err := s.admitKeyUse(p, !paused)
	if err != nil {
		return err
	}
	source, kind := by(As(p)), EventKeyPaused
	if !paused {
		source, kind = source.within(s.recentFullAuth, r), EventKeyResumed
	}
	return s.change(ctx, source, func(tx Tx, j *journal) error {
		actor, keys, err := s.ownSubtreeIn(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if !paused {
			holder, _ := actor.user()
			if polErr := s.authorize(ctx, Decision{Op: OpRotateKey, Actor: actor, Target: holder}); polErr != nil {
				return refuse(polErr)
			}
		}
		if !paused && keys.parent != nil && keys.parent.Paused {
			return refuse(&PolicyError{Op: OpRotateKey, Reason: ReasonParentPaused})
		}
		for _, k := range keys.under {
			if k.Paused == paused {
				continue
			}
			if err := tx.UpdateAPIKeyUse(ctx, access.KeyRef{ID: k.ID, UserID: k.UserID}, k.Rights, paused); err != nil {
				return err
			}
			j.add(Event{Kind: kind, At: s.now(), UserID: k.UserID, KeyID: k.ID, Actor: eventActor(As(p))})
		}
		return nil
	})
}

// admitKeyUse is the head of a change of a key's use, before any store call: a
// full session, and with recent one within a recent full sign-in.
func (s *Service) admitKeyUse(p access.Principal, recent bool) (opRules, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return opRules{}, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return opRules{}, sessErr
	}
	if recent {
		err = s.recentFullAuth(r, p)
	}
	return r, err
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
