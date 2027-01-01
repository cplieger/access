package account

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
)

// NewKey is the input of CreateAPIKey.
type NewKey struct {
	// Label is required and stored in its [access.NormalizeDisplayName] form
	// of at most 128 code points, which no label of the user's unexpired keys
	// matches after NFC and case folding (ErrKeyLabelTaken).
	Label string
	// Rights are what the key may do, each while its user may too.
	Rights    []string
	ExpiresIn time.Duration // 0 = never; a negative value is ErrKeyExpiryInvalid
}

// minter is who mints a key: an out-of-band actor, a full session of the
// key's own user, or a built-in key principal of that user.
type minter struct {
	op    Operation
	actor Actor
	key   bool
}

// principal is a principal minter's principal, and the zero Principal for
// an out-of-band one.
func (m *minter) principal() access.Principal {
	p, _ := m.actor.Principal()
	return p
}

// CreateAPIKey mints a key for userID, for OutOfBand (OpCreateKeyFor) or a
// principal of userID's own user that RequireRecentOrKeyRight admits under
// access.RightAPIKeys, a session under RequireRecentFullAuth (OpCreateOwnKey;
// another user is other_user; plain: access.ErrHTTPSRequired). Its
// rights are the app's (ErrUnknownRight, ErrNoRights) and at most those its
// user has (right_not_held); Label and ExpiresIn meet NewKey's
// rules. A key actor's parent is re-read in the Update, needs its current
// secret (key_retiring), and bounds the child's rights, expiry and depth.
func (s *Service) CreateAPIKey(ctx context.Context, a Actor, userID int64, in NewKey) (CreatedKey, error) {
	r, err := s.beginOver(a.secure())
	if err != nil {
		return CreatedKey{}, err
	}
	m, err := s.admitMinter(r, a, userID)
	if err != nil {
		return CreatedKey{}, err
	}
	label, rights, inputErr := s.checkKeyInput(in)
	if inputErr != nil {
		return CreatedKey{}, inputErr
	}
	gen, err := access.GenerateAPIKey(r.KeyPrefix)
	if err != nil {
		return CreatedKey{}, err
	}
	now := s.now()
	draft := access.Key{
		UserID: userID, KeyHash: gen.Hash, KeyPrefix: gen.DisplayPrefix, KeySuffix: gen.DisplaySuffix,
		Label: label, Rights: rights, CreatedAt: now,
	}
	if in.ExpiresIn > 0 {
		draft.ExpiresAt = now.Add(in.ExpiresIn)
	}
	var (
		key access.Key
		rot rotated
	)
	session := m.principal()
	err = s.change(ctx, by(a).within(s.recentFullAuth, r), func(tx Tx, j *journal) error {
		key, rot = *draft.Clone(), rotated{}
		if mintErr := s.authorizeMint(ctx, tx, j, m, &key); mintErr != nil {
			return mintErr
		}
		if labelErr := labelFreeIn(ctx, tx, userID, key.Label, now); labelErr != nil {
			return labelErr
		}
		if createErr := tx.CreateAPIKey(ctx, &key); createErr != nil {
			return createErr
		}
		j.add(Event{Kind: EventKeyMinted, At: now, UserID: userID, KeyID: key.ID, Actor: eventActor(a)})
		if !session.IsSession() {
			return nil
		}
		var rotErr error
		rot, rotErr = s.rotate(ctx, tx, session, userID)
		return rotErr
	})
	if err != nil {
		return CreatedKey{}, err
	}
	created := CreatedKey{Plaintext: gen.Plaintext, Key: key}
	if session.IsSession() {
		created.Issued = Issued{Token: rot.token, Session: rot.session}
	}
	return created, nil
}

// admitMinter is CreateAPIKey's actor check, before any store call:
// RequireRecentOrKeyRight's answer for a principal under a recent full
// sign-in, which refuses a bypass principal, and the own-user rule.
func (s *Service) admitMinter(r opRules, a Actor, userID int64) (minter, error) {
	if a.isOutOfBand() {
		return minter{actor: a, op: OpCreateKeyFor}, nil
	}
	p, err := admitPermission(r, a, access.RightAPIKeys, s.recentFullAuth)
	if err != nil {
		return minter{}, err
	}
	if p.User.ID != userID {
		return minter{}, &PolicyError{Op: OpCreateOwnKey, Reason: ReasonOtherUser}
	}
	return minter{actor: a, op: OpCreateOwnKey, key: p.IsAPIKey()}, nil
}

// checkKeyInput is the shared rule on a minted key's request: rights
// pickRights accepts, a label checkKeyLabel accepts, a non-negative expiry. It
// answers the label and the rights to store.
func (s *Service) checkKeyInput(in NewKey) (label string, rights []string, err error) {
	if rights, err = s.pickRights(in.Rights); err != nil {
		return "", nil, err
	}
	if label, err = checkKeyLabel(in.Label); err != nil {
		return "", nil, err
	}
	if in.ExpiresIn < 0 {
		return "", nil, ErrKeyExpiryInvalid
	}
	return label, rights, nil
}

// authorizeMint decides a mint inside its Update. A session's user or a key
// minter's parent is re-read first, and key takes its path; then the Policy, then the key's user as
// tx reads it must be enabled and have every right of the key.
func (s *Service) authorizeMint(ctx context.Context, tx Tx, j *journal, m minter, key *access.Key) error {
	actor, liveErr := s.liveActorIn(ctx, tx, m.actor)
	if liveErr != nil {
		return liveErr
	}
	if m.key {
		var (
			parent *access.Key
			err    error
		)
		p := m.principal()
		actor, parent, err = s.currentKeyActor(ctx, tx, j, m.op, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightAPIKeys)
		if err != nil {
			return err
		}
		if keyErr := requireCurrentSecret(m.op, parent, p); keyErr != nil {
			return keyErr
		}
		if err := childOf(m.op, parent, key); err != nil {
			return err
		}
		key.LineageIDs = slices.Clone(parent.LineageIDs)
	}
	holder, found, err := tx.UserByID(ctx, key.UserID)
	if err != nil {
		return err
	}
	var target *access.User
	if found {
		target = holder
	}
	if polErr := s.authorize(ctx, Decision{Op: m.op, Actor: actor, Target: target}); polErr != nil {
		return refuse(polErr)
	}
	switch {
	case !found && m.op == OpCreateKeyFor:
		return refuse(ErrNotFound)
	case !found:
		return refuse(ErrSessionGone)
	case !holder.Enabled:
		return refuse(&PolicyError{Op: m.op, Reason: ReasonTargetNotEligible})
	}
	return onlyHeld(m.op, key.Rights, s.counted(holder).May)
}

// onlyHeld refuses the first of rights that held denies.
func onlyHeld(op Operation, rights []string, held func(string) bool) error {
	for _, right := range rights {
		if !held(right) {
			return refuse(&PolicyError{Op: op, Reason: ReasonRightNotHeld, Right: right})
		}
	}
	return nil
}

// childOf is the rule on a key a key mints: no right its parent lacks, no
// expiry later than an expiring parent's, and room below the parent's path.
func childOf(op Operation, parent, child *access.Key) error {
	if err := onlyHeld(op, child.Rights, func(right string) bool { return slices.Contains(parent.Rights, right) }); err != nil {
		return err
	}
	if !parent.ExpiresAt.IsZero() && (child.ExpiresAt.IsZero() || child.ExpiresAt.After(parent.ExpiresAt)) {
		return refuse(&PolicyError{Op: op, Reason: ReasonExpiryAfterParent})
	}
	if len(parent.LineageIDs) >= MaxKeyLineage {
		return refuse(&PolicyError{Op: op, Reason: ReasonLineageTooDeep})
	}
	return nil
}

// APIKeys returns p's own keys, expired ones included, by ID, for a
// principal admitOwnKeys admits.
func (s *Service) APIKeys(ctx context.Context, p access.Principal) ([]access.Key, error) {
	if err := s.admitOwnKeys(p); err != nil {
		return nil, err
	}
	var keys []access.Key
	err := s.update(ctx, func(tx Tx) error {
		if err := s.ownKeysIn(ctx, tx, p, s.keyAuthority); err != nil {
			return err
		}
		var listErr error
		keys, listErr = tx.ListAPIKeysByUserID(ctx, p.User.ID)
		return listErr
	})
	if err != nil {
		return nil, err
	}
	return byID(keys), nil
}

// KeySelf is the stored key p was authenticated by, for a program that wants to
// know what its key may do and when it ends; it needs no right. Any principal
// but a built-in API key is ErrKeyRequired, and a key revoked since ErrNotFound. It is the
// one operation that serves a key over plain HTTP (access.Config.PlainKeys).
func (s *Service) KeySelf(ctx context.Context, p access.Principal) (access.Key, error) {
	if _, err := s.begin(); err != nil {
		return access.Key{}, err
	}
	if !p.IsAPIKey() {
		return access.Key{}, ErrKeyRequired
	}
	return read(ctx, s, func(tx Tx) (access.Key, error) {
		key, found, err := tx.APIKeyByID(ctx, p.KeyID)
		switch {
		case err != nil:
			return access.Key{}, err
		case !found:
			return access.Key{}, refuse(ErrNotFound)
		}
		return *key, nil
	})
}

// admitOwnKeys admits p to its own user's keys: a full session, or a
// built-in key with access.RightAPIKeys, else a *RightError.
func (s *Service) admitOwnKeys(p access.Principal) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if err := admitKey(p, access.RightAPIKeys, func() error {
		_, sessErr := requireSession(p)
		return sessErr
	}); err != nil {
		return err
	}
	if p.User == nil {
		return ErrSessionRequired
	}
	return nil
}

// keyRead is keyAuthority's shape: currentKeyActor where a change journals
// the key as its actor.
type keyRead func(ctx context.Context, tx Tx, op Operation, ref access.KeyRef, right string) (Actor, *access.Key, error)

// ownKeysIn decides, inside tx, a key principal's act on its own user's
// keys as CreateAPIKey's key arm does: its authority re-read under
// access.RightAPIKeys, then the Policy's OpCreateOwnKey on that user. A session
// asks no Policy.
func (s *Service) ownKeysIn(ctx context.Context, tx Tx, p access.Principal, read keyRead) error {
	if !p.IsAPIKey() {
		return nil
	}
	actor, _, err := read(ctx, tx, OpCreateOwnKey, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightAPIKeys)
	if err != nil {
		return err
	}
	holder, _ := actor.user()
	if polErr := s.authorize(ctx, Decision{Op: OpCreateOwnKey, Actor: actor, Target: holder}); polErr != nil {
		return refuse(polErr)
	}
	return nil
}

// RevokeAPIKey deletes one of p's own keys with its subtree, every key whose
// LineageIDs holds it, and every token those keys issued, in one Update;
// one EventKeyRevoked per key follows the commit. p is a principal
// admitOwnKeys admits, and a key may revoke itself; a key of another user,
// or none, is ErrNotFound, and a session no longer live ErrSessionGone.
func (s *Service) RevokeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	if err := s.admitOwnKeys(p); err != nil {
		return err
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		read := func(ctx context.Context, tx Tx, op Operation, ref access.KeyRef, right string) (Actor, *access.Key, error) {
			return s.currentKeyActor(ctx, tx, j, op, ref, right)
		}
		if err := s.ownKeysIn(ctx, tx, p, read); err != nil {
			return err
		}
		revoked, err := revokeSubtree(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		s.addKeysRevoked(j, userID, revoked, eventActor(As(p)))
		return nil
	})
}

// RenameAPIKey sets the label of p's own key id, expired or not, under
// NewKey.Label's rule, the key's own label aside, so a key can be recased.
// p is a principal admitOwnKeys admits; a key of another user, or none, is
// ErrNotFound, and a session no longer live ErrSessionGone. A rename changes
// no authority and logs no event.
func (s *Service) RenameAPIKey(ctx context.Context, p access.Principal, id int64, label string) error {
	if err := s.admitOwnKeys(p); err != nil {
		return err
	}
	label, textErr := checkKeyLabel(label)
	if textErr != nil {
		return textErr
	}
	ref, now := access.KeyRef{ID: id, UserID: p.User.ID}, s.now()
	return s.change(ctx, by(As(p)), func(tx Tx, _ *journal) error {
		if err := s.ownKeysIn(ctx, tx, p, s.keyAuthority); err != nil {
			return err
		}
		keys, err := tx.ListAPIKeysByUserID(ctx, ref.UserID)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(keys, func(k access.Key) bool { return k.ID == id }) {
			return refuse(ErrNotFound)
		}
		if labelErr := requireLabelFree(keys, label, now, id); labelErr != nil {
			return labelErr
		}
		return tx.UpdateAPIKeyLabel(ctx, ref, label)
	})
}

// AllAPIKeys returns every user's keys by ID, each with its user's
// username, for an out-of-band actor or a principal RequireKeyRight
// admits under access.RightUsers; the zero Actor is ErrSessionRequired. Inside one read
// transaction a key principal's authority is re-read with
// access.RightUsers (key_not_current), and the actor meets Policy (OpManageAllKeys). The keys
// and the users are read in that transaction, so each Username is the name
// the key's own snapshot holds; a key whose user that snapshot lacks lists
// an empty Username.
func (s *Service) AllAPIKeys(ctx context.Context, a Actor) ([]ListedKey, error) {
	if err := s.admitAllKeys(a); err != nil {
		return nil, err
	}
	var listed []ListedKey
	err := s.update(ctx, func(tx Tx) error {
		actor := a
		if p, ok := a.Principal(); ok && p.IsAPIKey() {
			var keyErr error
			if actor, _, keyErr = s.keyAuthority(ctx, tx, OpManageAllKeys, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightUsers); keyErr != nil {
				return keyErr
			}
		}
		if polErr := s.authorize(ctx, Decision{Op: OpManageAllKeys, Actor: actor}); polErr != nil {
			return refuse(polErr)
		}
		var listErr error
		listed, listErr = s.listKeys(ctx, tx)
		return listErr
	})
	if err != nil {
		return nil, err
	}
	return listed, nil
}

// listKeys reads every key by ID with its user's username from tx; a key
// whose user tx lacks gets an empty Username.
func (s *Service) listKeys(ctx context.Context, tx Tx) ([]ListedKey, error) {
	keys, err := tx.ListAPIKeys(ctx)
	if err != nil {
		return nil, err
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	holders := make(map[int64]*access.User, len(users))
	for i := range users {
		holders[users[i].ID] = &users[i]
	}
	keys = byID(keys)
	listed := make([]ListedKey, len(keys))
	for i := range keys {
		listed[i] = ListedKey{Key: keys[i]}
		if u := holders[keys[i].UserID]; u != nil {
			listed[i].Username, listed[i].Counting = u.Username, s.CountingRights(&keys[i], u)
		}
	}
	return listed, nil
}

// RevokeAnyAPIKey deletes any user's key with its subtree and their tokens,
// as RevokeAPIKey does, for the actors AllAPIKeys admits. A key principal's
// authority is re-read inside the Update with access.RightUsers (key_not_current)
// and a session's as it is stored (ErrSessionGone), and the actor meets
// Policy (OpManageAllKeys) before the key is looked up, so a refusal says
// nothing of which keys exist; an unknown key is ErrNotFound. The keys of
// somebody who manages users are an owner's session's to revoke, and their own
// session's (admin_target): a key revokes its user's keys by RevokeAPIKey,
// which asks for access.RightAPIKeys. Each EventKeyRevoked names a.
func (s *Service) RevokeAnyAPIKey(ctx context.Context, a Actor, id int64) error {
	if err := s.admitAllKeys(a); err != nil {
		return err
	}
	return s.change(ctx, by(a), func(tx Tx, j *journal) error {
		actor, liveErr := s.liveActorIn(ctx, tx, a)
		if liveErr != nil {
			return liveErr
		}
		if p, ok := a.Principal(); ok && p.IsAPIKey() {
			var keyErr error
			if actor, _, keyErr = s.currentKeyActor(ctx, tx, j, OpManageAllKeys, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightUsers); keyErr != nil {
				return keyErr
			}
		}
		_, err := s.revokeAnyIn(ctx, tx, j, actor, eventActor(a), id)
		return err
	})
}

// revokeAnyIn is RevokeAnyAPIKey of key id for actor, whose authority the
// caller's Update has read, and answers the keys it deleted.
func (s *Service) revokeAnyIn(ctx context.Context, tx Tx, j *journal, actor Actor, named EventActor, id int64) ([]int64, error) {
	if polErr := s.authorize(ctx, Decision{Op: OpManageAllKeys, Actor: actor}); polErr != nil {
		return nil, refuse(polErr)
	}
	holder, err := keyHolderIn(ctx, tx, actor, id)
	if err != nil {
		return nil, err
	}
	revoked, err := revokeSubtree(ctx, tx, holder, id)
	if err != nil {
		return nil, err
	}
	s.addKeysRevoked(j, holder, revoked, named)
	return revoked, nil
}

// keyHolderIn is the user holding key id, read from tx: the keys of somebody
// who does not manage users pass, a session's own too, anybody else's only for
// an owner's session or an out-of-band actor, else a refused admin_target. An
// unknown key is a refused ErrNotFound.
func keyHolderIn(ctx context.Context, tx Tx, a Actor, id int64) (int64, error) {
	key, found, err := tx.APIKeyByID(ctx, id)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, refuse(ErrNotFound)
	}
	holder := key.UserID
	actor, ok := a.user()
	if !ok || !a.isKey() && (holder == actor.ID || isOwner(actor)) {
		return holder, nil
	}
	u, found, err := tx.UserByID(ctx, holder)
	if err != nil {
		return 0, err
	}
	if !found || manages(u) {
		return 0, refuse(&PolicyError{Op: OpManageAllKeys, Reason: ReasonAdminTarget})
	}
	return holder, nil
}

// admitAllKeys is the head of AllAPIKeys and RevokeAnyAPIKey, before any
// store call: ErrServiceClosed after Shutdown for every actor, then
// RequireKeyRight's answer under access.RightUsers for a principal. An out-of-band actor passes;
// the zero Actor is ErrSessionRequired.
func (s *Service) admitAllKeys(a Actor) error {
	if _, err := s.beginOver(a.secure()); err != nil {
		return err
	}
	if a.isOutOfBand() {
		return nil
	}
	p, ok := a.Principal()
	if !ok {
		return ErrSessionRequired
	}
	return admitKey(p, access.RightUsers, func() error { return nil })
}

// revokeSubtree deletes userID's key id and every key of that user whose
// LineageIDs holds it, then every token they issued, inside tx, and
// returns the deleted IDs ascending. No such key is a refused ErrNotFound.
func revokeSubtree(ctx context.Context, tx Tx, userID, id int64) ([]int64, error) {
	keys, err := tx.ListAPIKeysByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for i := range keys {
		if keys[i].ID == id || slices.Contains(keys[i].LineageIDs, id) {
			ids = append(ids, keys[i].ID)
		}
	}
	if !slices.Contains(ids, id) {
		return nil, refuse(ErrNotFound)
	}
	slices.Sort(ids)
	for _, kid := range ids {
		if err := tx.DeleteAPIKey(ctx, access.KeyRef{ID: kid, UserID: userID}); err != nil {
			return nil, err
		}
	}
	return ids, deleteIssuedTokens(ctx, tx, ids)
}

// deleteUserKeys deletes every key of userID and every token they issued,
// inside tx, and returns the deleted IDs ascending.
func deleteUserKeys(ctx context.Context, tx Tx, userID int64) ([]int64, error) {
	ids, err := tx.DeleteUserAPIKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return ids, deleteIssuedTokens(ctx, tx, ids)
}

// deleteIssuedTokens is the half of every key deletion that shares its
// Update, so no committed state holds a deleted key's live link.
func deleteIssuedTokens(ctx context.Context, tx Tx, keyIDs []int64) error {
	if len(keyIDs) == 0 {
		return nil
	}
	_, err := tx.DeleteOneTimeTokensIssuedBy(ctx, keyIDs)
	return err
}

// addKeysRevoked adds one EventKeyRevoked per deleted key.
func (s *Service) addKeysRevoked(j *journal, userID int64, ids []int64, actor EventActor) {
	at := s.now()
	for _, id := range ids {
		j.add(Event{Kind: EventKeyRevoked, At: at, UserID: userID, KeyID: id, Actor: actor})
	}
}

// admitReader is an operation's first check: beginOver, which reads Rules()
// once and refuses a plain principal, then RequireKeyRight under right.
func (s *Service) admitReader(p access.Principal, right string) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	return admitKey(p, right, func() error { return nil })
}

// byID sorts keys by ascending ID.
func byID(keys []access.Key) []access.Key {
	slices.SortFunc(keys, func(a, b access.Key) int { return cmp.Compare(a.ID, b.ID) })
	return keys
}
