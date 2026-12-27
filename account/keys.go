package account

import (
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
	Label     string
	Scopes    []string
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
// principal of userID's own user that RequireKeyPermission admits under
// CreateKeysScope, a session under RequireRecentFullAuth (OpCreateOwnKey;
// another user is other_user; plain: access.ErrHTTPSRequired). Scopes come
// from Rules().Scopes (ErrUnknownScope), a permission scope only on a
// RoleAdmin user (permission_not_admin); Label and ExpiresIn meet NewKey's
// rules. A key actor's parent is re-read in the Update, needs its current
// secret (key_retiring), and bounds the child's scopes, expiry and depth.
func (s *Service) CreateAPIKey(ctx context.Context, a Actor, userID int64, in NewKey) (CreatedKey, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return CreatedKey{}, err
	}
	m, err := s.admitMinter(r, a, userID)
	if err != nil {
		return CreatedKey{}, err
	}
	label, inputErr := checkKeyInput(r, in)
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
		Label: label, Scopes: slices.Clone(in.Scopes), CreatedAt: now,
	}
	if in.ExpiresIn > 0 {
		draft.ExpiresAt = now.Add(in.ExpiresIn)
	}
	var (
		key access.Key
		rot rotated
	)
	session := m.principal()
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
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
		rot, rotErr = s.rotate(ctx, tx, session, userID, "")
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
// RequireKeyPermission's answer for a principal under a recent full
// sign-in, which refuses a bypass principal, and the own-user rule.
func (s *Service) admitMinter(r opRules, a Actor, userID int64) (minter, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	if a.isOutOfBand() {
		return minter{actor: a, op: OpCreateKeyFor}, nil
	}
	p, err := s.admitPermission(r, a, s.keysScope, s.recentFullAuth)
	if err != nil {
		return minter{}, err
	}
	if p.User.ID != userID {
		return minter{}, &PolicyError{Op: OpCreateOwnKey, Reason: ReasonOtherUser}
	}
	return minter{actor: a, op: OpCreateOwnKey, key: p.IsAPIKey()}, nil
}

// checkKeyInput is the shared rule on a minted key's request: known scopes,
// a label checkKeyLabel accepts, a non-negative expiry. It answers the label
// to store.
func checkKeyInput(r opRules, in NewKey) (string, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	for _, scope := range in.Scopes {
		if !slices.Contains(r.Scopes, scope) {
			return "", ErrUnknownScope
		}
	}
	label, err := checkKeyLabel(in.Label)
	if err != nil {
		return "", err
	}
	if in.ExpiresIn < 0 {
		return "", ErrKeyExpiryInvalid
	}
	return label, nil
}

// authorizeMint decides a mint inside its Update. A key minter's parent is
// re-read first, and key takes its path; then the Policy, then the key's user as
// tx reads it must be enabled and, for a permission scope, RoleAdmin.
func (s *Service) authorizeMint(ctx context.Context, tx Tx, j *journal, m minter, key *access.Key) error { //nolint:gocritic // hugeParam: the minter admitMinter built
	actor := m.actor
	if m.key {
		var (
			parent *access.Key
			err    error
		)
		p := m.principal()
		actor, parent, err = s.currentKeyActor(ctx, tx, j, m.op, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.keysScope)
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
	return s.permissionScopes(m.op, holder, key.Scopes)
}

// childOf is the rule on a key a key mints: no scope its parent lacks, no
// expiry later than an expiring parent's, and room below the parent's path.
func childOf(op Operation, parent, child *access.Key) error {
	for _, scope := range child.Scopes {
		if !slices.Contains(parent.Scopes, scope) {
			return refuse(&PolicyError{Op: op, Reason: ReasonScopesNotSubset})
		}
	}
	if !parent.ExpiresAt.IsZero() && (child.ExpiresAt.IsZero() || child.ExpiresAt.After(parent.ExpiresAt)) {
		return refuse(&PolicyError{Op: op, Reason: ReasonExpiryAfterParent})
	}
	if len(parent.LineageIDs) >= MaxKeyLineage {
		return refuse(&PolicyError{Op: op, Reason: ReasonLineageTooDeep})
	}
	return nil
}

// permissionScopes refuses a configured permission scope on a key whose
// user is not RoleAdmin: the permissions are an admin's grant alone.
func (s *Service) permissionScopes(op Operation, holder *access.User, scopes []string) error {
	if holder.Role == access.RoleAdmin {
		return nil
	}
	for _, permission := range []string{s.adminScope, s.usersScope, s.keysScope} {
		if permission != "" && slices.Contains(scopes, permission) {
			return refuse(&PolicyError{Op: op, Reason: ReasonPermissionNotAdmin})
		}
	}
	return nil
}

// APIKeys answers the req page of p's own keys, expired ones included, by
// ID, for a principal admitOwnKeys admits. It writes nothing.
func (s *Service) APIKeys(ctx context.Context, p access.Principal, req PageRequest) (Page[access.Key], error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.admitOwnKeys(p); err != nil {
		return Page[access.Key]{}, err
	}
	if err := req.check(); err != nil {
		return Page[access.Key]{}, err
	}
	l := listing{op: "APIKeys", owner: p.User.ID, order: "id"}
	var page Page[access.Key]
	err := s.update(ctx, func(tx Tx) error {
		if err := s.ownKeysIn(ctx, tx, p, s.keyAuthority); err != nil {
			return err
		}
		keys, err := tx.ListAPIKeysByUserID(ctx, p.User.ID)
		if err != nil {
			return err
		}
		page, err = pageOf(ctx, s, tx, &l, keys, func(k *access.Key) []byte { return intKey(nil, k.ID) }, req)
		return err
	})
	return page, err
}

// admitOwnKeys admits p to its own user's keys: a full session, or a
// built-in key carrying Config.CreateKeysScope when that is set; else
// ErrSessionRequired with the scope unset, and ErrScopeRequired.
func (s *Service) admitOwnKeys(p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if err := s.admitKey(p, s.keysScope, func() error { return requireSession(p) }); err != nil {
		return err
	}
	if p.User == nil {
		return ErrSessionRequired
	}
	return nil
}

// keyRead is keyAuthority's shape: currentKeyActor where a change journals
// the key as its actor.
type keyRead func(ctx context.Context, tx Tx, op Operation, ref access.KeyRef, scope string) (Actor, *access.Key, error)

// ownKeysIn decides, inside tx, a key principal's act on its own user's
// keys as CreateAPIKey's key arm does: its authority re-read under
// CreateKeysScope, then the Policy's OpCreateOwnKey on that user. A session
// asks no Policy.
func (s *Service) ownKeysIn(ctx context.Context, tx Tx, p access.Principal, read keyRead) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if !p.IsAPIKey() {
		return nil
	}
	actor, _, err := read(ctx, tx, OpCreateOwnKey, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.keysScope)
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
// or none, is ErrNotFound.
func (s *Service) RevokeAPIKey(ctx context.Context, p access.Principal, id int64) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.admitOwnKeys(p); err != nil {
		return err
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		read := func(ctx context.Context, tx Tx, op Operation, ref access.KeyRef, scope string) (Actor, *access.Key, error) {
			return s.currentKeyActor(ctx, tx, j, op, ref, scope)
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
// ErrNotFound. A rename changes no authority and logs no event.
func (s *Service) RenameAPIKey(ctx context.Context, p access.Principal, id int64, label string) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.admitOwnKeys(p); err != nil {
		return err
	}
	label, textErr := checkKeyLabel(label)
	if textErr != nil {
		return textErr
	}
	ref, now := access.KeyRef{ID: id, UserID: p.User.ID}, s.now()
	return s.update(ctx, func(tx Tx) error {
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

// AllAPIKeys answers the req page of every user's keys by ID, each with
// its user's username, for an out-of-band actor or a principal
// RequireKeyScope admits under AdminScope; the zero Actor is
// ErrSessionRequired. Inside one read transaction a key principal's
// authority is re-read with AdminScope (key_not_current), and the actor
// meets Policy (OpManageAllKeys). The keys and the users are read in that
// transaction, so each Username is the name the key's own snapshot holds;
// a key whose user that snapshot lacks lists an empty Username.
func (s *Service) AllAPIKeys(ctx context.Context, a Actor, req PageRequest) (Page[ListedKey], error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if err := s.admitAllKeys(a); err != nil {
		return Page[ListedKey]{}, err
	}
	l := listing{op: "AllAPIKeys", order: "id"}
	p, isPrincipal := a.Principal()
	if isPrincipal {
		l.owner = p.User.ID
	}
	var page Page[ListedKey]
	err := s.update(ctx, func(tx Tx) error {
		actor := a
		if isPrincipal && p.IsAPIKey() {
			var keyErr error
			if actor, _, keyErr = s.keyAuthority(ctx, tx, OpManageAllKeys, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.adminScope); keyErr != nil {
				return keyErr
			}
		}
		if polErr := s.authorize(ctx, Decision{Op: OpManageAllKeys, Actor: actor}); polErr != nil {
			return refuse(polErr)
		}
		if reqErr := req.check(); reqErr != nil {
			return refuse(reqErr)
		}
		listed, listErr := listKeys(ctx, tx)
		if listErr != nil {
			return listErr
		}
		page, listErr = pageOf(ctx, s, tx, &l, listed, func(k *ListedKey) []byte { return intKey(nil, k.Key.ID) }, req)
		return listErr
	})
	return page, err
}

// listKeys reads every key with its user's username from tx; a key whose
// user tx lacks gets an empty Username.
func listKeys(ctx context.Context, tx Tx) ([]ListedKey, error) {
	keys, err := tx.ListAPIKeys(ctx)
	if err != nil {
		return nil, err
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(users))
	for i := range users {
		names[users[i].ID] = users[i].Username
	}
	listed := make([]ListedKey, len(keys))
	for i := range keys {
		listed[i] = ListedKey{Key: keys[i], Username: names[keys[i].UserID]}
	}
	return listed, nil
}

// RevokeAnyAPIKey deletes any user's key with its subtree and their tokens,
// as RevokeAPIKey does, for the actors AllAPIKeys admits. A key principal's
// authority is re-read inside the Update with AdminScope (key_not_current),
// and the actor meets Policy (OpManageAllKeys) before the key is looked up,
// so a refusal says nothing of which keys exist; an unknown key is
// ErrNotFound. A key actor then revokes only its own user's keys and a
// stored RoleUser's (admin_target). Each EventKeyRevoked names a.
func (s *Service) RevokeAnyAPIKey(ctx context.Context, a Actor, id int64) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if err := s.admitAllKeys(a); err != nil {
		return err
	}
	return s.change(ctx, by(a), func(tx Tx, j *journal) error {
		actor := a
		if p, ok := a.Principal(); ok && p.IsAPIKey() {
			var keyErr error
			if actor, _, keyErr = s.currentKeyActor(ctx, tx, j, OpManageAllKeys, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.adminScope); keyErr != nil {
				return keyErr
			}
		}
		if polErr := s.authorize(ctx, Decision{Op: OpManageAllKeys, Actor: actor}); polErr != nil {
			return refuse(polErr)
		}
		holder, err := keyHolderIn(ctx, tx, a, id)
		if err != nil {
			return err
		}
		revoked, err := revokeSubtree(ctx, tx, holder, id)
		if err != nil {
			return err
		}
		s.addKeysRevoked(j, holder, revoked, eventActor(a))
		return nil
	})
}

// keyHolderIn is the user holding key id, read from tx, under the
// admin-target rule for a key actor: its own user's keys and a stored
// RoleUser's pass, any other holder is a refused admin_target. An unknown
// key is a refused ErrNotFound.
func keyHolderIn(ctx context.Context, tx Tx, a Actor, id int64) (int64, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	keys, err := tx.ListAPIKeys(ctx)
	if err != nil {
		return 0, err
	}
	i := slices.IndexFunc(keys, func(k access.Key) bool { return k.ID == id })
	if i < 0 {
		return 0, refuse(ErrNotFound)
	}
	holder := keys[i].UserID
	p, ok := a.Principal()
	if !ok || !p.IsAPIKey() || holder == p.User.ID {
		return holder, nil
	}
	u, found, err := tx.UserByID(ctx, holder)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, refuse(&PolicyError{Op: OpManageAllKeys, Reason: ReasonAdminTarget})
	}
	return holder, requireUserTarget(OpManageAllKeys, u.Role)
}

// admitAllKeys is the head of AllAPIKeys and RevokeAnyAPIKey, before any
// store call: ErrServiceClosed after Shutdown for every actor, then
// RequireKeyScope's answer under AdminScope for a principal. An out-of-band actor passes;
// the zero Actor is ErrSessionRequired.
func (s *Service) admitAllKeys(a Actor) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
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
	return s.admitKey(p, s.adminScope, func() error { return nil })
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

// admitAdminScope is an operation's first check: beginOver, which reads
// Rules() once and refuses a plain principal, then RequireKeyScope under
// AdminScope.
func (s *Service) admitAdminScope(p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	return s.admitKey(p, s.adminScope, func() error { return nil })
}
