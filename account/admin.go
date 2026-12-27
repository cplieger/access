package account

import (
	"cmp"
	"context"
	"slices"

	"github.com/cplieger/access"
)

// UserChange is an admin's change to a user; a nil field is left as it
// is, and at least one must be set (ErrNoChange).
type UserChange struct {
	Role    *access.Role // empty is access.RoleUser
	Enabled *bool
	// Username is the new name, under the creation paths' username rule; a
	// name another user holds is ErrUsernameTaken.
	Username *string
}

// UserFilter narrows Users; the zero value lists every user.
type UserFilter struct {
	// AttributedToKey, when non-zero, keeps only the users with a
	// KeyAttribution whose KeyLineage contains it, for a live, expired,
	// revoked or deleted key alike.
	AttributedToKey int64
}

// userAdmin is who performs a user-management write, as its Update decided
// it: the Actor the Policy sees, holding the user as the Update read it, and,
// for a key principal, the key as currentKeyActor re-read it.
type userAdmin struct {
	key   *access.Key
	actor Actor
}

// admitUserAdmin is the head of every user-management write, before any
// store call: RequireKeyPermission under ManageUsersScope for a principal,
// which refuses a bypass principal. An out-of-band actor passes; the zero
// Actor is ErrSessionRequired.
func (s *Service) admitUserAdmin(r opRules, a Actor) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	if a.isOutOfBand() {
		return nil
	}
	_, err := admitPermission(r, a, s.usersScope, s.recentAuth)
	return err
}

// userAdminIn decides w's authority first inside the write's Update, from
// the store: a key principal's from its stored key and user under
// ManageUsersScope (key_not_current); any other actor as the run resolved
// it, so the Policy decides a session on its stored role.
func (s *Service) userAdminIn(ctx context.Context, tx Tx, j *journal, op Operation, w writeActor) (userAdmin, error) { //nolint:gocritic // hugeParam: writeActor is passed by value like the Actor it holds
	p, ok := w.Principal()
	if !ok || !p.IsAPIKey() {
		return userAdmin{actor: w.Actor}, nil
	}
	actor, key, err := s.currentKeyActor(ctx, tx, j, op, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.usersScope)
	if err != nil {
		return userAdmin{}, err
	}
	return userAdmin{actor: actor, key: key}, nil
}

// target is the admin-target rule, run after the Policy call so a refusal
// still answers before existence: a key actor sets and acts on RoleUser
// only. Any other actor passes.
func (ua *userAdmin) target(op Operation, roles ...access.Role) error {
	if ua.key == nil {
		return nil
	}
	return requireUserTarget(op, roles...)
}

// issue marks a token ua mints with its account and, for a key actor,
// IssuedByKey and an expiry no later than the key's.
func (ua *userAdmin) issue(tok *access.OneTimeToken) {
	if p, ok := ua.actor.Principal(); ok {
		tok.IssuedByUser = p.User.ID
	}
	if ua.key == nil {
		return
	}
	tok.IssuedByKey = ua.key.ID
	if exp := ua.key.ExpiresAt; !exp.IsZero() && exp.Before(tok.ExpiresAt) {
		tok.ExpiresAt = exp
	}
}

// Users lists every user by ID with its passkey count, for a principal
// RequireKeyScope admits under AdminScope and Policy allows OpListUsers.
// With f.AttributedToKey set it keeps the users holding a KeyAttribution whose
// KeyLineage contains that key, whether the key is live or gone. Each row
// carries the KeyLineage of the user's most recent record the filter
// matched. It writes nothing.
func (s *Service) Users(ctx context.Context, p access.Principal, f UserFilter) ([]ListedUser, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	if admitErr := admitKey(p, s.adminScope, func() error { return nil }); admitErr != nil {
		return nil, admitErr
	}
	if polErr := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); polErr != nil {
		return nil, polErr
	}
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, storeErr(err)
	}
	records, err := s.store.ListKeyAttributions(ctx)
	if err != nil {
		return nil, storeErr(err)
	}
	mode, err := storedMode(ctx, s.store)
	if err != nil {
		return nil, storeErr(err)
	}
	lineage := lineageByUser(records, f)
	slices.SortFunc(users, func(a, b access.User) int { return cmp.Compare(a.ID, b.ID) })
	listed := make([]ListedUser, 0, len(users))
	for i := range users {
		path, attributed := lineage[users[i].ID]
		if f.AttributedToKey != 0 && !attributed {
			continue
		}
		row := ListedUser{
			User: users[i], KeyLineage: slices.Clone(path),
			LocalMethodsDormant: mode.dormantFor(&users[i]), RoleFromProvider: r.Provisioning.syncs(&users[i]),
		}
		if err := s.methodsRow(ctx, r, mode, &row); err != nil {
			return nil, storeErr(err)
		}
		listed = append(listed, row)
	}
	return listed, nil
}

func (s *Service) methodsRow(ctx context.Context, r opRules, mode SSOMode, row *ListedUser) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	id := row.User.ID
	passkeys, err := s.passkeyRows(ctx, s.store, id)
	if err != nil {
		return err
	}
	row.PasskeyCount = len(passkeys)
	if _, row.TOTP, err = s.store.TOTPByUserID(ctx, id); err != nil {
		return err
	}
	if row.AdminCode, err = s.listedCodeIn(ctx, r, mode, &row.User); err != nil {
		return err
	}
	row.Locks, err = s.methodLocks(ctx, s.store, &row.User)
	return err
}

// listedCodeIn is u's code as the admin list shows it, nil for none: still
// u's code as activated (current, kindFits) and redeeming once u is active
// (answerOnceActiveIn) under the current rules, at the page it was printed
// for.
func (s *Service) listedCodeIn(ctx context.Context, r opRules, mode SSOMode, u *access.User) (*AdminCodeState, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	now := s.now()
	c, a := s.codes.live(u.ID, now), activated(u)
	if c == nil || !c.current(a, now) || !c.kindFits(a, mode.dormantFor(a)) {
		return nil, nil
	}
	miss, err := s.answerOnceActiveIn(ctx, s.store, r, c, u, r.offeredAt(c.page))
	if err != nil || miss != "" {
		return nil, err
	}
	return &AdminCodeState{ExpiresAt: c.expires, Lost: c.lost}, nil
}

// lineageByUser is each user's KeyLineage of its most recent record f
// matches. records ascend by ID, so the last one kept per user is its most
// recent.
func lineageByUser(records []access.KeyAttribution, f UserFilter) map[int64][]int64 {
	lineage := make(map[int64][]int64)
	for i := range records {
		if f.AttributedToKey == 0 || slices.Contains(records[i].KeyLineage, f.AttributedToKey) {
			lineage[records[i].UserID] = records[i].KeyLineage
		}
	}
	return lineage
}

// UpdateUser sets any of ch's fields (none is ErrNoChange) for an admin or a
// ManageUsersScope key and returns the committed user. Policy asks OpSetRole,
// OpSetEnabled under the new role, then OpRename, before ErrNotFound; a bad
// name is a *UsernameError before any store call, a taken one ErrUsernameTaken.
// A key acts on RoleUser only (admin_target) and enables only with its current
// secret (key_retiring); enabling an owner needs its break-glass path. A role
// change ends the sessions and every invite the account issued, a disable
// its keys too; a rename keeps every credential.
func (s *Service) UpdateUser(ctx context.Context, p access.Principal, userID int64, ch UserChange) (*access.User, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	op := OpSetEnabled
	switch {
	case ch.Role != nil:
		op = OpSetRole
	case ch.Enabled == nil:
		op = OpRename
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return nil, admitErr
	}
	if ch.Role == nil && ch.Enabled == nil && ch.Username == nil {
		return nil, ErrNoChange
	}
	if ch.Username != nil {
		name, nameErr := canonicalUsername(*ch.Username)
		if nameErr != nil {
			return nil, nameErr
		}
		ch.Username = &name
	}
	var res userUpdate
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal, w writeActor) error {
		res = userUpdate{}
		if updErr := s.updateUser(ctx, tx, j, r, op, w, userID, ch, &res); updErr != nil {
			return updErr
		}
		s.addUserUpdate(j, userID, eventActor(w.Actor), &res)
		if !res.user.Enabled {
			j.endsPending(userID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res.user, nil
}

// userUpdate is what one UpdateUser's Update committed.
type userUpdate struct {
	user                      *access.User
	sessions                  []string
	keys                      []int64
	roleChanged, enabledMoved bool
	renamed                   bool
	approved                  bool // the enable approved a waiting registration
}

func (s *Service) updateUser(ctx context.Context, tx Tx, j *journal, r opRules, op Operation, w writeActor, userID int64, ch UserChange, res *userUpdate) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its writeActor
	ua, err := s.userAdminIn(ctx, tx, j, op, w)
	if err != nil {
		return err
	}
	if ch.Enabled != nil && *ch.Enabled {
		p, _ := w.Principal()
		if keyErr := requireCurrentSecret(OpSetEnabled, ua.key, p); keyErr != nil {
			return keyErr
		}
	}
	target, found, users, err := targetIn(ctx, tx, userID)
	if err != nil {
		return err
	}
	if polErr := s.authorizeChange(ctx, ua.actor, target, users, userID, ch); polErr != nil {
		return refuse(polErr)
	}
	var roles []access.Role
	if ch.Role != nil {
		roles = append(roles, cmp.Or(*ch.Role, access.RoleUser))
	}
	if found {
		roles = append(roles, target.Role)
	}
	if ruleErr := ua.target(op, roles...); ruleErr != nil {
		return ruleErr
	}
	if !found {
		return refuse(ErrNotFound)
	}
	return s.applyUserChange(ctx, tx, r, &ua, target, ch, res)
}

// authorizeChange asks OpSetRole for a set role, then OpSetEnabled for a
// set enabled state on users with that role applied, then OpRename for a set
// username, each under the owner protections.
func (s *Service) authorizeChange(ctx context.Context, actor Actor, target *access.User, users []access.User, userID int64, ch UserChange) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if ch.Role != nil {
		role := cmp.Or(*ch.Role, access.RoleUser)
		d := Decision{Op: OpSetRole, Actor: actor, Target: target, Role: role, Users: users}
		if err := s.authorizeOwned(ctx, &d); err != nil {
			return err
		}
		for i := range users {
			if users[i].ID == userID {
				users[i].Role = role
			}
		}
	}
	if ch.Enabled != nil {
		if err := s.authorizeOwned(ctx, &Decision{Op: OpSetEnabled, Actor: actor, Target: target, Enabled: *ch.Enabled, Users: users}); err != nil {
			return err
		}
	}
	if ch.Username == nil {
		return nil
	}
	return s.authorizeOwned(ctx, &Decision{Op: OpRename, Actor: actor, Target: target, Users: users})
}

// authorizeOwned is authorize, then ownerGuard on the allowed d.
func (s *Service) authorizeOwned(ctx context.Context, d *Decision) error {
	if err := s.authorize(ctx, *d); err != nil {
		return err
	}
	return ownerGuard(d)
}

// applyUserChange writes the fields that differ from target's stored
// values, with their revocations and a key's attribution, inside tx. Every
// change but an activation (activates) raises its RecoveryGeneration. An
// enable grants an owner its authority again, so an owner lacking the
// break-glass path is refused as a promotion is.
func (s *Service) applyUserChange(ctx context.Context, tx Tx, r opRules, ua *userAdmin, target *access.User, ch UserChange, res *userUpdate) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	res.user = target.Clone()
	if !setChanged(target, ch, res) {
		return nil
	}
	target.UpdatedAt = s.now()
	if !res.activates(target) {
		endRecoveries(target)
	}
	if err := tx.UpdateUser(ctx, target); err != nil {
		return refusedBy(err, ErrUsernameTaken)
	}
	if err := s.guardOwnerEnable(ctx, tx, r, target, res.enabledMoved); err != nil {
		return err
	}
	res.user = target.Clone()
	disabled := res.enabledMoved && !target.Enabled
	if err := revokeForChange(ctx, tx, target.ID, disabled, res); err != nil {
		return err
	}
	if !res.enabledMoved || ua.key == nil {
		return nil
	}
	action := access.AttributionEnabled
	if disabled {
		action = access.AttributionDisabled
	}
	return s.attribute(ctx, tx, target.ID, action, ua.key)
}

// setChanged applies ch's fields that differ from target's to target,
// recording which moved in res, and reports whether any did.
func setChanged(target *access.User, ch UserChange, res *userUpdate) bool {
	res.roleChanged = ch.Role != nil && cmp.Or(*ch.Role, access.RoleUser) != target.Role
	res.enabledMoved = ch.Enabled != nil && *ch.Enabled != target.Enabled
	res.renamed = ch.Username != nil && *ch.Username != target.Username
	if res.renamed {
		target.Username = *ch.Username
	}
	if res.roleChanged {
		target.Role = cmp.Or(*ch.Role, access.RoleUser)
	}
	if res.enabledMoved {
		target.Enabled = *ch.Enabled
		res.approved = target.Enabled && target.WaitingApproval
		target.WaitingApproval = false
	}
	return res.roleChanged || res.enabledMoved || res.renamed
}

// activates reports whether the change only activated u: an enable, an
// approval included, with no other field moved. It alone keeps u's
// RecoveryGeneration: no admin code redeems while an account is inactive
// (answerIn), so a code issued then redeems after it, and every loss of
// standing still ends the codes issued before it.
func (res *userUpdate) activates(u *access.User) bool {
	return res.enabledMoved && u.Enabled && !res.roleChanged && !res.renamed
}

// guardOwnerEnable refuses an enable (moved) that makes target, an owner,
// enabled while it lacks the break-glass path, judged in tx on target as
// the change wrote it, so a refusal rolls the write back.
func (s *Service) guardOwnerEnable(ctx context.Context, tx Tx, r opRules, target *access.User, moved bool) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !moved || !isOwner(target) {
		return nil
	}
	path, err := s.ownerPathIn(ctx, tx, r, target, s.codes.live(target.ID, s.now()))
	if err != nil || path {
		return err
	}
	return refuse(&PolicyError{Op: OpSetEnabled, Reason: ReasonOwnerNeedsBreakGlass})
}

// revokeForChange deletes userID's sessions and the invites it issued after
// a role change or a disable, and on a disable every key and the tokens
// those keys issued (deleteIssued).
func revokeForChange(ctx context.Context, tx Tx, userID int64, disabled bool, res *userUpdate) error {
	if !res.roleChanged && !disabled {
		return nil
	}
	var err error
	if res.sessions, err = tx.DeleteUserSessions(ctx, userID, ""); err != nil {
		return err
	}
	slices.Sort(res.sessions)
	if disabled {
		res.keys, err = deleteIssued(ctx, tx, userID)
		return err
	}
	_, err = tx.DeleteInvitesIssuedByUser(ctx, userID)
	return err
}

// addUserUpdate adds an UpdateUser's entries: the rename, the role change
// with the new role, then the disable with its sessions and one
// EventKeyRevoked per key, or the re-enable. A role change alone carries the
// sessions it revoked.
func (s *Service) addUserUpdate(j *journal, userID int64, actor EventActor, res *userUpdate) {
	at := s.now()
	disabled := res.enabledMoved && !res.user.Enabled
	if res.renamed {
		j.add(Event{Kind: EventUserRenamed, At: at, UserID: userID, Actor: actor})
	}
	if res.roleChanged {
		ev := Event{Kind: EventRoleChanged, At: at, UserID: userID, Role: res.user.Role, Actor: actor}
		if !disabled {
			ev.SessionIDs = res.sessions
		}
		j.add(ev)
	}
	switch {
	case disabled:
		j.add(Event{Kind: EventUserDisabled, At: at, UserID: userID, SessionIDs: res.sessions, Actor: actor})
		s.addKeysRevoked(j, userID, res.keys, actor)
	case res.approved:
		j.add(Event{Kind: EventUserApproved, At: at, UserID: userID, Actor: actor})
	case res.enabledMoved:
		j.add(Event{Kind: EventUserEnabled, At: at, UserID: userID, Actor: actor})
	}
}

// DeleteUser deletes a user (the Policy decides self-deletion) with every
// session, passkey, key, attribution record and token of theirs, and every
// invite they issued from a session or a key, in one Update, for an admin
// principal or a ManageUsersScope key. The Policy (OpDeleteUser) answers
// before existence: a refusal is ErrPolicyRefused whether or not userID
// exists, and an allowed call on a missing user is ErrNotFound. A key
// deletes RoleUser targets only (admin_target). EventUserDeleted names the
// deleted sessions; one EventKeyRevoked per key follows.
func (s *Service) DeleteUser(ctx context.Context, p access.Principal, userID int64) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return admitErr
	}
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal, w writeActor) error {
		ua, uaErr := s.userAdminIn(ctx, tx, j, OpDeleteUser, w)
		if uaErr != nil {
			return uaErr
		}
		target, found, users, readErr := targetIn(ctx, tx, userID)
		if readErr != nil {
			return readErr
		}
		if polErr := s.authorizeOwned(ctx, &Decision{Op: OpDeleteUser, Actor: ua.actor, Target: target, Users: users}); polErr != nil {
			return refuse(polErr)
		}
		if !found {
			return refuse(ErrNotFound)
		}
		if ruleErr := ua.target(OpDeleteUser, target.Role); ruleErr != nil {
			return ruleErr
		}
		sessions, keys, cascadeErr := deleteUserCascade(ctx, tx, userID)
		if cascadeErr != nil {
			return cascadeErr
		}
		actor := eventActor(w.Actor)
		j.add(Event{Kind: EventUserDeleted, At: s.now(), UserID: userID, SessionIDs: sessions, Actor: actor})
		s.addKeysRevoked(j, userID, keys, actor)
		j.endsPending(userID)
		return nil
	})
}

// deleteUserCascade reads userID's session and key IDs for the events,
// deletes the tokens those keys issued and the invites userID issued, then
// the user with the store's cascade, inside tx.
func deleteUserCascade(ctx context.Context, tx Tx, userID int64) (sessions []string, keys []int64, err error) {
	ss, err := tx.SessionsByUserID(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	for i := range ss {
		sessions = append(sessions, ss[i].ID)
	}
	slices.Sort(sessions)
	ks, err := tx.ListAPIKeysByUserID(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	keys = keyIDsOf(ks)
	if err := deleteIssuedTokens(ctx, tx, keys); err != nil {
		return nil, nil, err
	}
	if _, err := tx.DeleteInvitesIssuedByUser(ctx, userID); err != nil {
		return nil, nil, err
	}
	return sessions, keys, tx.DeleteUser(ctx, userID)
}

// adminTargetIn is an admin-channel verb's authority on userID inside tx,
// before any write: the Policy on op and the owner protections for a, then
// existence (ErrNotFound), returning the target.
func (s *Service) adminTargetIn(ctx context.Context, tx Tx, op Operation, a Actor, userID int64) (*access.User, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	target, found, users, err := targetIn(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: op, Actor: a, Target: target, Users: users}); polErr != nil {
		return nil, refuse(polErr)
	}
	if !found {
		return nil, refuse(ErrNotFound)
	}
	return target, nil
}

// targetIn reads a target user and the user set inside tx; a missing target
// is a nil user and found false, for the Policy's nil Target.
func targetIn(ctx context.Context, tx Tx, userID int64) (target *access.User, found bool, users []access.User, err error) {
	target, found, err = tx.UserByID(ctx, userID)
	if err != nil {
		return nil, false, nil, err
	}
	if !found {
		target = nil
	}
	users, err = tx.ListUsers(ctx)
	if err != nil {
		return nil, false, nil, err
	}
	return target, found, users, nil
}

// keyIDsOf is the IDs of keys, ascending.
func keyIDsOf(keys []access.Key) []int64 {
	ids := make([]int64, 0, len(keys))
	for i := range keys {
		ids = append(ids, keys[i].ID)
	}
	slices.Sort(ids)
	return ids
}
