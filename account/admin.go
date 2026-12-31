package account

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access"
)

// UserChange is an admin's change to a user; a nil field is left as it
// is, and at least one must be set (ErrNoChange).
type UserChange struct {
	// Rights is the user's whole new set of rights: names of Config.Rights,
	// at least one.
	Rights  *[]string
	Enabled *bool
	// Username is the new name, under the creation paths' username rule; a
	// name another user holds is ErrUsernameTaken.
	Username *string
}

// userAdmin is who performs a user-management write, as its Update decided
// it: the Actor the Policy sees, holding the user as the Update read it, and,
// for a key principal, the key as currentKeyActor re-read it.
type userAdmin struct {
	key   *access.Key
	actor Actor
}

// admitUserAdmin is the head of every user-management write, before any
// store call: RequireRecentOrKeyRight under access.RightUsers for a principal,
// which refuses a bypass principal. An out-of-band actor passes; the zero
// Actor is ErrSessionRequired.
func (s *Service) admitUserAdmin(r opRules, a Actor) error {
	if a.isOutOfBand() {
		return nil
	}
	_, err := admitPermission(r, a, access.RightUsers, s.recentAuth)
	return err
}

// userAdminIn decides a's authority first inside the write's Update, from
// the store: a key principal's from its stored key and user under
// access.RightUsers (key_not_current), a session's from its live session and
// enabled user (ErrSessionGone) and its recent sign-in, so the Policy decides
// on the stored rights, and an out-of-band actor as it is.
func (s *Service) userAdminIn(ctx context.Context, tx Tx, j *journal, r opRules, op Operation, a Actor) (userAdmin, error) {
	p, ok := a.Principal()
	if !ok || !p.IsAPIKey() {
		actor, err := s.recentActorIn(ctx, tx, r, a, s.recentAuth)
		return userAdmin{actor: actor}, err
	}
	actor, key, err := s.currentKeyActor(ctx, tx, j, op, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightUsers)
	if err != nil {
		return userAdmin{}, err
	}
	return userAdmin{actor: actor, key: key}, nil
}

// issue marks a token with who mints it, and gives a key's an expiry no later
// than the key's.
func (ua *userAdmin) issue(tok *access.OneTimeToken) {
	if u, ok := ua.actor.user(); ok {
		tok.IssuedByUser = u.ID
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
// RequireKeyRight admits under access.RightUsers and Policy allows OpListUsers.
// It writes nothing.
func (s *Service) Users(ctx context.Context, p access.Principal) ([]ListedUser, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	if admitErr := admitKey(p, access.RightUsers, func() error { return nil }); admitErr != nil {
		return nil, admitErr
	}
	if polErr := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); polErr != nil {
		return nil, polErr
	}
	return read(ctx, s, func(tx Tx) ([]ListedUser, error) { return s.usersIn(ctx, tx, r) })
}

// usersIn is Users' read of every row through tx.
func (s *Service) usersIn(ctx context.Context, tx Tx, r opRules) ([]ListedUser, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(users, func(a, b access.User) int { return cmp.Compare(a.ID, b.ID) })
	listed := make([]ListedUser, 0, len(users))
	for i := range users {
		row := ListedUser{User: users[i], LocalMethodsDormant: mode.dormantFor(&users[i]), RightsFromProvider: r.Provisioning.syncs(&users[i])}
		if err := s.secondFactorRow(ctx, tx, r.Rules, &row); err != nil {
			return nil, err
		}
		rests, err := restsIn(ctx, tx, &r, &users[i])
		if err != nil {
			return nil, err
		}
		if rests {
			row.Away = users[i].Away
		}
		listed = append(listed, row)
	}
	return listed, nil
}

// secondFactorRow reads row.User's passkey count, TOTP record, live
// temporary password and failed passwords into row.
func (s *Service) secondFactorRow(ctx context.Context, tx Tx, r Rules, row *ListedUser) error {
	id := row.User.ID
	passkeys, err := passkeyRows(ctx, tx, r, id)
	if err != nil {
		return err
	}
	row.PasskeyCount = len(passkeys)
	if _, row.TOTP, err = tx.TOTPByUserID(ctx, id); err != nil {
		return err
	}
	temp, found, err := s.temporaryIn(ctx, tx, &row.User)
	if err != nil {
		return err
	}
	if found {
		row.TemporaryPasswordExpiresAt = temp.ExpiresAt
	}
	rec, err := failureIn(ctx, tx, FailureRef{Name: failureName(s.failureMAC(), id, row.User.Username), Method: access.MethodPassword})
	if err != nil {
		return err
	}
	if rec.Count > 0 || rec.Locked {
		row.PasswordTries = s.triesOf(&rec, access.MethodPassword)
	}
	if u := &row.User; u.PasswordHash.IsZero() && u.OIDC.IsZero() && row.PasskeyCount == 0 && !found {
		row.NoWayIn = true
		if now := s.linkMails.state(strconv.FormatInt(id, 10)); now != InviteMailUnknown {
			row.LinkMail = now
		}
	}
	return nil
}

// UpdateUser sets any of ch's fields (none is ErrNoChange) for a principal
// with access.RightUsers and returns the committed user. Policy asks
// OpSetRights, OpSetEnabled, then OpRename, before ErrNotFound; a bad
// name is a *UsernameError before any store call, a new one that is no address
// one after it, a taken one ErrUsernameTaken.
// Only an owner's session changes somebody who manages users (admin_target) or
// gives access.RightUsers (not_owner), and nobody gives a right they lack
// (right_not_held). A key enables and gives a right only with its current secret
// (key_retiring); enabling an owner needs its break-glass path. Rights count
// from the next request on. Giving or taking access.RightUsers also ends the
// sessions, a disable the sessions, the keys and their tokens, and either one
// the live invites of the user; a rename keeps every credential. A user left usable loses any Dormant temporary
// password.
func (s *Service) UpdateUser(ctx context.Context, p access.Principal, userID int64, ch UserChange) (*access.User, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	op := OpSetEnabled
	switch {
	case ch.Rights != nil:
		op = OpSetRights
	case ch.Enabled == nil:
		op = OpRename
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return nil, admitErr
	}
	if ch, err = s.canonicalChange(ch); err != nil {
		return nil, err
	}
	var res userUpdate
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		res = userUpdate{}
		if updErr := s.updateUser(ctx, tx, j, r, op, As(p), userID, ch, &res); updErr != nil {
			return updErr
		}
		s.addUserUpdate(j, userID, eventActor(As(p)), &res)
		if !res.usable {
			return nil
		}
		return s.withdrawDormant(ctx, tx, j, userID, eventActor(As(p)))
	})
	if err != nil {
		return nil, err
	}
	if !res.user.Enabled {
		s.pending.dropUser(userID)
	}
	return res.user, nil
}

// canonicalChange is ch as it is stored: its rights in the app's order and
// its username mapped. It refuses a ch that sets nothing.
func (s *Service) canonicalChange(ch UserChange) (UserChange, error) {
	if ch.Rights == nil && ch.Enabled == nil && ch.Username == nil {
		return ch, ErrNoChange
	}
	if ch.Rights != nil {
		rights, err := s.pickRights(*ch.Rights)
		if err != nil {
			return ch, err
		}
		ch.Rights = &rights
	}
	if ch.Username != nil {
		name, err := canonicalUsername(*ch.Username)
		if err != nil {
			return ch, err
		}
		ch.Username = &name
	}
	return ch, nil
}

// userUpdate is what one UpdateUser's Update committed.
type userUpdate struct {
	user           *access.User
	sessions       []string
	keys           []int64
	invites        []Event  // the EventInviteRevoked of each invite withdrawn
	added, removed []string // rights
	managingMoved  bool     // added or removed holds access.RightUsers
	enabledMoved   bool
	formerName     string       // with renamed
	former         *access.User // before the change
	renamed        bool
	approved       bool // the enable approved a waiting registration
	temporary      bool // the disable deleted a temporary password an admin gave
	usable         bool // the stored mode keeps none of the changed user's local methods dormant
}

func (s *Service) updateUser(ctx context.Context, tx Tx, j *journal, r opRules, op Operation, a Actor, userID int64, ch UserChange, res *userUpdate) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, op, a)
	if err != nil {
		return err
	}
	target, found, users, err := targetIn(ctx, tx, userID)
	if err != nil {
		return err
	}
	if polErr := s.authorizeChange(ctx, ua.actor, target, users, ch); polErr != nil {
		return refuse(polErr)
	}
	if !found {
		return refuse(ErrNotFound)
	}
	if keyErr := currentToGive(ua.key, a, target, ch); keyErr != nil {
		return keyErr
	}
	if applyErr := s.applyUserChange(ctx, tx, &ua, target, ch, res); applyErr != nil {
		return applyErr
	}
	mode, err := storedMode(ctx, tx)
	res.usable = err == nil && !mode.dormantFor(target)
	return err
}

// currentToGive refuses a key with a replaced secret (key_retiring) when ch
// enables target or gives it a right; taking either away stays open to it.
func currentToGive(key *access.Key, a Actor, target *access.User, ch UserChange) error {
	p, _ := a.Principal()
	if ch.Enabled != nil && *ch.Enabled && !target.Enabled {
		return requireCurrentSecret(OpSetEnabled, key, p)
	}
	if ch.Rights == nil {
		return nil
	}
	if added, _ := changedRights(target.Rights, *ch.Rights); len(added) == 0 {
		return nil
	}
	return requireCurrentSecret(OpSetRights, key, p)
}

// authorizeChange asks OpSetRights for set rights, then OpSetEnabled for a
// set enabled state, then OpRename for a set username, each under the owner
// protections and the rule on giving rights, on users with those rights
// applied.
func (s *Service) authorizeChange(ctx context.Context, actor Actor, target *access.User, users []access.User, ch UserChange) error {
	if ch.Rights != nil {
		if err := s.authorizeOwned(ctx, &Decision{Op: OpSetRights, Actor: actor, Target: target, Rights: *ch.Rights, Users: users}); err != nil {
			return err
		}
		if i := slices.IndexFunc(users, func(u access.User) bool { return target != nil && u.ID == target.ID }); i >= 0 {
			users[i].Rights = *ch.Rights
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

// authorizeOwned is authorize, then flagGuard, ownerGuard and givesGuard on
// the allowed d.
func (s *Service) authorizeOwned(ctx context.Context, d *Decision) error {
	if err := s.authorize(ctx, *d); err != nil {
		return err
	}
	if err := flagGuard(d); err != nil {
		return err
	}
	if err := ownerGuard(d); err != nil {
		return err
	}
	return givesGuard(d)
}

// applyUserChange writes the fields that differ from target's stored
// values, with their revocations, inside tx. An
// enable grants an owner its authority again, so an owner lacking the
// break-glass path is refused as a promotion is.
func (s *Service) applyUserChange(ctx context.Context, tx Tx, ua *userAdmin, target *access.User, ch UserChange, res *userUpdate) error {
	res.user, res.former = target.Clone(), target.Clone()
	if changed, err := setChanged(target, ch, res); err != nil || !changed {
		return err
	}
	target.UpdatedAt = s.now()
	if res.managingMoved || res.enabledMoved { // no other change takes a way in away
		endRecoveries(target)
	}
	if err := tx.UpdateUser(ctx, target); err != nil {
		return refusedBy(err, ErrUsernameTaken)
	}
	if err := s.guardOwnerEnable(ctx, tx, target, res.enabledMoved); err != nil {
		return err
	}
	res.user = target.Clone()
	return s.revokeForChange(ctx, tx, ua.actor, target, res)
}

// changedRights is what to has beyond from, and from beyond to.
func changedRights(from, to []string) (added, removed []string) {
	without := func(a, b []string) (out []string) {
		for _, right := range a {
			if !slices.Contains(b, right) {
				out = append(out, right)
			}
		}
		return out
	}
	return without(to, from), without(from, to)
}

// setChanged applies ch's fields that differ from target's to target,
// recording which moved in res, and reports whether any did. A new name is an
// address; the name an older account has may stay.
func setChanged(target *access.User, ch UserChange, res *userUpdate) (bool, error) {
	if ch.Rights != nil {
		res.added, res.removed = changedRights(target.Rights, *ch.Rights)
		res.managingMoved = slices.Contains(res.added, access.RightUsers) || slices.Contains(res.removed, access.RightUsers)
	}
	reranked := len(res.added)+len(res.removed) != 0
	res.enabledMoved = ch.Enabled != nil && *ch.Enabled != target.Enabled
	res.renamed = ch.Username != nil && *ch.Username != target.Username
	if res.renamed {
		if !isAddress(*ch.Username) {
			return false, refuse(&UsernameError{Reason: ReasonNotAnAddress})
		}
		res.formerName = target.Username
		target.Username, target.ConfirmedAt = *ch.Username, time.Time{}
	}
	if reranked {
		target.Rights = *ch.Rights
	}
	if res.enabledMoved {
		target.Enabled = *ch.Enabled
		res.approved = target.Enabled && target.WaitingApproval
		target.WaitingApproval = false
	}
	return reranked || res.enabledMoved || res.renamed, nil
}

// guardOwnerEnable refuses an enable (moved) that makes target, an owner,
// enabled while it lacks the break-glass path, judged in tx on the row the
// change wrote, since Rules.MethodUsable may read it. A refusal rolls the
// write back.
func (s *Service) guardOwnerEnable(ctx context.Context, tx Tx, target *access.User, moved bool) error {
	if !moved || !isOwner(target) {
		return nil
	}
	path, err := s.ownerPathIn(ctx, tx, target)
	if err != nil || path {
		return err
	}
	return refuse(&PolicyError{Op: OpSetEnabled, Reason: ReasonOwnerNeedsBreakGlass})
}

// revokeForChange deletes u's sessions and the live invites u or u's keys issued
// after a change of access.RightUsers or a disable, and on a disable every key.
// The invites go first, while the keys' are there to be logged.
func (s *Service) revokeForChange(ctx context.Context, tx Tx, a Actor, u *access.User, res *userUpdate) error {
	disabled := res.enabledMoved && !u.Enabled
	if !res.managingMoved && !disabled {
		return nil
	}
	var err error
	if res.sessions, err = tx.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		return err
	}
	slices.Sort(res.sessions)
	if res.invites, err = s.withdrawInvites(ctx, tx, u.ID, eventActor(a)); err != nil {
		return err
	}
	if disabled {
		if res.keys, err = deleteUserKeys(ctx, tx, u.ID); err != nil {
			return err
		}
		if res.temporary, err = dropGivenIn(ctx, tx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

// dropGivenIn deletes, inside tx, userID's temporary password when an admin
// gave it, so that whoever knows it has nothing once the account is on again.
// The server's stays: it may be there for just that.
func dropGivenIn(ctx context.Context, tx Tx, userID int64) (dropped bool, err error) {
	rec, found, err := tx.TemporaryPasswordByUserID(ctx, userID)
	if err != nil || !found || rec.GivenBy == 0 {
		return false, err
	}
	return true, tx.DeleteTemporaryPassword(ctx, userID)
}

// addUserUpdate adds an UpdateUser's entries: the rename, the change of
// rights with what was given and taken, then the disable with its sessions and one
// EventKeyRevoked per key, or the re-enable, then the invites it withdrew. A
// change of rights alone carries the sessions it revoked.
func (s *Service) addUserUpdate(j *journal, userID int64, actor EventActor, res *userUpdate) {
	at := s.now()
	disabled := res.enabledMoved && !res.user.Enabled
	if res.renamed {
		j.renames(res.former)
		j.add(Event{Kind: EventUserRenamed, At: at, UserID: userID, Actor: actor})
		j.entries[len(j.entries)-1].FormerName = res.formerName
	}
	if len(res.added)+len(res.removed) != 0 {
		ev := Event{Kind: EventRightsChanged, At: at, UserID: userID, Added: res.added, Removed: res.removed, Actor: actor}
		if !disabled {
			ev.SessionIDs = res.sessions
		}
		j.add(ev)
	}
	switch {
	case disabled:
		j.add(Event{Kind: EventUserDisabled, At: at, UserID: userID, SessionIDs: res.sessions, Actor: actor})
		s.addKeysRevoked(j, userID, res.keys, actor)
		if res.temporary {
			j.add(Event{Kind: EventTemporaryPasswordWithdrawn, At: at, UserID: userID, Actor: actor})
		}
	case res.approved:
		j.add(Event{Kind: EventUserApproved, At: at, UserID: userID, Actor: actor})
	case res.enabledMoved:
		j.add(Event{Kind: EventUserEnabled, At: at, UserID: userID, Actor: actor})
	}
	j.add(res.invites...)
}

// Deletion is what DeleteUsers deletes: users, and API keys with every key
// below them.
type Deletion struct {
	Users []int64
	Keys  []int64
	// Whole says that everybody below them is on the list too: when somebody
	// is not, who joined since the caller looked, the call is ErrTreeChanged.
	Whole bool
}

// Deleted is what a DeleteUsers deleted, by ID: the users, and the keys it
// listed with those below them. The other keys of a user go unnamed.
type Deleted struct {
	Users []int64
	Keys  []int64
}

// DeleteUsers deletes the users and keys of d in one Update, all of them or
// none, for a principal with access.RightUsers. A user goes with every session,
// passkey, key and token, every token their keys issued and every live invite
// they issued; a key with its subtree and their tokens, as RevokeAnyAPIKey
// deletes it. Each is asked about as if it were alone and as the ones before it
// left the store: the Policy (OpManageAllKeys, OpDeleteUser, which decides
// self-deletion), and the rule that only an owner's session deletes somebody who
// manages users (admin_target). An owner is deleted alone or not at all
// (owner_alone), so whoever asks is there until the end: somebody who manages
// users and is no owner is not theirs to delete. What is gone already is left out, and ErrNotFound means that
// nothing was there; an empty d is ErrNoChange. The Policy answers before
// existence. EventKeyRevoked per key, and per user EventUserDeleted naming the
// deleted sessions, their keys and the invites that ended.
func (s *Service) DeleteUsers(ctx context.Context, p access.Principal, d Deletion) (Deleted, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return Deleted{}, err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return Deleted{}, admitErr
	}
	d.Users, d.Keys = eachOnce(d.Users), eachOnce(d.Keys)
	if len(d.Users)+len(d.Keys) == 0 {
		return Deleted{}, ErrNoChange
	}
	var gone Deleted
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		gone = Deleted{}
		return s.deleteUsersIn(ctx, tx, j, r, p, &d, &gone)
	})
	if err != nil {
		return Deleted{}, err
	}
	for _, id := range gone.Users {
		s.pending.dropUser(id)
	}
	return gone, nil
}

// eachOnce is the numbers of ids that can be one, in ascending order, each once.
func eachOnce(ids []int64) []int64 {
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	return slices.DeleteFunc(ids, func(id int64) bool { return id <= 0 })
}

// deleteUsersIn is DeleteUsers' Update, writing what it deleted to gone.
func (s *Service) deleteUsersIn(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, d *Deletion, gone *Deleted) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpDeleteUser, As(p))
	if err != nil {
		return err
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	joined := d.Whole && grown(users, d)
	for _, id := range d.Keys {
		revoked, keyErr := s.revokeAnyIn(ctx, tx, j, ua.actor, eventActor(As(p)), id)
		if _, none := errors.AsType[*refusal](keyErr); keyErr != nil && (!none || !errors.Is(keyErr, ErrNotFound)) {
			return keyErr
		}
		gone.Keys = append(gone.Keys, revoked...)
	}
	alone := len(d.Users)+len(d.Keys) == 1
	for _, id := range d.Users {
		at := slices.IndexFunc(users, func(u access.User) bool { return u.ID == id })
		if delErr := s.deleteUserIn(ctx, tx, j, &ua, eventActor(As(p)), users, at, alone); delErr != nil {
			return delErr
		}
		if at >= 0 {
			gone.Users, users = append(gone.Users, id), slices.Delete(users, at, at+1)
		}
	}
	switch {
	case joined: // told only once every entry was allowed
		return refuse(ErrTreeChanged)
	case len(gone.Users)+len(gone.Keys) == 0:
		return refuse(ErrNotFound)
	}
	return nil
}

// grown reports whether one of users came by a user or a key d lists and is not
// on the list.
func grown(users []access.User, d *Deletion) bool {
	listed := func(ids []int64, id int64) bool { _, ok := slices.BinarySearch(ids, id); return ok }
	return slices.ContainsFunc(users, func(u access.User) bool {
		return !listed(d.Users, u.ID) && slices.ContainsFunc(u.MadeBy, func(m access.Maker) bool { return listed(d.Users, m.UserID) || listed(d.Keys, m.KeyID) })
	})
}

// deleteUserIn asks the Policy about the user at at in users, which are those
// left, -1 for one that is not there, and deletes them with everything of
// theirs; alone is whether the call deletes nothing else.
func (s *Service) deleteUserIn(ctx context.Context, tx Tx, j *journal, ua *userAdmin, actor EventActor, users []access.User, at int, alone bool) error {
	var target *access.User
	if at >= 0 {
		target = users[at].Clone()
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: OpDeleteUser, Actor: ua.actor, Target: target, Users: users}); polErr != nil {
		return refuse(polErr)
	}
	switch {
	case target == nil:
		return nil
	case target.Owner && !alone:
		return refuse(&PolicyError{Op: OpDeleteUser, Reason: ReasonOwnerAlone})
	}
	withdrawn, err := s.withdrawInvites(ctx, tx, target.ID, actor)
	if err != nil {
		return err
	}
	sessions, keys, err := deleteUserCascade(ctx, tx, target.ID)
	if err != nil {
		return err
	}
	j.names[target.ID] = target.Username
	j.add(Event{Kind: EventUserDeleted, At: s.now(), UserID: target.ID, SessionIDs: sessions, Actor: actor})
	s.addKeysRevoked(j, target.ID, keys, actor)
	j.add(withdrawn...)
	return nil
}

// deleteUserCascade reads userID's session and key IDs for the events,
// deletes the tokens those keys issued, then the user with the store's
// cascade, inside tx.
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
	return sessions, keys, tx.DeleteUser(ctx, userID)
}

// adminTargetIn is an admin-channel verb's authority on userID inside tx,
// before any write: the Policy on op and the owner protections for a, then
// existence (ErrNotFound), returning the target.
func (s *Service) adminTargetIn(ctx context.Context, tx Tx, op Operation, a Actor, userID int64) (*access.User, error) {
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
