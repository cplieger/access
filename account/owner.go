package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cplieger/access"
)

// actorMigration is the out-of-band channel New's owner marking journals.
const actorMigration = "migration"

// isOwner is the owner every rule counts: the stored flag on an enabled
// account.
func isOwner(u *access.User) bool { return u.Owner && u.Enabled }

// errNoEnabledAdmin is New's refusal of a multi-user store with users and no
// enabled account that manages them.
var errNoEnabledAdmin = fmt.Errorf("%w: the store holds users and no enabled account that is an owner or may manage users; while the app is stopped, enable one or mark an enabled account as an owner in the store, or restore a backup", ErrNoOwner)

// errOwnerFlag is Service.Owner on a single-user store that fits but whose
// owner flag is not on its one enabled admin alone.
var errOwnerFlag = fmt.Errorf("%w: the owner flag is not on the one enabled admin alone; restart the app, and account.New marks it again", ErrNoOwner)

// singleUserFit is the one enabled admin of a single-user store with users,
// or the one error naming what the store holds and its one repair. The
// error matches ErrNoOwner when no enabled account is an admin.
func singleUserFit(users []access.User) (*access.User, error) {
	var enabled, admins []*access.User
	for i := range users {
		if users[i].Enabled {
			enabled = append(enabled, &users[i])
			if manages(&users[i]) {
				admins = append(admins, &users[i])
			}
		}
	}
	if len(enabled) == 1 && len(admins) == 1 {
		return admins[0], nil
	}
	held := fmt.Sprintf("%d enabled accounts", len(enabled))
	if len(enabled) == 1 {
		held = "1 enabled account"
	}
	found := "none of them an admin"
	switch {
	case len(admins) == 1:
		found = "one of them an admin"
	case len(admins) > 1:
		found = fmt.Sprintf("%d of them admins", len(admins))
	}
	msg := fmt.Sprintf("a single-user Policy needs exactly one enabled account, an admin, and the store holds %s, %s; "+
		"while the app is stopped, keep one account, enable it if it is disabled, delete or disable the others and make it an admin, "+
		"in the store, or restore a single-user backup", held, found)
	if len(admins) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoOwner, msg)
	}
	return nil, errors.New("account: " + msg)
}

// markOwners is New's owner marking. A single-user store must fit
// (singleUserFit), and its one enabled admin alone keeps the flag. A
// multi-user store with users and no owner marks its earliest enabled admin,
// preferring one holding the break-glass path. An owner it marks without
// the path is journalled so and logged as an ERROR naming the host
// remediation, or the rules to change while they leave no owner the path;
// New starts either way. Each flag written is journalled by
// actorMigration, and a flag that already holds is not written.
func (s *Service) markOwners(ctx context.Context, r opRules) error {
	var bare *access.User
	err := s.change(ctx, by(OutOfBand(actorMigration)), func(tx Tx, j *journal) error {
		var err error
		bare, err = s.markOwnersIn(ctx, tx, j, r)
		return err
	})
	if err != nil || bare == nil {
		return err
	}
	if field := s.noPathField(r, r); field != "" {
		s.logger().Error("account: the owner lacks the break-glass path, a password with an authenticator app or a recovery code, and the rules leave no owner that path; change the rules",
			"user_id", bare.ID, "field", field)
		return nil
	}
	s.logger().Error("account: the owner lacks the break-glass path, a password with an authenticator app or a recovery code; issue it a temporary password at the admin socket",
		"user_id", bare.ID)
	return nil
}

// markOwnersIn is markOwners inside tx. bare is the owner it marked when
// that owner lacks the break-glass path.
func (s *Service) markOwnersIn(ctx context.Context, tx Tx, j *journal, r opRules) (bare *access.User, err error) {
	users, err := tx.ListUsers(ctx)
	if err != nil || len(users) == 0 {
		return nil, err
	}
	if s.singleUser {
		owner, fitErr := singleUserFit(users)
		if fitErr != nil {
			return nil, refuse(fitErr)
		}
		return s.leaveOneFlag(ctx, tx, j, r, users, owner.ID)
	}
	if slices.ContainsFunc(users, func(u access.User) bool { return isOwner(&u) }) {
		return nil, nil
	}
	pick, path, err := s.pickOwner(ctx, tx, r, users)
	if err != nil {
		return nil, err
	}
	if !path {
		bare = pick
	}
	return bare, s.writeOwner(ctx, tx, j, pick, true, OutOfBand(actorMigration), path)
}

// leaveOneFlag sets the owner flag on ownerID and clears it on every other
// user, writing only the flags that differ. bare is the owner it flagged
// when that owner lacks the break-glass path under r.
func (s *Service) leaveOneFlag(ctx context.Context, tx Tx, j *journal, r opRules, users []access.User, ownerID int64) (bare *access.User, err error) {
	for i := range users {
		want := users[i].ID == ownerID
		if users[i].Owner == want {
			continue
		}
		path := true
		if want {
			if path, err = s.pathAsOwner(ctx, tx, r, &users[i]); err != nil {
				return nil, err
			}
		}
		if err := s.writeOwner(ctx, tx, j, &users[i], want, OutOfBand(actorMigration), path); err != nil {
			return nil, err
		}
		if !path {
			bare = &users[i]
		}
	}
	return bare, nil
}

// pickOwner is the enabled account that manages users with the earliest CreatedAt, ties by
// username, preferring one that holds the break-glass path; path reports
// whether the pick holds it. IDs are never read: a store may reuse them.
func (s *Service) pickOwner(ctx context.Context, tx Tx, r opRules, users []access.User) (pick *access.User, path bool, err error) {
	var admins []*access.User
	for i := range users {
		if users[i].Enabled && manages(&users[i]) {
			admins = append(admins, &users[i])
		}
	}
	if len(admins) == 0 {
		return nil, false, refuse(errNoEnabledAdmin)
	}
	slices.SortFunc(admins, func(a, b *access.User) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.Username, b.Username))
	})
	for _, u := range admins {
		ok, err := s.pathAsOwner(ctx, tx, r, u)
		if err != nil || ok {
			return u, ok, err
		}
	}
	return admins[0], false, nil
}

// pathAsOwner is breakGlassIn for u as the owner it is about to be, since
// Rules.MethodUsable may allow an owner a method it refuses u.
func (s *Service) pathAsOwner(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	owner := u.Clone()
	owner.Owner = true
	return s.breakGlassIn(ctx, tx, r, owner)
}

// writeOwner stores u with its owner flag set to owner and journals
// owner_set or owner_removed by a. Removing it withdraws the invites u may
// have issued as an owner. An owner_set whose owner lacks the
// break-glass path (path false) carries LogDetailOwnerNeedsBreakGlass.
func (s *Service) writeOwner(ctx context.Context, tx Tx, j *journal, u *access.User, owner bool, a Actor, path bool) error {
	u.Owner = owner
	u.UpdatedAt = s.now()
	endRecoveries(u)
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	ev := Event{Kind: EventOwnerRemoved, At: u.UpdatedAt, UserID: u.ID, Actor: eventActor(a)}
	if !owner {
		j.add(ev)
		withdrawn, err := s.withdrawGiven(ctx, tx, ev.Actor) // u may manage nobody without the flag
		j.add(withdrawn...)
		return err
	}
	ev.Kind = EventOwnerSet
	if !path {
		j.addDetail(ev, LogDetailOwnerNeedsBreakGlass)
		return nil
	}
	j.add(ev)
	return nil
}

// Owner returns the owner of a single-user app: the one enabled admin when
// it alone carries access.User.Owner. An empty store is ErrNotFound and a
// nil user, since setup has not run. A store changed under the running
// Service answers no user: one that no longer fits answers the error New
// would refuse it with, and one whose flag is not on its one enabled admin
// alone an error matching ErrNoOwner whose repair is a restart. Under a
// multi-user Policy it is ErrNotSingleUser whatever the store holds.
func (s *Service) Owner(ctx context.Context) (*access.User, error) {
	if s.closed.Load() {
		return nil, ErrServiceClosed
	}
	if !s.singleUser {
		return nil, ErrNotSingleUser
	}
	users, err := read(ctx, s, func(tx Tx) ([]access.User, error) { return tx.ListUsers(ctx) })
	switch {
	case err != nil:
		return nil, err
	case len(users) == 0:
		return nil, ErrNotFound
	}
	owner, err := singleUserFit(users)
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].Owner != (users[i].ID == owner.ID) {
			return nil, errOwnerFlag
		}
	}
	return owner.Clone(), nil
}

// SetOwner sets userID's owner flag for an owner's full session within
// Rules().RecentAuth, both read again inside the Update, or an out-of-band
// actor, under Policy (OpSetOwner), and returns the user as committed. An
// owner needs an enabled admin holding the break-glass path
// (owner_needs_break_glass), and the last enabled owner stays (last_owner). A
// refusal answers before existence and writes nothing. A new owner's dormant
// temporary password is withdrawn; an ex-owner now a dormant user loses its
// sessions of a local method and its pending sign-ins.
func (s *Service) SetOwner(ctx context.Context, a Actor, userID int64, owner bool) (*access.User, error) {
	r, err := s.beginOver(a.secure())
	if err != nil {
		return nil, err
	}
	if !a.isOutOfBand() {
		p, _ := a.Principal()
		if _, sessErr := requireSession(p); sessErr != nil {
			return nil, sessErr
		}
		if authErr := s.recentAuth(r, p); authErr != nil {
			return nil, authErr
		}
	}
	var (
		out     *access.User
		dormant bool
	)
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		var setErr error
		out, dormant, setErr = s.setOwnerIn(ctx, tx, j, r, a, userID, owner)
		return setErr
	})
	if err != nil {
		return nil, err
	}
	if dormant {
		s.pending.dropUser(userID)
	}
	return out, nil
}

// setOwnerIn is SetOwner's Update: a's authority (recentActorIn), the Policy
// and the owner protections on the rows read in tx, then the flag when it
// differs, and a new owner's break-glass path on the row as written. dormant reports an ex-owner whose local methods the stored mode
// now keeps dormant.
func (s *Service) setOwnerIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64, owner bool) (_ *access.User, dormant bool, _ error) {
	a, err := s.recentActorIn(ctx, tx, r, a, s.recentAuth)
	if err != nil {
		return nil, false, err
	}
	target, found, users, err := targetIn(ctx, tx, userID)
	if err != nil {
		return nil, false, err
	}
	d := Decision{Op: OpSetOwner, Actor: a, Target: target, Owner: owner, Users: users}
	if polErr := s.authorizeOwned(ctx, &d); polErr != nil {
		return nil, false, refuse(polErr)
	}
	if !found {
		return nil, false, refuse(ErrNotFound)
	}
	if target.Owner == owner {
		return target.Clone(), false, nil
	}
	if owner && !target.Enabled {
		return nil, false, errOwnerNeedsPath()
	}
	managed := s.manages(target)
	if writeErr := s.writeOwner(ctx, tx, j, target, owner, a, true); writeErr != nil {
		return nil, false, writeErr
	}
	if endErr := s.endFlagSessions(ctx, tx, j, target, managed, eventActor(a)); endErr != nil {
		return nil, false, endErr
	}
	if owner {
		// An owner is never helped by a temporary password, so it is no way in.
		if drawErr := s.withdrawTemporary(ctx, tx, j, target.ID, false, eventActor(a)); drawErr != nil {
			return nil, false, drawErr
		}
	}
	if pathErr := s.requireOwnerPath(ctx, tx, r, target); pathErr != nil {
		return nil, false, pathErr
	}
	dormant, err = s.ownerModeIn(ctx, tx, j, target, eventActor(a))
	if err != nil {
		return nil, false, err
	}
	return target.Clone(), dormant, nil
}

func errOwnerNeedsPath() error {
	return refuse(&PolicyError{Op: OpSetOwner, Reason: ReasonOwnerNeedsBreakGlass})
}

// requireOwnerPath refuses a u made an owner who lacks the break-glass path,
// judged on the row as written, since Rules.MethodUsable may read it.
func (s *Service) requireOwnerPath(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	if !u.Owner {
		return nil
	}
	path, err := s.ownerPathIn(ctx, tx, r, u)
	if err == nil && !path {
		err = errOwnerNeedsPath()
	}
	return err
}

// endFlagSessions ends every session of u, whose owner flag changed, when that
// gave them access.RightUsers or took it, as giving or taking the right does;
// managed is whether they had it before.
func (s *Service) endFlagSessions(ctx context.Context, tx Tx, j *journal, u *access.User, managed bool, actor EventActor) error {
	if managed == s.manages(u) {
		return nil
	}
	ended, err := tx.DeleteUserSessions(ctx, u.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(ended)
	s.addRevoked(j, u.ID, ended, actor)
	return nil
}

// ownerModeIn is the stored mode's effect of u's new owner flag, inside
// tx: an owner's methods are usable, so its dormant temporary password is
// withdrawn; an ex-owner the mode keeps dormant loses its sessions of a
// local method, and dormant reports it.
func (s *Service) ownerModeIn(ctx context.Context, tx Tx, j *journal, u *access.User, actor EventActor) (dormant bool, _ error) {
	if u.Owner {
		return false, s.withdrawTemporary(ctx, tx, j, u.ID, true, actor)
	}
	mode, err := storedMode(ctx, tx)
	if err != nil || !mode.dormantFor(u) {
		return false, err
	}
	ended, err := endForbiddenSessions(ctx, tx, u)
	if err != nil {
		return false, err
	}
	s.addRevoked(j, u.ID, ended, actor)
	return true, nil
}

// storedActor is a with a principal's user replaced by its row in users,
// read inside the Update: an owner flag can change without ending sessions,
// so the principal's copy can be stale. A principal whose user is gone
// keeps its copy, which the Policy refuses as any other.
func storedActor(a Actor, users []access.User) Actor {
	u, ok := a.user()
	if !ok {
		return a
	}
	if i := slices.IndexFunc(users, func(s access.User) bool { return s.ID == u.ID }); i >= 0 {
		a.principal.User = users[i].Clone()
	}
	return a
}

// ownerGuard is the owner protections account applies to an allowed d, for
// every Policy, before any write: only an owner's session acts on an owner
// (owner_target) and on somebody who manages users (admin_target), an owner's
// rights never change (owner_rights), and no change leaves no enabled owner
// (last_owner). An out-of-band actor
// passes the first two. A nil Target passes, so existence is answered after.
func ownerGuard(d *Decision) error {
	t := d.Target
	switch {
	case t == nil:
		return nil
	case t.Owner && !d.Actor.isOutOfBand() && !actsAsOwner(d):
		return &PolicyError{Op: d.Op, Reason: ReasonOwnerTarget}
	case manages(t) && !d.Actor.isOutOfBand() && !actsAsOwner(d):
		return &PolicyError{Op: d.Op, Reason: ReasonAdminTarget}
	case d.Op == OpSetRights && t.Owner && !slices.Equal(d.Rights, t.Rights):
		return &PolicyError{Op: d.Op, Reason: ReasonOwnerRights}
	case removesOwner(d) && isOwner(t) && !otherOwner(d.Users, t.ID):
		return &PolicyError{Op: d.Op, Reason: ReasonLastOwner}
	}
	return nil
}

// flagGuard is the rule on the owner flag, for every Policy: only an owner's
// session or an out-of-band actor gives or takes it.
func flagGuard(d *Decision) error {
	if d.Op == OpSetOwner && !d.Actor.isOutOfBand() && !actsAsOwner(d) {
		return &PolicyError{Op: d.Op, Reason: ReasonNotOwner}
	}
	return nil
}

// actsAsOwner reports whether d's actor is an owner as d.Users stores it, and
// no API key: an owner's key manages only people who manage nobody.
func actsAsOwner(d *Decision) bool {
	actor, ok := storedActor(d.Actor, d.Users).user()
	return ok && isOwner(actor) && !d.Actor.isKey()
}

// removesOwner reports whether d takes its target out of the enabled
// owners: a delete, a disable or an un-owner.
func removesOwner(d *Decision) bool {
	switch d.Op {
	case OpDeleteUser:
		return true
	case OpSetEnabled:
		return !d.Enabled
	case OpSetOwner:
		return !d.Owner
	default:
		return false
	}
}

// otherOwner reports whether users holds an owner other than id.
func otherOwner(users []access.User, id int64) bool {
	return slices.ContainsFunc(users, func(u access.User) bool { return u.ID != id && isOwner(&u) })
}
