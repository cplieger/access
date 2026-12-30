package account

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/cplieger/access"
)

// isOwner is the owner every rule counts: the stored flag on an enabled
// account.
func isOwner(u *access.User) bool { return u.Owner && u.Enabled }

// soleOwner is the owner of a single-user store, its one enabled account, which
// alone has the flag; or the one error that names what the store holds and the
// repair.
func soleOwner(users []access.User) (*access.User, error) {
	var owner *access.User
	enabled, flagged := 0, 0
	for i := range users {
		if users[i].Enabled {
			enabled++
		}
		if users[i].Owner {
			flagged, owner = flagged+1, &users[i]
		}
	}
	if enabled == 1 && flagged == 1 && owner.Enabled {
		return owner, nil
	}
	return nil, fmt.Errorf("%w: a single-user Policy needs exactly one enabled account, the only owner, and the store holds %d enabled accounts and %d owners; "+
		"while the app is stopped, leave one account enabled in the store and mark it alone as the owner", ErrNoOwner, enabled, flagged)
}

// checkOwner is New's refusal of a store that is set up and has no owner, or,
// under a single-user Policy, not soleOwner's one. No operation leaves such a
// store: setup makes an owner, and every change keeps the last one.
func (s *Service) checkOwner(ctx context.Context) error {
	return s.view(ctx, func(tx Tx) error {
		if open, err := s.toSetUp(ctx, tx); err != nil || open {
			return err
		}
		users, err := tx.ListUsers(ctx)
		switch {
		case err != nil:
			return err
		case s.singleUser:
			if _, fitErr := soleOwner(users); fitErr != nil {
				return refuse(fitErr)
			}
		case !slices.ContainsFunc(users, func(u access.User) bool { return isOwner(&u) }):
			return refuse(fmt.Errorf("%w: the store holds users and no enabled one is an owner; while the app is stopped, mark an enabled account as an owner in the store", ErrNoOwner))
		}
		return nil
	})
}

// writeOwner stores u with its owner flag set to owner and journals
// owner_set or owner_removed by a. Removing it withdraws the invites u issued.
func (s *Service) writeOwner(ctx context.Context, tx Tx, j *journal, u *access.User, owner bool, a Actor) error {
	u.Owner = owner
	u.UpdatedAt = s.now()
	endRecoveries(u)
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	ev := Event{Kind: EventOwnerRemoved, At: u.UpdatedAt, UserID: u.ID, Actor: eventActor(a)}
	if !owner {
		j.add(ev)
		return s.endInvitesIn(ctx, tx, j, u.ID, ev.Actor) // u may manage nobody without the flag
	}
	ev.Kind = EventOwnerSet
	j.add(ev)
	return nil
}

// Owner returns the owner of a single-user app, its one enabled account. A store
// with nobody enabled is ErrNotFound and a nil user, since setup has not run. A
// store changed under the running Service that no longer fits answers the
// ErrNoOwner New would refuse it with. Under a multi-user Policy it is
// ErrNotSingleUser whatever the store holds.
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
	case !anyEnabled(users):
		return nil, ErrNotFound
	}
	owner, err := soleOwner(users)
	if err != nil {
		return nil, err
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
// sessions of a local method and its pending sign-ins. Under
// Rules.OwnerPasswordsOnly an ex-owner's password rests from then on, so see
// first that they have a passkey or a link.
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
		// Read again here: a save that turns the second factor on while this write
		// waits saw no owner in the user, whose password alone would do by the old
		// rules.
		now, setErr := s.loadRulesIn(ctx, tx)
		if setErr != nil {
			return refuse(setErr)
		}
		if out, dormant, setErr = s.setOwnerIn(ctx, tx, j, now, a, userID, owner); setErr == nil {
			dormant = dormant || now.passwordRests(out)
		}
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
// differs, and a new owner's break-glass path on the row as written. dormant
// reports an ex-owner whose local methods the stored mode now keeps dormant.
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
	needsPath := refuse(&PolicyError{Op: OpSetOwner, Reason: ReasonOwnerNeedsBreakGlass})
	if owner && !target.Enabled {
		return nil, false, needsPath
	}
	managed := s.manages(target)
	if writeErr := s.writeOwner(ctx, tx, j, target, owner, a); writeErr != nil {
		return nil, false, writeErr
	}
	if endErr := s.endFlagSessions(ctx, tx, j, target, managed, eventActor(a)); endErr != nil {
		return nil, false, endErr
	}
	if owner {
		// Judged on the row as written, since Rules.MethodUsable may read it.
		if path, pathErr := s.ownerPathIn(ctx, tx, r, target); pathErr != nil || !path {
			return nil, false, cmp.Or(pathErr, needsPath)
		}
	}
	dormant, err = s.ownerModeIn(ctx, tx, j, target, eventActor(a))
	if err != nil {
		return nil, false, err
	}
	return target.Clone(), dormant, nil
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
		return false, s.withdrawDormant(ctx, tx, j, u.ID, actor)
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
