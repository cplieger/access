package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// breakGlassIn reports whether u, read through tx under r, holds the
// break-glass path once gone is gone: a password that signs in
// (availability) or a live temporary password, whose ticket binds the rest
// on any browser, and under the second-factor rule a TOTP record or a
// recovery code, either unlocked in a trust context, while TOTP is usable.
// A passkey never counts: WebAuthn refuses an IP address as a relying-party
// ID (WebAuthn Level 3, RP ID), and the break-glass address is one.
func (s *Service) breakGlassIn(ctx context.Context, tx Tx, r opRules, u *access.User, gone ...access.Method) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	temp, found, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return false, err
	case found && !temp.Dormant && temp.ExpiresAt.After(s.now()):
		return true, nil
	}
	var without credential
	if slices.Contains(gone, access.MethodPassword) {
		without.method = access.MethodPassword
	}
	avail, err := s.availability(ctx, tx, MethodState{Rules: r.Rules}, u, without)
	if err != nil || !avail.HasPassword || r.SecondFactorOptional {
		return avail.HasPassword, err
	}
	if !s.totpOn(r) {
		return false, nil
	}
	return s.factorUsableIn(ctx, tx, u, gone)
}

// factorUsableIn reports whether u holds a TOTP record or a recovery code,
// leaving out gone, that is not locked in both trust contexts.
func (s *Service) factorUsableIn(ctx context.Context, tx Tx, u *access.User, gone []access.Method) (bool, error) {
	name := failureName(s.failureMAC(), u.Username)
	for _, m := range []access.Method{access.MethodTOTP, access.MethodRecoveryCode} {
		if slices.Contains(gone, m) {
			continue
		}
		held, err := factorStoredIn(ctx, tx, u.ID, m)
		if err != nil {
			return false, err
		}
		if !held {
			continue
		}
		locked, err := lockedInBoth(ctx, tx, name, m)
		if err != nil {
			return false, err
		}
		if !locked {
			return true, nil
		}
	}
	return false, nil
}

// factorStoredIn reports whether userID holds a TOTP record (m
// MethodTOTP) or a recovery code.
func factorStoredIn(ctx context.Context, tx Tx, userID int64, m access.Method) (bool, error) {
	if m == access.MethodTOTP {
		_, found, err := tx.TOTPByUserID(ctx, userID)
		return found, err
	}
	_, found, err := tx.RecoveryCodeByUserID(ctx, userID)
	return found, err
}

// breakGlassRuleIn is r with the second-factor rule on while r or the
// record tx holds turns it on, for a change that keeps or grants owner
// authority: sign-in asks what r asks, and reading the record inside the
// change orders it with the write that applies the rule.
func breakGlassRuleIn(ctx context.Context, tx Tx, r opRules) (opRules, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	p, _, err := tx.SessionPolicy(ctx)
	r.SecondFactorOptional = r.SecondFactorOptional && !p.RequireSecondFactor
	return r, err
}

// ownerPathIn is breakGlassIn under breakGlassRuleIn, for a grant of owner
// authority to u.
func (s *Service) ownerPathIn(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil {
		return false, err
	}
	return s.breakGlassIn(ctx, tx, r, u)
}

// setupPathIn reports whether first setup's account u, created with a
// password, will hold the break-glass path under r as tx reads it: its
// password signs in and, under the second-factor rule, TOTP is usable, so
// the authenticator app or recovery code its enrolment binds counts.
func (s *Service) setupPathIn(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil || r.DisablePasswordLogin || !methodUsable(ctx, tx, r.Rules, u, access.MethodPassword) {
		return false, err
	}
	return r.SecondFactorOptional || s.totpOn(r), nil
}

// requireSetupPathIn is setupPathIn's refusal: an owner_needs_break_glass
// PolicyError of OpCreateUser when u would lack the path.
func (s *Service) requireSetupPathIn(ctx context.Context, tx Tx, r opRules, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	held, err := s.setupPathIn(ctx, tx, r, u)
	if err != nil || held {
		return err
	}
	return refuse(&PolicyError{Op: OpCreateUser, Reason: ReasonOwnerNeedsBreakGlass})
}

// guardBreakGlass is the break-glass check of every change that removes a
// credential, run on u as tx read it under breakGlassRuleIn, with tx the
// change's own Update for the check that decides: a change that takes gone
// from an owner who holds the path and leaves it without is a refused
// ErrOwnerNeedsBreakGlass. A non-owner, and an owner already without the
// path, pass, so the host remediation that adds a credential at a time is
// never refused.
func (s *Service) guardBreakGlass(ctx context.Context, tx Tx, r opRules, u *access.User, gone ...access.Method) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !isOwner(u) {
		return nil
	}
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil {
		return err
	}
	held, err := s.breakGlassIn(ctx, tx, r, u)
	if err != nil || !held {
		return err
	}
	if kept, err := s.breakGlassIn(ctx, tx, r, u, gone...); err != nil || kept {
		return err
	}
	return refuse(ErrOwnerNeedsBreakGlass)
}

// BreakGlass returns, ascending, the IDs of the enabled owners lacking the
// break-glass path under the current Rules (a live temporary password, or a
// password that signs in plus, under the second-factor rule, an authenticator
// app or recovery code; never a passkey), read through tx: the Store or the
// app's own Update. While any lacks it,
// the app shows the host remediation, an admin-channel temporary password,
// and is not ready. ErrServiceClosed, the Rules' error, or the store's.
func (s *Service) BreakGlass(ctx context.Context, tx Tx) ([]int64, error) {
	r, err := s.begin()
	if err != nil {
		return nil, err
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var lacking []int64
	for i := range users {
		if !isOwner(&users[i]) {
			continue
		}
		held, err := s.breakGlassIn(ctx, tx, r, &users[i])
		if err != nil {
			return nil, err
		}
		if !held {
			lacking = append(lacking, users[i].ID)
		}
	}
	slices.Sort(lacking)
	return lacking, nil
}

// breakGlassRulesIn is CheckRules' break-glass check of next against the
// rules in force, cur, on the users tx reads: rules that take the path
// from an enabled owner who holds it now, or that turn
// the second-factor rule on while an enabled owner lacks the path under
// them, are a *RulesError naming the field that removes it.
func (s *Service) breakGlassRulesIn(ctx context.Context, tx Tx, cur, next opRules) error { //nolint:gocritic // hugeParam: the two Rules values compared
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	turnsOn := !next.SecondFactorOptional && cur.SecondFactorOptional
	for i := range users {
		u := &users[i]
		if !isOwner(u) {
			continue
		}
		lost, err := s.losesBreakGlass(ctx, tx, cur, next, u, turnsOn)
		if err != nil {
			return err
		}
		if lost {
			return &RulesError{Field: breakGlassField(&cur.Rules, &next.Rules), Reason: "an owner would lose the break-glass path: a password that signs in, with an authenticator app or a recovery code under the second-factor rule"}
		}
	}
	return nil
}

// losesBreakGlass reports whether next leaves u without the break-glass
// path that cur gives it, or, with turnsOn, without it at all.
func (s *Service) losesBreakGlass(ctx context.Context, tx Tx, cur, next opRules, u *access.User, turnsOn bool) (bool, error) { //nolint:gocritic // hugeParam: the two Rules values compared
	after, err := s.breakGlassIn(ctx, tx, next, u)
	if err != nil || after {
		return false, err
	}
	if turnsOn {
		return true, nil
	}
	return s.breakGlassIn(ctx, tx, cur, u)
}

// breakGlassField is the Rules field whose change from cur to next can
// take the break-glass path: SecondFactorOptional if next clears it, else
// the first of DisablePasswordLogin and DisableTOTP that next sets, else
// MethodUsable.
func breakGlassField(cur, next *Rules) string {
	switch {
	case !next.SecondFactorOptional && cur.SecondFactorOptional:
		return "SecondFactorOptional"
	case next.DisablePasswordLogin && !cur.DisablePasswordLogin:
		return "DisablePasswordLogin"
	case next.DisableTOTP && !cur.DisableTOTP:
		return "DisableTOTP"
	}
	return "MethodUsable"
}
