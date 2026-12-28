package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// breakGlassIn reports whether u, read through tx under r, holds the
// break-glass path once gone is gone: a password that signs in
// (availability) or a live temporary password (temporaryPathIn), whose
// ticket binds the rest on any browser, and a second factor (factorIn) where that password's
// sign-in asks for one: under Rules.RequireSecondFactor, or for a TOTP record
// u holds while TOTP is on.
// One kind of browser has to get through each step, one the account knows or
// one it does not, since a lock holds for one of them. A passkey never counts: WebAuthn refuses an IP address as a relying-party
// ID (WebAuthn Level 3, RP ID), and the break-glass address is one.
func (s *Service) breakGlassIn(ctx context.Context, tx Tx, r opRules, u *access.User, gone ...access.Method) (bool, error) {
	if path, err := s.temporaryPathIn(ctx, tx, r, u, gone); err != nil || path {
		return path, err
	}
	var without credential
	if slices.Contains(gone, access.MethodPassword) {
		without.method = access.MethodPassword
	}
	avail, err := s.availability(ctx, tx, MethodState{Rules: r.Rules}, u, without)
	if err != nil || !avail.HasPassword {
		return false, err
	}
	password, err := s.unlockedIn(ctx, tx, u, access.MethodPassword)
	if err != nil {
		return false, err
	}
	if !s.totpOn(r) {
		return !r.RequireSecondFactor, nil
	}
	if !r.RequireSecondFactor {
		if slices.Contains(gone, access.MethodTOTP) {
			return true, nil
		}
		if _, held, heldErr := tx.TOTPByUserID(ctx, u.ID); heldErr != nil || !held {
			return heldErr == nil, heldErr
		}
	}
	factor, err := s.factorIn(ctx, tx, r, u, gone)
	return password&factor != 0, err
}

// temporaryPathIn reports whether u holds a live temporary password that
// signs in with the second factor it asks, if any, in one kind of browser once
// gone is gone (temporaryWalks), and whose set-credential step
// offers a password at the break-glass address, where no passkey works.
func (s *Service) temporaryPathIn(ctx context.Context, tx Tx, r opRules, u *access.User, gone []access.Method) (bool, error) {
	temp, found, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
	if err != nil || !found || temp.Dormant || !temp.ExpiresAt.After(s.now()) {
		return false, err
	}
	next, err := s.methodsWhere(ctx, tx, r, u, false, NextSetCredential)
	if err != nil || !slices.Contains(next, access.MethodPassword) {
		return false, err
	}
	return s.temporaryWalks(ctx, tx, r, u, gone)
}

// factorIn is the browsers in which, leaving out gone, u passes a second
// factor: by a TOTP record whose codes can match there (totpAnswerable) while
// TOTP is on, or by a recovery code that is not locked there.
func (s *Service) factorIn(ctx context.Context, tx Tx, r opRules, u *access.User, gone []access.Method) (in browsers, err error) {
	if s.totpOn(r) && !slices.Contains(gone, access.MethodTOTP) {
		if _, in, err = s.totpAnswerable(ctx, tx, u); err != nil || in == anyBrowser {
			return in, err
		}
	}
	if slices.Contains(gone, access.MethodRecoveryCode) {
		return in, nil
	}
	if _, found, readErr := tx.RecoveryCodeByUserID(ctx, u.ID); readErr != nil || !found {
		return in, readErr
	}
	code, err := s.unlockedIn(ctx, tx, u, access.MethodRecoveryCode)
	return in | code, err
}

// breakGlassRuleIn is r with the second-factor rule on while r or the
// record tx holds turns it on, for a change that keeps or grants owner
// authority: sign-in asks what r asks, and reading the record inside the
// change orders it with the write that applies the rule.
func breakGlassRuleIn(ctx context.Context, tx Tx, r opRules) (opRules, error) {
	p, _, err := tx.SessionPolicy(ctx)
	r.RequireSecondFactor = r.RequireSecondFactor || p.RequireSecondFactor
	return r, err
}

// ownerPathIn is breakGlassIn under breakGlassRuleIn, for a grant of owner
// authority to u.
func (s *Service) ownerPathIn(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil {
		return false, err
	}
	return s.breakGlassIn(ctx, tx, r, u)
}

// guardBreakGlass is the break-glass check of every change that removes a
// credential, run on u as tx read it under breakGlassRuleIn, with tx the
// change's own Update for the check that decides: a change that takes gone
// from an owner who holds the path and leaves it without is a refused
// ErrOwnerNeedsBreakGlass. A non-owner, and an owner already without the
// path, pass, so the host remediation that adds a credential at a time is
// never refused.
func (s *Service) guardBreakGlass(ctx context.Context, tx Tx, r opRules, u *access.User, gone ...access.Method) error {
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
// password that signs in plus, under RequireSecondFactor or with an
// authenticator app on record, an app that can check a code or a recovery
// code; never a passkey), read through tx: the Store or the app's own
// Update. While any lacks it, the app is not ready and shows the host
// remediation, an admin-channel temporary password, or the change of Rules
// CheckRules names where no owner could hold the path. ErrServiceClosed,
// the Rules' error, or the store's.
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
// Rules.RequireSecondFactor on while an enabled owner lacks the path under
// them, are a *RulesError naming the field that removes it.
func (s *Service) breakGlassRulesIn(ctx context.Context, tx Tx, cur, next opRules) error {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return err
	}
	turnsOn := next.RequireSecondFactor && !cur.RequireSecondFactor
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
			return &RulesError{Field: breakGlassField(&cur.Rules, &next.Rules), Reason: "an owner would lose the break-glass path: a password that signs in, with an authenticator app or a recovery code under RequireSecondFactor"}
		}
	}
	return nil
}

// losesBreakGlass reports whether next leaves u without the break-glass
// path that cur gives it, or, with turnsOn, without it at all.
func (s *Service) losesBreakGlass(ctx context.Context, tx Tx, cur, next opRules, u *access.User, turnsOn bool) (bool, error) {
	after, err := s.breakGlassIn(ctx, tx, next, u)
	if err != nil || after {
		return false, err
	}
	if turnsOn {
		return true, nil
	}
	return s.breakGlassIn(ctx, tx, cur, u)
}

// noPathReason is CheckRules' Reason for rules under which no owner could
// hold the break-glass path (noPathField).
const noPathReason = "no owner could hold the break-glass path: a password that signs in, with an authenticator app or a recovery code under RequireSecondFactor"

// The Rules fields that can take the break-glass path.
const (
	fieldRequireSecondFactor  = "RequireSecondFactor"
	fieldDisablePasswordLogin = "DisablePasswordLogin"
	fieldDisableTOTP          = "DisableTOTP"
)

// noPathField is the field of next under which no owner could hold the
// break-glass path, whatever it holds, or "": DisablePasswordLogin, or
// RequireSecondFactor with TOTP off (DisableTOTP) or unwired (named
// RequireSecondFactor). Of the fields that hold, it names the one the save
// from cur turns on (breakGlassField), else the first in the slice's order.
func (s *Service) noPathField(cur, next opRules) string {
	held := map[string]bool{fieldDisablePasswordLogin: next.DisablePasswordLogin}
	if next.RequireSecondFactor && !s.totpOn(next) {
		held[fieldRequireSecondFactor], held[fieldDisableTOTP] = true, next.DisableTOTP
	}
	if field := breakGlassField(&cur.Rules, &next.Rules); held[field] {
		return field
	}
	for _, field := range []string{fieldDisablePasswordLogin, fieldDisableTOTP, fieldRequireSecondFactor} {
		if held[field] {
			return field
		}
	}
	return ""
}

// logNoPath is New's one ERROR while r leaves no owner the break-glass
// path, naming the field to change.
func (s *Service) logNoPath(r opRules) {
	if field := s.noPathField(r, r); field != "" {
		s.logger().Error("account: the rules leave no owner the break-glass path, a password that signs in, with an authenticator app or a recovery code under RequireSecondFactor; change the rules", "field", field)
	}
}

// logRetiredRights is New's one WARN while r gives a right the app's list no
// longer has, which then counts for nothing.
func (s *Service) logRetiredRights(r opRules) {
	if err := s.checkRuleNames(&r.Rules); err != nil {
		s.logger().Warn("account: the rules give a right that Config.Rights does not list, so nobody gets it; change the rules", "error", err)
	}
}

// breakGlassField is the Rules field whose change from cur to next can
// take the break-glass path: the first of RequireSecondFactor,
// DisablePasswordLogin and DisableTOTP that next turns on, else
// MethodUsable.
func breakGlassField(cur, next *Rules) string {
	switch {
	case next.RequireSecondFactor && !cur.RequireSecondFactor:
		return fieldRequireSecondFactor
	case next.DisablePasswordLogin && !cur.DisablePasswordLogin:
		return fieldDisablePasswordLogin
	case next.DisableTOTP && !cur.DisableTOTP:
		return fieldDisableTOTP
	}
	return "MethodUsable"
}
