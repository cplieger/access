package account

import (
	"context"
	"errors"
	"slices"

	"github.com/cplieger/access"
)

// breakGlassIn reports whether u, read through tx under r, holds the
// break-glass path.
func (s *Service) breakGlassIn(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	return s.pathWithIn(ctx, tx, r, u, s.codes.live(u.ID, s.now()), credential{})
}

// pathWithIn is breakGlassIn with c as u's code, nil for none, judged as a
// removal of gone leaves u: on its row without a removed password, and with
// every read leaving gone out, tx reaching Rules.MethodUsable as handed.
// The path is a LostSecondFactor or LostEverything code that redeems
// (answerIn; an owner is dormant under no mode), else a password that signs
// in (availability) with, under Rules.RequireSecondFactor, a TOTP record or
// a recovery code unlocked in a trust context while TOTP is usable; never
// a passkey, which WebAuthn refuses at an IP address.
func (s *Service) pathWithIn(ctx context.Context, tx Tx, r opRules, u *access.User, c *adminCode, gone credential) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if gone.method == access.MethodPassword {
		u = u.Clone()
		u.PasswordHash = access.Hash{}
	}
	if c != nil && c.lost != LostNothing {
		_, err := s.answerIn(ctx, tx, r, c, codeUse{user: u, asOwner: true, gone: gone})
		if _, refused := errors.AsType[*refusal](err); !refused {
			return err == nil, err
		}
	}
	avail, err := s.availability(ctx, tx, MethodState{Rules: r.Rules}, u, gone)
	if err != nil || !avail.HasPassword || !r.RequireSecondFactor {
		return avail.HasPassword, err
	}
	if !s.totpOn(r) {
		return false, nil
	}
	return s.factorUsableIn(ctx, tx, u, gone)
}

// factorUsableIn reports whether u holds a TOTP record or a recovery code,
// leaving out gone, that is not locked in both trust contexts.
func (s *Service) factorUsableIn(ctx context.Context, tx Tx, u *access.User, gone credential) (bool, error) {
	name := failureName(s.failureMAC(), u.ID, u.Username)
	for _, m := range []access.Method{access.MethodTOTP, access.MethodRecoveryCode} {
		if m == gone.method {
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
	r.RequireSecondFactor = r.RequireSecondFactor || p.RequireSecondFactor
	return r, err
}

// ownerPathIn is pathWithIn under breakGlassRuleIn, for a grant of owner
// authority to u holding c.
func (s *Service) ownerPathIn(ctx context.Context, tx Tx, r opRules, u *access.User, c *adminCode) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil {
		return false, err
	}
	return s.pathWithIn(ctx, tx, r, u, c, credential{})
}

// guardBreakGlass is the break-glass check of every change that removes a
// credential, run on u as tx read it under breakGlassRuleIn, with tx the
// change's own Update for the check that decides: a change that takes gone
// from an owner who holds the path and leaves it without is a refused
// ErrOwnerNeedsBreakGlass. A non-owner, and an owner already without the
// path, pass, so the host remediation that adds a credential at a time is
// never refused.
func (s *Service) guardBreakGlass(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) error { //nolint:gocritic // hugeParam: the operation's one Rules value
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
	if kept, err := s.pathWithIn(ctx, tx, r, u, s.codes.live(u.ID, s.now()), gone); err != nil || kept {
		return err
	}
	return refuse(ErrOwnerNeedsBreakGlass)
}

// BreakGlass returns, ascending, the IDs of the enabled owners lacking the
// break-glass path under the current Rules (a live LostSecondFactor or
// LostEverything admin code whose answer is possible without a passkey, or a
// password that signs in plus, under RequireSecondFactor, an authenticator
// app or recovery code; never a passkey), read through tx: the Store or the
// app's own Update. While any lacks it, the app is not ready and shows an
// admin-channel admin code, or the rules fix noPathField names. Errors:
// ErrServiceClosed, the Rules' error, or the store's.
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
func (s *Service) breakGlassRulesIn(ctx context.Context, tx Tx, cur, next opRules) error { //nolint:gocritic // hugeParam: the two Rules values compared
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
// RequireSecondFactor), judged from the two values and Config.TOTP alone.
// Of the fields of the legs that hold, it names the one the save from cur
// turns on (breakGlassField), else the first in the slice's order.
func (s *Service) noPathField(cur, next *Rules) string {
	held := map[string]bool{fieldDisablePasswordLogin: next.DisablePasswordLogin}
	if next.RequireSecondFactor && (s.totp.Sealer == nil || next.DisableTOTP) {
		held[fieldRequireSecondFactor], held[fieldDisableTOTP] = true, next.DisableTOTP
	}
	if field := breakGlassField(cur, next); held[field] {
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
func (s *Service) logNoPath(r opRules) { //nolint:gocritic // hugeParam: New's one Rules value
	if field := s.noPathField(&r.Rules, &r.Rules); field != "" {
		s.logger().Error("account: the rules leave no owner the break-glass path, a password that signs in, with an authenticator app or a recovery code under RequireSecondFactor; change the rules", "field", field)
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
