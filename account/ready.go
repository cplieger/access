package account

import (
	"context"

	"github.com/cplieger/access"
)

// CheckSecondFactorReady is the check an app runs, inside its own write tx,
// before it saves Rules.RequireSecondFactor on. A plain p is
// access.ErrHTTPSRequired, and a full session p without a recent full sign-in
// gets RequireRecentFullAuth's refusal. It answers nil only for a full session p
// whose user holds a usable TOTP or a usable passkey by the current Rules,
// and ErrEnableWithoutSecondFactor for any other p, a dormant factor
// counting for nothing. An API key with access.RightSignIn passes: nobody stands at a
// page who could lock themselves out of it, and CheckRules asks about every owner. It
// writes nothing.
func (s *Service) CheckSecondFactorReady(ctx context.Context, tx Tx, p access.Principal) error {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if p.IsAPIKey() && p.May(access.RightSignIn) {
		return nil
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return ErrEnableWithoutSecondFactor
	}
	if authErr := s.recentFullAuth(r, p); authErr != nil {
		return authErr
	}
	u, err := ownUserIn(ctx, tx, p)
	if err != nil {
		return answer(err)
	}
	ready, err := s.usableFactorHeld(ctx, tx, r, u)
	switch {
	case err != nil:
		return err
	case !ready:
		return ErrEnableWithoutSecondFactor
	}
	return nil
}

// usableFactorHeld reports whether u, read through tx under r, holds a
// second factor that signs in now, whatever Rules.RequireSecondFactor says:
// a usable TOTP or a usable passkey, neither while the stored mode keeps u
// dormant.
func (s *Service) usableFactorHeld(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	mode, err := storedMode(ctx, tx)
	if err != nil || mode.dormantFor(u) {
		return false, err
	}
	if s.totpNew(r) { // else its codes are taken by nobody now
		if held, totpErr := usableTOTP(ctx, tx, r, u); totpErr != nil || held {
			return held, totpErr
		}
	}
	n, err := usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, credential{})
	return n > 0, err
}
