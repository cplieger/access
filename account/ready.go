package account

import (
	"context"

	"github.com/cplieger/access"
)

// CheckSecondFactorReady is the check an app runs before it saves
// the second-factor rule on: a plain c or p is access.ErrHTTPSRequired,
// and a full session p without a recent full sign-in gets
// RequireRecentFullAuth's refusal. It answers nil only for a full session p
// whose user holds a usable TOTP or a usable passkey by the current Rules,
// and ErrEnableWithoutSecondFactor for any other p, a dormant factor
// counting for nothing. It writes nothing.
func (s *Service) CheckSecondFactorReady(ctx context.Context, c Client, p access.Principal) error { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return err
	}
	if requireSession(p) != nil {
		return ErrEnableWithoutSecondFactor
	}
	if authErr := s.recentFullAuth(r, p); authErr != nil {
		return authErr
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return err
	}
	ready, err := read(ctx, s, func(tx Tx) (bool, error) { return s.usableFactorHeld(ctx, tx, r, u) })
	switch {
	case err != nil:
		return err
	case !ready:
		return ErrEnableWithoutSecondFactor
	}
	return nil
}

// usableFactorHeld reports whether u, read through tx under r, holds a
// second factor that signs in now, whatever the second-factor rule says:
// a usable TOTP or a usable passkey, neither while the stored mode keeps u
// dormant.
func (s *Service) usableFactorHeld(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	mode, err := storedMode(ctx, tx)
	if err != nil || mode.dormantFor(u) {
		return false, err
	}
	if held, totpErr := s.usableTOTP(ctx, tx, r, u); totpErr != nil || held {
		return held, totpErr
	}
	n, err := usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, credential{})
	return n > 0, err
}
