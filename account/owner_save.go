package account

import (
	"context"
	"errors"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// RequireRightIn asks again, inside the app's own write tx, what a row with right
// asked before it, such as access.RightSignIn. A save that waited for the store then
// changes nothing for somebody who was signed out, or for a key that was revoked.
//
// Of a session it asks that it still stands, that its full sign-in is within
// Rules.RecentAuth, and that its user has right. Its refusals are a page's to act on:
// access.ErrRecentAuthRequired with the reason full_sign_in while the session is
// gone or its sign-in too old, and a *RightError. An API key needs right on itself
// and on its user, and is asked for no sign-in: one that is gone, paused or without it
// is a *RightError too, and so is one whose secret has been replaced. That counts at once
// for a right that stands on keys alone, and for any other when the overlap ends. Any
// other principal is ErrSessionRequired.
func (s *Service) RequireRightIn(ctx context.Context, tx Tx, p access.Principal, right string) error {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if p.IsAPIKey() {
		return s.keyHasRightIn(ctx, tx, p, right)
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return sessErr
	}
	a, err := s.recentActorIn(ctx, tx, r, As(p), s.recentFullAuth)
	if err = answer(err); errors.Is(err, ErrSessionGone) {
		// The zero sign-in time, for the refusal a too old one gets.
		return s.recentFullAuth(r, access.Principal{Secure: true})
	}
	if err != nil {
		return err
	}
	if !a.may(right) {
		return &RightError{Right: right}
	}
	return nil
}

func (s *Service) keyHasRightIn(ctx context.Context, tx Tx, p access.Principal, right string) error {
	if p.User == nil || right == access.RightOwner {
		return &RightError{Right: right}
	}
	_, key, err := s.keyAuthority(ctx, tx, OpCreateOwnKey, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, right)
	_, refused := errors.AsType[*PolicyError](answer(err))
	if refused || err == nil && !s.secretStands(key, p.KeyHash(), right) {
		return &RightError{Right: right}
	}
	return answer(err)
}

// secretStands reports whether the secret of sent still opens key for right.
func (s *Service) secretStands(key *access.Key, sent access.Hash, right string) bool {
	if sent.Equal(key.KeyHash) {
		return true
	}
	return s.forPeople(right) && key.PreviousSecretUsable(s.now()) && sent.Equal(key.PreviousHash)
}

// RulesImpact is what a save of rules takes from people.
type RulesImpact struct {
	// Passkeys counts the passkeys of enabled people that stop working, since
	// their relying party is another then.
	Passkeys int
	// LockedOut counts the enabled people who can sign in now and could not
	// then, as UsableMethods counts their ways in. A provider that is only off
	// counts as there, before and after alike. Whom the provider will still
	// admit is not in it: a person's groups and second factor are known to the
	// provider alone, so a changed OIDCAdmission counts nobody.
	LockedOut int
}

// RulesImpact counts what next would take from people, against the rules in
// force, read through tx. It refuses nothing: a page shows the numbers before
// the save, and CheckRules refuses what no save may do. Its errors are
// CheckRules' for invalid rules, and the store's.
func (s *Service) RulesImpact(ctx context.Context, tx Tx, next Rules) (RulesImpact, error) {
	r, err := s.begin()
	if err != nil {
		return RulesImpact{}, err
	}
	if rulesErr := s.checkRules(next); rulesErr != nil {
		return RulesImpact{}, rulesErr
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return RulesImpact{}, storeErr(err)
	}
	var out RulesImpact
	now, then := stateOf(r), stateOf(operationRules(next.withDefaults()))
	for i := range users {
		if countErr := s.countImpact(ctx, tx, &out, &users[i], now, then); countErr != nil {
			return RulesImpact{}, answer(countErr)
		}
	}
	return out, nil
}

// countImpact adds what then takes from u, against now, to out.
func (s *Service) countImpact(ctx context.Context, tx Tx, out *RulesImpact, u *access.User, now, then methodState) error {
	if !u.Enabled {
		return nil
	}
	if now.rpID != then.rpID {
		held, err := usablePasskeys(ctx, tx, now.rules, now.rpID, u, credential{})
		if err != nil {
			return err
		}
		out.Passkeys += held
	}
	was, err := s.signsIn(ctx, tx, now.withProviderOf(u), u)
	if err != nil || !was {
		return err
	}
	is, err := s.signsIn(ctx, tx, then.withProviderOf(u), u)
	if err == nil && !is {
		out.LockedOut++
	}
	return err
}

// withProviderOf is st with u's provider in place of one that is set up and off
// now: it can come back, so a save that puts another in its place takes something.
func (st methodState) withProviderOf(u *access.User) methodState {
	if st.issuer == "" && wiring.OIDCWired(st.rules.OIDC) {
		if st.issuer, _ = wiring.OIDCUnreached(st.rules.OIDC); st.issuer == "" {
			st.issuer = u.OIDC.Issuer
		}
	}
	return st
}

// signsIn reports whether u has a way in under st.
func (s *Service) signsIn(ctx context.Context, tx Tx, st methodState, u *access.User) (bool, error) {
	avail, err := s.signInAvailability(ctx, tx, st, u, credential{})
	return access.CanDisableMethod("", avail), err
}
