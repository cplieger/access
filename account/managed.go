package account

import (
	"context"

	"github.com/cplieger/access"
)

// managedIn reports whether u's account is managed at the identity provider
// alone, as tx holds it: linked, no owner, and with no password and no passkey
// of its own. It stays so while the app has no provider, or whoever was switched
// off there could make themselves a way in on the day it goes. Its person adds
// none (requireOwnMethods), and an admin's button gives them no password while the
// app has a provider; a temporary password from the server makes it a local one.
func managedIn(ctx context.Context, tx Tx, u *access.User) (bool, error) {
	if u.OIDC.IsZero() || isOwner(u) || !u.PasswordHash.IsZero() {
		return false, nil
	}
	passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
	return err == nil && len(passkeys) == 0, err
}

// providerAloneIn reports whether the identity provider is the only way in that u
// has under r: a managed account, or one whose own password and passkeys the mode
// or OwnerPasswordsOnly keeps asleep.
func providerAloneIn(ctx context.Context, tx Tx, r *opRules, u *access.User) (bool, error) {
	if u.OIDC.IsZero() || isOwner(u) {
		return false, nil
	}
	return noOwnWayIn(ctx, tx, r, u)
}

// noOwnWayIn reports whether no password and no passkey of the app lets u in under r,
// for anybody but an owner.
func noOwnWayIn(ctx context.Context, tx Tx, r *opRules, u *access.User) (bool, error) {
	mode, err := storedMode(ctx, tx)
	switch {
	case err != nil || mode.dormantFor(u):
		return err == nil, err
	case !u.PasswordHash.IsZero() && !r.passwordRests(u):
		return false, nil
	}
	passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
	return err == nil && len(passkeys) == 0, err
}

// requireOwnMethods is the check, inside tx, of every operation by which a
// signed-in u adds a password or a passkey: a refused ErrSSOOnly for a managed
// account (managedIn).
func requireOwnMethods(ctx context.Context, tx Tx, u *access.User) error {
	managed, err := managedIn(ctx, tx, u)
	if err == nil && managed {
		err = refuse(ErrSSOOnly)
	}
	return err
}
