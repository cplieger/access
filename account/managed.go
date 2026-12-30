package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// managedIn reports whether u's account is managed at the identity provider
// alone, as tx holds it: linked, no owner, and with no password and no passkey
// of its own, while r wires single sign-on. Its person adds none
// (requireOwnMethods); a temporary password from an admin makes it a local one.
func managedIn(ctx context.Context, tx Tx, r *Rules, u *access.User) (bool, error) {
	if u.OIDC.IsZero() || isOwner(u) || !u.PasswordHash.IsZero() || !wiring.OIDCWired(r.OIDC) {
		return false, nil
	}
	passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
	return err == nil && len(passkeys) == 0, err
}

// requireOwnMethods is the check, inside tx, of every operation by which a
// signed-in u adds a password or a passkey: a refused ErrSSOOnly for a managed
// account (managedIn).
func requireOwnMethods(ctx context.Context, tx Tx, r *Rules, u *access.User) error {
	managed, err := managedIn(ctx, tx, r, u)
	if err == nil && managed {
		err = refuse(ErrSSOOnly)
	}
	return err
}
