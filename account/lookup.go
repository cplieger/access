package account

import (
	"context"

	"github.com/cplieger/access"
)

// userByName is the user users stores under the canonical name; a store
// answering another user, as a loose or collated lookup can, has found
// none (rule 3).
func userByName(ctx context.Context, users UserStore, canonical string) (*access.User, bool, error) {
	u, found, err := users.UserByUsername(ctx, canonical)
	if err != nil || !found || u == nil || u.Username != canonical {
		return nil, false, err
	}
	return u, true, nil
}

// userByOIDC is the user users links to id; a store answering a user
// linked to another identity has found none (rule 4).
func userByOIDC(ctx context.Context, users UserStore, id access.OIDCIdentity) (*access.User, bool, error) {
	u, found, err := users.UserByOIDC(ctx, id)
	if err != nil || !found || u == nil || u.OIDC != id {
		return nil, false, err
	}
	return u, true, nil
}
