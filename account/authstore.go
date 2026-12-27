package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// AuthStore returns the [access.AuthenticatorStore] that [access.New] takes,
// over s: each read runs in its own View and each write in its own Update.
// An error comes back with any store sentinel reduced to its text, so a
// lost activity write is a store failure, never [access.ErrOutcomeUnknown].
func AuthStore(s Store) access.AuthenticatorStore { return authStore{s} }

type authStore struct{ s Store }

func (a authStore) SessionByHash(ctx context.Context, tokenHash access.Hash) (sess *access.Session, found bool, err error) {
	err = a.s.View(ctx, func(tx Tx) error {
		sess, found, err = tx.SessionByHash(ctx, tokenHash)
		return err
	})
	return sess, found, withoutSentinel(err)
}

func (a authStore) UpdateSessionActivity(ctx context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	return withoutSentinel(a.s.Update(ctx, func(tx Tx) error { return tx.UpdateSessionActivity(ctx, tokenHash, act) }))
}

func (a authStore) UserByID(ctx context.Context, id int64) (user *access.User, found bool, err error) {
	err = a.s.View(ctx, func(tx Tx) error {
		user, found, err = tx.UserByID(ctx, id)
		return err
	})
	return user, found, withoutSentinel(err)
}

func (a authStore) APIKeyByHash(ctx context.Context, hash access.Hash) (key *access.Key, found bool, err error) {
	err = a.s.View(ctx, func(tx Tx) error {
		key, found, err = tx.APIKeyByHash(ctx, hash)
		return err
	})
	return key, found, withoutSentinel(err)
}

func (a authStore) TouchAPIKey(ctx context.Context, keyID int64, hash access.Hash, at time.Time) error {
	return withoutSentinel(a.s.Update(ctx, func(tx Tx) error { return tx.TouchAPIKey(ctx, keyID, hash, at) }))
}
