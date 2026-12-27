package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// Tokens answers the req page of every live invite token, never a setup
// token, by expiry and then creation, for a principal RequireKeyScope
// admits under AdminScope and Policy allows OpListUsers. Each key-issued
// row carries its issuer's LineageIDs; an issuer gone leaves it nil. It
// reads one snapshot and writes nothing.
func (s *Service) Tokens(ctx context.Context, p access.Principal, req PageRequest) (Page[ListedToken], error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if err := s.admitAdminScope(p); err != nil {
		return Page[ListedToken]{}, err
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); err != nil {
		return Page[ListedToken]{}, err
	}
	if err := req.check(); err != nil {
		return Page[ListedToken]{}, err
	}
	l := listing{op: "Tokens", owner: p.User.ID, order: "expiry"}
	var page Page[ListedToken]
	err := s.update(ctx, func(tx Tx) error {
		tokens, err := tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, s.now())
		if err != nil {
			return err
		}
		keys, err := tx.ListAPIKeys(ctx)
		if err != nil {
			return err
		}
		paths := make(map[int64][]int64, len(keys))
		for i := range keys {
			paths[keys[i].ID] = keys[i].LineageIDs
		}
		listed := make([]ListedToken, 0, len(tokens))
		for i := range tokens {
			listed = append(listed, ListedToken{Token: tokens[i], IssuerLineage: slices.Clone(paths[tokens[i].IssuedByKey])})
		}
		page, err = pageOf(ctx, s, tx, &l, listed, func(t *ListedToken) []byte {
			return append(timeKey(timeKey(nil, t.Token.ExpiresAt), t.Token.CreatedAt), t.Token.Hash.Reveal()...)
		}, req)
		return err
	})
	return page, err
}
