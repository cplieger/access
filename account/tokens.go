package account

import (
	"cmp"
	"context"
	"slices"

	"github.com/cplieger/access"
)

// Tokens lists every live invite token, never a setup token, by expiry and
// then creation, for a principal RequireKeyRight admits under access.RightUsers
// and Policy allows OpListUsers. Each key-issued row carries its issuer's
// LineageIDs from a second read; an issuer gone by then leaves it nil. It
// writes nothing.
func (s *Service) Tokens(ctx context.Context, p access.Principal) ([]ListedToken, error) {
	if err := s.admitReader(p, access.RightUsers); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); err != nil {
		return nil, err
	}
	var (
		tokens []access.OneTimeToken
		keys   []access.Key
	)
	if err := s.view(ctx, func(tx Tx) (err error) {
		if tokens, err = tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, s.now()); err != nil {
			return err
		}
		keys, err = tx.ListAPIKeys(ctx)
		return err
	}); err != nil {
		return nil, err
	}
	paths := make(map[int64][]int64, len(keys))
	for i := range keys {
		paths[keys[i].ID] = keys[i].LineageIDs
	}
	slices.SortFunc(tokens, func(a, b access.OneTimeToken) int {
		return cmp.Or(a.ExpiresAt.Compare(b.ExpiresAt), a.CreatedAt.Compare(b.CreatedAt))
	})
	listed := make([]ListedToken, 0, len(tokens))
	for i := range tokens {
		listed = append(listed, ListedToken{Token: tokens[i], Mail: s.inviteMails.about(&tokens[i]), IssuerLineage: slices.Clone(paths[tokens[i].IssuedByKey])})
	}
	return listed, nil
}
