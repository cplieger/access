package accesstest

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// browserKeepsHashStore forgets the new token of a sign-in.
type browserKeepsHashStore struct{ vtx }

func (s browserKeepsHashStore) UpdateBrowser(ctx context.Context, b access.Browser) error {
	if was, ok := s.m.s.browsers[b.ID]; ok {
		b.TokenHash = was.TokenHash
	}
	return s.vtx.UpdateBrowser(ctx, b)
}

// browserAnyUserStore deletes a browser by its ID alone.
type browserAnyUserStore struct{ vtx }

func (s browserAnyUserStore) DeleteBrowser(ctx context.Context, ref access.BrowserRef) error {
	ref.UserID = s.m.s.browsers[ref.ID].UserID
	return s.vtx.DeleteBrowser(ctx, ref)
}

// browserAgeStore ends a browser by its age and never by its failures.
type browserAgeStore struct{ vtx }

func (s browserAgeStore) EndedBrowsers(_ context.Context, now time.Time, limit int) ([]access.Browser, error) {
	ended := s.m.browsersWhere(func(b *access.Browser) bool { return !now.Before(b.LastUsed.Add(access.BrowserLifetime)) })
	return ended[:min(limit, len(ended))], nil
}
