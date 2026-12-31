package account

import (
	"context"
	"log/slog"
	"time"

	"github.com/cplieger/go/core/slogx"
)

// sometimes logs what would come with every request, such as a store that fails each
// write, at most once a minute for each msg, with how many there were in between.
func (s *Service) sometimes(ctx context.Context, level slog.Level, msg string, args ...any) {
	s.limited.Log(ctx, s.logger(), level, msg, msg, args...)
}

// newLimited has room for every msg of sometimes.
func newLimited() *slogx.Limited { return slogx.NewLimited(time.Minute, 32) }
