package accessdb

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/sqlitestore"
)

const browserColumns = "id, hash, user_id, user_agent, first_used, last_used, generation, failures"

func scanBrowser(r *sql.Rows) (b access.Browser, err error) {
	var generation int64
	err = r.Scan(&b.ID, hashOf{&b.TokenHash}, &b.UserID, &b.UserAgent, timeOf{&b.FirstUsed}, timeOf{&b.LastUsed}, &generation, &b.Failures)
	b.Generation = uint64(generation) //nolint:gosec // G115: the same 64 bits both ways
	return b, err
}

func browserValues(b *access.Browser) []any {
	return []any{b.ID, hash(b.TokenHash), b.UserID, b.UserAgent, ms(b.FirstUsed), ms(b.LastUsed), int64(b.Generation), b.Failures} //nolint:gosec // G115: the same
}

func (t *tx) CreateBrowser(ctx context.Context, b access.Browser) error {
	if b.TokenHash.IsZero() || b.ID == "" {
		return errEmpty
	}
	n, err := t.write(ctx, "insert into access_browsers("+browserColumns+") values(?, ?, ?, ?, ?, ?, ?, ?) on conflict do nothing", browserValues(&b)...)
	if err == nil && n == 0 {
		err = errTaken
	}
	return err
}

func (t *tx) BrowserByHash(ctx context.Context, h access.Hash) (access.Browser, bool, error) {
	return sqlitestore.One(ctx, t, scanBrowser, "select "+browserColumns+" from access_browsers where hash = ?", hash(h))
}

func (t *tx) BrowserByID(ctx context.Context, ref access.BrowserRef) (access.Browser, bool, error) {
	return sqlitestore.One(ctx, t, scanBrowser, "select "+browserColumns+" from access_browsers where id = ? and user_id = ?", ref.ID, ref.UserID)
}

func (t *tx) BrowsersByUserID(ctx context.Context, userID int64) ([]access.Browser, error) {
	return list(ctx, t, scanBrowser, "select "+browserColumns+" from access_browsers where user_id = ? order by id", userID)
}

func (t *tx) UpdateBrowser(ctx context.Context, b access.Browser) error {
	if b.TokenHash.IsZero() {
		return errEmpty
	}
	taken, err := t.exists(ctx, "select 1 from access_browsers where hash = ? and id <> ?", hash(b.TokenHash), b.ID)
	if err != nil {
		return err
	}
	if taken {
		return errTaken
	}
	return t.writeOne(ctx, "update access_browsers set ("+browserColumns+") = (?, ?, ?, ?, ?, ?, ?, ?) where id = ? and user_id = ?", append(browserValues(&b), b.ID, b.UserID)...)
}

func (t *tx) DeleteBrowser(ctx context.Context, ref access.BrowserRef) error {
	return t.writeOne(ctx, "delete from access_browsers where id = ? and user_id = ?", ref.ID, ref.UserID)
}

func (t *tx) DeleteUserBrowsers(ctx context.Context, userID int64) ([]string, error) {
	return list(ctx, t, scanText, "delete from access_browsers where user_id = ? returning id", userID)
}

func (t *tx) EndedBrowsers(ctx context.Context, now time.Time, limit int) ([]access.Browser, error) {
	if limit < 1 {
		return nil, errors.New("accessdb: a limit is more than 0")
	}
	return list(ctx, t, scanBrowser, "select "+browserColumns+" from access_browsers where failures >= ? or last_used <= ? limit ?",
		access.BrowserFailures, ms(now.Add(-access.BrowserLifetime)), limit)
}
