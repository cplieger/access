package accessdb

import (
	"context"
	"database/sql"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

const oneTimeColumns = "hash, id, purpose, rights, username, issued_by_key, issued_by_user, user_id, generation, mailed, created_at, expires_at"

func scanToken(r *sql.Rows) (k access.OneTimeToken, err error) {
	var generation int64
	err = r.Scan(hashOf{&k.Hash}, &k.ID, &k.Purpose, listOf{&k.Rights}, &k.Username, &k.IssuedByKey, &k.IssuedByUser, &k.UserID, &generation, &k.Mailed, timeOf{&k.CreatedAt}, timeOf{&k.ExpiresAt})
	k.Generation = uint64(generation) //nolint:gosec // G115: the same 64 bits both ways
	return k, err
}

func (t *tx) CreateOneTimeToken(ctx context.Context, k access.OneTimeToken) error {
	if k.Hash.IsZero() || k.ID == "" {
		return errEmpty
	}
	n, err := t.write(ctx, "insert into access_tokens("+oneTimeColumns+") values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict do nothing",
		hash(k.Hash), k.ID, k.Purpose, asJSON(k.Rights), k.Username, k.IssuedByKey, k.IssuedByUser, k.UserID, int64(k.Generation), k.Mailed, ms(k.CreatedAt), ms(k.ExpiresAt)) //nolint:gosec // G115: the same 64 bits both ways
	if err == nil && n == 0 {
		err = errTaken
	}
	return err
}

func (t *tx) OneTimeTokenByHash(ctx context.Context, h access.Hash) (access.OneTimeToken, bool, error) {
	return sqlitestore.One(ctx, t, scanToken, "select "+oneTimeColumns+" from access_tokens where hash = ?", hash(h))
}

func (t *tx) ConsumeOneTimeToken(ctx context.Context, h access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	k, found, err := sqlitestore.One(ctx, t, scanToken, "delete from access_tokens where hash = ? returning "+oneTimeColumns, hash(h))
	if err != nil || !found || !k.ExpiresAt.After(now) {
		return access.OneTimeToken{}, false, err
	}
	return k, true, nil
}

func (t *tx) DeleteOneTimeToken(ctx context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	k, found, err := sqlitestore.One(ctx, t, scanToken, "delete from access_tokens where id = ? and purpose = ? returning "+oneTimeColumns, id, purpose)
	if err == nil && !found {
		err = account.ErrNotFound
	}
	return k, err
}

func (t *tx) DeleteOneTimeTokens(ctx context.Context, purpose access.TokenPurpose) (int, error) {
	n, err := t.write(ctx, "delete from access_tokens where purpose = ?", purpose)
	return int(n), err
}

func (t *tx) DeleteOneTimeTokensIssuedBy(ctx context.Context, keyIDs []int64) (int, error) {
	n, err := t.write(ctx, "delete from access_tokens where issued_by_key <> 0 and issued_by_key in (select value from json_each(?))", asJSON(keyIDs))
	return int(n), err
}

func (t *tx) LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	return list(ctx, t, scanToken, "select "+oneTimeColumns+` from access_tokens
		where expires_at > ? and purpose in (select value from json_each(?)) order by created_at, id`, now.UnixMilli(), asJSON(purposes))
}

// CleanupExpiredOneTimeTokens deletes every token that has run out at now.
func (s *Store) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (n int64, err error) {
	err = s.save(ctx, func(t *tx) (err error) {
		n, err = t.write(ctx, "delete from access_tokens where expires_at is null or expires_at <= ?", now.UnixMilli())
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
