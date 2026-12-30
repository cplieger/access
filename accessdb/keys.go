package accessdb

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

const selectKeys = `select k.id, k.user_id, k.label, k.prefix, k.suffix, k.rights, k.paused, k.paused_above, k.lineage, k.created_at, k.expires_at,
	k.last_used_at, k.previous_until, c.hash, p.hash from access_keys k
	join access_key_secrets c on c.key_id = k.id and c.previous = 0
	left join access_key_secrets p on p.key_id = k.id and p.previous = 1 `

func scanKey(r *sql.Rows) (k access.Key, err error) {
	err = r.Scan(&k.ID, &k.UserID, &k.Label, &k.KeyPrefix, &k.KeySuffix, listOf{&k.Rights}, &k.Paused, &k.PausedAbove, listOf{&k.LineageIDs},
		timeOf{&k.CreatedAt}, timeOf{&k.ExpiresAt}, timeOf{&k.LastUsedAt}, timeOf{&k.PreviousUntil}, hashOf{&k.KeyHash}, hashOf{&k.PreviousHash})
	return k, err
}

func (t *tx) key(ctx context.Context, query string, args ...any) (*access.Key, bool, error) {
	k, found, err := sqlitestore.One(ctx, t, scanKey, query, args...)
	if !found {
		return nil, false, err
	}
	return &k, true, nil
}

// secretsFree refuses a hash that another key than self has.
func (t *tx) secretsFree(ctx context.Context, current, previous access.Hash, self int64) error {
	if current.IsZero() {
		return errEmpty
	}
	taken, err := t.exists(ctx, "select key_id from access_key_secrets where hash in (?, ?) and key_id <> ?", hash(current), hash(previous), self)
	if err == nil && (taken || current.Equal(previous)) {
		err = errTaken
	}
	return err
}

func (t *tx) setSecrets(ctx context.Context, id int64, current, previous access.Hash) error {
	if _, err := t.write(ctx, "delete from access_key_secrets where key_id = ?", id); err != nil {
		return err
	}
	if _, err := t.write(ctx, "insert into access_key_secrets(hash, key_id, previous) values(?, ?, 0)", hash(current), id); err != nil {
		return err
	}
	if previous.IsZero() {
		return nil
	}
	_, err := t.write(ctx, "insert into access_key_secrets(hash, key_id, previous) values(?, ?, 1)", hash(previous), id)
	return err
}

func (t *tx) CreateAPIKey(ctx context.Context, k *access.Key) error {
	if err := t.secretsFree(ctx, k.KeyHash, k.PreviousHash, 0); err != nil {
		return err
	}
	id, err := t.insert(ctx, `insert into access_keys(id, user_id, label, prefix, suffix, rights, paused, paused_above, lineage, created_at, expires_at,
		last_used_at, previous_until) values(?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?) on conflict(id) do nothing`,
		k.UserID, k.Label, k.KeyPrefix, k.KeySuffix, asJSON(k.Rights), k.Paused, k.PausedAbove, ms(k.CreatedAt), ms(k.ExpiresAt), ms(k.LastUsedAt), ms(k.PreviousUntil))
	if err != nil {
		return err
	}
	lineage := append(slices.Clone(k.LineageIDs), id)
	if _, err := t.write(ctx, "update access_keys set lineage = ? where id = ?", asJSON(lineage), id); err != nil {
		return err
	}
	if err := t.setSecrets(ctx, id, k.KeyHash, k.PreviousHash); err != nil {
		return err
	}
	k.ID, k.LineageIDs = id, lineage
	return nil
}

func (t *tx) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return t.key(ctx, selectKeys+"where k.id = (select key_id from access_key_secrets where hash = ?)", hash(h))
}

func (t *tx) APIKeyByID(ctx context.Context, id int64) (*access.Key, bool, error) {
	return t.key(ctx, selectKeys+"where k.id = ?", id)
}

func (t *tx) ListAPIKeysByUserID(ctx context.Context, userID int64) ([]access.Key, error) {
	return list(ctx, t, scanKey, selectKeys+"where k.user_id = ? order by k.id", userID)
}

func (t *tx) ListAPIKeys(ctx context.Context) ([]access.Key, error) {
	return list(ctx, t, scanKey, selectKeys+"order by k.id")
}

func (t *tx) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return t.writeOne(ctx, "delete from access_keys where id = ? and user_id = ?", ref.ID, ref.UserID)
}

func (t *tx) DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) {
	return list(ctx, t, scanInt, "delete from access_keys where user_id = ? returning id", userID)
}

func (t *tx) TouchAPIKey(ctx context.Context, id int64, h access.Hash, at time.Time) error {
	_, err := t.write(ctx, `update access_keys set last_used_at = ?1 where id = ?2 and ?1 is not null and paused = 0 and paused_above = 0
		and (last_used_at is null or last_used_at < ?1)
		and exists(select 1 from access_key_secrets where key_id = ?2 and previous = 0 and hash = ?3)`, ms(at), id, hash(h))
	return err
}

func (t *tx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	found, err := t.exists(ctx, "select id from access_keys where id = ? and user_id = ?", ref.ID, ref.UserID)
	if err != nil {
		return err
	}
	if !found {
		return account.ErrNotFound
	}
	if err := t.secretsFree(ctx, sec.KeyHash, sec.PreviousHash, ref.ID); err != nil {
		return err
	}
	if err := t.setSecrets(ctx, ref.ID, sec.KeyHash, sec.PreviousHash); err != nil {
		return err
	}
	return t.writeOne(ctx, "update access_keys set prefix = ?, suffix = ?, previous_until = ?, last_used_at = null where id = ?",
		sec.KeyPrefix, sec.KeySuffix, ms(sec.PreviousUntil), ref.ID)
}

func (t *tx) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	return t.writeOne(ctx, "update access_keys set label = ? where id = ? and user_id = ?", label, ref.ID, ref.UserID)
}

func (t *tx) UpdateAPIKeyUse(ctx context.Context, ref access.KeyRef, use access.KeyUse) error {
	return t.writeOne(ctx, "update access_keys set rights = ?, paused = ?, paused_above = ? where id = ? and user_id = ?",
		asJSON(use.Rights), use.Paused, use.PausedAbove, ref.ID, ref.UserID)
}

// ClearRetiredAPIKeySecrets forgets at most limit previous secrets that no
// longer sign in, and returns how many.
func (s *Store) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errLimit
	}
	var n int
	err := s.save(ctx, func(t *tx) error {
		ids, err := sqlitestore.All(ctx, t, scanInt, `select k.id from access_keys k join access_key_secrets p on p.key_id = k.id and p.previous = 1
			where k.previous_until is null or k.previous_until <= ? or k.last_used_at is not null order by k.id limit ?`, now.UnixMilli(), limit)
		if err != nil {
			return err
		}
		n = len(ids)
		if _, err = t.write(ctx, "delete from access_key_secrets where previous = 1 and key_id in (select value from json_each(?))", asJSON(ids)); err != nil {
			return err
		}
		_, err = t.write(ctx, "update access_keys set previous_until = null where id in (select value from json_each(?))", asJSON(ids))
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
