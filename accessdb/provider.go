package accessdb

import (
	"context"
	"database/sql"
	"time"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

func (t *tx) ProviderCheckByUserID(ctx context.Context, userID int64) (account.ProviderCheck, bool, error) {
	return sqlitestore.One(ctx, t, func(r *sql.Rows) (v account.ProviderCheck, err error) {
		err = r.Scan(&v.UserID, &v.Key, timeOf{&v.KeyFrom}, timeOf{&v.KeyUntil}, timeOf{&v.SignedInAt}, timeOf{&v.GoodAt}, timeOf{&v.AskedAt}, timeOf{&v.SilentSince}, timeOf{&v.NamelessSince}, &v.Sent, &v.Tried)
		return v, err
	}, `select user_id, sealed, key_from, key_until, signed_in_at, good_at, asked_at, silent_since, nameless_since, sent, tried
		from access_provider_checks where user_id = ?`, userID)
}

func (t *tx) SetProviderCheck(ctx context.Context, v account.ProviderCheck) error {
	_, err := t.write(ctx, `insert into access_provider_checks(user_id, sealed, key_from, key_until, signed_in_at, good_at, asked_at, silent_since, nameless_since, sent, tried)
		values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		on conflict do update set (sealed, key_from, key_until, signed_in_at, good_at, asked_at, silent_since, nameless_since, sent, tried)
		= (excluded.sealed, excluded.key_from, excluded.key_until, excluded.signed_in_at, excluded.good_at, excluded.asked_at, excluded.silent_since, excluded.nameless_since, excluded.sent, excluded.tried)`,
		v.UserID, v.Key, ms(v.KeyFrom), ms(v.KeyUntil), ms(v.SignedInAt), ms(v.GoodAt), ms(v.AskedAt), ms(v.SilentSince), ms(v.NamelessSince), v.Sent, v.Tried)
	return err
}

func (t *tx) SilentProviderChecks(ctx context.Context, asked, silent time.Time) (people int, since time.Time, err error) {
	since, _, err = sqlitestore.One(ctx, t, func(r *sql.Rows) (at time.Time, err error) {
		err = r.Scan(&people, timeOf{&at})
		return at, err
	}, `select count(*), min(last) from (select max(coalesce(good_at, 0), coalesce(silent_since, 0)) as last
		from access_provider_checks where asked_at > ?) where last <= ?`, ms(asked), ms(silent))
	return people, since, err
}

func (t *tx) DeleteProviderCheck(ctx context.Context, userID int64) error {
	_, err := t.write(ctx, "delete from access_provider_checks where user_id = ?", userID)
	return err
}
