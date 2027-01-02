package accessdb

import (
	"context"
	"database/sql"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

func (t *tx) SSOMode(ctx context.Context) (account.SSOMode, bool, error) {
	return sqlitestore.One(ctx, t, func(r *sql.Rows) (m account.SSOMode, err error) {
		err = r.Scan(&m)
		return m, err
	}, "select sso_mode from access_settings where sso_mode is not null")
}

func (t *tx) SetSSOMode(ctx context.Context, m account.SSOMode) error {
	return t.writeOne(ctx, "update access_settings set sso_mode = ?", int64(m))
}

func (t *tx) SessionPolicy(ctx context.Context) (account.SessionPolicy, bool, error) {
	return sqlitestore.One(ctx, t, func(r *sql.Rows) (p account.SessionPolicy, err error) {
		err = r.Scan(&p.Timeouts.Idle, &p.Timeouts.TrustedIdle, &p.RequireSecondFactor)
		return p, err
	}, "select idle, trusted_idle, second_factor from access_settings where second_factor is not null")
}

func (t *tx) SetSessionPolicy(ctx context.Context, p account.SessionPolicy) error {
	return t.writeOne(ctx, "update access_settings set idle = ?, trusted_idle = ?, second_factor = ?",
		int64(p.Timeouts.Idle), int64(p.Timeouts.TrustedIdle), p.RequireSecondFactor)
}

func (t *tx) FactorOff(ctx context.Context) (account.FactorOff, error) {
	f, _, err := sqlitestore.One(ctx, t, func(r *sql.Rows) (f account.FactorOff, err error) {
		var user sql.NullInt64
		err = r.Scan(timeOf{&f.Since}, timeOf{&f.First}, timeOf{&f.Last}, &user)
		f.UserID = user.Int64
		return f, err
	}, "select factor_off, outside_first, outside_last, outside_user from access_settings")
	return f, err
}

func (t *tx) SetFactorOff(ctx context.Context, f account.FactorOff) error {
	return t.writeOne(ctx, "update access_settings set factor_off = ?, outside_first = ?, outside_last = ?, outside_user = nullif(?, 0)",
		ms(f.Since), ms(f.First), ms(f.Last), f.UserID)
}
