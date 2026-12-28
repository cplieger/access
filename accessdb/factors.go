package accessdb

import (
	"context"
	"database/sql"

	"github.com/cplieger/access"
	"github.com/cplieger/go/sqlitestore"
)

func scanTOTP(r *sql.Rows) (v access.TOTP, err error) {
	err = r.Scan(&v.UserID, &v.Sealed, &v.LastStep, timeOf{&v.CreatedAt})
	return v, err
}

func (t *tx) TOTPByUserID(ctx context.Context, userID int64) (access.TOTP, bool, error) {
	return sqlitestore.One(ctx, t, scanTOTP, "select user_id, sealed, last_step, created_at from access_totp where user_id = ?", userID)
}

func (t *tx) SetTOTP(ctx context.Context, v access.TOTP) error {
	_, err := t.write(ctx, `insert into access_totp(user_id, sealed, last_step, created_at) values(?, ?, ?, ?)
		on conflict do update set sealed = excluded.sealed, last_step = excluded.last_step, created_at = excluded.created_at`,
		v.UserID, v.Sealed, v.LastStep, ms(v.CreatedAt))
	return err
}

func (t *tx) DeleteTOTP(ctx context.Context, userID int64) error {
	_, err := t.write(ctx, "delete from access_totp where user_id = ?", userID)
	return err
}

func (t *tx) ListTOTP(ctx context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	if limit < 1 {
		return nil, errLimit
	}
	return list(ctx, t, scanTOTP, `select user_id, sealed, last_step, created_at from access_totp
		where user_id > ? order by user_id limit ?`, afterUserID, limit)
}

func (t *tx) RecoveryCodeByUserID(ctx context.Context, userID int64) (access.RecoveryCode, bool, error) {
	return sqlitestore.One(ctx, t, func(r *sql.Rows) (v access.RecoveryCode, err error) {
		err = r.Scan(&v.UserID, hashOf{&v.Hash}, timeOf{&v.CreatedAt})
		return v, err
	}, "select user_id, hash, created_at from access_recovery_codes where user_id = ?", userID)
}

func (t *tx) SetRecoveryCode(ctx context.Context, v access.RecoveryCode) error {
	_, err := t.write(ctx, `insert into access_recovery_codes(user_id, hash, created_at) values(?, ?, ?)
		on conflict do update set hash = excluded.hash, created_at = excluded.created_at`, v.UserID, hash(v.Hash), ms(v.CreatedAt))
	return err
}

func (t *tx) DeleteRecoveryCode(ctx context.Context, userID int64) error {
	_, err := t.write(ctx, "delete from access_recovery_codes where user_id = ?", userID)
	return err
}

func (t *tx) TemporaryPasswordByUserID(ctx context.Context, userID int64) (access.TemporaryPassword, bool, error) {
	return sqlitestore.One(ctx, t, func(r *sql.Rows) (v access.TemporaryPassword, err error) {
		var under int64
		err = r.Scan(&v.UserID, hashOf{&v.Hash}, &v.GivenBy, &under, &v.Dormant, timeOf{&v.CreatedAt}, timeOf{&v.ExpiresAt})
		v.GivenUnder = uint64(under) //nolint:gosec // G115: the same 64 bits both ways
		return v, err
	}, "select user_id, hash, given_by, given_under, dormant, created_at, expires_at from access_temporary_passwords where user_id = ?", userID)
}

func (t *tx) SetTemporaryPassword(ctx context.Context, v access.TemporaryPassword) error {
	_, err := t.write(ctx, `insert into access_temporary_passwords(user_id, hash, given_by, given_under, dormant, created_at, expires_at) values(?, ?, ?, ?, ?, ?, ?)
		on conflict do update set hash = excluded.hash, given_by = excluded.given_by, given_under = excluded.given_under, dormant = excluded.dormant, created_at = excluded.created_at, expires_at = excluded.expires_at`,
		v.UserID, hash(v.Hash), v.GivenBy, int64(v.GivenUnder), v.Dormant, ms(v.CreatedAt), ms(v.ExpiresAt)) //nolint:gosec // G115: the same 64 bits both ways
	return err
}

func (t *tx) DeleteTemporaryPassword(ctx context.Context, userID int64) error {
	_, err := t.write(ctx, "delete from access_temporary_passwords where user_id = ?", userID)
	return err
}
