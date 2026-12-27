package accessdb

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/cplieger/go/sqlitestore"
)

// ceil is the first millisecond at or after t.
func ceil(t time.Time) int64 {
	n := t.UnixMilli()
	if time.UnixMilli(n).Before(t) {
		n++
	}
	return n
}

// tables in an order in which each row finds the one it belongs to.
var tables = []string{
	"access_users", "access_sessions", "access_passkeys", "access_keys", "access_key_secrets", "access_tokens", "access_totp",
	"access_recovery_codes", "access_temporary_passwords", "access_settings", "access_failures", "access_attributions",
	"access_log", "access_log_classes",
}

// restored leaves the accounts of a running app as they are today: a backup
// never brings a person, a right or a password back. Without a file of today
// nobody gets in by themselves: everybody waits, and nobody is an admin.
func restored(ctx context.Context, today, tx *sqlitestore.Tx) error {
	if today != nil {
		return takeOver(ctx, today, tx)
	}
	_, err := tx.ExecContext(ctx, "update access_users set waiting = 1, owner = 0, role = 'user'")
	return err
}

// wentBack keeps the accounts of today as well. Where this version cannot
// read them, whatever signs in without a password or a key ends.
func wentBack(ctx context.Context, today, tx *sqlitestore.Tx) error {
	if today != nil {
		return takeOver(ctx, today, tx)
	}
	for _, q := range []string{"delete from access_sessions", "delete from access_tokens", "delete from access_temporary_passwords"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func takeOver(ctx context.Context, today, tx *sqlitestore.Tx) error {
	for i := range tables {
		if _, err := tx.ExecContext(ctx, "delete from "+tables[len(tables)-1-i]); err != nil {
			return err
		}
	}
	for _, name := range tables {
		if err := sqlitestore.Each(ctx, today, func(r *sql.Rows) error {
			columns, err := r.Columns()
			if err != nil {
				return err
			}
			row, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range row {
				into[i] = &row[i]
			}
			err = r.Scan(into...)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, "insert into "+name+"("+strings.Join(columns, ", ")+") values(?"+strings.Repeat(", ?", len(columns)-1)+")", row...)
			return err
		}, "select * from "+name); err != nil {
			return err
		}
	}
	return nil
}
