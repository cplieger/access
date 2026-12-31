package accessdb

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access/account"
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

// owned are the tables beside the users, each after the one its rows belong to.
var owned = []string{
	"access_sessions", "access_browsers", "access_passkeys", "access_keys", "access_key_secrets", "access_tokens", "access_totp",
	"access_recovery_codes", "access_temporary_passwords", "access_provider_checks", "access_settings", "access_failures",
	"access_log", "access_log_head", "access_log_classes",
}

// restored leaves the accounts of a running app as they are today: a backup
// never brings a person, a right or a password back. Without a file of today,
// or with one nobody has set up yet, nobody gets in by themselves: everybody is
// off, and nobody has a right. Nobody waits for approval, or the sweep would
// delete them with the app's rows. Each gets a new passkey handle, without which
// no browser makes a passkey. The mode of single sign-on does not come along: it
// would send everybody through a login service that this installation does not
// have, and the app would not start. The store has emptied what Part leaves out
// of a backup, whoever made the file.
func restored(ctx context.Context, today, tx *sqlitestore.Tx) error {
	if setUp, err := isSetUp(ctx, today); err != nil {
		return err
	} else if setUp {
		return takeOver(ctx, today, tx)
	}
	// A way that cannot be read would keep the app from reading anybody.
	if _, err := tx.ExecContext(ctx, `update access_users set made_by = '[]' where case
		when not json_valid(made_by) or json_type(made_by) <> 'array' then true
		else exists(select 1 from json_each(made_by) where type <> 'object'
			or coalesce(json_type(value, '$.user'), 'integer') <> 'integer' or coalesce(json_type(value, '$.key'), 'integer') <> 'integer'
			or coalesce(json_type(value, '$.name'), 'text') <> 'text') end`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `update access_users set waiting = 0, enabled = 0, owner = 0, rights = '[]',
		passkey_handle = randomblob(64), created_at = ?1, updated_at = ?1`, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "delete from access_settings"); err != nil {
		return err
	}
	return logRestored(ctx, tx)
}

// isSetUp reports whether today is a file whose accounts somebody uses. One that was
// just made has nobody, and taking that over would delete everybody.
func isSetUp(ctx context.Context, today *sqlitestore.Tx) (bool, error) {
	if today == nil {
		return false, nil
	}
	_, is, err := sqlitestore.One(ctx, today, scanInt, "select id from access_users where enabled limit 1")
	return is, err
}

// completed gives tx the rows of which there is one each, where a damaged or a
// prepared file lacks them: without them no setting is kept, and nothing that
// is logged can be written. A new head counts on from the entries there are.
func completed(ctx context.Context, tx *sqlitestore.Tx) error {
	for _, q := range []string{
		"insert into access_settings(id) values(1) on conflict do nothing",
		`insert into access_log_head select 1, lower(hex(randomblob(16))), lower(hex(randomblob(16))), coalesce(max(seq), 0)
			from access_log where true on conflict do nothing`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// logRestored writes that an older state of the accounts came back, under a
// new history: nobody knows how far the log had come since. A prepared file
// may name the last number there is, after which nothing could be written:
// 1<<52 is the most it gets.
func logRestored(ctx context.Context, t *sqlitestore.Tx) error {
	if err := completed(ctx, t); err != nil {
		return err
	}
	if _, err := t.ExecContext(ctx, "update access_log_head set history = lower(hex(randomblob(16))), seq = max(0, min(seq, 1 << 52))"); err != nil {
		return err
	}
	now := time.Now()
	return (&tx{t}).AppendLog(ctx, &account.LogEntry{At: now, Class: account.LogClassChange, Event: account.Event{
		At: now, Kind: account.EventAccountsRestored, Actor: account.EventActor{OutOfBand: "restore"},
	}})
}

// wentBack keeps the accounts of today as well. After an update of access's own
// tables, or where the file of today is damaged, it cannot read them, and after a
// reset there are none. Whatever signs in without a password, a passkey or a key
// ends then.
func wentBack(ctx context.Context, today, tx *sqlitestore.Tx) error {
	if setUp, err := isSetUp(ctx, today); err != nil {
		return err
	} else if setUp {
		return takeOver(ctx, today, tx)
	}
	for _, q := range []string{"delete from access_sessions", "delete from access_browsers", "delete from access_tokens", "delete from access_temporary_passwords"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return logRestored(ctx, tx)
}

// takeOver makes the accounts in tx those of today. A user who is in both is
// changed in place: a table of the app may belong to them, and deleting the
// user would delete its rows.
func takeOver(ctx context.Context, today, tx *sqlitestore.Tx) error {
	for _, name := range slices.Backward(owned) {
		if _, err := tx.ExecContext(ctx, "delete from "+name); err != nil {
			return err
		}
	}
	ids, err := sqlitestore.All(ctx, today, scanInt, "select id from access_users")
	if err != nil {
		return err
	}
	if ids == nil {
		ids = []int64{} // json_each gives one row for null
	}
	if _, err := tx.ExecContext(ctx, "delete from access_users where id not in (select value from json_each(?))", asJSON(ids)); err != nil {
		return err
	}
	// Two users may have changed names with each other since.
	if _, err := tx.ExecContext(ctx, "update access_users set username = char(1) || id, issuer = null, subject = null, passkey_handle = null"); err != nil {
		return err
	}
	if err := copyRows(ctx, today, tx, "access_users", " on conflict(id) do update set "); err != nil {
		return err
	}
	for _, name := range owned {
		if err := copyRows(ctx, today, tx, name, ""); err != nil {
			return err
		}
	}
	return completed(ctx, tx)
}

// copyRows copies a table of today into tx. With a clause that ends in "set "
// a row that is there takes the values of today's.
func copyRows(ctx context.Context, today, tx *sqlitestore.Tx, name, conflict string) error {
	return sqlitestore.Each(ctx, today, func(r *sql.Rows) error {
		columns, err := r.Columns()
		if err != nil {
			return err
		}
		row, into, set := make([]any, len(columns)), make([]any, len(columns)), make([]string, len(columns))
		for i, column := range columns {
			into[i], set[i] = &row[i], column+" = excluded."+column
		}
		err = r.Scan(into...)
		if err != nil {
			return err
		}
		query := "insert into " + name + "(" + strings.Join(columns, ", ") + ") values(?" + strings.Repeat(", ?", len(columns)-1) + ")"
		if conflict != "" {
			query += conflict + strings.Join(set, ", ")
		}
		_, err = tx.ExecContext(ctx, query, row...)
		return err
	}, "select * from "+name)
}
