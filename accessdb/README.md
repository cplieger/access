# access/accessdb

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access/accessdb.svg)](https://pkg.go.dev/github.com/cplieger/access/accessdb) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access?filename=accessdb%2Fgo.mod)](https://github.com/cplieger/access/blob/dev/accessdb/go.mod)

There is no stable release yet. The API can change between `-dev` releases.

access/accessdb keeps the accounts of [access](https://github.com/cplieger/access) in an SQLite file: users, sessions, passkeys, API keys, second factors and the security log. Your app opens the file with [sqlitestore](https://github.com/cplieger/go/tree/main/sqlitestore), and your app's own tables can be in it too.

It is its own Go module, so an app that stores accounts elsewhere does not download SQLite.

## Install

```sh
go get github.com/cplieger/access/accessdb@latest
```

## Usage

Name `accessdb.Part()` before your app's own part, and give the store to access:

```go
set, err := sqlitestore.Open(ctx, sqlitestore.Config{
	Dir:     "/config/db",
	Version: version,
	Files:   []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{accessdb.Part(), notes.Part()}}},
})
if err != nil {
	return err
}
db, err := set.DB("app")
if err != nil {
	return err
}
store := accessdb.New(db)
authn, err := access.New(account.AuthStore(store), access.Config{})
```

`sqlitestore.Create` makes the file on the first start. The store also goes into `account.Config.Store`.

## One save for an account and your own rows

SQLite takes one save at a time, so a save of your app inside a save of access would wait for itself. Two functions let both share one:

- `accessdb.In(tx)` gives you the accounts inside your own `db.Save` or `db.Read`.
- `accessdb.SQL(tx)` gives you the SQL transaction inside `store.Update`, or inside a rule of yours that access calls with its `tx`.

This example deletes a user together with their notes, or neither:

```go
err := store.Update(ctx, func(tx account.Tx) error {
	own, _ := accessdb.SQL(tx)
	if _, err := own.ExecContext(ctx, "delete from notes where user_id = ?", id); err != nil {
		return err
	}
	return tx.DeleteUser(ctx, id)
})
```

Your own queries can read the `access_` tables, for example to show a user's name beside a row. Change them only through access: a role changed in SQL ends no open stream and appears in no log. If a table of yours has a foreign key to `access_users(id)` with `on delete cascade`, its rows go with the user.

## Backups

A backup made with `db.Backup` holds who your users are: number, names, address, role, whether they are switched on, and their number at the sign-in provider. It holds no password, passkey, second factor, API key, session or log entry, so nobody can sign in with what is in it.

| You do | What happens to the accounts |
| --- | --- |
| Restore a backup in a running app | They stay as they are today. No user, password or role comes back. |
| Restore a backup into an empty app | Every user waits for approval, and nobody is an admin. |
| Go back to the version before an update | They are as they were before the update. Every session, invite and temporary password ends. API keys stay, so revoke again the ones you revoked since the update. |

## API

- `Part()`: the tables, for `sqlitestore.File.Parts`.
- `New(db)`: the `account.Store`.
- `In(tx)`: the accounts in a transaction of your own.
- `SQL(tx)`: the SQL transaction behind an `account.Tx`.

## License

Apache-2.0. See [LICENSE](LICENSE).
