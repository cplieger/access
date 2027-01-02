# access/accessdb

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access/accessdb.svg)](https://pkg.go.dev/github.com/cplieger/access/accessdb) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access?filename=accessdb%2Fgo.mod)](https://github.com/cplieger/access/blob/dev/accessdb/go.mod)

There is no stable release yet. The API can change between `-dev` releases.

access/accessdb keeps the accounts of [access](https://github.com/cplieger/access) in an SQLite file: users, sessions, passkeys, API keys, second factors and the security log. Your app opens the file with [sqlitestore](https://github.com/cplieger/go/tree/dev/sqlitestore), and your app's own tables can be in it too.

It is its own Go module, so an app that stores accounts elsewhere does not download SQLite.

## Install

```sh
go get github.com/cplieger/access/accessdb@latest
```

## Usage

[A whole small app](../docs/first-app.md) is a program to copy. This is the part with the store. `notes` is your app's own `sqlitestore.Part`, and `firstStart` is for your app to say:

```go
cfg := sqlitestore.Config{
	Dir:     "/config/db",
	Version: version,
	Files: []sqlitestore.File{
		{Name: "accounts", Parts: []sqlitestore.Part{accessdb.Part()}},
		{Name: "app", Parts: []sqlitestore.Part{notes}},
	},
}
set, err := sqlitestore.Open(ctx, cfg)
if errors.Is(err, sqlitestore.ErrMissing) && firstStart {
	set, err = sqlitestore.Create(ctx, cfg)
}
if err != nil {
	return err
}
db, err := set.DB("accounts")
if err != nil {
	return err
}
store := accessdb.New(db)
authn, err := access.New(account.AuthStore(store), access.Config{})
```

Your app decides what a first start is: a missing file can also mean that a disk is not mounted. The store also goes into `account.Config.Store`.

- **Two files or one?** In a file of their own the accounts open when your app's file cannot, and the other way round. But rows that belong to a person need the file of the accounts, as the next section says. With two files such a part is refused at the start, and the error names the table.
- **Make the folder with mode 0700,** or let sqlitestore make it. It warns with `sqlitestore.folder.reach_wide` where others on the machine can read it.

## Your own rows beside the accounts

Settings that access judges, such as the rules of the sign-in, belong into the file of the accounts, so that one save holds both. Rows of your app belong there only when they are a user's and have to go with them: then put both parts into one file, `accessdb.Part()` first. The two files never change together.

**Rows that belong to a user.** Give your table a foreign key, and its rows go when the user is deleted, whoever deletes them:

```sql
create table notes(
	id      integer primary key,
	user_id integer not null references access_users(id) on delete cascade,
	text    text not null
) strict;
```

Refer to `access_users` only. The other tables are emptied and filled again when a backup or an older version comes back, and rows of yours that refer to them would go.

Your own queries can read the `access_` tables, for example to show a user's name beside a row. Change accounts only through `account.Service`: a right changed in SQL ends no open stream and appears in no log.

**One save for both.** SQLite takes one save at a time, so a save of your app inside a save of access would wait for itself. Two functions let both share one:

- `accessdb.In(tx)` gives you the `account.Tx` inside your own `db.Save` or `db.Read`, for the methods of `account.Service` that take one.
- `accessdb.SQL(tx)` gives you the SQL transaction behind the `tx` access hands to a rule of yours, such as `Rules.MethodUsable`.

This saves the app's settings only if access accepts the rules they lead to:

```go
err := db.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error {
	if err := accounts.CheckRules(ctx, accessdb.In(tx), settings.Rules()); err != nil {
		return err
	}
	return settings.save(ctx, tx)
})
```

## Following the log

A part of your app that keeps something for a session, such as browser notifications, reads the security log from its last place on, with `ListLog` in a `db.Read`. `LogHead` says how far the log is and whose accounts they are:

- **Another `Epoch` than before:** these are other people. Delete everything you hold about users.
- **Another `History`:** the same people, but an older state of them. Sign-outs since then are lost, so end what you hold for sessions, and go on from the new `Seq`.

A restore beside the file of today changes neither, since the accounts and their log stay as they are.

## Backups

A backup made with `db.Backup` holds who your users are: number, address and whether it is confirmed, display name, rights, whether they are switched on, and their number at the sign-in provider. It also holds how single sign-on is used and how long sessions last, and which accounts these are (`LogHead`). It holds no password, passkey, second factor, API key, session or log entry, so nobody can sign in with what is in it.

`sqlitestore.Restore` and `sqlitestore.Back` run while the file is closed.

| You do | What happens to the accounts |
| --- | --- |
| Restore a backup while the file of today is there | They stay as they are today. No user, password or right comes back. |
| Restore a backup into a new app, before anybody has set it up | The app asks for its owner, as at every first start, and always for the setup code that a command on the server prints. Whoever gives the address of a user in the backup is that user again, with the rows your app keeps for them. In an app for one person, the only user of the backup is the owner under any address. Everybody else is switched off and has no right, those who were off before too. The owner switches each on, gives them their rights and hands over a temporary password. Somebody linked to single sign-on signs in there again once they are on. The same happens where the file of today cannot be read and you restore without it. |
| Go back to the version before an update | They stay as they are today, unless the update changed access's own tables or the file of today cannot be read. Then they are as they were before the update, and every session, invite and temporary password ends. |
| Go back after a reset | They are as they were before the reset, and every session, invite and temporary password ends. An owner somebody set up in between stays, and nobody from before comes back then. |

A backup restored after somebody has set up the new app follows the first line: only the users of the new app remain. To bring back the users of the backup, restore it before anybody sets up the new app.

Where the accounts are as they were before the update, do these again before you open the app to others: disable or delete the users you disabled or deleted since the update, take back the rights you took, change the passwords you changed, set up anew the authenticator apps and recovery codes you replaced, and revoke the API keys, passkeys and sign-in links you revoked. Rotate again each API key you rotated: the old secret is the valid one again.

## API

- `Part()`: the tables, for `sqlitestore.File.Parts`.
- `New(db)`: the `account.Store`.
- `In(tx)`: the `account.Tx` in a transaction of your own.
- `SQL(tx)`: the SQL transaction behind an `account.Tx`.

## License

Apache-2.0. See [LICENSE](LICENSE).
