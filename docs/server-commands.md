# Commands on the server

One day nobody can sign in: the owner lost their password, or the login service is gone. Whoever runs the server then types one command, and it says what to do next. The package `access/accessadmin` brings five such commands to your app, over a Unix socket that only your app's own user can reach.

```
$ docker exec app app admin temporary-password alice@home
Give this password to alice@home, in person or by phone. It works once, until 29 December 2026, 10:12 CET, at https://app.example. They then choose a password of their own. A second factor they have is asked too: if it is lost, run the command again with --reset-second-factor.
K7QF-3M9X-22TA-W8ZC
```

The secret alone goes to the standard output, and every other word to the error output. So a script can write `key=$(app admin create-key ...)`.

## The commands

| Command | Use it when |
| --- | --- |
| `setup-token` | The app is new and asks for its code. Every earlier code ends. The code works for one day. |
| `temporary-password <user>` | Somebody cannot sign in, an owner included. It works once within a day. Their sign-ins and API keys end. |
| `reset-second-factor <user>` | Somebody lost their authenticator app or their recovery code, and still has their password. |
| `relink-oidc <user>` | The account at the login service is lost or belongs to somebody else now. The link goes, and the person gets a temporary password. |
| `create-key [<user>] --label <text> --right <name>...` | A server without a browser needs an API key. |

`temporary-password` and `relink-oidc` take two flags. `--keep-keys` leaves the person's API keys, and `--reset-second-factor` deletes their authenticator app, recovery code and passkeys too.

`create-key` makes a key for an owner. Name the owner when there are several. The key has only the rights you name, and never `users` or `api_keys`. The security log says that the server made it.

A refusal says why, with a code in brackets, and changes nothing. The exit code is 1 for a refusal or a server that does not answer, and 2 for a command line that is none.

## Add them to your app

On the server, mount the handler on your admin socket. The socket comes from [`ownersock`](https://github.com/cplieger/go/tree/main/ownersock), which asks the kernel who is on the other side of each connection:

```go
ln, err := ownersock.Listen(ownersock.Config{Path: socket, Logger: logger})
if err != nil {
	return err
}
mux := http.NewServeMux()
mux.Handle(accessadmin.Path, accessadmin.Handler(accessadmin.Config{
	Program:  "app",
	Accounts: func() *account.Service { return accounts },
	Logger:   logger,
}))
srv := &http.Server{Handler: mux, ConnContext: ownersock.ConnContext, ReadHeaderTimeout: 10 * time.Second}
```

`Accounts` may answer nil while your accounts are not open. The commands then say so. The handler refuses every request that did not come over a checked connection, so it does nothing on a TCP port.

In `main`, for `app admin <verb>`:

```go
if accessadmin.Has(verb) {
	os.Exit(accessadmin.Run(ctx, accessadmin.Command{Program: "app", Socket: socket, Args: args}))
}
```

`accessadmin.Verbs` gives each command with its arguments and one sentence, for your own help text.

## What is logged

One line per command, through `Config.Logger`: `access.admin.done`, `access.admin.refused` or `access.admin.failed`. It names the command, the user ID of the process that asked, the person's number, and the key's number or the code of the refusal. It never holds a name somebody typed, a password, a code or a key. What a command changed also stands in the [security log](security-log.md), with `admin-socket` as who did it.

## When a disk was set back

A disk or a folder that is set back to an older state brings the accounts back as they were then. The app cannot notice it, because every mark inside went back too. People you removed, keys you revoked and old passwords are valid again. Before you open the app to others:

1. Look through the list of people. Remove or disable those who should not be there, and take back rights you took since.
2. Revoke each API key you do not know, or that you had revoked.
3. Disable and enable again each person whose old sign-ins should end.
4. Give a temporary password to each person who changed theirs because somebody else knew it.
