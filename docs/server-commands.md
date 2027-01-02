# Commands on the server

One day nobody can sign in: the owner lost their password, or the login service is gone. Whoever runs the server then types one command, and it says what to do next. The package `access/accessadmin` brings eight such commands to your app, over a Unix socket that only your app's own user can reach.

```
$ docker exec app /app admin temporary-password alice@home
Give this password to alice@home, in person or by phone. It works once, until 29 December 2026, 10:12 CET, at https://app.example. They then choose how they sign in from then on. A second factor they have is asked too: if it is lost, run the command again with --reset-second-factor.
K7QF-3M9X-22TA-W8ZC
```

The secret alone goes to the standard output, and every other word to the error output. So a script can write `key=$(app admin create-key ...)`.

## Which command for which loss

| Somebody has lost | What to do |
| --- | --- |
| Their password | `temporary-password alice@home`. The sign-in still asks for the second factor they have. |
| Their authenticator app, and they have the recovery code | No command. They type the recovery code where the sign-in asks for a code, and set up a new app. |
| Their authenticator app and the recovery code | For an owner `temporary-password --reset-second-factor alice@home`. For anybody else `reset-second-factor alice@home`, and they keep their password. |
| Their only passkey, or everything | `temporary-password --reset-second-factor alice@home` |

An admin does the same in the app for anybody but an owner ([Which way for which loss](totp.md#which-way-for-which-loss)).

## The commands

| Command | Use it when |
| --- | --- |
| `setup-token` | The app is new and asks for its code, or a backup was restored into a new app. Every earlier code ends. The code works for one day. |
| `temporary-password <user>` | Somebody cannot sign in, an owner included. It works once within a day. Their sign-ins end, and their API keys stay. |
| `reset-second-factor <user>` | Somebody lost their authenticator app, has no other second factor to sign in with, and still has their password. For an owner it is `temporary-password` with `--reset-second-factor`. |
| `relink-oidc <user>` | The account at the login service is lost or belongs to somebody else now. The link goes, and the person gets a temporary password. Their API keys and the invitations they gave stay. Could somebody else get in by that account? Then switch the person off in the app first, which ends both, run the command with `--reset-second-factor`, and switch them on again. |
| `create-key [<user>] --label <text> --right <name>...` | A server without a browser needs an API key. |
| `new-key` | The app's key file is lost for good, or only one from before a change of the key is left. What was sealed with the lost one opens no more. The page of the app has a button for it too, for whoever still gets in. |
| `set-address <https://name>` | Nobody can open the app by the address it should have, so nobody can save it on the page. A new app that only its proxy reaches gets its address this way too, before anybody sets it up. `none` takes the address away. With `--proxy <address>` the app trusts the proxy in front of it too. |
| `reset-reach` | Nobody can open the app because of a proxy it trusts, a certificate of another program or a name for monitoring. The command removes every trusted proxy, the two files of that certificate and all names for monitoring. People then open the app by its IP address and its HTTPS port. |

`temporary-password` and `relink-oidc` take one flag: `--reset-second-factor` deletes the person's authenticator app, recovery code and passkeys too.

`create-key` makes a key for an owner. Name the owner when there are several. The key has the rights you name and no other. With `--right` for each right of the app, `users`, `api_keys` and `sign_in` among them, a program can set the whole app up. The security log says that the server made it.

`set-address` works where your app keeps its address in the [settings of the sign-in](signin-settings.md). It says how many passkeys stop working and how many people have no way in left. The old address stays among the names the app answers to.

`--proxy` and `reset-reach` work where your app has the settings section [`reachapi`](https://github.com/cplieger/go/blob/dev/storewire/docs/reach.md) of `storewire`. The proxy is an address or a network, as in `--proxy 172.20.0.5`. The app trusts it first and saves the address then. The command says what comes with it, for example that every device of a whole network can claim any address. When the address is refused after that, the proxy stays, and the command says so. `not_in_force` means that something is saved and the app goes by it from its next start. Give `reach.Apply` as [`Landed`](signin-settings.md) of the settings of the sign-in as well, so that the ports know the new name at once.

`new-key` works where your app gives `Config.NewKey`, which `accessdb.NewKey` is for an app on `accessdb`. It refuses with `key_file_gone` while the running app has its key and the file has not ([below](#the-key-file-is-gone-while-the-app-runs)), and with `key_there` while the file that the app needs is there, or was one at its start that is damaged or of another installation. After `key_there`, and with no good copy of the right file, stop the app, move the file away, start the app and run the command again. Where one from before is there, the app goes on with that one. Start the app again after it. What people have to do then is in [When the key file is gone](totp.md#when-the-key-file-is-gone).

A name that begins with `-` stands behind `--`, as in `temporary-password -- -alex`.

A refusal says why, with a code in brackets, and changes nothing but what it names. The exit code is 1 for a refusal or a server that does not answer, and 2 for a command line that is none.

When the whole login service is gone, do not use `relink-oidc`: it would remove a link that works again once the service is back. Give an owner a temporary password. They sign in with it and change how people sign in.

Offer a way to switch the password sign-in on again if your app has a setting that switches it off. Of the settings, these commands change the address and what `reset-reach` forgets, and nothing else.

## The key file is gone while the app runs

Somebody deleted the key file, put another one in its place or took the right to read it. The running app still has its key in memory, so nothing is lost until it stops. `new-key` answers `key_file_gone`.

1. Do not stop, restart or update the app.
2. Put the app's own key file back where the message says, from a backup or from where it went, with the same owner and rights.
3. Run `new-key` again. When it answers `key_there`, the right file is back, and you can restart the app as usual.

**If there is no copy,** the key goes with the next stop. Get ready for it while the app still runs:

1. Sign in as an owner with a passkey, without the authenticator app, to see that you get in.
2. Let each person with an authenticator app add a passkey.
3. Look for the passwords and tokens that you once entered in the app.
4. Stop the app, move a wrong file away, start the app and run `new-key`.

## Add them to your app

On the server, mount the handler on your admin socket. The socket comes from [`ownersock`](https://github.com/cplieger/go/tree/main/ownersock), which asks the kernel who is on the other side of each connection. Put it at `admin/admin.sock` below your app's data folder, `/data/admin/admin.sock` in most containers. `ownersock` creates that folder, for your app's user alone. [A whole small app](first-app.md) has the least an app needs. `Program`, `Accounts` and `Logger` are enough to begin with. Leave out what your app does not have: its command then says so.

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
	// With the settings of accesswire/signin, so that set-address works:
	SetAddress: func(ctx context.Context, address string) (account.RulesImpact, error) {
		return set.SetAddress(ctx, accounts, address)
	},
	// With the section of storewire's reachapi, so that --proxy and reset-reach work:
	AddProxy:   reach.AddProxy,
	ResetReach: reach.Reset,
	// So that new-key works, with the key file that the app opened at its start, or nil where it could not:
	NewKey: accessdb.NewKey(store, keys, keyFile),
}))
srv := &http.Server{Handler: mux, ConnContext: ownersock.ConnContext, ReadHeaderTimeout: 10 * time.Second}
defer srv.Close()
go func() {
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		logger.Error("the admin socket ended", "error", err)
	}
}()
```

`Accounts` may answer nil while your accounts are not open. Every command but `new-key` and `reset-reach` then says so. `reset-reach` needs the file that has its section. The handler refuses every request that did not come over a checked connection, so it does nothing on a TCP port.

At each start, once the accounts are open, say in the log how the first person gets in. `LogSetup` writes one line with the address and the command that prints the code, and nothing once somebody has set the app up:

```go
accessadmin.LogSetup(ctx, logger, accounts, "docker exec app /app", "https://notes.example.org")
```

In `main`, everything behind `app admin` is a command. `Run` takes it with its verb, and answers a wrong one with the list of commands and exit code 2:

```go
if len(os.Args) > 1 && os.Args[1] == "admin" {
	// Your own admin commands come first, such as one for your certificate.
	os.Exit(accessadmin.Run(ctx, accessadmin.Command{Program: "app", Socket: socket, Args: os.Args[2:]}))
}
```

The command has to run as your app's own system user. Where a container starts as root and the app does not, that is `docker exec --user <uid> app /app admin ...`. A command of another user is refused and says so.

`accessadmin.Verbs` gives each command with its arguments and one sentence, for your own help text.

## What is logged

One line per command, through `Config.Logger`: `access.admin.done`, `access.admin.refused` or `access.admin.failed`. It names the command, the user ID of the process that asked, the person's number and name, and the key's number or the code of the refusal. It never holds a name that nobody has, a password, a code or a key. `proxy_trusted` says that a proxy was added. What a command changed in an account also stands in the [security log](security-log.md), with `admin-socket` as who did it, and a changed setting in the history of the settings.

## When a disk was set back

A disk or a folder that is set back to an older state brings the accounts back as they were then. The app cannot notice it, because every mark inside went back too. People you removed, keys you revoked and old passwords are valid again. Before you open the app to others:

1. **People:** remove or disable those you removed or disabled since, and take back the rights you took.
2. **Sign-ins:** disable and enable each person whose old sign-ins should end. This deletes their API keys and a temporary password an admin gave them. The only owner cannot be disabled: they end all other sessions on their account page.
3. **Temporary passwords:** one that was given shortly before the older state works again, for a day after it was given. The list of people shows who has one. Give each of them a new one, which ends the old.
4. **API keys:** revoke those you revoked. Rotate again those you rotated, since the old secret is the valid one again.
5. **Passkeys and links to the login service:** remove those that were removed, such as the passkey of a lost laptop.
6. **Passwords, authenticator apps and recovery codes:** the old ones are valid. Each person sets those they changed anew. If somebody else knows an old password, give its holder a temporary one.
7. **Invites:** withdraw every open one. An invite that was used since can be used again.
