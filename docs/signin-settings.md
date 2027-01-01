# The settings of the sign-in

The package `accesswire/signin` gives your app a page "Sign-in" in its settings: the address people open the app by, what they need to sign in, and how long somebody stays signed in. It keeps the values, answers the calls of the page, and tells `account` and `access` what follows from them. It is for an app that keeps its accounts with [`accessdb`](storage.md) and serves an [httpwire](accesswire.md) table.

## What a person does

Somebody sets your app up at `https://notes.example.org`, a name [it answers to by then](#the-first-start). That name is saved as the app's address together with their account, and they type nothing. Passkeys belong to it from then on.

Months later the app moves to `https://pages.example.net`. An owner adds the new name to the other names the app answers to, opens the app there, and presses "Make this the app's address". The page says first how many passkeys stop. The old name still works, until an owner removes it.

An app that was set up at home by a number has no address. It works with a password and an authenticator app, and has no passkeys until it gets one.

## The first start

A new app has no list of names yet, and the gate of [`httpserver`](https://github.com/cplieger/go/tree/main/httpserver) refuses a name that is not on the list. Two ways lead to an address:

- **By a number at home.** Somebody opens your app's own HTTPS port, such as `https://192.168.1.20:8443`, and sets it up there. Then they add the name to the other names, and the proxy to your app's trusted proxies. They open the app by the name and make it the address.
- **By a command on the server,** for an app that only its proxy reaches: `set-address https://notes.example.org`, before anybody has set it up ([Commands on the server](server-commands.md)). The setup at that name asks for the setup token.

## Add it to your app

```go
set, err := signin.New(signin.Config{
	App: "notes", Title: "Notes", ReadRight: "settings",
	Rules: account.Rules{KeyPrefix: "notes_", SetupTokenRequired: locality.TokenRequired}, // what your app decides by itself
	Named: func(a signin.Address) { /* the names for your certificate and your list of hosts */ },
})
// The settings lie in the file of the accounts: one save writes both.
file := sqlitestore.File{Name: "app", Parts: []sqlitestore.Part{accessdb.Part(), set.Part()}}

// Once the file is open, and before account.New:
stop, err := set.Open(ctx, db)
defer stop()

authn, err := access.New(account.AuthStore(store), access.Config{TimeoutSource: set.Timeouts})
accounts, err := account.New(ctx, account.Config{
	Store: store, Authenticator: authn,
	Rules:      set.Rules,
	FirstOwner: set.FirstOwner(), // saves the address with the first owner
	TOTP:       account.TOTPConfig{Sealer: sealer, Issuer: "Notes"}, // the first setup asks for an authenticator app
	// ...
})

adapter, err := set.Adapter(accounts, own) // for the Adapters of your table; own is your app's own settingsapi.Set, if it has one
```

- **`Rules`** in the configuration is what your app decides by itself. Without `SetupTokenRequired`, a setup at home asks for the setup token too ([Local clients](configuration.md#local-clients)). Leave `HTTPSOrigin`, `Origins` and `Passkeys` empty, which follow from the address, and `RequireSecondFactor` and `OwnerPasswordsOnly`, which an owner sets on the page. `App` and `Title` are refused as a password by themselves.
- **`Named`** gets the names when the settings are read first and after each change of them, before anything goes by them. It may run inside a save. So it writes nothing into the file of these settings, waits for nothing that does, and returns at once: order a certificate in the background. Give the names to [`httpserver.NewAuthorities`](https://github.com/cplieger/go/tree/main/httpserver), the address as the public URL and the rest as aliases.
- **`Sections` and `Rows`** take what else belongs onto that page and to this installation, such as your trusted proxies. For these take the section [`reachapi`](https://github.com/cplieger/go/blob/dev/storewire/docs/reach.md) of `storewire`: `reach.Definition()` in `Sections`, `reach.Row()` in `Rows` and `reach.Apply` as `Landed`. In this file it still counts on the day when the file with your other settings is damaged. The sign-in has to know the same proxies: give `access.Config.ClientAddr` a function that asks the ports for them, `ports.TrustedProxies().Live()`, or everybody behind the proxy counts as one visitor, and ten wrong passwords of one hold up all others ([Authenticator configuration](configuration.md#authenticator-configuration) has the function). An owner alone saves them too, so leave the `SaveRight` of a row empty: `Adapter` refuses any other. A row that you save by calls of your own (`OwnCalls`) asks `accounts.RequireOwnerIn` itself, inside its write.
- **`Landed`** makes your app go by what those sections hold, before the save is answered, and after `SetAddress` too. Without it they take effect a moment later, by the store's `OnSaved`.
- **`Adapter`** answers for your app's own settings too. Give it your `settingsapi.Set` in place of calling `settingsapi.Adapter` yourself: a table takes one adapter of that package.
- **Mount the rows** of the adapter that your page uses. Their names begin with `signin.`. Put `signin.import` and `signin.import.check` into `Skip`, since a file changes nothing of these settings.

A file that you close and open again needs `stop` in between and `Open` afterwards.

## The calls

| Call | Address | What it does |
| --- | --- | --- |
| `signin.address.get`, `signin.factors.get`, `signin.stay.get` | `GET /signin/address`, `GET /signin/factors`, `GET /signin/stay` | The values, and the tag for the next save. For sessions and API keys with `ReadRight` |
| `signin.address.save`, `signin.factors.save`, `signin.stay.save` | `PUT /signin/address`, `PUT /signin/factors`, `PUT /signin/stay` | Saves them. For an owner's session after a recent full sign-in |
| `signin.address.save.check`, `signin.factors.save.check`, `signin.stay.save.check` | `POST /signin/address/check`, `POST /signin/factors/check`, `POST /signin/stay/check` | What a save would refuse, and what it warns of |

**A save is in force when it is answered.** When the answer is `internal_error`, the values may be saved without the app going by them yet: read the section again, and send the same save once more. After the first setup the address follows a moment later, so read the sign-in's state again before you offer a passkey.

The other calls of a set, such as its history, are those of [`settingsapi`](https://github.com/cplieger/go/tree/dev/storewire).

```json
{ "value": { "address": "https://notes.example.org", "aliases": ["https://notes.home.example"] } }
```

```json
{ "value": { "second_factor": true, "owner_passwords_only": false } }
```

```json
{ "value": { "trusted_days": 7, "other_minutes": 30 } }
```

`address` is empty or an `https` origin as a browser writes it, with a name that has a dot. A number, `localhost` and a single word are no address. `aliases` are up to 32 other names. `trusted_days` counts for a device that somebody called trusted at the sign-in, and `other_minutes` for any other, both since the last use.

## What a save of the address refuses

An address is saved only from the page it names. The browser of an owner has just opened the app by it, so it is reached, it is this app, and it has no typing mistake.

| Code at the field | When | What helps |
| --- | --- | --- |
| `pattern` | The text is no address: a slash or a path stands behind it, or `https://` is missing | `https://notes.example.org`, with nothing behind it |
| `address_opened_elsewhere` | The page was opened by another name | Open the app by the new one and save there |
| `address_hidden_by_proxy` | The browser has the name, and the app was called by another | The proxy has to pass on the `Host` header, with its port. nginx does not do that by itself |
| `address_needs_number` | The address is taken away on a page that was opened by a name | Open the app by its number at home |
| `address_old_name_missing` | The old address is not among the other names | Keep it there, and remove it with a later save |
| `address_shuts_this_page` | The app would no longer answer to the name this page was opened by | Keep that name, or remove it from another one |

Whoever opens the app by another of its names is offered "Make it the app's address" by the page of `@cplieger/ui`. That fills in the form and saves nothing yet.

A save warns with `address_passkeys_stop` when passkeys stop working, and with `address_people_locked_out` when somebody has no other way in. The `count` of each says how many.

## What people need to sign in

`second_factor` asks everybody for a second factor, and `owner_passwords_only` leaves passwords to the owners ([Passwords for the owners alone](identity.md#passwords-for-the-owners-alone)). The first is on and the second is off until an owner saves something else, so the first setup asks the owner for an authenticator app. Whoever comes through single sign-on is asked for neither ([The provider's second factor](identity.md#the-providers-second-factor)).

| Code | Kind | When | What helps |
| --- | --- | --- | --- |
| `factors_yours_first` | Refused at the field | The owner who turns the second factor on has none | Set up your own authenticator app first |
| `factors_owner_needs_one` | Refused at the field | An owner could not sign in by a number any more, which is their way in when the proxy or the provider is down. A passkey does not work there | Each owner sets up an authenticator app first |
| `factors_sign_in_again` | Warning | The second factor is turned on | Whoever signed in with a password alone signs in once more |
| `factors_people_locked_out` | Warning, with a `count` | Somebody has nothing but a password, and either passwords are left to the owners, or a second factor is asked of everybody and the app knows none of their browsers | A passkey before the change, or a temporary password after it. A passkey needs the app to have an address |

While `second_factor` is off, show every admin that the app belongs into the home network alone.

**A stored value that this version does not take** is the condition `settings_invalid`, for example after an update that moved a limit. Add `settings.ConditionCodes()` of `sqlitestore` to your list of codes and what `set.Conditions(ctx)` answers to your status. It has your own sections too. When it answers an error, nobody can tell now: give `health.LastKnown` the names of `settings.ConditionCodes()` as unknown, so that the problem stays. The sign-in goes on: a name that is none is left out, and a switch that nobody can read counts as on.

## From the server

A home whose router cannot reach its own public name never opens the app by its address. The command `set-address` saves it there ([Commands on the server](server-commands.md)):

```go
accessadmin.Config{
	SetAddress: func(ctx context.Context, address string) (account.RulesImpact, error) {
		return set.SetAddress(ctx, accounts, address)
	},
	// ...
}
```

## Backups

All of these settings belong to the installation. A backup that is restored, or a file that is imported, changes none of them. What it says is in `offered` of the call that reads the section, and counts once an owner saves it. One case is another: somebody goes back to the state before the last update on the same server, and the file of today cannot be read. Then the values of that earlier state count, since they are this installation's own.

## When the settings cannot be read

Nobody can sign in then, and nobody is signed out: the times that were read last stay in force. The set reads again every second and logs each attempt that fails, with the kind of error alone.

**When one value cannot be read, the others still count.** It takes an edit by hand, or a later version of your app that wrote the file. `invalid` in the answer of the section names the field, and a save that changes it puts it right. Until then your app goes by this:

| What cannot be read | What counts |
| --- | --- |
| `second_factor`, `owner_passwords_only` | On, also where `value` says `false`. An owner without an authenticator app comes back with [a temporary password](server-commands.md) |
| The address | None. Passkeys, single sign-on and links in mails stop, as in an app that has no address yet, until an owner saves one or [`set-address`](server-commands.md) does |
| Another name | It is left out, and the rest of the list counts |
| A time out of its range | 7 days for a trusted device, 30 minutes for any other |
