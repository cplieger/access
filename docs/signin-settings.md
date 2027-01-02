# The settings of the sign-in

The package `accesswire/signin` gives your app a page "Sign-in" in its settings: the address people open the app by, what they need to sign in, how long somebody stays signed in, the login service people may come through, and the mail server that links for a new password go through. It keeps the values, answers the calls of the page, and tells `account` and `access` what follows from them. It is for an app that keeps its accounts with [`accessdb`](storage.md) and serves an [httpwire](accesswire.md) table.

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
	Callback: "/api/auth/oidc/callback", // the way back from a login service, as accesshttp mounts it
	Rules: account.Rules{KeyPrefix: "notes_", SetupTokenRequired: locality.TokenRequired}, // what your app decides by itself
	Named: func(a signin.Address) { /* the names for your certificate and your list of hosts */ },
	Sealer: settingsSealer, // seals the password of the mail server; its key lies beside the file and stays the same
	Pages: mailsend.Pages{Password: "/signin#link=", Invitation: "/signin#invite="}, // your pages behind the links in a mail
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
	Mailer:     set.Mailer(),
	Breach:     set.Breach(), // asks whether a password was leaked, once an owner has switched that on
	TOTP:       account.TOTPConfig{Sealer: sealer, Issuer: "Notes"}, // the first setup asks for an authenticator app
	// ...
})

adapter, err := set.Adapter(accounts, own) // for the Adapters of your table; own is your app's own settingsapi.Set, if it has one
```

- **`Rules`** in the configuration is what your app decides by itself. Without `SetupTokenRequired`, a setup at home asks for the setup token too ([Local clients](configuration.md#local-clients)). Leave `HTTPSOrigin`, `Origins` and `Passkeys` empty, which follow from the address, and `RequireSecondFactor`, `OwnerPasswordsOnly` and `Mail`, which an owner sets on the page. `App` and `Title` are refused as a password by themselves.
- **`Named`** gets the names when the settings are read first and after each change of them, before anything goes by them. It may run inside a save. So it writes nothing into the file of these settings, waits for nothing that does, and returns at once: order a certificate in the background. Give the names to [`httpserver.NewAuthorities`](https://github.com/cplieger/go/tree/main/httpserver), the address as the public URL and the rest as aliases.
- **`Pages`** names your pages for the links in a mail, one for a new password and one for an invitation: a path, and what stands before the secret behind the `#`. An app for one person leaves `Invitation` empty. An app that leaves `Pages` out has no section for a mail server, so nobody switches on what cannot work. With it, `Mailer` in `account.Config` is `set.Mailer()`, and `Adapter` refuses an app that forgot it. `Sealer` seals the password of the mail server in the file, with a key your app keeps for good. Call `set.Shutdown` when your app stops, and append `set.Conditions(ctx)` to your conditions. `set.Secrets()` has the password of the mail server for what filters your log.
- **`Sections` and `Rows`** take what else belongs onto that page and to this installation, such as your trusted proxies. For these take the section [`reachapi`](https://github.com/cplieger/go/blob/dev/storewire/docs/reach.md) of `storewire`: `reach.Definition()` in `Sections`, `reach.Row()` in `Rows` and `reach.Apply` as `Landed`. In this file it still counts on the day when the file with your other settings is damaged. The sign-in has to know the same proxies: give `access.Config.ClientAddr` a function that asks the ports for them, `ports.TrustedProxies().Live()`, or everybody behind the proxy counts as one visitor, and ten wrong passwords of one hold up all others ([Authenticator configuration](configuration.md#authenticator-configuration) has the function). They are an owner's too, so leave the `SaveRight` of a row empty: `Adapter` refuses any other. A row that you save by calls of your own (`OwnCalls`) asks `accounts.RequireRightIn` for `access.RightSignIn` itself, inside its write.
- **`Landed`** makes your app go by what those sections hold, before the save is answered, and after `SetAddress` too. Without it they take effect a moment later, by the store's `OnSaved`.
- **`Adapter`** answers for your app's own settings too. Give it your `settingsapi.Set` in place of calling `settingsapi.Adapter` yourself: a table takes one adapter of that package.
- **Mount the rows** of the adapter that your page uses. Their names begin with `signin.`. Put `signin.import` and `signin.import.check` into `Skip`, since a file changes nothing of these settings.

A file that you close and open again needs `stop` in between and `Open` afterwards.

## The calls

Register `signin.Encryption` and `signin.MailOutcome` with `wiregen.StringEnum` in the generator of your app's document if you name `Pages`. It refuses to run without them.

| Call | Address | What it does |
| --- | --- | --- |
| `signin.address.get`, `signin.factors.get`, `signin.stay.get` | `GET /signin/address`, `GET /signin/factors`, `GET /signin/stay` | The values, and the tag for the next save. For sessions and API keys with `ReadRight` |
| `signin.address.save`, `signin.factors.save`, `signin.stay.save` | `PUT /signin/address`, `PUT /signin/factors`, `PUT /signin/stay` | Saves them. For an owner's session after a recent full sign-in, and for an API key with `sign_in` ([Rights for API keys alone](configuration.md#rights-for-api-keys-alone)). The save needs the tag of the last read, so tick `ReadRight` on such a key too |
| `signin.mail.get`, `signin.mail.save`, `signin.mail.save.check`, `signin.mail.test` | `/signin/mail`, `/signin/mail/check`, `POST /signin/mail/test` | The same for [the mail server](#the-mail-server), for an app with `Pages`, and a test mail |
| `signin.provider.get`, `signin.provider.save`, `signin.provider.save.check`, `signin.provider.test` | `/signin/provider`, `/signin/provider/check`, `POST /signin/provider/test` | The same for [the login service](#the-login-service), for an app with `Callback` |
| `signin.address.save.check`, `signin.factors.save.check`, `signin.stay.save.check` | `POST /signin/address/check`, `POST /signin/factors/check`, `POST /signin/stay/check` | What a save would refuse, and what it warns of |

**A save is in force when it is answered.** When the answer is `internal_error`, the values may be saved without the app going by them yet: read the section again, and send the same save once more. After the first setup the address follows a moment later, so read the sign-in's state again before you offer a passkey.

### What the log says

Each save that changes something writes a line into the [security log](security-log.md), in the same step: `signin.address_changed`, `signin.factors_changed`, `signin.stay_changed`, `signin.mail_changed` or `signin.provider_changed`, with the names of the fields and never their values. A section of your own in `Rows` has one too, such as `signin.reach_changed` for your trusted proxies. `signin.mail_tested` comes before a test mail goes out, with the server, its port and the encryption, and `signin.provider_tested` before the login service is asked, with its scheme, name and port. Each names who did it, and the API key if it was one. The command `set-address` writes `signin.address_changed` too, as done by `server`. Only a row that you save by calls of your own (`OwnCalls`) writes its line itself, with `Service.AppendLog`.

The other calls of a set, such as its history, are those of [`settingsapi`](https://github.com/cplieger/go/tree/dev/storewire).

```json
{ "value": { "address": "https://notes.example.org", "aliases": ["https://notes.home.example"] } }
```

```json
{ "value": { "second_factor": true, "owner_passwords_only": false, "refuse_breached": false } }
```

```json
{ "value": { "trusted_days": 7, "other_ms": 1800000 } }
```

`address` is empty or an `https` origin as a browser writes it, with a name that has a dot. A number, `localhost` and a single word are no address. `aliases` are up to 32 other names. `trusted_days` counts for a device that somebody called trusted at the sign-in, and `other_ms` for any other, in milliseconds from `60000` (a minute) to `3153600000000` (a hundred years), both since the last use.

## What a save of the address refuses

An address is saved only from the page it names. The browser of an owner has just opened the app by it, so it is reached, it is this app, and it has no typing mistake.

An API key has no page, so the two codes about the page, `address_opened_elsewhere` and `address_hidden_by_proxy`, and `address_needs_number` are for people alone. What a program enters is its person's to know. It too keeps the address from before among the names, and the name it calls by.

| Code at the field | When | What helps |
| --- | --- | --- |
| `pattern` | The text is no address: a slash or a path stands behind it, or `https://` is missing | `https://notes.example.org`, with nothing behind it |
| `address_opened_elsewhere` | The page was opened by another name | Open the app by the new one and save there |
| `address_hidden_by_proxy` | The browser has the name, and the app was called by another | The proxy has to pass on the `Host` header, with its port. nginx does not do that by itself |
| `address_needs_number` | The address is taken away on a page that was opened by a name | Open the app by its IP address at home |
| `address_old_name_missing` | The old address is not among the other names | Keep it there, and remove it with a later save |
| `address_shuts_this_page` | The app would no longer answer to the name this page was opened by | Keep that name, or remove it from another one |

Whoever opens the app by another of its names is offered "Make it the app's address" by the page of `@cplieger/ui`. That fills in the form and saves nothing yet.

A save warns with `address_passkeys_stop` when passkeys stop working, and with `address_people_locked_out` when somebody has no other way in. The `count` of each says how many.

## What people need to sign in

`second_factor` asks everybody for a second factor, and `owner_passwords_only` leaves passwords to the owners ([Passwords for the owners alone](identity.md#passwords-for-the-owners-alone)). The first is on and the second is off until an owner saves something else, so the first setup asks the owner for an authenticator app. Whoever comes through single sign-on is asked for neither ([The provider's second factor](identity.md#the-providers-second-factor)).

`refuse_breached` refuses a new password that stands in a known data breach. It is off at first, since the app asks a service outside for it, [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords), with five characters of the password's hash. While that service does not answer, the password is taken ([Passwords](primitives.md#passwords)).

| Code | Kind | When | What helps |
| --- | --- | --- | --- |
| `factors_yours_first` | Refused at the field | The owner who turns the second factor on has none | Set up your own authenticator app first |
| `factors_owner_needs_one` | Refused at the field | An owner could not sign in by a number any more, which is their way in when the proxy or the provider is down. A passkey does not work there | Each owner sets up an authenticator app first |
| `factors_sign_in_again` | Warning | The second factor is turned on | Whoever signed in with a password alone signs in once more |
| `factors_people_locked_out` | Warning, with a `count` | Somebody has nothing but a password, and either passwords are left to the owners, or a second factor is asked of everybody and the app knows none of their browsers | A passkey before the change, or a temporary password after it. A passkey needs the app to have an address |

While `second_factor` is off, `accesswire.Conditions` has `second_factor_off`, a warning that the app belongs into the home network alone, and `second_factor_off_outside` once somebody has used it from the internet all the same. Put them into your status and every admin sees them ([A second factor that is off](configuration.md#a-second-factor-that-is-off)).

**A stored value that this version does not take** is the condition `settings_invalid`, for example after an update that moved a limit. Add `settings.ConditionCodes()` of `sqlitestore` to your list of codes and what `set.Conditions(ctx)` answers to your status. It has your own sections too. When it answers an error, nobody can tell now: give `health.LastKnown` the names of `settings.ConditionCodes()` as unknown, so that the problem stays. The sign-in goes on: a name that is none is left out, and a switch that nobody can read counts as on.

## The mail server

`mail` is there for an app that names `Pages`. An owner names a server, sends a test, and saves. From then on people confirm their address and ask for a new password themselves ([Mail](mail.md)).

```json
{ "value": { "enabled": true, "host": "smtp.example.org", "port": 587, "encryption": "starttls", "from": "notes@example.org", "username": "notes", "certificate": "" }, "secrets": { "password": "..." } }
```

- **`encryption`** is `tls`, usually at port 465, `starttls`, usually at 587, or `none`. A server that does not offer STARTTLS gets nothing. `none` is for a relay at home and takes no name. The links cross the network in clear then, which the page should say.
- **`certificate`** is the certificate of your own authority, for a server at home. No setting leaves the check out.
- **The password** is sealed in the file and never read back. `secrets.password` of the read says `usable`, `not_set` or `again`, where it has to be typed once more.

| Code | When | What helps |
| --- | --- | --- |
| `mail_password_needs_encryption` | A name and `none` | Another encryption, or no name |
| `mail_password_missing` | A name and no password | Type it |
| `mail_needs_address` | A warning. Mail is on, and the app has no address, or this save leaves it without one | Give the app an address. Each link begins with it, so nothing but the test goes out without one |

`signin.mail.test` (`POST /signin/mail/test`) takes `value` and `secrets` like a save, and `to`, the address the test goes to. It saves nothing and answers within half a minute:

```json
{ "outcome": "recipient_refused", "reply": 550, "said": "5.1.1 no such person here", "help": "The server does not take mail for the address the test went to." }
```

`outcome` is `sent`, or `host_unknown`, `unreachable`, `encryption_mismatch`, `certificate`, `sign_in_not_offered`, `sign_in_refused`, `relay_refused`, `sender_refused`, `recipient_refused`, `try_later` or `failed`. Show `help`, and `said` beside it. One test runs at a time, and ten an hour.

Once the server took a mail for nobody, `set.Conditions(ctx)` has `mail_failing` with the same word in `reason`. It ends with the next mail that goes out, with a test that passes for the saved server, with another server, and while mail is switched off. After three refused sign-ins the app sends nothing more until an owner saves another server, name or password, or a test passes. "Forgot your password?" is gone from the sign-in page until then.

## The login service

An app that names `Config.Callback` gets the section `provider`: an owner sets up the login service people may sign in through, such as Authentik, Authelia, Keycloak or any other that speaks OpenID Connect. The callback is the path of the way back under your app's address, `/api/auth/oidc/callback` as [`accesshttp`](configuration.md#http-handlers) has it. Your app builds no provider and retries nothing.

```json
{
  "value": {
    "enabled": true,
    "issuer": "https://auth.example.org/application/o/notes/",
    "client_id": "notes",
    "name": "Authentik",
    "certificate": "",
    "groups_claim": "groups",
    "admit": ["family"],
    "new_accounts": true,
    "rights": ["read"],
    "group_rights": [{ "group": "admins", "rights": ["users"] }],
    "sync_rights": true,
    "check_hourly": true
  },
  "secrets": { "client_secret": "what the login service gave" }
}
```

- **`issuer`** is the address the login service has for this app, to the last slash. The page shows the return address to enter there, the app's address with the callback behind it.
- **`admit`** is the groups that get in. Empty is everybody whom the login service lets through to this app.
- **`new_accounts`** makes an account for whoever gets in and has none. `rights` is what everybody from the login service may do, and `group_rights` what a group may do beside it. With `sync_rights` both are given anew at each sign-in.
- **`groups_claim`** is where the login service names the groups: a claim of its own that holds a list of names. Keycloak sends none at first. Give the client the mapper "Group Membership" there with the claim name `groups` and "Full group path" off, or "User Realm Role" with a name such as `roles`, which you then type here.
- **`certificate`** is the certificate of an authority of your own, as PEM, where the login service has one that no browser knows.
- **`check_hourly`** asks the login service about once an hour whether somebody is still there ([Is somebody still there](identity.md#is-somebody-still-there)).
- **In an app for one person** (`Config.OnePerson`) only `enabled`, `issuer`, `client_id`, `name`, `certificate` and `check_hourly` are there. The owner links their own account once, and nobody else comes in through the login service.

`POST /signin/provider/test` takes the values on the page and the typed secret, saves nothing, and answers `outcome`, a sentence that helps, and what it found. It redeems a code that nobody has given out: a login service looks at the client first, so its refusal says whether it knows your app. One test at a time, and ten an hour.

| `outcome` | What it means |
| --- | --- |
| `works` | It was reached and knows the client and the secret |
| `client_unclear` | It was reached and does not say. One sign-in will |
| `client_refused` | It knows no such client, or another secret, or it is Authentik and the return address is not entered there |
| `unreachable` | Nothing answers there, or where it takes codes, or with a fault |
| `secret_lost` | The saved secret does not open any more, and none was typed |
| `certificate` | Its certificate is not trusted |
| `wrong_address` | Something else answers there, or the address differs from what it calls itself |

A save asks the login service nothing, so it works while that is down.

| Code | Kind | When |
| --- | --- | --- |
| `provider_needs_address` | Refused at the field | The app has no address, so there is no way back. The address is refused the same way when it is taken away while a login service is on |
| `provider_needed_by_mode` | Refused at the field | The app takes its people from the login service alone or first ([The SSO mode](identity.md#the-sso-mode)), and it is switched off |
| `provider_users_for_everybody` | Refused at the field | `sync_rights` would give everybody the right to manage users |
| `provider_people_locked_out` | Warning, with a `count` | Somebody has no other way in |
| `provider_admits_everybody` | Warning | New accounts, and no group named |
| `provider_new_return_address` | Warning at the address | The login service has to learn the new return address |

**Until the app has reached the login service,** after a start or a save, passwords, passkeys and running sign-ins go on. `oidc_unreachable` of `authState` has its name, so the sign-in page says so in place of the button. The app tries again after five seconds, then after ten, and in the end every quarter of an hour. A save and a test that works end the wait. After five minutes `set.Conditions(ctx)` has `login_service_unreachable`, with the outcome in `reason`. A login service that goes away later keeps its button, and [Is somebody still there](identity.md#is-somebody-still-there) says what happens then.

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

All of these settings belong to the installation. A backup that is restored, or a file that is imported, changes none of them. What it says is in `offered` of the call that reads the section, and counts once an owner saves it. The command `store restore` shows them with your own if `backup.Config.Settings` names `set.Settings()` for the file they lie in. One case is another: somebody goes back to the state before the last update on the same server, and the file of today cannot be read. Then the values of that earlier state count, since they are this installation's own.

## When the settings cannot be read

Nobody can sign in then, and nobody is signed out: the times that were read last stay in force. The set reads again every second and logs each attempt that fails, with the kind of error alone.

**When one value cannot be read, the others still count.** It takes an edit by hand, or a later version of your app that wrote the file. `invalid` in the answer of the section names the field, and a save that changes it puts it right. Until then your app goes by this:

| What cannot be read | What counts |
| --- | --- |
| `second_factor`, `owner_passwords_only`, `refuse_breached` | On, also where `value` says `false`. An owner without an authenticator app comes back with [a temporary password](server-commands.md) |
| The address | None. Passkeys, single sign-on and links in mails stop, as in an app that has no address yet, until an owner saves one or [`set-address`](server-commands.md) does |
| Another name | It is left out, and the rest of the list counts |
| A value of the login service | It lets nobody in until the page is saved again. `reason` of its condition is `unreadable` |
| A time out of its range | 7 days for a trusted device, 30 minutes for any other |
