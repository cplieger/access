# Guarding an httpwire table

This page explains how the `access/accesswire` module admits each row of an [httpwire](https://github.com/cplieger/go/tree/main/httpwire) table, for anyone wiring its guard into an app or testing an app's table with its kit. The module's [README](../accesswire/README.md) has the install line and the shortest working setup.

## Wiring the guard

`accesswire.New` builds a `Guard` from an `accesswire.Config`:

| Field | Default | Description |
| --- | --- | --- |
| `Accounts` | required | Your `account.Service`. Its `Authenticator` reads each credential, its rules decide a recent sign-in, and its list of [rights](configuration.md#rights) is what a row's `Scope` names |
| `Audit` | _(unset)_ | Receives the gate's audit event for each refusal the guard records, with the request the guard was given. See [The audit](#the-audit) |
| `Logger` | `slog.Default()` at each call | Receives the gate's log lines and the guard's |

`New` refuses a nil `Accounts`. A row's `Scope` is the name of one of your rights. httpwire asks the guard for each row's codes as it builds the API, and there the guard panics on a `Scope` your list does not have, so a misspelt right stops the start. For a change that only an owner makes, a `Session` row names `access.RightOwner`, which stands in no list. That holds for the `Scope` in an event's `Readers` too. The rows of [access's own routes](#accesss-own-routes) are not asked about: access decides those itself, by its own names.

Give the table `guard.Schemes()` as `Table.Schemes`. It names two schemes: `accesswire.SchemeSession`, the `Authenticator`'s session cookie, and `accesswire.SchemeKey`, an `Authorization: Bearer` API key. A table where no row lists one of them leaves that one out, because httpwire refuses a scheme no row accepts.

Give `httpwire.NewCatalog` the set `accesswire.Specs()` answers, then your own. It holds every code the guard can answer, each with access's status, what to do next as the remediation and access's retry delay. Each one is marked as answered before any lookup, because the guard refuses before anything runs. Each is also marked as having had no effect, except two that access's own routes can answer after a write: `auth_forbidden` and `auth_session_expired`.

## Where a request comes from

`accesswire.ClientAddr(r, trusted...)` is the resolver for `access.Config.ClientAddr` when your app stands behind a proxy. `trusted` is the addresses and networks of the proxies your app trusts, read anew for each request. [Authenticator configuration](configuration.md#authenticator-configuration) says what a proxy has to write.

## Cross-origin writes

The guard makes no cross-origin check of its own, and neither does httpwire. Serve the API behind httpserver's `HTTPSGate`, and `HTTPGate` on a plain port. Build their `GateConfig.CredentialNames` from `table.CredentialNames()`, where `table` is the `*httpwire.Table` you pass to `httpwire.New`, and merge in your own names. For a table holding `accesswire.SchemeSession`, that names the session cookie.

The gate then checks each write that carries a cookie those names list, and every write when they set `EveryWrite`, as httpwire's names do for a table with a `SchemeMutualTLS` or `SchemeAmbient` scheme. It passes the write with `Sec-Fetch-Site: same-origin` or, with none, an `Origin` among the origins of the gate's authorities, and refuses any other with 403 `cross_origin_refused`. For a write of such a table that no gate covering those names passed, httpwire answers `internal_not_run`. A test marks its write as gated with `httpserver.WithTestAuthorityCovering(ctx, host, table.CredentialNames())`; `httpwiretest.AccessMatrix` marks its own requests that way.

An API key write carries no session cookie, so the gate does not check it unless its names set `EveryWrite`, where access's own gate checks every write on a row that takes a session. A browser never attaches a key by itself, so a page on another site cannot make it send one.

## How a row is decided

A `Public` row admits every request as anonymous and reads no credential. Every other row runs access's gate with one of its classes. The class follows the kinds of caller the row takes, which are the kinds its httpwire class admits and its `Schemes` list:

| The row takes | Gate class | A refused caller gets |
| --- | --- | --- |
| a session only | `Session` | a key: 403 `person_required`. A session without the row's right: 403 `auth_right_required` |
| a key only | `Key` | a session: 403 `auth_key_required`. A key without the row's right: 403 `auth_right_required` |
| a session and a key | `Either` | anybody without the row's right: 403 `auth_right_required` |

An owner has every right, and a key has one only while its user has it too. A row for people alone that asks for a right is a `Session` row with a `Scope`. A `Scoped` row whose `Schemes` lists one scheme admits only that kind of caller. A `Session` or `Key` row whose `Schemes` leaves out its class's scheme takes no one. It runs the gate's `Session` class, which refuses every caller but a session with `person_required`, and the guard then refuses a session that has the row's right with `auth_key_required`. A key's use is recorded only once a row admits it ([The classes](gate.md#the-classes)), so a key refused there leaves a rotated key's overlap open. A later httpwire refusal with `account_mismatch`, `rate_limited` or `held_limit` leaves an admitted key's use recorded. On [access's own routes](#accesss-own-routes) those two come before the use is recorded.

Every row but a `Public` one also answers the refusals of a credential the `Authenticator` refuses, listed in [The classes](gate.md#the-classes): `auth_required`, `auth_session_expired`, `auth_key_invalid`, `auth_https_required`, `auth_mixed_credentials` and `accounts_unavailable`. A row with `Passive` set reads the session without counting the request as activity, and so does a read whose client marks it `Wire-Passive: ?1`, as httpwire's clients do on a read they start on their own.

On a row whose `RecentAuth` is `httpwire.RecentStepUp`, a session that has neither signed in nor stepped up within the recent sign-in window of [`account.Rules`](configuration.md#rules) is refused with 403 `auth_recent_auth_required`. On a `httpwire.RecentFullSignIn` row only a full sign-in counts, and the refusal carries the reason `full_sign_in`. List that reason in the row's `Reasons` under `auth_recent_auth_required`, and on a row with one of the five [full sign-in actions](#person-only-actions) too, so your document names it. A key is never asked for a recent sign-in.

A row admits only a session or a key. Any other principal is refused on every row but a `Public` one, with the gate's own code where its class or the row's right refuses it and with `auth_forbidden` elsewhere, and its refusal names no account hint. That covers a custom verifier's principal and the one `access.Config.Bypass` grants. The bypass answers before any verifier runs, so a valid cookie or key the request also carries does not help. A test of your table signs in, or uses the kit in [Testing your table](#testing-your-table).

`guard.Codes` lists, for each row, the codes in this section that row can answer.

## What an admitted request runs as

An admitted request runs as one httpwire principal:

- A session is the credential `session:<session ID>` with an account hint shared by every session of the same account.
- An API key is the credential `key:<key ID>`.

A handler reads the access principal behind it with `accesswire.Principal(ctx)`, which answers a copy the handler may change, and false on a `Public` row. A refusal of a session names that session's account hint, a 403 `auth_recent_auth_required` for a sign-in that is no longer recent included. A 503 `accounts_unavailable` from the guard's admission names none, even when the gate had found the session before its recent sign-in check failed, because the guard answers it as httpwire's `Unknown`, which carries no principal. The hint is derived from the account's user ID and is no secret, because it reaches only that account's own client.

An admitted `Held`, `Stream` or `Socket` row runs, unless it is `Public`, under a [hold](primitives.md#held-requests) that the guard makes, so your handler calls no `Authenticator.Hold`. Its context ends when the session or key ends or is revoked, when the user is disabled, and when the user's or the key's rights change, as rule 2.10 of the [security standard](app-security-standard.md) says. So a right the handler reads at the start holds until the end. A step-up and a new password end it too, because the session goes on under a new cookie. `context.Cause(ctx)` says why it ended, for your log: let the client ask again, and go by that answer. It can end at any moment, so look at it before each write. The place is given back when the handler returns. One session or key has `access.Config.MaxHolds` places, 16 unless you set it, and the next call gets 429 `held_limit` with the time after which to try again. So these rows need no `httpwire.WithHold`. A `Public` one still does, since nobody is there to count by, and so does a cap on what all callers hold together.

`guard.Shape` gives a principal's kind and the rights that count for it, as the shape's `Scopes`, with `access.RightOwner` for an owner's session.

## Person-only actions

A row can take API keys and still have an action inside it that is not every key's: a save that would send a stored password to a new address, or one that keeps fewer backups. List the action in `PersonActions`, and ask `httpwire.RequirePersonOrKey(ctx, action)` in the handler when the request really does it. httpwire then asks the guard. `httpwire.RequirePerson` asks the same of a person and refuses every key.

| Action | A person may take it | An API key may take it |
| --- | --- | --- |
| `sign_in_methods`, `trusted_proxies`, `secret_retarget` | an owner, after a recent full sign-in | with the right `sign_in` |
| `keep_fewer_backups` | an owner or whoever manages users, after a recent full sign-in | with the right `backups` |
| `key_rotate` | anybody who may make API keys, after a recent full sign-in | never |
| any other | anybody, after a recent sign-in | never |

- A full sign-in is one with a password, a passkey or the login service. A step-up by the code of an authenticator app is none.
- A session of somebody else gets `auth_right_required`, which names the right. One whose sign-in is too old gets `auth_recent_auth_required`, with the reason `full_sign_in` where a full one is needed. A key without the right gets `person_required`.
- On a `PersonOnly` row httpwire asks about each listed action before the handler runs, and no key gets that far.
- A handler that then waits for your store asks `account.Service.RequireRightIn` inside the write too, since the key may have been revoked meanwhile ([Rights for API keys alone](configuration.md#rights-for-api-keys-alone)).
- **A row that is one such action as a whole** needs no `PersonActions`. Give it `accesswire.SignInAccess()` or `accesswire.BackupsAccess()` as its `Access`.

## A call of the first setup

Before the first owner exists nobody can sign in, and your app may still need a call of its own: the list of the backups, or bringing one back. Give its row `accesswire.SetupAccess()` as its `Access`, and put `accesswire.SetupScheme()` beside `guard.Schemes()` in the table:

```go
table.Schemes = append(guard.Schemes(), accesswire.SetupScheme())
```

- The guard admits a request that carries the live setup code in the header `X-Auth-Setup-Token`, as long as nobody has set the app up. The code stays good for the setup itself.
- It asks for the code at home too, also in an app whose setup needs none there. A backup holds people and what they own.
- **An app whose setup needs no code at home sets [`account.Locality.Copy`](configuration.md#local-clients),** so that it needs one as soon as there is a backup to find. Without that the first visitor from the home network sets the app up, and then lists and restores the backups as its owner.
- The refusal is `auth_setup_refused`, a 403, with one of the reasons `setup_complete`, `setup_token_required`, `setup_token_invalid`, `too_many_tries`, `https_required` and `holds_connection`. While the accounts cannot be read it is `accounts_unavailable`, as everywhere. Wrong codes count against the address. A code is good for a day by default. The command `setup-token` prints one ([Commands on the server](server-commands.md)), so your page names that command.
- Your page leaves the header `Account-Expect` out there. Nobody is signed in yet, so every value of it answers 409 `account_mismatch`, an empty one too.
- Nobody is signed in on such a row: `accesswire.Principal` answers false in its handler. A row takes the setup code alone. With another scheme, a `Scope` or a `RecentAuth` beside it the app stops at its start. The guard decides once, when the call begins, so the row may hold no connection: no stream, no socket, no waiting call.
- **A restored backup replaces the store, and the code in it.** After the restart the setup asks for a new one, so say on the page, before the person presses the button, that the command has to print it once more. Everybody in the backup is switched off then, and whoever sets the app up with an address from it gets that person's data. `restored` of `state()` is true until then, so the page can say it.

## What a page that stays open may hear of

A page that stays open is told when one of its lists has changed, and only of lists its reader could load at that moment. `Guard.MayRead` answers that for each row's `Access` at once: the kind of caller, the right and the recent sign-in, by what the accounts and the rules say now. It reads the session or key once, writes no activity and counts nothing. A session or key that has ended is a no for every row but a `Public` one, and not an error. When the accounts cannot be read, or the rules that a recent sign-in needs, the whole call is an error, and the page is told nothing of any list.

`Guard.PersonOf` names the person a call acts for, a session's or an API key's user, as `account.PersonID` does. It is the same for all of that person's sessions and API keys, and empty for a caller who is nobody. An app uses the same name when it says whose list has changed.

Give the row that the page listens on an `Access` that takes the same callers as the lists. On a `Public` row everybody is anonymous, so a signed-in person would hear of `Public` lists alone.

## The audit

The guard records its refusals the way access's gate records its own, through `Config.Audit`, with the request the guard was given. That covers `Admit`, which decides a row, `Person`, and the refusals httpwire hands the guard after admission (below). The events are the ones the gate's [audit](gate.md#the-audit) lists:

- A credential presented and refused with a 401 is a `gate.failure` event.
- A refused principal is one `gate.forbidden` event, which names it. On a refusal by `Person`, its `Reason` is `person_required`, `right_required`, `recent_auth_required` or `full_sign_in`. A caller of a row that holds its connection who lost the right or the session while the call was being opened is one too, with the reason `right_required` or `session_expired`.
- In the guard's admission, a request with no credential, a plain request, a request carrying more than one credential (`auth_mixed_credentials`: a session cookie beside a Bearer credential, or two `Authorization` lines), a 503 and a 429 `held_limit` record no event; your request log records each. So a recent sign-in check that fails in the guard's admission answers `accounts_unavailable` with no event and no `Account-Hint`, and the guard logs it; one that fails in `Person` keeps the admitted session's hint.

The guard is also httpwire's `RefusalAuditor`. httpwire hands its `Refused` the 403s it sends after admission that neither `Admit` nor `Person` returned: a handler's own refusal, a hold's, and the `person_required` that `httpwire.RequirePerson` answers an API key with. It hands no replay of a kept refusal, and no 403 that `Person` decided, which `Person` records itself. [httpwire's binder guide](https://github.com/cplieger/go/blob/dev/httpwire/docs/binder.md#refusals-the-guard-did-not-decide) says which answers it hands. Each 403 httpwire hands `Refused` is one `gate.forbidden` event, with the request the guard's `Admit` was given, headers included. It names the admitted principal, or no principal on a `Public` row whatever credential the request carried, and its `Reason` is the code without an `auth_` prefix. Its address is the client your `access.Config.ClientAddr` resolver gives. For an admitted principal, it is the address the gate resolved when it admitted the request, from a copy of that request with the method `GET` and the path `/` unless your middleware passed on the request `Authenticator.ResolveClient` returned. For no principal, it is resolved from the request `Admit` was given, or from the request httpwire handed `Refused` when no guard admitted it. A resolver that reads only the peer address and the headers gives the same client either way. It records the code alone, never the refusal's reason or detail. Any other status, and a refusal before admission, records nothing there, so your request log records those.

## access's own routes

`guard.Routes` answers access's own routes, such as signing in and the list of API keys, as an adapter of your table. They then stand in your API's document and in your generated client, and share your table's version check and error form.

```go
catalog, err := httpwire.NewCatalog(accesswire.Specs(), accesswire.RouteSpecs(), appSpecs)
routes, err := guard.Routes(accesswire.RoutesConfig{Catalog: catalog, KeyRate: keyRate, Prefix: "/api"})
table.Adapters = []httpwire.AdapterUse{{Adapter: routes, Mount: mounted, Skip: skipped, Admits: true}}
```

| Field | Default | Description |
| --- | --- | --- |
| `Catalog` | required | The table's catalog, which renders each refusal. Build it with `accesswire.Specs()` and `accesswire.RouteSpecs()` |
| `KeyRate` | required | The limiter you give `httpwire.WithKeyRate`, so an API key has one budget for your rows and access's |
| `Prefix` | the root | The table's `Prefix` |
| `Admit`, `AdmitCodes`, `SignInPath`, `Pages` | _(unset)_ | As in [`accesshttp.Config`](configuration.md#http-handlers) |

- **Paths and names are the same in every app.** The routes lie below the prefix and `/auth`, single sign-on's below `/auth/oidc`, and the two `.well-known` routes at the root. A row is named `auth`, then the words of its path, such as `auth.login.password` for `/auth/login/password`. A row that deletes ends in `delete`, and one that answers 201 in `create`.
- **Register `accesswire.LogOrder` with `wiregen.StringEnum`** in your generator, so that your document names the two orders of the security log. The generator refuses to run without it.
- **`Admits: true` says that access decides who may call these rows.** Your guard is not asked. access reads the credential once, and the handler acts for the person it found, never for another one.
- **A page made for one account never acts for another.** Once access knows whose session a request carries, it compares `Account-Expect` with it, and answers 409 `account_mismatch` where they differ. A sign-out is compared too. A sign-in, a first setup and an accepted invite are not, since the person proves who they are in that request.
- **`Account-Hint` names the person** whose session a request carries, also on a refusal, the new person after a sign-in, and nobody after a sign-out. An answer to a request with no live session has none.
- **Paths outside your prefix.** Route `/.well-known/` on your root mux to the API, or put those two rows into `Skip`. Your identity provider sends people back to `/auth/oidc/callback` below the prefix, so register that address there.
- **`Mount` and `Skip` name every row.** A route that a later version adds stops your app at the start until you put it into one of them. An app of one person has no rows about other people ([One person or several](configuration.md#one-person-or-several)).

The handlers use `Config.Accounts`, `Config.Audit` and `Config.Logger` of the guard. Do not register `accesshttp`'s handlers beside these rows, or each route has a second way in.

## Testing your table

The `accesswire/accesswiretest` package builds the guard and the credentials for your table's tests. Pass both your app's list, the one you give `account.Config.Rights`.

`accesswiretest.Guard(t, rights)` is a guard over an in-memory store. The store holds an owner, an admin with every right and a user with none. Each has three sessions: one that signed in an hour ago, one that signed in an hour ago and stepped up by an authenticator-app code now, and one that signed in now. The admin also has three keys. One has every right, one has none, and one has every right and has expired. The user has one key with every right, none of which counts, since its user has none. The guard logs to the test's output, and its account service stops when the test ends.

`accesswiretest.Credentials(t, rights)` presents those accounts as `httpwiretest.Credential` values. They are no credential, each session as a `Session`, `SessionStepUp` or `SessionRecent` credential, the three live keys and the expired key, which is the `KeyInvalid` credential. Each names the rights that count for it.

`accesswiretest.Expect(row, c)` is the code the guard refuses credential `c` with on `row`, or `""` where it admits it. On a row that takes a session, it gives `auth_recent_auth_required` as the guard and its `Person` do. The sessions that signed in an hour ago get it where the row sets `RecentAuth` or is person-only and lists actions. The stepped-up sessions get it where the row asks `RecentFullSignIn` or is person-only and lists one of the five full sign-in actions. On a row with a `Scope`, the user's sessions get `auth_right_required` instead, before any recent sign-in is asked for.

Pass the three to httpwire's access matrix with your `table` and the options you build your API with. It serves every row of the table as each credential, each request marked as passed by httpserver's gate, and holds each answer to `Expect`:

```go
httpwiretest.AccessMatrix(t, table, accesswiretest.Guard(t, rights), accesswiretest.Credentials(t, rights), accesswiretest.Expect,
	httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

Each admitted key request spends one token of httpwire's key rate. `httpserver.KeyedRate` holds 40 by default and adds 20 a second, so a test that admits one key on more than 40 rows at once passes `httpwire.WithKeyRate` a limiter with a larger `Burst`.
