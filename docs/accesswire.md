# Guarding an httpwire table

This page explains how the `access/accesswire` module admits each row of an [httpwire](https://github.com/cplieger/go/tree/main/httpwire) table, for anyone wiring its guard into an app or testing an app's table with its kit. The module's [README](../accesswire/README.md) has the install line and the shortest working setup.

## Wiring the guard

`accesswire.New` builds a `Guard` from an `accesswire.Config`:

| Field | Default | Description |
| --- | --- | --- |
| `Accounts` | required | Your `account.Service`. Its `Authenticator` reads each credential, and its rules decide a recent sign-in |
| `Allow` | an admin's full session, or an admin's key holding the scope | Decides a row's `Scope`, as the gate's [`Config.Allow`](gate.md#the-classes) does. An app whose other users reach a row with a `Scope` sets its own |
| `Audit` | _(unset)_ | Receives the gate's audit event for each refusal the guard records, with the request the guard was given. See [The audit](#the-audit) |
| `Logger` | `slog.Default()` at each call | Receives the gate's log lines and the guard's |
| `Scopes` | _(unset)_ | Every scope your rows name, at most 12, each of lowercase letters, digits and underscores, none twice |

`New` refuses a nil `Accounts` and a `Scopes` list outside those rules.

Give the table `guard.Schemes()` as `Table.Schemes`. It names two schemes: `accesswire.SchemeSession`, the `Authenticator`'s session cookie, and `accesswire.SchemeKey`, an `Authorization: Bearer` API key. A table where no row lists one of them leaves that one out, because httpwire refuses a scheme no row accepts.

Give `httpwire.NewCatalog` the set `accesswire.Specs()` answers, then your own. It holds every code the guard can answer, each with access's status, access's message as the remediation and access's retry delay. Each one is marked as answered before any lookup, because the guard refuses before anything runs. Each is also marked as having had no effect, except three that access's own routes can answer after a write: `auth_invalid_credentials`, since access counts a wrong password at a sign-in, `auth_forbidden` and `auth_session_expired`.

## Cross-origin writes

The guard makes no cross-origin check of its own, and neither does httpwire. Serve the API behind httpserver's `HTTPSGate`, and `HTTPGate` on a plain port. Build their `GateConfig.CredentialNames` from `table.CredentialNames()`, where `table` is the `*httpwire.Table` you pass to `httpwire.New`, and merge in your own names. For a table holding `accesswire.SchemeSession`, that names the session cookie.

The gate then checks each write that carries a cookie those names list, and every write when they set `EveryWrite`, as httpwire's names do for a table with a `SchemeMutualTLS` or `SchemeAmbient` scheme. It passes the write with `Sec-Fetch-Site: same-origin` or, with none, an `Origin` among the origins of the gate's authorities, and refuses any other with 403 `cross_origin_refused`. For a write of such a table that no gate covering those names passed, httpwire answers `internal_not_run`. A test marks its write as gated with `httpserver.WithTestAuthorityCovering(ctx, host, table.CredentialNames())`; `httpwiretest.AccessMatrix` marks its own requests that way.

An API key write carries no session cookie, so the gate does not check it unless its names set `EveryWrite`, where access's own gate checks every write on a row that takes a session. A browser never attaches a key by itself, so a page on another site cannot make it send one.

## How a row is decided

A `Public` row admits every request as anonymous and reads no credential. Every other row runs access's gate with one of its classes. The class follows the kinds of caller the row takes, which are the kinds its httpwire class admits and its `Schemes` list:

| The row takes | Gate class | A refused caller gets |
| --- | --- | --- |
| a session only | `Session` | a key: 403 `person_required`. When the row has a `Scope`, a session `Allow` refuses: 403 `auth_forbidden` |
| a key only | `Key` with the row's `Scope` | a session: 403 `auth_key_required`. A key `Allow` refuses: 403 `auth_scope_required` |
| a session and a key | `Scoped` | a key `Allow` refuses: 403 `auth_scope_required`. Any other caller `Allow` refuses: 403 `auth_forbidden` |

So a `Scoped` row whose `Schemes` lists one scheme admits only that kind of caller. A `Session` or `Key` row whose `Schemes` leaves out its class's scheme takes no one. It runs the gate's `Session` class, which refuses every caller but a session with `person_required`, and the guard then refuses a session with `auth_key_required`. A key's use is recorded only once a row admits it ([The classes](gate.md#the-classes)), so a key refused there leaves a rotated key's overlap open. A later httpwire refusal with `account_mismatch`, `rate_limited` or `held_limit` leaves an admitted key's use recorded. On [access's own routes](#accesss-own-routes) those two come before the use is recorded.

Every row but a `Public` one also answers the refusals of a credential the `Authenticator` refuses, listed in [The classes](gate.md#the-classes): `auth_required`, `auth_session_expired`, `auth_key_invalid`, `auth_invalid_credentials`, `auth_https_required`, `auth_mixed_credentials` and `accounts_unavailable`. A row with `Passive` set reads the session without counting the request as activity, and so does a read whose client marks it `Wire-Passive: ?1`, as httpwire's clients do on a read they start on their own.

On a row whose `RecentAuth` is `httpwire.RecentStepUp`, a session that has neither signed in nor stepped up within the recent sign-in window of [`account.Rules`](configuration.md#rules) is refused with 403 `auth_recent_auth_required`. On a `httpwire.RecentFullSignIn` row only a full sign-in counts, and the refusal carries the reason `full_sign_in`. A key is never asked for a recent sign-in.

A row admits only a session or a key. Any other principal is refused on every row but a `Public` one, whatever `Allow` passes for it, with the gate's own code where its class refuses it and with `auth_forbidden` elsewhere, and its refusal names no account hint. That covers a custom verifier's principal and the one `access.Config.Bypass` grants. The bypass answers before any verifier runs, so a valid cookie or key the request also carries does not help. A test of your table signs in, or uses the kit in [Testing your table](#testing-your-table).

`guard.Codes` lists, for each row, the codes in this section that row can answer.

## What an admitted request runs as

An admitted request runs as one httpwire principal:

- A session is the credential `session:<session ID>` with an account hint shared by every session of the same account.
- An API key is the credential `key:<key ID>`.

A handler reads the access principal behind it with `accesswire.Principal(ctx)`, which answers a copy the handler may change, and false on a `Public` row. A refusal of a session names that session's account hint, a 403 `auth_recent_auth_required` for a sign-in that is no longer recent included. A 503 `accounts_unavailable` from the guard's admission names none, even when the gate had found the session before its recent sign-in check failed, because the guard answers it as httpwire's `Unknown`, which carries no principal. The hint is derived from the account's user ID and is no secret, because it reaches only that account's own client.

An admitted `Held` or `Stream` row runs under the request's own context, so it does not end when its credential is revoked. Until access/accesswire carries a hold's context, the row's handler calls `Authenticator.Recheck` on the principal `accesswire.Principal` answers at the stream's keepalive interval, and ends the stream when it answers an error, as rule 2.10 of the [security standard](app-security-standard.md) says.

`guard.Shape` gives a principal's kind and the scopes from `Scopes` that `Allow` passes for it. `guard.Shapes` lists the anonymous shape and, for each of a session and a key, one shape per subset of `Scopes`. That is why `Scopes` holds at most 12.

## Person-only actions

On a person-only row, httpwire asks the guard's `Person` about each action the row lists in `PersonActions`, before the handler runs. A session passes when it signed in or stepped up within the recent sign-in window. Four actions ask for a recent full sign-in, which a step-up by an authenticator-app code does not give: `sign_in_methods`, `trusted_proxies`, `secret_retarget` and `key_rotate`. A session refused there gets `auth_recent_auth_required`, with the reason `full_sign_in` for those four. Any other caller gets `person_required`.

## The audit

The guard records its refusals the way access's gate records its own, through `Config.Audit`, with the request the guard was given. That covers `Admit`, which decides a row, `Person`, and the refusals httpwire hands the guard after admission (below). The events are the ones the gate's [audit](gate.md#the-audit) lists:

- A credential presented and refused with a 401 is a `gate.failure` event.
- A refused principal is one `gate.forbidden` event, which names it. On a refusal by `Person`, its `Reason` is `person_required`, `recent_auth_required` or `full_sign_in`.
- In the guard's admission, a request with no credential, a plain request, a request carrying more than one credential (`auth_mixed_credentials`: a session cookie beside a Bearer credential, or two `Authorization` lines) and a 503 record no event; your request log records each. So a recent sign-in check that fails in the guard's admission answers `accounts_unavailable` with no event and no `Account-Hint`, and the guard logs it; one that fails in `Person` keeps the admitted session's hint.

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
- **`Admits: true` says that access decides who may call these rows.** Your guard is not asked. access reads the credential once, and the handler acts for the person it found, never for another one.
- **A page made for one account never acts for another.** Once access knows whose session a request carries, it compares `Account-Expect` with it, and answers 409 `account_mismatch` where they differ. A sign-out is compared too. A sign-in, a first setup and an accepted invite are not, since the person proves who they are in that request.
- **`Account-Hint` names the person** whose session a request carries, also on a refusal, the new person after a sign-in, and nobody after a sign-out. An answer to a request with no live session has none.
- **Paths outside your prefix.** Route `/.well-known/` on your root mux to the API, or put those two rows into `Skip`. Your identity provider sends people back to `/auth/oidc/callback` below the prefix, so register that address there.
- **`Mount` and `Skip` name every row.** A route that a later version adds stops your app at the start until you put it into one of them.

The handlers use `Config.Accounts`, `Config.Audit` and `Config.Logger` of the guard. Do not register `accesshttp`'s handlers beside these rows, or each route has a second way in.

## Testing your table

The `accesswire/accesswiretest` package builds the guard and the credentials for your table's tests. Pass both the same scopes, the ones your rows name.

`accesswiretest.Guard(t, scopes...)` is a guard with the default `Allow` over an in-memory store. The store holds an owner, an admin and a user. Each has three sessions: one that signed in an hour ago, one that signed in an hour ago and stepped up by an authenticator-app code now, and one that signed in now. The admin also has three keys. One holds every scope, one holds none, and one holds every scope and has expired. The user has one key that holds every scope, which the default `Allow` passes no scope. The guard logs to the test's output, and its account service stops when the test ends.

`accesswiretest.Credentials(t, scopes...)` presents those accounts as `httpwiretest.Credential` values. They are no credential, each session as a `Session`, `SessionStepUp` or `SessionRecent` credential, the three live keys and the expired key, which is the `KeyInvalid` credential. Each names the scopes the default `Allow` passes it.

`accesswiretest.Expect(row, c)` is the code the guard refuses credential `c` with on `row`, or `""` where it admits it. On a row that takes a session, it gives `auth_recent_auth_required` as the guard and its `Person` do. The sessions that signed in an hour ago get it where the row sets `RecentAuth` or is person-only and lists actions. The stepped-up sessions get it where the row asks `RecentFullSignIn` or is person-only and lists one of the four full sign-in actions. On a row with a `Scope`, the user's sessions get `auth_forbidden` instead, before any recent sign-in is asked for.

Pass the three to httpwire's access matrix with your `table` and the options you build your API with. It serves every row of the table as each credential, each request marked as passed by httpserver's gate, and holds each answer to `Expect`:

```go
httpwiretest.AccessMatrix(t, table, accesswiretest.Guard(t, scopes...), accesswiretest.Credentials(t, scopes...), accesswiretest.Expect,
	httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

Each admitted key request spends one token of httpwire's key rate. `httpserver.KeyedRate` holds 40 by default and adds 20 a second, so a test that admits one key on more than 40 rows at once passes `httpwire.WithKeyRate` a limiter with a larger `Burst`.
