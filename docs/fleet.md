# Guarding an httpwire table

This page explains how the `access/fleet` module admits each row of an [httpwire](https://github.com/cplieger/go/tree/main/httpwire) table, for anyone wiring its guard into an app or testing an app's table with its kit. The module's [README](../fleet/README.md) has the install line and the shortest working setup.

## Wiring the guard

`fleet.New` builds a `Guard` from a `fleet.Config`:

| Field | Default | Description |
| --- | --- | --- |
| `Accounts` | required | Your `account.Service`. Its `Authenticator` reads each credential, and its rules decide a recent sign-in |
| `Allow` | a full session, or a key holding the scope | Decides a row's `Scope`, as the gate's [`Config.Allow`](gate.md#the-classes) does |
| `Audit` | _(unset)_ | Receives the gate's audit event for each refusal the guard records, with the request the guard was given. See [The audit](#the-audit) |
| `Logger` | `slog.Default()` at each call | Receives the gate's log lines and the guard's |
| `Scopes` | _(unset)_ | Every scope your rows name, at most 12, each of lowercase letters, digits and underscores, none twice |

`New` refuses a nil `Accounts` and a `Scopes` list outside those rules.

Give the table `guard.Schemes()` as `Table.Schemes`. It names two schemes: `fleet.SchemeSession`, the `Authenticator`'s session cookie, and `fleet.SchemeKey`, an `Authorization: Bearer` API key. A table where no row lists one of them leaves that one out, because httpwire refuses a scheme no row accepts.

Give `httpwire.NewCatalog` the set `fleet.Specs()` answers, then your own. It holds every code the guard can answer, each with access's status, access's message as the remediation and access's retry delay. Each one is marked as having had no effect and as answered before any lookup, because the guard refuses before anything runs.

The guard makes no cross-origin check of its own. httpwire checks every write that carries the session cookie before the guard runs. Pass `httpwire.WithOrigins` the strings of the origins `account.Service.Origins` answers, so a write without `Sec-Fetch-Site` may come from the origins your sign-in routes admit.

## How a row is decided

A `Public` row admits every request as anonymous and reads no credential. Every other row runs access's gate with one of its classes. The class follows the kinds of caller the row takes, which are the kinds its httpwire class admits and its `Schemes` list:

| The row takes | Gate class | A refused caller gets |
| --- | --- | --- |
| a session only | `Session` | a key: 403 `person_required`. When the row has a `Scope`, a session `Allow` refuses: 403 `auth_forbidden` |
| a key only | `Key` with the row's `Scope` | a session: 403 `auth_key_required`. A key `Allow` refuses: 403 `auth_scope_required` |
| a session and a key | `Scoped` | a key `Allow` refuses: 403 `auth_scope_required`. Any other caller `Allow` refuses: 403 `auth_forbidden` |

So a `Scoped` row whose `Schemes` lists one scheme admits only that kind of caller. A `Session` or `Key` row whose `Schemes` leaves out its class's scheme takes no one. It runs the gate's `Session` class, which refuses every caller but a session with `person_required`, and the guard then refuses a session with `auth_key_required`. A key's use is recorded only once a row admits it ([The classes](gate.md#the-classes)), so a key refused there leaves a rotated key's overlap open.

Every row but a `Public` one also answers the refusals of a credential the `Authenticator` refuses, listed in [The classes](gate.md#the-classes): `auth_required`, `auth_session_expired`, `auth_key_invalid`, `auth_invalid_credentials`, `auth_https_required`, `auth_bad_request` and `auth_unavailable`. A row with `Passive` set reads the session without counting the request as activity.

On a `RecentAuth` row, a session past the recent sign-in window of [`account.Rules`](configuration.md#rules) is refused with 403 `auth_recent_auth_required`. A key is never asked for a recent sign-in.

The bypass principal of `access.Config.Bypass` passes only where the gate's class table admits it. That is a row that takes a session and a key, where `Allow` passes it, and never a recent sign-in. A custom verifier's principal is refused, with the gate's own code where its class refuses it and with `auth_forbidden` elsewhere.

`guard.Codes` lists, for each row, the codes in this section that row can answer.

## What an admitted request runs as

An admitted request runs as one httpwire principal:

- A session is the credential `session:<session ID>` with an account hint shared by every session of the same account.
- An API key is the credential `key:<key ID>`.
- The bypass is the session credential `bypass:admin`, by the session scheme.

A handler reads the access principal behind it with `fleet.Principal(ctx)`, which answers a copy the handler may change, and false on a `Public` row. A refusal of a session names that session's account hint.

`guard.Shape` gives a principal's kind and the scopes from `Scopes` that `Allow` passes for it. `guard.Shapes` lists the anonymous shape and, for each of a session and a key, one shape per subset of `Scopes`. That is why `Scopes` holds at most 12.

## Person-only actions

On a person-only row, httpwire asks the guard's `Person` about each action the row lists in `PersonActions`, before the handler runs. A session passes when it signed in or stepped up within the recent sign-in window. Four actions ask for a recent full sign-in, which a step-up by an authenticator-app code does not give: `sign_in_methods`, `trusted_proxies`, `secret_retarget` and `key_rotate`. A session refused there gets `auth_recent_auth_required`, with the reason `full_sign_in` for those four. Any other principal, the bypass included, gets `person_required`.

## The audit

The guard records its refusals the way access's gate records its own, through `Config.Audit`, with the request the guard was given. That covers both `Admit`, which decides a row, and `Person`. The events are the ones the gate's [audit](gate.md#the-audit) lists:

- A refused credential is a `gate.failure` event.
- A refused principal is one `gate.forbidden` event, which names it. On a refusal by `Person`, its `Reason` is `person_required`, `recent_auth_required` or `full_sign_in`.
- A request with no credential, a plain request and a 503 record no event. So a recent sign-in check that fails answers `auth_unavailable` with no event, and the guard logs it.

httpwire answers some refusals itself, without asking the guard, and your app records those. One is the `person_required` that `httpwire.RequirePerson` answers an API key with.

## Testing your table

The `fleet/fleettest` package builds the guard and the credentials for your table's tests. Pass both the same scopes, the ones your rows name.

`fleettest.Guard(t, scopes...)` is a guard with the default `Allow` over an in-memory store. The store holds an owner, an admin and a user. Each has a session that signed in an hour ago and one that signed in now. The admin also has three keys. One holds every scope, one holds none, and one holds every scope and has expired. The guard logs to the test's output, and its account service stops when the test ends.

`fleettest.Credentials(t, scopes...)` presents those accounts as `httpwiretest.Credential` values. They are no credential, each session, the two live keys and the expired key, which is the `KeyInvalid` credential.

`fleettest.Expect(row, c)` is the code the guard refuses credential `c` with on `row`, or `""` where it admits it. On a row that takes a session, it refuses the sessions that signed in an hour ago with `auth_recent_auth_required` where the row sets `RecentAuth` or is person-only and lists actions, as the guard and its `Person` do.

Pass the three to httpwire's access matrix with your `table` and the options you build your API with. It serves every row of the table as each credential and holds each answer to `Expect`:

```go
httpwiretest.AccessMatrix(t, table, fleettest.Guard(t, scopes...), fleettest.Credentials(t, scopes...), fleettest.Expect,
	httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

Each admitted key request spends one token of httpwire's key rate. `httpserver.KeyedRate` holds 40 by default and adds 20 a second, so a test that admits one key on more than 40 rows at once passes `httpwire.WithKeyRate` a limiter with a larger `Burst`.
