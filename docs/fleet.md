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

## Cross-origin writes

The guard makes no cross-origin check of its own, and neither does httpwire. Serve the API behind httpserver's `HTTPSGate`, and `HTTPGate` on a plain port. Build their `GateConfig.CredentialNames` from `table.CredentialNames()`, where `table` is the `*httpwire.Table` you pass to `httpwire.New`, and merge in your own names. For a table holding `fleet.SchemeSession`, that names the session cookie.

The gate then checks each write that carries the cookie. It passes the write with `Sec-Fetch-Site: same-origin` or, with none, an `Origin` among the origins of the gate's authorities, and refuses any other with 403 `cross_origin_refused`. For a write of such a table that no gate covering those names passed, httpwire answers `internal_not_run`. A test marks its write as gated with `httpserver.WithTestAuthorityCovering(ctx, host, table.CredentialNames())`; `httpwiretest.AccessMatrix` marks its own requests that way.

Two kinds of write carry no session cookie, so the gate does not check them, where access's own gate checks every write on a row that takes a session:

- An API key write gets no origin check. A browser never attaches a key by itself, so a page on another site cannot make it send one.
- A write under `access.Config.Bypass` gets no origin check either, and the bypass admits every request as its admin. What stops a page on another site is httpwire's `Account-Expect` rule. A write by a session principal, the bypass included, must name its account in that header, or it is answered 409 `account_mismatch` before the handler runs. A page on another site cannot send the header without a CORS preflight, which your app does not answer. Keep `Config.Bypass` off on any instance that a browser which also visits other sites can reach.

## How a row is decided

A `Public` row admits every request as anonymous and reads no credential. Every other row runs access's gate with one of its classes. The class follows the kinds of caller the row takes, which are the kinds its httpwire class admits and its `Schemes` list:

| The row takes | Gate class | A refused caller gets |
| --- | --- | --- |
| a session only | `Session` | a key: 403 `person_required`. When the row has a `Scope`, a session `Allow` refuses: 403 `auth_forbidden` |
| a key only | `Key` with the row's `Scope` | a session: 403 `auth_key_required`. A key `Allow` refuses: 403 `auth_scope_required` |
| a session and a key | `Scoped` | a key `Allow` refuses: 403 `auth_scope_required`. Any other caller `Allow` refuses: 403 `auth_forbidden` |

So a `Scoped` row whose `Schemes` lists one scheme admits only that kind of caller. A `Session` or `Key` row whose `Schemes` leaves out its class's scheme takes no one. It runs the gate's `Session` class, which refuses every caller but a session with `person_required`, and the guard then refuses a session with `auth_key_required`. A key's use is recorded only once a row admits it ([The classes](gate.md#the-classes)), so a key refused there leaves a rotated key's overlap open. A later httpwire refusal with `account_mismatch`, `rate_limited` or `held_limit` leaves an admitted key's use recorded, as with access's own handlers.

Every row but a `Public` one also answers the refusals of a credential the `Authenticator` refuses, listed in [The classes](gate.md#the-classes): `auth_required`, `auth_session_expired`, `auth_key_invalid`, `auth_invalid_credentials`, `auth_https_required`, `auth_mixed_credentials` and `accounts_unavailable`. A row with `Passive` set reads the session without counting the request as activity, and so does a read whose client marks it `Wire-Passive: ?1`, as httpwire's clients do on a read they start on their own.

On a row whose `RecentAuth` is `httpwire.RecentStepUp`, a session that has neither signed in nor stepped up within the recent sign-in window of [`account.Rules`](configuration.md#rules) is refused with 403 `auth_recent_auth_required`. On a `httpwire.RecentFullSignIn` row only a full sign-in counts, and the refusal carries the reason `full_sign_in`. A key is never asked for a recent sign-in.

The bypass principal of `access.Config.Bypass` passes only where the gate's class table admits it. That is a row that takes a session and a key, where `Allow` passes it, and never a recent sign-in. A custom verifier's principal is refused, with the gate's own code where its class refuses it and with `auth_forbidden` elsewhere.

`guard.Codes` lists, for each row, the codes in this section that row can answer.

## What an admitted request runs as

An admitted request runs as one httpwire principal:

- A session is the credential `session:<session ID>` with an account hint shared by every session of the same account.
- An API key is the credential `key:<key ID>`.
- The bypass is the session credential `bypass:admin`, by the session scheme.

A handler reads the access principal behind it with `fleet.Principal(ctx)`, which answers a copy the handler may change, and false on a `Public` row. A refusal of a session names that session's account hint. A 503 `accounts_unavailable` from the guard's admission names none, even when the gate had found the session before its recent sign-in check failed, because httpwire answers it without looking the principal up. The hint is derived from the account's user ID and is no secret, because it reaches only that account's own client.

An admitted `Held` or `Stream` row runs under the request's own context, so it does not end when its credential is revoked. Until access/fleet carries a hold's context, the row's handler calls `Authenticator.Recheck` on the principal `fleet.Principal` answers at the stream's keepalive interval, and ends the stream when it answers an error, as rule 2.10 of the [security standard](app-security-standard.md) says.

`guard.Shape` gives a principal's kind and the scopes from `Scopes` that `Allow` passes for it. `guard.Shapes` lists the anonymous shape and, for each of a session and a key, one shape per subset of `Scopes`. That is why `Scopes` holds at most 12.

## Person-only actions

On a person-only row, httpwire asks the guard's `Person` about each action the row lists in `PersonActions`, before the handler runs. A session passes when it signed in or stepped up within the recent sign-in window. Four actions ask for a recent full sign-in, which a step-up by an authenticator-app code does not give: `sign_in_methods`, `trusted_proxies`, `secret_retarget` and `key_rotate`. A session refused there gets `auth_recent_auth_required`, with the reason `full_sign_in` for those four. Any other principal, the bypass included, gets `person_required`.

## The audit

The guard records its refusals the way access's gate records its own, through `Config.Audit`, with the request the guard was given. That covers `Admit`, which decides a row, `Person`, and the refusals httpwire hands the guard after admission (below). The events are the ones the gate's [audit](gate.md#the-audit) lists:

- A credential presented and refused with a 401 is a `gate.failure` event.
- A refused principal is one `gate.forbidden` event, which names it. On a refusal by `Person`, its `Reason` is `person_required`, `recent_auth_required` or `full_sign_in`.
- In the guard's admission, a request with no credential, a plain request, a request carrying more than one credential (`auth_mixed_credentials`: a session cookie beside a Bearer credential, or two `Authorization` lines) and a 503 record no event; your request log records each. So a recent sign-in check that fails in the guard's admission answers `accounts_unavailable` with no event and no `Account-Hint`, and the guard logs it; one that fails in `Person` keeps the admitted session's hint.

The guard is also httpwire's `RefusalAuditor`. httpwire hands its `Refused` each 403 it sends after admission that neither `Admit` nor `Person` returned: a handler's own refusal, a hold's, and the `person_required` that `httpwire.RequirePerson` answers an API key with. [httpwire's binder guide](https://github.com/cplieger/go/blob/dev/httpwire/docs/binder.md#refusals-the-guard-did-not-decide) says which answers it hands. Each is one `gate.forbidden` event. It names the admitted principal, or no principal on a `Public` row, and its `Reason` is the code without an `auth_` prefix. It records the code alone, never the refusal's reason or detail. Any other status, and a refusal before admission, records nothing there, so your request log records those.

## Testing your table

The `fleet/fleettest` package builds the guard and the credentials for your table's tests. Pass both the same scopes, the ones your rows name.

`fleettest.Guard(t, scopes...)` is a guard with the default `Allow` over an in-memory store. The store holds an owner, an admin and a user. Each has three sessions: one that signed in an hour ago, one that signed in an hour ago and stepped up by an authenticator-app code now, and one that signed in now. The admin also has three keys. One holds every scope, one holds none, and one holds every scope and has expired. The guard logs to the test's output, and its account service stops when the test ends.

`fleettest.Credentials(t, scopes...)` presents those accounts as `httpwiretest.Credential` values. They are no credential, each session as a `Session`, `SessionStepUp` or `SessionRecent` credential, the two live keys and the expired key, which is the `KeyInvalid` credential.

`fleettest.Expect(row, c)` is the code the guard refuses credential `c` with on `row`, or `""` where it admits it. On a row that takes a session, it gives `auth_recent_auth_required` as the guard and its `Person` do. The sessions that signed in an hour ago get it where the row sets `RecentAuth` or is person-only and lists actions. The stepped-up sessions get it where the row asks `RecentFullSignIn` or is person-only and lists one of the four full sign-in actions.

Pass the three to httpwire's access matrix with your `table` and the options you build your API with. It serves every row of the table as each credential, each request marked as passed by httpserver's gate, and holds each answer to `Expect`:

```go
httpwiretest.AccessMatrix(t, table, fleettest.Guard(t, scopes...), fleettest.Credentials(t, scopes...), fleettest.Expect,
	httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

Each admitted key request spends one token of httpwire's key rate. `httpserver.KeyedRate` holds 40 by default and adds 20 a second, so a test that admits one key on more than 40 rows at once passes `httpwire.WithKeyRate` a limiter with a larger `Burst`.
