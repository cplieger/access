# Guarding your own routes

The `access/gate` package guards the routes of your own app with an `access.Authenticator`. You describe every route in one table, each row with its class, and give one handler per row. The gate answers every refusal through your `access.ErrorWriter`, with the same codes and the same `WWW-Authenticate` challenge as the auth routes. It imports only `access` and the standard library, so an app that guards an API links no passkey or OIDC code.

```go
g, err := gate.New(gate.Config{Authenticator: authn, Errors: writeError}, []gate.Route{
	{Name: "me", Method: http.MethodGet, Path: "/api/me", Class: gate.Session},
	{Name: "notify", Method: http.MethodPost, Path: "/api/notify", Class: gate.Key, Right: "notify"},
}, map[string]http.Handler{"me": me, "notify": notify})
```

`New` returns an error, and never panics, for a table it cannot serve exactly:

- a nil `Authenticator` or `Errors`;
- an empty or repeated `Name`;
- a `Method` other than GET, POST, PUT, PATCH or DELETE;
- a `Path` that does not start with `/`, is not clean, names a host, ends in `/`, holds `{$}` anywhere but the root row `/{$}`, or has a segment that does not percent-decode, holds a space or a letter outside ASCII, or decodes to `.`, `..` or text holding `/` or `\`, since such a row could match only paths the gate refuses ([Matching](#matching));
- two rows with one method and path, or patterns `http.ServeMux` refuses to register together;
- a `Right` on a `Public` row, or one that is not a single [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) scope-token (printable ASCII other than space, `"` and `\`);
- a `Right` that `account.Config.Rights` does not list, once `account.New` has run with the same `Authenticator`;
- `Passive` on a `Public` row;
- a row with no handler, or a handler with no row.

The gate serves its rows and nothing else. A route with no row cannot be reached through it.

## The classes

Every class but `Public` runs `Authenticator.Authenticate`, under `access.Passive` when the row sets `Passive`, so a polling route verifies a session without counting as activity. No principal passes a class implicitly: a custom verifier's principal has no right, so it passes only an `Either` row that asks for none, and your handler decides the rest. Only once the row's class admits an API key does the gate record the key's use (`Authenticator.RecordUse`), so a key a row refuses changes nothing, a rotated key's overlap included, and a refusal by the route's own handler after that keeps the record; a failed first-use write while the previous secret still verifies is answered 503 `accounts_unavailable`.

| Class | Admits | Refuses |
| --- | --- | --- |
| `Public` | every request, with nothing read | nothing. A revoked or unknown credential reaches it as no credential does |
| `Session` | a full session, with the right when the row names one | anything else: 403 `person_required`. A session without the right: 403 `auth_right_required` |
| `Key` | an API key, with the right when the row names one | a principal that is not an API key: 403 `auth_key_required`. A key without the right: 403 `auth_right_required` |
| `Either` | a session, an API key or another principal, with the right when the row names one | anybody without the right: 403 `auth_right_required` |

A row asks `Principal.May` for its `Right`. An owner has every right, another person what was ticked for them, and a key what was ticked for it and its user has too. The bypass principal has every right, and passes a `Session` or `Key` row no more than anybody without a session or a key does. The right is one your app lists in `account.Config.Rights` ([Rights](configuration.md#rights)). Build the gate after `account.New`, and `gate.New` refuses a row with a right that is not in the list. An app without `account` has no list, and there the gate takes every name.

Every authenticating row also answers a credential `Authenticate` refuses, mapped by `access.ErrorFor`: 401 `auth_required` with no credential, for one your custom verifier refuses and for the session of a disabled person, `auth_session_expired` for a session cookie whose session is gone, `auth_key_invalid` for a refused API key, 403 `auth_https_required` for a plain request, before the origin check and before a credential is read, unless it is [an API key at home](plain-http.md#an-api-key-at-home), and 400 `auth_mixed_credentials` for a request carrying both the session cookie and a Bearer credential, or two `Authorization` lines ([A cookie and a key on one request](#a-cookie-and-a-key-on-one-request)). A store failure is 503 `accounts_unavailable` with `Retry-After: 5`, logged at WARN. An error `ErrorFor` does not map to one of these codes, which only a custom verifier returns, is 503 `accounts_unavailable` too, logged at ERROR, and when it carries the request's own ended context it is the client walking away, logged at DEBUG. Each line names the route and the error's Go type as `error_type`, never the error's text, which a store driver fills with connection strings. The gate writes these lines to `Config.Logger`, which is `slog.Default()` when nil. It does not use the `Authenticator`'s `Logger`, so pass the same logger to both. The handler never runs for a refused request. The auth routes admit through the same code: the plain refusal, `Authenticate` under `Passive`, this mapping, its log lines and the refusals it audits are one implementation, so a gate row and an `accesshttp` route answer each principal alike.

API keys are read from the `Authorization: Bearer` header only.

A `Session` or `Either` row whose method is not GET refuses a plain request with 403 `auth_https_required` first, unless it is [an API key at home](plain-http.md#an-api-key-at-home), then checks that the request came from your app's own origin, as every unsafe auth route does, and refuses any other with 403 `auth_cross_origin` before its credential is read. It passes a request carrying `Sec-Fetch-Site: same-origin`, which every current browser sends on a same-origin fetch ([Fetch Metadata](https://www.w3.org/TR/fetch-metadata/)), and refuses `same-site`, `none` and `cross-site`. With no `Sec-Fetch-Site`, it passes one `Origin` header equal to an origin `Config.Origins` answers, compared by scheme, host and port after `urlform.ParseOrigin` folds case and drops a default port ([RFC 6454 section 5](https://www.rfc-editor.org/rfc/rfc6454#section-5)); with `Config.Origins` nil, none does. An app that runs `account` sets `Config.Origins` to `Service.Origins`, so its rows admit the origins the auth routes admit ([Rules](configuration.md#rules)). A request carrying neither header passes only with an `Authorization: Bearer` credential, which a browser never attaches by itself, so a client outside a browser that sends a key needs no header; one that writes through the session cookie sends `Sec-Fetch-Site: same-origin`. A `Key` row admits no session, so it needs no check.

An admitted request runs its handler with the principal in its context: `gate.Principal(r.Context())` returns it, and reports false on a `Public` row.

A handler that refuses the request itself, such as a person asking for another person's file, answers with `gate.Refuse(w, r, e)` and returns. It records the refusal and answers it in one call, so the two cannot diverge: `Config.Audit` gets a `gate.forbidden` event first ([The audit](#the-audit)), then your `ErrorWriter` gets `e` behind the same `Cache-Control: no-store`, challenge and `Retry-After` headers as every gate refusal. Where only the content of a request shows that it needs a second right, refuse with `access.RightRequired(right, nil)`, which names it. `Refuse` panics on a request no gate row served, a wiring fault the first such request shows.

## A cookie and a key on one request

A request carrying both a cookie of the session's name and an `Authorization` header of the Bearer scheme is refused on every authenticating row with 400 `auth_mixed_credentials` and `WWW-Authenticate: Bearer realm="R", error="invalid_request"`, as [RFC 6750 section 2](https://www.rfc-editor.org/rfc/rfc6750#section-2) allows one way of sending a token per request. So is a request carrying two `Authorization` lines, of any scheme, with or without the cookie, since the field holds one credential ([RFC 9110 section 11.6.2](https://www.rfc-editor.org/rfc/rfc9110#section-11.6.2)): it is never read as a request that sent no key. `Authenticate` refuses it with `access.ErrMixedCredentials` after the plain-request check and before the bypass and every verifier, whatever either value is: an unknown or empty cookie, a second cookie of the same name, a key no store holds and a Bearer value for your custom verifier are all refused, so neither credential is read and neither can choose the principal. A browser tool that tests a key with `fetch` sets `credentials: "omit"`, or the page's cookie goes along and the request is refused. A `Public` row reads neither credential and serves the request. Every `accesshttp` route reads the session cookie, its public ones included, so each refuses the pair the same way before it reads either: `authLogout` ends no session, and the single sign-on callback, `authOIDCCallback`, signs no one in.

## Matching

The gate registers each row on its own `http.ServeMux` as `METHOD PATH`, so the precedence between rows is ServeMux's: `GET /files/upload` wins over `GET /files/{name}`, and `POST /files/upload` is its own row. A GET row also answers HEAD. The gate then answers, in order:

1. A path that is not canonical, such as `//x` or `/a/./b`, gets 404 `not_found` with no `Location`, so ServeMux's redirect never runs. So does a path with a segment that percent-decodes to `.` or `..`, such as `/a/%2e%2e/b`, or to text holding `/` or `\`, such as `/files/a%2Fb` or `/files/a%5Cb`: ServeMux matches the segment as written and would hand a `{name}` wildcard `..` or `a/b`. An escape of any other character, such as `/files/%74ools`, only spells the same path ([RFC 3986 section 6.2.2.2](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2.2)) and reaches the row decoded.
2. A request a row matches is served by that row.
3. A path some row has under another method gets 405 `method_not_allowed`, with `Allow` listing those methods, and `HEAD` beside `GET`.
4. Anything else gets 404 `not_found`.

Every refusal goes through your `ErrorWriter`, with `Cache-Control: no-store`. The gate never answers with ServeMux's own 307, 405 or text body.

## Mounting

The gate is not your top mux. Mount it on your own `http.ServeMux` beside the auth routes, at as many patterns as you like, with no prefix stripped: a row's `Path` is the full request path. One gate mounted at `/api/` and at `/metrics` serves both sets of rows from one table. Your shell page, static files and health check stay on your own mux.

```go
mux.Handle("/api/", g)
mux.Handle("/metrics", g)
```

Mount the gate on patterns with no method. Under a method-qualified pattern such as `GET /metrics`, your mux answers a POST with its own text 405 before the gate runs, where the gate would answer `method_not_allowed` through your `ErrorWriter`.

Your mux cleans a path before the gate sees it. A non-canonical path under the mount, such as `/api//items`, and the bare prefix `/api` for an `/api/` mount, get your mux's 307 to the cleaned path. The target is canonical and goes through the gate again, and a redirect grants nothing. The gate's own 404 for a non-canonical path applies when it is mounted where nothing cleans the path first, such as behind `http.StripPrefix` under another router. Your mux leaves a percent-encoded segment as it is, so a segment that decodes to a dot segment or holds a separator reaches the gate under any mount and gets the gate's 404.

The gate never serves the auth routes, so nothing authenticates an auth route twice, and it does not touch first-user setup.

## The codes

`gate.Codes(route)` lists every code a row can answer, in `access.Codes()` order, and `gate.MountCodes()` what the gate answers outside any row, which is `not_found`. Your app's error union is every row's `Codes` and `MountCodes()`.

- Every row: `method_not_allowed`.
- Every row but `Public`: `auth_required`, `auth_session_expired`, `auth_key_invalid`, `auth_https_required`, `accounts_unavailable` and `auth_mixed_credentials`.
- `Session`: `person_required`, `auth_right_required` with a `Right`, and `auth_cross_origin` when its method is not GET.
- `Key`: `auth_key_required`, and `auth_right_required` with a `Right`.
- `Either`: `auth_right_required` with a `Right`, and `auth_cross_origin` when its method is not GET.

## The challenge

Before your `ErrorWriter` runs, the gate calls `Authenticator.Challenge` with the refusal, so every 401 carries a `WWW-Authenticate` header, where `R` is `Config.Realm`:

- `auth_key_invalid`: `Bearer realm="R", error="invalid_token"`, the only answer that tells a client to discard its token;
- `auth_right_required`: `Bearer realm="R", error="insufficient_scope", scope="S"`, where `S` is the right that is missing;
- `auth_mixed_credentials`: `Bearer realm="R", error="invalid_request"`, [RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)'s code for a request that sends its token more than one way;
- every other 401, and `auth_key_required`: `Bearer realm="R"`, as [RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3) gives a request that carries no Bearer token.

Your `ErrorWriter` adds any header of its own, such as a `Link` to your API description.

## The audit

Set `Config.Audit` to receive one `access.AuditEvent` for each refusal of a presented credential and for each refusal your handlers make through `gate.Refuse`. It is called synchronously, before your `ErrorWriter` runs, so a limiter of failed attempts by client can count from it. The gate itself does not rate-limit: a 256-bit key cannot be guessed.

`gate.failure` (`gate.KindFailure`) is a 401 for a credential that was presented. Its `Reason` is one of:

| Reason | The credential |
| --- | --- |
| `key_unknown` | a Bearer value no stored key has as either secret |
| `key_expired` | an API key at or past its `ExpiresAt` |
| `key_retired` | a rotated key's previous secret, once its overlap has ended or the new secret has been used |
| `key_paused` | a paused API key, or one made by a key that is paused |
| `account_disabled` | a key or session whose user is missing or disabled |
| `provider_withdrew` | an API key whose user the single sign-on provider lets in no more, until they sign in through it again |
| `session_expired` | a session cookie past its limit |
| `session_unknown` | a session cookie no stored session has |
| `old_cookie` | a session cookie from before the last change, after the new one was in use: the session ended ([The cookie changes once an hour](configuration.md#the-cookie-changes-once-an-hour)) |
| `credential_invalid` | a credential your custom verifier refused |

`key_retired` lasts until the store clears the previous secret, which the account sweep does once it can no longer verify, or until the key is rotated again. After that the old secret is `key_unknown`. `key_expired` is also the reason `account` refuses to rotate an expired key with, since both name the same fact.

`gate.forbidden` (`gate.KindForbidden`) is a 403. Its `Reason` is `person_required`, `key_required` or `right_required` for a principal the row's class refuses. A refusal your handler makes through `gate.Refuse` is a `gate.forbidden` event too, whatever its status, a 404 that hides another person's record included; its `Reason` is the one you give, or your code without the `auth_` prefix when you give none, and on a `Public` row it names no principal.

On both kinds, `Method` is `access.MethodAPIKey` for a Bearer key, your custom verifier's own method for its principal, the bypass method for the bypass principal, and empty for a session cookie. `KeyID` and `UserID` are set when the gate knows them, a `gate.forbidden` event for a session names it by `SessionID`, and `IP` is the client address `Authenticator.ClientAddr` resolves.

A request with no credential, a plain request refused with `auth_https_required`, also one whose API key [may do too much for it](plain-http.md#an-api-key-at-home), a request carrying more than one credential (`auth_mixed_credentials`), a cross-origin request refused with `auth_cross_origin`, a path no row has (404) or a method its rows do not serve (405), and a 503 send no event, so neither a store outage nor a TLS proxy missing from your trusted proxies shows in your audit as refused credentials. Each of these but the 503 and the key that manages is refused before any credential is read, and your request log records it with its status and code. The log names that key in a WARN, `access.api_key.sent_in_clear`.

A 401's reason is for your records only. A client sees `auth_key_invalid`, `auth_session_expired` or `auth_required`, with an empty `Reason` but for `old_cookie`, and an unknown key, an expired key and a retired previous secret get byte-identical answers, so a refusal never tells a key holder which keys exist.
