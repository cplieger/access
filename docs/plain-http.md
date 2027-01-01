# HTTPS only

People sign in over HTTPS alone: no password, temporary password, setup token, code, passkey assertion or session cookie is read from a request that crossed the network in clear, and access issues no credential in a response to one. An API key works over plain HTTP from your home network, where your app allows it ([An API key at home](#an-api-key-at-home)), and nowhere else. This page says what a plain request still gets, how to keep an admin's way in when your reverse proxy is down, and what a sign-in screen learns. Read it before you put access behind a proxy or serve an app's own port.

A request is plain when the `ClientAddr.Secure` your resolver answers is false, and secure when TLS ended at your server or at a proxy you trust ([Authenticator configuration](configuration.md#authenticator-configuration)). `account` reads the same fact from `Client.Secure` and `Principal.Secure`, so a `Client` or `Principal` you build without `Secure` is plain and is refused.

## What a plain request gets

- `Authenticate` refuses every plain request but such an API key's with `access.ErrHTTPSRequired`, 403 `auth_https_required`, before the bypass and before any verifier: it reads no session, writes no activity and revokes nothing ([Session cookie](configuration.md#session-cookie)). Every authenticating row of the gate answers it to them, and every cookie is `__Host-<Name>` with Secure, so a browser never sends one over plain HTTP.
- Every `accesshttp` route but `authState` and `authKeySelf` answers a plain request 403 `auth_https_required` before it reads its body, its session or its key, sets no cookie and calls no identity provider; its `Codes` list the code. `authLogout` is refused too, so a session cookie sent in clear ends nothing. The refusal comes before the origin check an unsafe route and an unsafe gate row run ([The classes](gate.md#the-classes)), so any other plain request that does not prove its origin gets `auth_https_required` too. `authState` answers what the sign-in screen needs (below), and no route reads a plain request's session or device cookie, so `State` gets a `Client` with neither.
- Every `account` operation that takes a `Client`, a `Principal` or an `Actor` refuses a plain one with `access.ErrHTTPSRequired` before any other check, limiter charge or store read, so a refused plain request costs nothing and its answer does not depend on its input. An operation that takes both a `Client` and a `Principal` needs both to be secure. `State` is an exception, `KeySelf` serves an API key, and `Logout` takes only a token hash, so its caller decides the transport. An `OutOfBand` actor has no transport and is never refused; the zero `Actor` and the zero `Principal` read plain.

`accesshttp` and the gate translate `access.ErrHTTPSRequired` into the code and keep no table of their own. A plain request refused before its credential is read is never counted as a failed sign-in and sends no audit event, so a TLS proxy missing from your trusted proxies does not lock anyone out. An API key at home is read, so one that is not valid sends the event it sends over HTTPS.

## An API key at home

A script or a widget at home often cannot trust your app's own certificate. Let it send its key over plain HTTP:

```go
check := httpserver.NewForwarderCheck()
locality := account.Locality{Forwarder: check.IsForwarder}

authn, err := access.New(account.AuthStore(store), access.Config{PlainKeys: locality.Local /* ... */})
gate := httpserver.GateConfig{HomeKeys: true /* ... */} // the HTTP port hands such a request on
```

A request is taken then when all of this holds:

- It comes straight from a machine of the home network ([Local clients](configuration.md#local-clients)), not through a proxy and not from the internet.
- It carries the key as `Authorization: Bearer`, and no cookie of access beside it, the session's and its companions'.
- The key may not manage people, API keys or backups, and may not set up the sign-in. One with `users`, `api_keys`, `sign_in` or `backups` gets 403 `auth_https_required` with the reason `key_manages`. It has crossed the network in clear by then, so its owner deletes it and makes a new one. Only the script sees this answer: the log names the key in a WARN, `access.api_key.sent_in_clear`.
- The call takes no secret. On a row of your [httpwire table](accesswire.md) whose request can hold one, such as a provider's password, the key gets 403 `auth_https_required` with the reason `secret_in_clear`. httpwire finds such a row by its types. Set `Access.TakesSecret` by hand where no type shows the secret, as in an upload or a plain string, and on a row whose answer shows a new credential, such as a feed's. An app that guards its calls with [`gate`](gate.md) alone answers such a call itself: where `Principal.Secure` is false, pass `access.ErrSecretNeedsHTTPS` through `access.ErrorFor` to `gate.Refuse`.
- The call asks people for no recent sign-in. Such a row of your httpwire table takes keys over HTTPS alone.

The key can do what it can do over HTTPS on your app's own calls, reading and writing. `Principal.Secure` is false, so nothing about accounts, sign-ins and keys answers it but `authKeySelf`, which says what the key may do.

Whoever listens in on your home network can read such a key and use it until you delete it. Give it the few rights it needs and an end.

A script on the server itself reaches a published port of Docker by the bridge's gateway when it calls the server's address, and is refused, since a gateway can stand for anybody. It uses HTTPS. A container on the same Docker network calls yours by its name.

## A page opened without encryption

Wrap the handler of your app's pages in `Handler.SecurePages`. A browser that opens a page over plain HTTP then gets one sentence, "This app needs HTTPS", and a link to your app's address, in place of a page on which nobody can sign in:

```go
mux.Handle("/", auth.SecurePages(pages)) // auth is the *accesshttp.Handler
```

The link is `Rules.HTTPSOrigin`, or the first of `Rules.Origins` without it, and never anything from the request. With neither set, the page says that an admin sets the address in the settings of the app, so put that field there. A browser that already shows `https` gets the page too when your TLS proxy is missing from the trusted proxies: the page says so, and the log names the proxy's address in a WARN. An API call, a script and a write are no page: they reach your handler and get `auth_https_required`, unless it is an API key at home. An app without sign-in does not wrap its pages.

## Your app's own port

Serve your app's own port over HTTPS too, with a self-signed certificate when it has no other. That is the admin's way in while the reverse proxy is down: `https://<address>:<port>`, past the browser's certificate warning, signs in as the proxy's address does. A client elsewhere that reached the app over plain HTTP moves to an HTTPS address.

Set `Rules.HTTPSOrigin` to the address you want a plain visitor sent to, and list your app's other public addresses in `Rules.Origins`. `Rules.Validate` checks only their form. Both are origins an unsafe request may name in its `Origin` header when its browser sends no `Sec-Fetch-Site` ([Rules](configuration.md#rules)); they grant nothing else.

## What the screens learn

`Service.State(ctx, c)` takes the request's `Client` and answers what the sign-in screen can offer over that transport. `accesshttp` serves it as `authState`'s `StateResponse`:

- `secure` is the request's `Client.Secure`.
- `setup_required` says that nobody has set the app up, and `setup_token_required` that this client needs the setup token for it ([Local clients](configuration.md#local-clients)).
- `passkeys` says whether they are offered and admitted over this transport, so it is false over plain HTTP. `https_required` lists `password` there, so show no password field.
- `oidc_provider` is the single sign-on provider's display name, the mapped `oidc.Config.Name`, present whenever single sign-on is wired and its provider is built, over either transport. It names the provider and does not say single sign-on is offered: the provider button shows only when `oidc_provider` is present and `https_required` does not list `oidc`. When `oidc_provider` is absent, copy says "single sign-on".
- `oidc_unreachable` is the name of a provider that is set up and cannot be reached now. Say so where the button would be. The app tries again by itself.
- `https_required` lists what HTTPS would add, from `password`, `setup`, `passkeys` and `oidc` in that order: only a method the app offers, and `setup` only while setup is still required. It is `[]` on a secure request.
- `https_origin` is `Rules.HTTPSOrigin` on a plain request when the app set one, so the screen can link to the HTTPS address. On the screen it is a link only ([Rules](configuration.md#rules)).

Behind `SecurePages` no screen is ever served over plain HTTP. A plain screen of an app without it shows no form: it says "This app needs HTTPS" and links to `https_origin` when present. The browser client [`@cplieger/access`](../web/README.md) sends no request from a page served over plain HTTP, `state()` included, since the app's transport may add a credential to it: there the screen shows the message without the link. `looksLikeTemporaryPassword` in [`@cplieger/access`](../web/README.md) lets a screen refuse to send a value it recognises as a temporary password ([Keeping it off plain HTTP](totp.md#keeping-it-off-plain-http)).

## Recent auth and the fresh sign-in

An action that needs recent auth, such as `authPasswordSet`, answers 403 `auth_recent_auth_required` once the session's sign-in is older than `Rules.RecentAuth`, and the client asks for a step-up. `access.RequireRecentAuth` and `access.RequireRecentFullAuth` refuse a principal whose `Secure` is false, one an app's own code built, with `access.ErrHTTPSRequired`, so plain HTTP never satisfies a recent sign-in ([Guards](primitives.md#guards)).

A fresh sign-in replaces the session its request presented. `accesshttp` puts the hash of the session cookie it read in `Client.Presented`, and a full sign-in deletes that session before it counts the user's sessions against `Rules.MaxSessionsPerUser`, whatever account the session belongs to. Its `session_revoked` entry, under that session's account, carries `signed_in_again` ([The security log](security-log.md)). The user then holds one session for that browser, a session on another device survives the limit, and signing in as another account on that browser signs the previous one out of it. An app that calls `account` directly sets `Client.Presented` the same way, from `CookieConfig.ReadCookie`.

## Sessions signed in over plain HTTP

No session is made over plain HTTP, so a session records no transport. An earlier release could sign one in over plain HTTP; the upgrade to this release deletes those sessions before the app serves it ([Upgrading](migrating.md#2-delete-the-sessions-signed-in-over-plain-http)).
