# HTTPS only

access takes no credential over plain HTTP: no password, temporary password, setup token, code, passkey assertion, session cookie or API key is read from a request that crossed the network in clear, and none is issued in a response to one. This page says what a plain request still gets, how to keep an admin's way in when your reverse proxy is down, and what a sign-in screen learns. Read it before you put access behind a proxy or serve an app's own port.

A request is plain when the `ClientAddr.Secure` your resolver answers is false, and secure when TLS ended at your server or at a proxy you trust ([Client address](configuration.md#client-address)). `account` reads the same fact from `Client.Secure` and `Principal.Secure`, so a `Client` or `Principal` you build without `Secure` is plain and is refused.

## What a plain request gets

- `Authenticate` refuses every plain request with `access.ErrHTTPSRequired`, 403 `auth_https_required`, before the bypass and before any verifier: it reads no session, writes no activity and revokes nothing ([Session cookie](configuration.md#session-cookie)). Every authenticating row of the gate answers it, and every cookie is `__Host-<Name>` with Secure, so a browser never sends one over plain HTTP.
- Every `accesshttp` route but `authState` answers a plain request 403 `auth_https_required` before it reads its body, its session or its key, sets no cookie and calls no identity provider; its `Codes` list the code. `authLogout` is refused too, so a session cookie sent in clear ends nothing. The refusal comes before the origin check an unsafe route and an unsafe gate row run ([The classes](gate.md#the-classes)), so a plain request that does not prove its origin gets `auth_https_required` too. `authState` answers what the sign-in screen needs (below), and no route reads a plain request's session or device cookie, so `State` gets a `Client` with neither.
- Every `account` operation that takes a `Client`, a `Principal` or an `Actor` refuses a plain one with `access.ErrHTTPSRequired` before any other check, limiter charge or store read, so a refused plain request costs nothing and its answer does not depend on its input. An operation that takes both a `Client` and a `Principal` needs both to be secure. `State` is the one exception, and `Logout` takes only a token hash, so its caller decides the transport. An `OutOfBand` actor has no transport and is never refused; the zero `Actor` and the zero `Principal` read plain.

`accesshttp` and the gate translate `access.ErrHTTPSRequired` into the code and keep no table of their own. A plain request is never counted as a failed sign-in and sends no audit event, so a TLS proxy missing from your trusted proxies does not lock anyone out.

## Your app's own port

Serve your app's own port over HTTPS too, with a self-signed certificate when it has no other. That is the admin's way in while the reverse proxy is down: `https://<address>:<port>`, past the browser's certificate warning, signs in as the proxy's address does. An owner who has lost every way in signs in there with a temporary password from your admin socket; with password sign-in off, `Service.RecoverOwner` turns it back on in the write that issues it ([Owners](identity.md#owners)). A client that reached the app over plain HTTP, a LAN script or a Prometheus scraper with an API key included, moves to an HTTPS address.

Set `Rules.HTTPSOrigin` to the address you want a plain visitor sent to, and list your app's other public addresses in `Rules.Origins`. `Rules.Validate` checks only their form. Both are origins an unsafe request may name in its `Origin` header when its browser sends no `Sec-Fetch-Site` ([Rules](configuration.md#rules)); they grant nothing else.

## What the screens learn

`Service.State(ctx, c)` takes the request's `Client` and answers what the sign-in screen can offer over that transport. `accesshttp` serves it as `authState`'s `StateResponse`:

- `secure` is the request's `Client.Secure`.
- `password_login` and `passkeys` are each offered and admitted over this transport, so both are false over plain HTTP.
- `oidc_provider` is the single sign-on provider's display name, the mapped `oidc.Config.Name`, present whenever single sign-on is wired and its provider is built, over either transport. It names the provider and does not say single sign-on is offered: the provider button shows only when `oidc_provider` is present and `https_required` does not list `oidc`. When `oidc_provider` is absent, copy says "single sign-on".
- `https_required` lists what HTTPS would add, from `password`, `setup`, `passkeys` and `oidc` in that order: only a method the app offers, and `setup` only while setup is still required. It is `[]` on a secure request.
- `https_origin` is `Rules.HTTPSOrigin` on a plain request when the app set one, so the screen can link to the HTTPS address. On the screen it is a link only ([Rules](configuration.md#rules)).

A plain screen therefore shows no form: it says "This app needs HTTPS" and links to `https_origin` when present. `looksLikeTemporaryPassword` in [`@cplieger/access`](../web/README.md) lets a screen refuse to send a value it recognises as a temporary password ([Keeping it off plain HTTP](totp.md#keeping-it-off-plain-http)).

## Recent auth and the fresh sign-in

An action that needs recent auth, such as `authPasswordSet`, answers 403 `auth_recent_auth_required` once the session's sign-in is older than `Rules.RecentAuth`, and the client asks for a step-up. `access.RequireRecentAuth` and `access.RequireRecentFullAuth` refuse a principal whose `Secure` is false, one an app's own code built, with `access.ErrHTTPSRequired`, so plain HTTP never satisfies a recent sign-in ([Guards](primitives.md#guards)).

A fresh sign-in replaces the session its request presented. `accesshttp` puts the hash of the session cookie it read in `Client.Presented`, and a full sign-in deletes that session before it counts the user's sessions against `Rules.MaxSessionsPerUser`, whatever account the session belongs to. Its `session_revoked` entry, under that session's account, carries `signed_in_again` ([The security log](security-log.md)). The user then holds one session for that browser, a session on another device survives the limit, and signing in as another account on that browser signs the previous one out of it. An app that calls `account` directly sets `Client.Presented` the same way, from `CookieConfig.ReadCookie`.

## The homelab drill

access's own tests run the path an owner takes on a homelab install, against the mounted routes and a store kept on disk, in every CI run. Every step is first sent to the app's port over plain HTTP, carrying the browser's cookies, and must be refused 403 `auth_https_required` with no cookie set and nothing written; then it is sent to the self-signed HTTPS port at the same IP address. The steps:

1. The sign-in screen over plain HTTP offers no form and links to `https_origin`. The admin socket writes the setup token to a private file with `Service.IssueSetupTokenFile`, and the owner sets up over HTTPS and enrols an authenticator app.
2. The app restarts, and the owner signs in from a new browser with the password and a code.
3. The owner loses every factor. The admin socket issues a temporary password, the owner chooses a new password with it, which signs nobody in, and then signs in with the new password. The spent temporary password is refused.
4. A stranger locks the password with 100 wrong guesses. The admin socket issues a temporary password with `KeepSecondFactor`, whose sign-in asks for the kept authenticator app before the owner chooses a new password.
5. Password sign-in is turned off and the owner has lost the authenticator app. `Service.RecoverOwner` refuses without the app's callback, then turns password sign-in back on through it in the write that issues the temporary password, and the owner chooses a new password.
6. The app restarts with its identity provider down, the provider from `oidc.NewLazyProvider` still unbuilt, and the owner signs in with the password.

A second run under `Rules.RequireSecondFactor` covers an owner who has lost both the authenticator app and the recovery code: the chosen password is written only with the new authenticator app the next step enrols. After both runs no log record, `ErrorWriter` error, audit event or security-log entry holds any password, token, ticket, code or secret the drill used. The drill first ships in v1.0.0-dev.31.

The browser client runs the same two drills against a real server: `web/testdata/drillserver` serves the mounted routes on a plain HTTP port and a self-signed HTTPS port over a store kept on disk, and takes the admin socket's requests on its standard input. `@cplieger/access`'s `createAuthClient` sends each step over both ports, as above, and the app restarts by stopping the server and starting it again on the same directory. After both runs no server log line, client refusal or the store's file at rest holds a drill secret.

## Sessions signed in over plain HTTP

No session is made over plain HTTP, so a session records no transport. An earlier release could sign one in over plain HTTP; the upgrade to this release deletes those sessions before the app serves it ([Upgrading](migrating.md#2-delete-the-sessions-signed-in-over-plain-http)).
