# OIDC sign-in

The `oidc` package signs a user in with an OpenID Connect provider. It verifies the provider's ID tokens with its own code on Go's standard library, and uses `golang.org/x/oauth2` for the code exchange and PKCE. This page explains how a flow travels from start to callback, what the provider must prove for a link, a step-up or an invite, which tokens and keys it accepts, and how outbound calls are bounded. Read it before you wire the start and callback routes yourself. The `accesshttp` package wires them for you.

## The provider

`oidc.NewProvider` takes an `oidc.Config`, runs discovery and fetches the provider's key set. `Config.Validate` requires a client ID, a `Name` and an `https` issuer and redirect URL. It also accepts `http` on a loopback host, such as a local test provider. `Name` is the provider's display name, which `Service.State` sends the sign-in screens as `oidc_provider` ([What the screens learn](plain-http.md#what-the-screens-learn)): it must pass `access.NormalizeDisplayName` at 64 code points (RFC 8266's Nickname profile), and the provider keeps the mapped form, so `"  Authelia  "` is shown as `Authelia`. `Scopes` defaults to `openid`, `profile` and `email`, and a list you set must include `openid`. `Validate` also checks that the largest flow cookie fits, as "The flow cookie" describes. It makes no request, and `NewProvider` calls it first, so every `ErrConfigInvalid` a configuration can earn comes from `Validate`: call it when an owner saves the settings, and show its error on the field it names.

Discovery reads the issuer with one trailing `/` removed, followed by `/.well-known/openid-configuration`, so an issuer such as `https://tenant.auth0.com/` works. The document's `issuer` must equal `Config.IssuerURL` exactly, trailing slash included.

A failed `NewProvider` matches exactly one of two errors, and neither names a URL.

`access.ErrOIDCDiscovery` means the provider could not be reached: the connection or TLS handshake failed, the client timed out, or the document or the key set redirected or answered with a status other than 200. A retry can succeed, so an app may retry on a short interval. A sign-in answers the same error when the UserInfo request for a claim that a rule reads fails ([What UserInfo adds](#what-userinfo-adds)). The error is an `*access.OIDCDiscoveryError` whose `Status` is the HTTP status of that answer, a redirect's included, and 0 when no answer came. Its text is `access: OIDC provider discovery failed`, followed by `: HTTP <status>` when there is one, and never holds a URL, host, port or the transport's text, so an app can log it or show it as it is. `errors.Is` still reaches the transport's error, such as `context.DeadlineExceeded` for a timeout.

`access.ErrOIDCProviderInvalid` means the provider answered with something access will not use. Retrying soon cannot help: show the error on the issuer field, and retry when the settings are saved or on a long interval, since the provider's administrator can fix their side. It covers:

- a document or key set over 1 MiB
- a document that is not one JSON object, or holds a duplicate member
- a document whose `issuer` is another issuer. Check the issuer URL, trailing slash included.
- a document whose `authorization_endpoint`, `token_endpoint` or `jwks_uri` is not an absolute `https` URL with a host and no user information. The error names the field. A loopback `http` endpoint is accepted only while the issuer is itself a loopback `http` URL.
- a document whose `authorization_endpoint` has a query holding a parameter of the authorization request access sends (`max_age`, `prompt`, `nonce`, `state`, `response_type`, `client_id`, `redirect_uri`, `scope`, `code_challenge` or `code_challenge_method`) in any case, or a query that does not parse. The error names the parameter. `golang.org/x/oauth2` adds the request's parameters to the endpoint's own query, so a provider could read the endpoint's copy in place of access's, such as a `max_age` access never checks. Any other parameter, a tenant's policy for example, is kept.
- a document whose `id_token_signing_alg_values_supported` shares no algorithm with the table below. When the field is absent, the provider's set is `RS256`, the OpenID Connect default.
- a key set that is not a JWK Set, or holds no usable key

`Config.Logger` receives the key set's warnings, described in "The key cache". When it is nil, each warning goes to `slog.Default()` as it is at that moment.

`oidc.Method(provider)` puts the provider into `account.Rules.OIDC`, which `Config.Rules` answers for each operation. A nil provider is single sign-on that is off now ([Account service](configuration.md#account-service)). An app that leaves the field unset links none of this package. A `Provider` does not change after `NewProvider` returns. When the settings change, build a new one and answer it from then on.

`oidc.Unreached(&cfg)` stands in `Rules.OIDC` for a provider that is set up and could not be reached yet. Nobody signs in through it, the sign-in page can name it, and whoever is linked to it keeps it as a way in when a save is judged. [`accesswire/signin`](signin-settings.md#the-login-service) does all of this for an app: it keeps the values, builds the provider in the background and tries again.

`provider.CheckClient(ctx)` asks whether the provider knows your client and its secret before anybody signs in, and `provider.Lists(scope)` says what its discovery document names.

## The flow cookie

A flow begins in one of `account`'s operations: `OIDCStart` for a sign-in, `OIDCStartLink` and `OIDCStartStepUp` from a session, `AcceptInviteOIDCBegin` for an invite, `OIDCStartConfirm` for the identity a pending-link cookie holds, and `OIDCStartRecover` for a recovery. Each builds the flow from its entry point, seals the flow's state, nonce and PKCE verifier into one cookie with what the flow is for, and returns the URL to send the browser to. Nothing is stored on the server. The cookie's name comes from your session cookie config through `session.Derive("oidc", http.SameSiteLaxMode)`, so it never collides with the session cookie. The begins and `OIDCFinish` always use its secure name, `__Host-<Name>_oidc` with Secure, because every OIDC route needs a secure request: over plain HTTP the browser drops the cookie and the flow fails closed. It is `HttpOnly` and expires after 10 minutes. It is `SameSite=Lax`, because the provider sends the browser back with a cross-site navigation.

`Config.FlowSealer` seals the cookie. When you leave it nil, each `Provider` gets its own ephemeral sealer, and a flow begun under one provider value cannot finish under a rebuilt one. If you rebuild providers while flows are in flight, pass one sealer that outlives them.

`Config.Validate` sizes the cookie, with the sealer and clock the provider will use, or an ephemeral sealer and the current time when they are unset: a sealed value's length depends only on what it seals. It refuses with `ErrConfigInvalid` a configuration whose largest flow the sealer refuses as too large, which also matches `access.ErrSealTooLarge`. It also refuses a configuration whose largest sealed flow plus the longest flow-cookie name a valid session cookie config gives passes 4096 bytes, the most a browser keeps. A long issuer, client ID or redirect URL is what pushes a flow past these limits, so a begin never refuses a flow for its size.

A begin refuses each of these before it sets any cookie:

- a redirect longer than `access.MaxOIDCRedirectBytes`, which is 512, with `access.ErrOIDCRedirectTooLong`
- a flow whose session ID, session digest, user ID, invite hash, subject and attempt do not fit its intent, with `access.ErrOIDCFlowInvalid`. `account` fills them from the entry point, so a link or step-up carries the principal's session, a SHA-256 digest of that session's stored token hash (at most 32 bytes) and its user, an invite the invite's stored hash, a confirm the pending identity's subject (1 to 255 printable ASCII characters, OpenID Connect Core 1.0 section 2) and the attempt it renews (at most 32 bytes), and no intent a field another intent needs.
- a request whose `Sec-Fetch-Site` header is present and is not `same-origin`, with `access.ErrOIDCFlowInvalid`

The redirect goes through `access.ValidateRedirectURI`, so an unsafe path becomes `/`.

A browser holds one flow cookie. A second begin in the same browser, in another tab for example, replaces the first flow's cookie, so only the flow begun last can finish; the other one's callback fails with `access.ErrOIDCFlowInvalid` and leaves the cookie, so the flow begun last still finishes. Every `accesshttp` begin, the sign-in's `authOIDCStartSignIn` (`POST {OIDCPrefix}/start/signin`) included, is a POST that proves its origin and answers the provider URL for the page to navigate to.

A sign-in or a sign-out also ends a flow in progress: `account.Service.EndPendingOIDC`, which `accesshttp` calls on every response that sets or clears the session cookie, clears the flow cookie beside the pending cookie, each in one `Set-Cookie` line, so a flow begun before the sign-in or sign-out cannot finish after it, and its callback answers `access.ErrOIDCStateLost`.

## The callback

Pass the callback query's `state`, `code` and `error` values to `account`'s `OIDCFinish` as an `access.OIDCCallback`, as `accesshttp`'s callback route does. The finish never reads the request URL. A parameter that RFC 6749, OpenID Connect or RFC 9207 defines for the response (`code`, `state`, `error`, `error_description`, `error_uri` and `iss`) may appear at most once (RFC 6749 section 3.1 and its erratum 5708). For a query that repeats one of them or holds a malformed one, `accesshttp`'s route passes an `access.OIDCCallback` with `Malformed` set and only its `state`, kept when it was sent once and well formed. It fails with `access.ErrOIDCFlowInvalid` before any token call, and a state that is the flow cookie's ends that flow and clears the cookie, as any other refusal of the flow's own callback does; a repeated state names no flow, so the cookie stays. Any other parameter, such as `session_state`, is ignored, repeated or not. An app with its own callback route decodes the same way, and passes `OIDCFinish` the principal the request's own credential verifies as, the zero `access.Principal` when none does, as [The session a link or step-up finishes on](#the-session-a-link-or-step-up-finishes-on) needs; `accesshttp`'s route authenticates the request itself and fails only when the store cannot answer. `OIDCFinish` first admits the request as `OIDCStart` does, and a refusal there neither reads nor clears the flow cookie. Past admission, the finish reads the flow cookie and takes these steps, clearing the cookie on every outcome but a state that is not the cookie's:

1. It opens the cookie. A cookie that is missing, forged, expired, duplicated, truncated or sealed under another key fails with `access.ErrOIDCStateLost`: the browser holds no flow to finish, so the person starts again. A cookie sealed by a provider with another issuer, client ID or redirect URL fails with `access.ErrOIDCFlowInvalid`. Either way the cookie is cleared.
2. It compares the state. A callback whose state differs fails with `access.ErrOIDCFlowInvalid` and leaves the cookie, since it is not the flow's (RFC 6749 section 10.12). A callback that then holds both a `code` and an `error` fails with `access.ErrOIDCFlowInvalid`, since a response carries one or the other (RFC 6749 sections 4.1.2 and 4.1.2.1). Only then does it read the provider's error, which becomes a `*access.OIDCProviderError` whose `Code` is one of the RFC 6749 codes or `other`. The `error_description` is never read.
3. It exchanges the code with the PKCE verifier. A failure is `access.ErrOIDCExchange`, and a failed call to the token endpoint is an `*access.OIDCExchangeError` matching it ("The exchange error").
4. It verifies the ID token's signature, as "Parsing a token" describes, then checks its claims, as "The ID-token claims" describes. A key set past its 7-day limit is `access.ErrOIDCKeysStale` ("The key cache"). A key set that a token's key needed and that could not be fetched again is that fetch's error ("The key cache"). A refused token is `access.ErrOIDCTokenInvalid`, a nonce that differs from the sealed one is `access.ErrOIDCNonceMismatch`, and a flow other than a sign-in without fresh authentication is `access.ErrOIDCStaleAuthentication`.
5. It asks the provider's UserInfo endpoint for what the token leaves out, as "What UserInfo adds" describes. An answer that a rule needs and that does not come is an `*access.OIDCDiscoveryError`.

When a link or step-up flow fails from step 2 on, `OIDCFinish` also answers the redirect it sealed, so the browser goes back to the page the flow began on. Before that, and for a sign-in, invite, confirm or recovery flow, the redirect is empty.

`accesshttp`'s callback route adds the failure's code to that target as `auth_error`, `Config.SignInPath` when the redirect is empty. `access.ErrOIDCStateLost` lands as `auth_error=auth_oidc_state_lost` (400): show it as a sign-in that expired or began in another browser, with a way to start again. Every value the route writes is in its descriptor's `Markers`.

## Linking, step-up and invites

A link holds an identity for the signed-in person to say yes to ([A link asks first](identity.md#a-link-asks-first)), a step-up proves the user again, an invite creates the account it names for the identity that signs in, a confirm renews the proof of a pending identity so it can be linked ([Confirming a pending identity](#confirming-a-pending-identity)), and a recovery holds the identity as the pending one for `LinkPendingOIDCByAdmin` without signing anyone in. Each needs proof that the person signed in at the provider during this attempt, rather than a silent single sign-on answer, so a shared browser's existing provider session cannot bind the wrong person. For every flow but a sign-in, the begin sends both `prompt=login` and `max_age=600`, the ten minutes a flow lives. The finish then requires an `auth_time` claim no earlier than the second the flow began, since `auth_time` counts whole seconds, and a missing or earlier one is `access.ErrOIDCStaleAuthentication`. OpenID Connect Core 1.0 section 2 makes `auth_time` required once `max_age` is sent, so a provider that omits it fails closed.

The check trusts the provider's signed `auth_time`: access cannot see the sign-in itself, so a provider that states a time after the begin without asking the person again passes it. The provider's clock and your app's must agree. A provider whose clock runs behind yours by more than the time a person takes to sign in states a time before the begin, and every such flow fails with `access.ErrOIDCStaleAuthentication`; keep both on NTP.

An invite's flow seals the invite's stored hash in the flow cookie and never sends it in the authorization request; `OIDCFinish` reads the invite by it at the callback.

### The session a link or step-up finishes on

A link or step-up finishes only under the session that began it: the same user, the same session and the token the session held at the begin, whose digest the flow seals. The callback decides by the session the browser sends with it.

- The flow's own session: a step-up commits at the callback, rotating that session's token by compare-and-swap on the token the request presented. A link writes nothing there: it holds the identity for that session, and `LinkPendingOIDC` commits it later, with the same rotation.
- Another session (someone signed in on the browser in between): `account.ErrSessionRequired` (`person_required`, landing on the flow's redirect), with nothing linked, rotated or sealed. A session rotated since the begin, by a password step-up for example, counts as another.
- A session cookie that does not verify: `account.ErrSessionGone`, with nothing written.
- No session cookie: `account.ErrSessionRequired` the same way. The provider's return is a cross-site top-level navigation, which carries a `SameSite=Lax` cookie and never a `SameSite=Strict` one ([RFC 6265bis section 5.2](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-5.2)), so `account.New` refuses a Strict session cookie while `Rules.OIDC` is wired.

A token the admission rule refuses is journalled against the flow's session and refused with `account.ErrNotAdmitted` at the callback. The commit reads `Config.Rules` and the provider again inside its transaction and decides admission there too, so a rule withdrawn while the write waited refuses it the same way. A link checks, at the callback and again when it commits, that the session's own sign-in time lies within `Rules.RecentAuth` before now (`access.ErrRecentAuthRequired` otherwise), so a session whose sign-in left the window between the begin and the commit links nothing.

`prompt=login` makes the provider ask, `max_age` makes it state when it did, and the `auth_time` check proves that it happened. `max_age` is not 0, because Authelia 4.39.0 to 4.39.28 then asks for the password again and again and never comes back ([its repair](https://github.com/authelia/authelia/pull/13828)). A provider that ignores `prompt=login` can answer from a sign-in of the last ten minutes. access refuses one from before the second the flow began with `access.ErrOIDCStaleAuthentication`, so there the person signs out at the provider first.

## The session's sign-in time

A session that single sign-on creates or steps up takes its sign-in time from the ID token's verified `auth_time`, when the person signed in at the provider, never from the time of the callback (OpenID Connect Core 1.0 section 2). A provider can answer a sign-in silently from a session it opened days ago, so that sign-in is not a recent one: the first action that needs a sign-in within `Rules.RecentAuth` answers `auth_recent_auth_required`, and the single sign-on step-up, which makes the provider ask again, refreshes the time.

- A token with no `auth_time` gives the session no sign-in time. It is stored as the zero time, never counts as recent, and the session views omit `auth_time`. A stated `auth_time` of `0` is the Unix epoch, a time like any other.
- A time ahead of now, within the 5-minute skew the claims allow, counts as now.
- Security log entries carry the time of the operation, not the provider's.

Each path takes its session's sign-in time from one place:

- A sign-in, an invite and a step-up: the `auth_time` of their own callback.
- The pending screen's create and its admin link, which make a new session: the `auth_time` of the callback that last set the pending cookie, a confirm's or the sign-in's that found no linked account.
- A link by the signed-in account (`LinkPendingOIDC`) that moves the session onto single sign-on: the `auth_time` of the provider sign-in behind the link. A link that leaves the session's method as it was keeps its sign-in time. Either way the session's own sign-in has to lie within `Rules.RecentAuth`, when the link begins, at the callback and in the transaction that writes the link.

## Outbound calls

Discovery, the key-set fetch, the token exchange and the UserInfo request all use `Config.HTTPClient`, or a default client when it is nil. The provider works on a copy, so your client is never changed. The copy differs from yours in two ways:

- A zero `Timeout` becomes 10 seconds. A negative one is refused.
- The transport is wrapped so that a response body past 1 MiB is refused, whether or not the response declares its length.

`Jar` and the transport's own dialer and TLS settings stay as you set them. A transport you pass that guards against server-side request forgery still sees every request.

No call follows a redirect, and none calls your `CheckRedirect`. For discovery and the key-set fetch, a redirect, or any answer other than 200, is a failed fetch whose body is never read. Every key-set request sends `Cache-Control: no-cache`, so a caching proxy cannot serve a stale set. For the token exchange, a redirect is never followed, since a 307 or 308 would send the code, the PKCE verifier and the client secret again to wherever it points (RFC 9700 section 4.12). `golang.org/x/oauth2` first sends the client's credentials in an `Authorization` header and, after any failed answer, a redirect included, sends the request once more to the same token endpoint with the credentials in the body. So a token endpoint that answers that second request with a token completes the exchange, and one that redirects both times fails it with `access.ErrOIDCExchange`. A provider whose token endpoint moved is configured with the final address, which its discovery document names.

### The exchange error

A failed call to the token endpoint returns an `*access.OIDCExchangeError`, which matches `access.ErrOIDCExchange` and holds two values:

- `Status` is the HTTP status of an answer read as an error: a status outside 2xx, a redirect among them, or a 2xx answer holding an OAuth `error` (RFC 6749 section 5.2). It is 0 when the call got no answer, its body passed 1 MiB, or a success answer could not be used.
- `Code` is the answer's `error` when it is one of RFC 6749 section 5.2's codes, `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type` or `invalid_scope`, `other` for any other value, and empty when the answer held none.

Nothing else from the call is kept: no `error_description`, `error_uri`, body, URL, request or transport error, since a provider can fill its answer with the code, the PKCE verifier or the client secret it received, and the transport error names the URL. Log the error as it is, or its two fields.

## Accepted algorithms

A token's header names one algorithm. The key that verifies it must be of that algorithm's key type and curve, and a key that carries its own `alg` must name that algorithm.

| `alg` | Key | Hash | Signature |
| --- | --- | --- | --- |
| `RS256`, `RS384`, `RS512` | RSA | SHA-256, SHA-384, SHA-512 | RSASSA-PKCS1-v1_5, as long as the modulus |
| `PS256`, `PS384`, `PS512` | RSA | SHA-256, SHA-384, SHA-512 | RSASSA-PSS with a salt the size of the hash, as long as the modulus |
| `ES256`, `ES384`, `ES512` | EC on P-256, P-384, P-521 | SHA-256, SHA-384, SHA-512 | `R` and `S` side by side, exactly 64, 96 or 132 bytes, never DER |
| `EdDSA` or `Ed25519` | OKP on Ed25519 | none | 64 bytes |

`EdDSA` and `Ed25519` name the same algorithm, so either header verifies under a key that names the other. Every other name, `none` and every `HS256`, `HS384` and `HS512` included, is refused, because a client secret is not a signing key here. The provider's set is the document's `id_token_signing_alg_values_supported` intersected with this table.

## Keys

`NewProvider` fetches the provider's JSON Web Key Set from `jwks_uri` and judges each key once. The rows apply in order, and the first that matches decides.

| The key | Result |
| --- | --- |
| an `RSA`, `EC` or `OKP` key that carries a private member: `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv` | the whole set is refused |
| more than 100 keys, or an entry of `keys` that is not an object | the whole set is refused |
| a key type or curve outside the table above, such as `oct`, Ed448, X25519 or secp256k1 | skipped |
| a required member that is missing or of the wrong type | skipped |
| `use` present and not `sig`, or `key_ops` present and without `verify` | skipped |
| `alg` present and not an algorithm of the table, or one of another key type | skipped |
| RSA with a modulus under 2048 or over 4096 bits, an even exponent, or one below 3 or above 2^31 minus 1 | skipped |
| RSA whose modulus has the fingerprint of the Infineon key generator flaw, CVE-2017-15361, whose private key can be recovered | skipped |
| EC whose `x` or `y` is not exactly 32, 48 or 66 bytes for its curve, or whose point is not on the curve | skipped |
| Ed25519 whose `x` is not 32 bytes, or encodes one of the curve's eight small-order points, under which one signature verifies any message | skipped |
| any other key | usable |

A key with no `use` and no `key_ops` is usable. A refused set, or one left with no usable key, fails `NewProvider`.

## Parsing a token

The finish checks the ID token in this order, and each refusal is `access.ErrOIDCTokenInvalid`:

1. The token is at most 64 KiB, holds only base64url characters and exactly two `.` separators. A five-part JWE is refused here.
2. Each part decodes as unpadded base64url with no stray bits, so only one encoding of a signature passes.
3. The header is a JSON object. `alg` is a required string, and `kid` an optional string. `crit` is refused in any form, `[]` and `null` included. A `typ`, when present, is `JWT` or `application/jwt`, in any case. `jku`, `jwk`, `x5u` and `x5c` are ignored, so a key is never taken from a token.
4. The header's `alg` is in the provider's set, before any key is chosen.
5. The candidate keys are the usable keys that fit the `alg` and, when the header has a `kid`, carry that `kid`. A key fits when it is of the algorithm's key type and curve and, when it carries an `alg`, names that algorithm. Each is tried in turn. A token without a `kid` tries every key that fits.
6. When no candidate verifies the signature, the key set is fetched again once, as "The key cache" describes, and the result after that is final.
7. The payload, decoded only now, is a JSON object.

Every JSON document the package reads, the header, the payload, the key set and the discovery document, must be valid UTF-8 with no duplicate member name at any depth, unread members included. Member names match case-sensitively.

## The ID-token claims

A required claim that is missing, or a claim of the wrong type, refuses the token before any claim is compared.

| Claim | Required | Rule |
| --- | --- | --- |
| `iss` | yes | a string equal to `Config.IssuerURL`, with the Google exception below |
| `sub` | yes | 1 to 255 ASCII characters with no control character |
| `aud` | yes | a string, or a non-empty array of strings, each equal to your client ID |
| `azp` | no | a string equal to your client ID |
| `exp` | yes | a time, and now is before it plus 5 minutes |
| `iat` | yes | a time no later than now plus 5 minutes |
| `nbf` | no | a time no later than now plus 5 minutes |
| `nonce` | yes | a string equal to the sealed nonce |
| `auth_time` | for every flow but a sign-in | a time no later than now plus 5 minutes, and for every flow but a sign-in no earlier than the second the flow began |
| `email`, `preferred_username` | no | a string |
| `email_verified` | no | a boolean, or the string `"true"` or `"false"` |

A time is a JSON number of seconds from 0 to 253402300799, the last second of the year 9999. Now is `Config.Now()`. A `null` reads as absent on `nbf`, `auth_time`, `email`, `email_verified` and `preferred_username`, and as the wrong type on every other claim the table names. A missing, `null` or non-string `nonce` is `access.ErrOIDCTokenInvalid`, and a different string is `access.ErrOIDCNonceMismatch`. The verified `auth_time`, when the person signed in at the provider, reaches `account` with the identity, `0` as the Unix epoch, and an absent one reaches it as unknown ([The session's sign-in time](#the-sessions-sign-in-time)). Any other claim, `name` among them, is never type-checked. The admission, multi-factor and rights rules read every claim whose value is a string, as one element, or an array of strings, as given, and no claim of another shape; they read `amr` only as an array and `acr` only as a string, the shapes OpenID Connect Core 1.0 section 2 gives them, and a token carrying either in another shape still verifies. `at_hash` is not checked: the access token comes in the same answer as the ID token, from the provider itself, and OpenID Connect Core 1.0 section 3.1.3.8 leaves the check to the client.

Google documents two forms of its ID tokens' `iss`. With `Config.IssuerURL` exactly `https://accounts.google.com`, a token whose `iss` is `accounts.google.com` is accepted too. The identity's issuer is always `Config.IssuerURL`, so both forms give one identity.

## What UserInfo adds

Many providers keep the ID token small and answer the rest at their UserInfo endpoint. Authelia, for example, puts neither the groups nor the name into the token by default. So once the token is verified, access asks that endpoint, when two things hold: the provider's discovery names one, and the token does not state the claim of `Rules.OIDCAdmission` or `Rules.Provisioning.RightsClaim`, or no name (a verified `email`, or a `preferred_username`). A provider that puts everything into the token is never asked. There is nothing to configure.

- **The request** is one `GET` with this sign-in's access token as a Bearer credential, through `Config.HTTPClient`, with no redirect and at most 1 MiB of answer. The token is used for nothing else and is never stored or logged.
- **An answer** is a 200 of one `application/json` object whose `sub` is exactly the ID token's (OpenID Connect Core 1.0 section 5.3.2). A signed answer (`application/jwt`) is not read, so do not register your client for one.
- **What counts from it** is what the token does not state, or states as `null`. An empty list and a claim of another shape in the token stand as they are. `email` and `email_verified` are taken together, so UserInfo never confirms an address of the token. `sub`, `iss`, `auth_time`, `amr`, `acr` and the other claims about the sign-in count from the ID token alone.
- **Without an answer** a claim that a rule reads is not known. The flow then fails as a provider that is down does: an `*access.OIDCDiscoveryError` with the status, 0 when no usable answer came, which lands on `auth_error=auth_oidc_provider_unavailable`. Nobody is refused by the rule, no right is taken, an invite stays unspent, and an identity that waits for a confirmation stays as it was. When only the name is missing, the flow goes on without one and access logs a warning on `Config.Logger`.

Google and Microsoft Entra answer no groups there. Entra sends them in the ID token once the app registration asks for them, and Google has them only in an API of their own, so name another claim, such as `hd`, in a rule for Google.

## Asking whether somebody is still there

`Config.LastingKeys` makes a sign-in ask for a key that outlives the person's stay at the provider: the scope `offline_access` where the discovery document lists it, or `access_type=offline` at Google. The provider answers with a refresh token (RFC 6749 section 1.5). `account` keeps it sealed, and [asks with it](identity.md#is-somebody-still-there).

A question is one refresh (RFC 6749 section 6), then UserInfo where the provider has it. The key is sent once per question, with the way of naming the client that worked at the sign-in. A new key is stored before the rest of the answer is read, since many providers take a second use of the old one for a theft. The new ID token has to be of the same issuer, client and person (OpenID Connect Core 1.0 section 12.2). A claim counts from UserInfo first, then from the ID token. While UserInfo cannot be reached the whole answer counts as none, since some ID tokens repeat what was true at the sign-in.

Where a provider refuses a sign-in because of the scope, the person sees once that it did not work. That browser's sign-ins go without the scope for a week (the cookie `__Host-<Name>_oidc_hint`), and the log has a warning. Kanidm and Casdoor show such a refusal on a page of their own: allow the scope there before you set `LastingKeys`.

### What the provider needs to be asked

| Provider | What to set there |
| --- | --- |
| Authentik | At the app's provider, tick the scope `offline_access` and the grant "Refresh token" |
| Authelia | Allow the scope `offline_access` for the client, and set the life of its refresh tokens to 30 days, since 90 minutes is the default. It shows its consent page at each sign-in then |
| Keycloak | Nothing, as long as people keep the role `offline_access`, which everybody has at first. Whoever has it not sees a failed sign-in once, and signs in once a week |
| Zitadel | At the app, tick the grant "Refresh Token". At the project, tick "Assert Roles on Authentication" if your rules go by roles |
| Pocket ID | Nothing. Choose the groups at the app if only some people may use it |
| Kanidm | Let the key live longer: `kanidm system oauth2 set-refresh-token-expiry <app> 2592000`, and `kanidm group account-policy auth-expiry <group> 2592000`, which counts for every app of these people |
| Rauthy | At the client, switch on the flow `refresh_token`, and set `refresh_token_lifetime = '30d'` in its configuration |
| Dex | A client of its own for each app, and any storage but `memory`. It does not say that somebody was deleted, so take them out of their group first |
| Casdoor | At the application, keep the grant `refresh_token` and set "Refresh token expire" to 720 hours. Add `offline_access` if the application has a list of scopes |
| Ory Hydra | It knows no people, so it says yes for everybody. A hook of your own (`oauth2.refresh_token_hook`) can ask your identity service. Set a rotation grace period of 60 seconds |
| Microsoft Entra ID | At the app registration, add the groups claim to the ID token, with "Groups assigned to the application". At the enterprise application, set "Assignment required" |
| Okta | At the app, tick "Refresh Token", and add the groups claim under "Sign On" |
| Auth0 | At the application, allow "Refresh Token". At the API, tick "Allow Offline Access". With rotation, set an overlap of 60 seconds |
| Google | Nothing. Each person sees its consent page once, and once more where the app had no key of them |

Give keys the longest life your provider has. A key that ran out while somebody was away costs them one more sign-in. Some providers end every key after a fixed time, however often it is used, such as Zitadel after 90 days and Auth0 after 30. That looks like a no: the person signs in again, and the API keys of an account the provider manages rest until then. Rauthy takes a key only once the access token has run out, so set a short life for its access tokens.

A few things a provider cannot tell your app, or tells wrongly:

- **Ory Hydra without a hook goes on saying yes** about somebody who has gone, and so does Dex with its own sessions switched on. Disable the account in the app too. Without them Dex gives no answer about somebody who was deleted, so they are out after a week.
- **Authelia says that somebody has gone by stating no name of them.** It states none while its LDAP server is down either. So that counts as a no once two questions in a row, an hour apart, bring no name.
- **Pocket ID lets a person untick `offline_access` on its page.** Then the key ends with their stay there, and they sign in to the app again each time it does.
- **Google gives a key at the first consent alone.** Where your app has none of somebody, their next sign-in in that browser asks for their consent again.
- **A wrong client secret** counts as no answer. Once it is right, the same keys work.

## The key cache

The key set read at `NewProvider` is cached and used until a fetch replaces it. A fetch happens in two cases:

- A token no cached key verifies fetches the set again and tries it once more. A provider's new key therefore verifies as soon as the provider publishes it. When that fetch fails, the token answers the fetch's error, never a key miss: an `*access.OIDCDiscoveryError` matching `access.ErrOIDCDiscovery`, whose `Status` is the provider's answer, for a key set that could not be fetched, or an error matching `access.ErrOIDCProviderInvalid` for one it refuses. Every sign-in that waited for that fetch answers the same, and the callback lands on `auth_error=auth_oidc_provider_unavailable`.
- A token that verifies from a set older than 24 hours starts a fetch in the background, and that sign-in does not wait for it.

Fetches share one gate, which allows at most one attempt every 60 seconds of `Config.Now()`, whatever starts it and whatever its result. The fetch at `NewProvider` does not count, so a key that rotates seconds after start verifies at once. A key that rotates within a minute of an earlier attempt verifies once the minute has passed, and the finish answers `access.ErrOIDCTokenInvalid` meanwhile, or that attempt's error where it failed. A clock that steps back opens the gate and the 24-hour age at once, and never makes a set stale.

Every sign-in waiting for a fetch shares one request, and none can cancel it. Each waiter still returns when its own request's context ends. Nothing runs in the background once a fetch ends, so a `Provider` has no `Close`.

A failed fetch keeps the last good set and logs a warning on `Config.Logger`, naming the error's Go type as `error_type`, never its text, and, for a provider that could not be reached, the answer's HTTP status as `status`, 0 when no answer came. Every key-set warning names the provider as `issuer`, `Config.IssuerURL`, never the key set's URL from the discovery document, whose path or query can carry a secret, and the warning about two keys sharing a `kid` names only its length, as `kid_length`, since a `kid` is the provider's own text. A set that holds no usable key counts as a failed fetch. When a failed fetch leaves a set older than 24 hours in use, a second warning says so, once per set, because a key the provider withdrew still verifies from it.

A set whose last good fetch was 7 days ago or more verifies nothing. Each token then starts a fetch through the gate, or waits on the one in flight, and while none succeeds the finish answers `access.ErrOIDCKeysStale`: a sign-in, link, step-up, invite, confirm or recovery through the provider lands on `auth_error=auth_oidc_provider_unavailable` until a fetch succeeds. Each failed fetch then logs one warning saying so, in place of the two above. This bounds how long a key the provider withdrew during an outage can verify (OpenID Connect Core 1.0 section 10.1.1: a provider can withdraw a key at any time), with one provider too. Sessions already signed in are not affected, because `access` verifies them from its own store, never with the provider's keys. The 7 days are fixed, not a setting. The fetch also logs a warning when two keys share a `kid` and fit one algorithm, and both are tried.

A key the provider retires keeps verifying from the cache until the first successful fetch after the set is 24 hours old, or an earlier fetch for an unknown key.

## Provisioning and usernames

While one of these rules reads a claim, access asks the provider for the scope of the same name, if the provider's discovery lists it and you left `Config.Scopes` unset. Authelia, for example, sends `groups` only to a client that asks for the scope `groups`. The client has to be allowed that scope at the provider, or the provider refuses the sign-in with `invalid_scope`. When neither the token nor UserInfo has the claim that `OIDCAdmission` or `Provisioning.RightsClaim` reads, access logs a warning that names the claim.

`oidc` holds no claim policy. `account.Rules.OIDCAdmission` admits a token whose claim holds one of `AllowedValues`, as a string or in an array of strings, at every sign-in, link, invite acceptance and step-up; a refused token is `account.ErrNotAdmitted`, decided before any account is looked up, so it answers the same whether the identity is linked to an account, to a disabled one or to none, in a single-user app too (OWASP Authentication Cheat Sheet, "Authentication and Error Messages"). Each refusal appends one `oidc_not_admitted` entry, naming the account only when the identity is linked to one; a link or step-up names the session's own user. `account.Rules.Provisioning` decides whether an admitted identity with no account may get one, and its zero value is off. An identity whose username is taken gets the pending link with a create offer, and `CreatePendingOIDC` creates the account under an address the person types. `OIDCFinish` holds a not-linked identity in the pending-link cookie for 10 minutes, sealed with `account.Config.PendingSealer`, and answers `account.ErrPendingTooLarge`, setting no cookie, for one that does not fit it; `PendingOIDC` shows it without its subject, and `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` read it themselves and clear it when they commit, or when it names another provider client or browser session ([The pending link](#the-pending-link)). An invite accepted by single sign-on needs no provisioning: the callback creates the account the invite names, linked to the identity, with the invite's role, and an invite whose name an account took since answers `access.ErrTokenInvalid`, as a spent one does ([Invites](identity.md#invites)). A single-user app accepts no admitted identity but the owner's: any other is `account.ErrInvalidCredentials`, with no pending link. [Identity and single sign-on](identity.md) explains admission, role sync and the SSO mode for an operator.

Under `account.SSOOnly` an unlinked account other than an owner's has no local sign-in to link from. An admin issues it a temporary password on the admin channel with `SetTemporaryPassword`, or with `AdminRelinkOIDC`, which unlinks a linked account and issues one in the same step; both run only for an `account.OutOfBand` caller. The person starts the recovery flow, `OIDCStartRecover` (`authOIDCStartRecover`, `POST {OIDCPrefix}/start/recover`, no body), admitted as `OIDCStart` is. Its flow has the provider sign the person in again, and its callback signs no one in and creates no account, whatever `Rules.Provisioning` says, so an identity a sign-in would provision still reaches the admin link: an identity the admission rule refuses is `account.ErrNotAdmitted`, one linked to an account `account.ErrOIDCIdentityTaken`, and any other becomes the pending identity with a fresh proof and no create offer, landing on `Config.SignInPath` with `oidc=not_linked`. A person who reached the pending link through a sign-in instead confirms the identity with the provider first ([Confirming a pending identity](#confirming-a-pending-identity)). The person then enters the account's name and that password on the pending link: `LinkPendingOIDCByAdmin` (`authOIDCLinkByAdmin`) links the identity, spends the password and signs in by OIDC. It never accepts the account's own password. A wrong name or password, an owner's name and any other mode answer one `account.ErrInvalidCredentials`, counted on the pending identity rather than the account; a pending cookie that does not open answers `account.ErrNotFound`.

A provisioned account takes its name from the email when `email_verified` is true, or else from `preferred_username`: `access.NormalizeUsername`, then at most `account.MaxUsernameLength` bytes. The email has to have the shape of an address, and a name from `preferred_username` need not. authentik states `email_verified` as `false` for everybody unless its administrator changes the email scope mapping, so people from there are named by their `preferred_username`. Once the name is taken, the person types an address. `suggested_username` offers one, the name with `+2` before its `@`, when the name is an address and leaves room for it. A claim the rule refuses gives no name and never falls back to the other one, and a provider that states neither claim gives none either: the identity then gets the pending link with a create offer and no suggested name.

### The pending link

The pending-link cookie holds the identity, the attempt each write names ([The attempt a write names](#the-attempt-a-write-names)), the name a page shows of it ([The name of a linked account](identity.md#the-name-of-a-linked-account)), the provider's `auth_time` and whether the flow made the provider sign the person in again, a provisioning offer, and the verified values of the claims `Rules.OIDCAdmission.Claim` and `Rules.Provisioning.RightsClaim` named at the callback, a claim the token lacked recorded as absent. It holds no rights. `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` decide on the rules as they stand when their write commits: the transaction that writes the account or the link reads `Config.Rules` and the provider again and decides there, so a reload published while the write waited on its store decides it. A rules source outside the store can still change between that read and the commit. The same holds for a sign-in that provisions an account and an invite acceptance at the callback:

- Provisioning turned off refuses a creation with `account.ErrProvisioningDisabled`, and a withdrawn invite with `access.ErrTokenInvalid`. Single sign-on turned off refuses with `account.ErrOIDCUnavailable`, and invalid rules with their `*account.RulesError`, each keeping the cookie.
- Carried claims the admission rule no longer admits refuse with `account.ErrNotAdmitted`, logged as `oidc_not_admitted`.
- A created account takes the rights the current rules give the carried claims, or the invite's as stored then, which the `Policy` is asked about (`OpCreateUser`, `ViaInvite`) in the transaction that consumes the invite; a refusal spends nothing.
- A rule that names a claim the cookie does not carry answers `account.ErrConfirmRequired` (`auth_oidc_failed`, reason `confirm_required`). A confirm carries what the rules read now.
- Claims too large for the cookie keep only the values the callback's rules list, which decide those rules as the whole claims do. A rule that changed since then answers `account.ErrConfirmRequired` too.
- A pending link of another provider, or of the same issuer under another client ID or redirect URL, reads as absent, `account.ErrNotFound`, and a submit clears it, also when the provider changed while the write waited. The pending read (`PendingOIDC`) writes no response, so it leaves the cookie. A cookie an earlier release sealed carries no binding and reads as absent too.

A refusal for the admission rule clears the cookie, and so does one that reads it as absent ([The browser session a pending link belongs to](#the-browser-session-a-pending-link-belongs-to)). Every other refusal keeps the cookie, so the person can try again within its 10 minutes. Claim values never appear in a log line, an error or a security-log entry.

### The browser session a pending link belongs to

The pending cookie also seals the provider binding, a SHA-256 over the issuer, client ID and redirect URL, and the browser session its callback ran in: a SHA-256 digest of the stored token hash of the session cookie the callback request carried, or none for a browser signed out. Every pending read, confirm and submit compares both with the request, and `LinkPendingOIDC` compares the session with the one the link commits on. A cookie of another provider client, or read beside another session cookie than the one it was set under, reads as absent, `account.ErrNotFound`, and a confirm or submit clears it. A sign-out or any sign-in in that browser ends the pending identity: every response that sets or clears the session cookie clears the pending cookie too, and a copy kept from before reads as absent beside any other session cookie than the one it was set under, so on a shared browser the next person cannot read, confirm, link or create from it (RFC 9700 section 4.7). `accesshttp` clears it on every such response. An app that writes the session cookie itself calls `account.Service.EndPendingOIDC(w)` on each sign-in, rotation and sign-out response, since a cookie set while the browser was signed out would otherwise read as current again once the browser is signed out once more. To link an existing account after such a sign-in, the person runs the session's own link flow (`OIDCStartLink`), which forces a provider sign-in as a confirm does.

The cookie lapses 10 minutes after the callback that set it, and every submit checks that again in its own transaction, so a submit that waited past the cookie's lifetime on a name lock, the hash budget or the store writes nothing and answers `account.ErrNotFound`, clearing the cookie. Nothing about a pending identity is stored: a copy of the cookie keeps its authority within those 10 minutes, after an unlink or an account's deletion too, and only someone who holds the browser's cookies, and so its session, has one. The cookie is HttpOnly, Secure and host-only (`__Host-`).

### The attempt a write names

Each provider sign-in that leaves a pending identity draws a random 128-bit attempt, sealed in the pending cookie and answered by `PendingOIDC` as `PendingLinkView.Attempt` (`attempt` on the wire, unpadded base64url). Every write on the pending identity takes it back: `CreatePendingOIDC`, `LinkPendingOIDC`, `LinkPendingOIDCByAdmin` and `OIDCStartConfirm` take an `account.PendingAttempt`, and their routes a required `attempt` member. A write naming another attempt than the cookie's, or none, answers `account.ErrNotFound` (404 `not_found`) before any other check, counts nothing, writes nothing and keeps the cookie, since it holds a newer attempt another page may show. So a page left open on one identity cannot link, create from or confirm the identity a later sign-in in the same browser left ("what you see is what you sign", OWASP Transaction Authorization Cheat Sheet). A confirm keeps the attempt, since it renews the same identity's proof; any other sign-in that leaves a pending identity replaces it with a new one. The confirm's flow cookie seals the attempt it began for, so when a sign-in in another tab left a new attempt for the same identity meanwhile, the confirm's callback answers `account.ErrNotFound` (`not_found`) and keeps the newer cookie, which only its own confirm renews. A body without the member, or with an empty one, is refused with 400 `invalid_body` and a `required` field at `attempt`. A pending cookie an earlier release sealed names no attempt and reads as absent, `account.ErrNotFound`.

### Confirming a pending identity

A link is permanent, so `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` take only a pending identity whose proof is fresh: its flow made the provider sign the person in again, the provider stated when (`auth_time`), and that time lies between `Rules.RecentAuth` before now and now (OpenID Connect Core 1.0 section 2), so a clock stepped back behind the confirm refuses it. Both links check freshness again in the transaction that writes the link, after any wait on a name lock or the hash budget. A time ahead of the callback counts as the callback's time, as in [The session's sign-in time](#the-sessions-sign-in-time). Any other proof answers `account.ErrConfirmRequired` (`auth_oidc_failed`, reason `confirm_required`) and keeps the cookie; a link from a session refuses it before anything is written. An admin link refuses a proof that is not fresh before it counts a sign-in attempt against the address or the identity or derives a hash, so the attempt that follows the confirm is still allowed; the address's request window is charged, as at every single sign-on operation without a session. A sign-in's callback never forces the provider to ask, so its pending identity is never fresh. A recovery's callback forces it, and a link's, so their proof is fresh for that window. `PendingOIDC` reports freshness as `PendingLinkView.Fresh` (`fresh` on the wire). `CreatePendingOIDC` needs no fresh proof, as an account a sign-in provisions needs none.

`OIDCStartConfirm` (`authOIDCStartConfirm`, `POST {OIDCPrefix}/start/confirm`, body `PendingAttemptRequest`) begins a flow for the subject of the pending identity its attempt names, sealing that attempt, admitted as `OIDCStart` is. It answers `account.ErrNotFound` when no pending cookie opens or it holds another attempt, and clears one of another provider client or browser session. Its callback signs no one in:

- The provider proves the pending identity: the pending cookie is sealed again for 10 minutes with the new proof, the name and the claims the rules name now, keeping its attempt, offer and suggested name, and `OIDCFinish` answers `account.OutcomeConfirmed`. `accesshttp` lands on `Config.SignInPath` with `oidc=confirmed`.
- A pending cookie of another attempt than the one the confirm began for (a later sign-in's, in another tab) is `account.ErrNotFound`, and the cookie is kept.
- The provider proving another identity than the pending one is `account.ErrInvalidCredentials`, and the cookie is kept.
- A pending cookie read beside another session cookie than its own, because the browser signed in or out after the start, is `account.ErrNotFound`, and it is cleared.
- An identity the admission rule no longer admits is `account.ErrNotAdmitted`, logged as `oidc_not_admitted`, naming the account only when the identity is linked to one, and the cookie is cleared.
- A pending cookie that no longer opens is `account.ErrNotFound`. Any flow, exchange or token refusal answers as for every flow, `access.ErrOIDCStaleAuthentication` for a silent answer, and keeps the cookie.

## Changes from earlier versions

Earlier versions verified tokens with `coreos/go-oidc`, and these behaviours changed:

- `NewProvider` also fails when the key set cannot be fetched or holds no usable key, and when the provider's algorithms share nothing with the table above.
- A provider that answers with a document or key set access refuses fails `NewProvider` with `access.ErrOIDCProviderInvalid`, where it failed with `access.ErrOIDCDiscovery`, which now means only that the provider could not be reached.
- `Config.Validate` refuses a configuration whose largest flow cookie does not fit, which only `NewProvider` refused before.
- A provider that signs outside the table, with `HS256` or EdDSA on Ed448, while it lists an accepted algorithm, now fails at the finish with `access.ErrOIDCTokenInvalid`.
- `exp` gains 5 minutes of grace, and an `iat` that is missing or more than 5 minutes ahead is now refused. `nbf` keeps its 5 minutes.
- A `sub` that is not 1 to 255 ASCII characters is refused. A provider set to send a username as `sub`, such as Authentik's mode based on the user's username, can produce one.
- A token with no `nonce`, or a `null` one, now fails with `access.ErrOIDCTokenInvalid` where it failed with `access.ErrOIDCNonceMismatch`. Both are refused on every intent.
- Discovery and key-set redirects are refused, and a status other than 200 is a failed fetch.
- PS256, PS384 and PS512 accept only a salt the size of the hash, where any salt length passed before.
- A key set that holds a key access cannot use, such as an `oct` key or a malformed RSA, EC or Ed25519 key, now verifies with that key skipped, where it failed the whole set before.
- An RSA key with a modulus under 2048 bits is now skipped (RFC 7518 §3.3). A provider that signs only with one fails `NewProvider` with `access.ErrOIDCProviderInvalid`, so rotate it to a key of 2048 bits or more.
- An RSA key with the CVE-2017-15361 fingerprint, and an Ed25519 key of small order, are now skipped.
- A key whose `alg` names another algorithm than the token's header no longer verifies it, where any key of the right type did before (RFC 8725 §3.1). Publish the key with the algorithm the provider signs with, or without an `alg`.
- An ID token over 64 KiB is refused with `access.ErrOIDCTokenInvalid`.
- A token under an unknown key fetches the key set at most once a minute, where every such token fetched it before. A key a provider serves late verifies once the minute has passed, and the finish answers `access.ErrOIDCTokenInvalid` meanwhile, or that attempt's error where it failed.
- A header `kid` of `""` is a key ID and matches only a key whose `kid` is `""`, where every key was tried before.
- A Google user's two `iss` forms are one identity. An identity stored with `Issuer` set to `accounts.google.com` no longer matches. That user signs in as new, unless you rewrite the stored issuer to `https://accounts.google.com`.
- A header `kid` or `typ` of `null`, a `typ` other than `JWT` or `application/jwt`, and a `crit` header in any form are refused.
- A header or payload with a duplicate member name or invalid UTF-8 at any depth is refused, a custom claim included.
- A retired key verifies from the cache until the first successful fetch after the set is 24 hours old, or an earlier fetch for an unknown key. A failed fetch keeps it.
- A `name` claim is no longer read, so a token whose `name` is not a string, which was refused, now verifies.

These stay as they were:

- the discovery URL for an issuer with a trailing slash
- Google's `iss` without a scheme
- a token without a `kid`, tried against every key that fits, and a shared `kid`, tried across its keys
- `null` read as absent on `nbf`, `auth_time`, `email`, `email_verified` and `preferred_username`
- no type check on any claim the claim table does not name

The tests check the package against RFC 7515, 7517, 7518, 7519 and 8037, OpenID Connect Core 1.0 and Discovery 1.0, with their published examples and the Wycheproof test vectors. `THIRD_PARTY_NOTICES.md` credits the copied test data and the list of primes the CVE-2017-15361 check takes from the ROCA detector.
