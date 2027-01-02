# What access checks at a login service

This page lists what access checks when somebody signs in through a login service: the cookie a flow travels in, the callback, the provider's keys and tokens, and an identity that waits for its account. Read it when you review the sign-in, when a provider's answer is refused, or when you write routes of your own. [Sign-in through a login service](oidc.md) says what your app wires and what to set at the provider.

access verifies tokens with its own code on Go's standard library, and uses `golang.org/x/oauth2` for the code exchange and PKCE. Its tests hold it to RFC 7515, 7517, 7518, 7519 and 8037, OpenID Connect Core 1.0 and Discovery 1.0, with their published examples and the Wycheproof test vectors. `THIRD_PARTY_NOTICES.md` credits the copied test data and the list of primes that the check for CVE-2017-15361 takes from the ROCA detector.

## Discovery

The discovery document is read from the issuer with one trailing `/` removed, followed by `/.well-known/openid-configuration`. So an issuer such as `https://tenant.auth0.com/` works. Its `issuer` has to equal `Config.IssuerURL` exactly, the trailing slash included.

`access.ErrOIDCProviderInvalid` is the answer to each of these:

- a document or key set over 1 MiB
- a document that is not one JSON object, or holds a member twice
- a document whose `issuer` is another
- an `authorization_endpoint`, `token_endpoint` or `jwks_uri` that is not an absolute `https` URL with a host and no user information. The error names the field. `http` on a loopback host passes only while the issuer itself is a loopback `http` URL.
- an `authorization_endpoint` whose query does not parse, or holds a parameter that access sends, in any case: `max_age`, `prompt`, `nonce`, `state`, `response_type`, `client_id`, `redirect_uri`, `scope`, `code_challenge` or `code_challenge_method`. The error names the parameter. `golang.org/x/oauth2` adds its parameters to that query, so a provider could read the other copy, such as a `max_age` that access never checks. Any other parameter is kept, a tenant's policy for example.
- an `id_token_signing_alg_values_supported` that shares no algorithm with [the table below](#accepted-algorithms). When the field is absent, access takes `RS256`, which every provider has to support.
- a key set that is no JWK Set, or holds no usable key

`access.ErrOIDCDiscovery` is every other failure: no connection, a failed TLS handshake, a timeout, a redirect, or a status other than 200. Its text is `access: OIDC provider discovery failed`, with `: HTTP <status>` behind it when there was an answer. It never holds a URL, a host, a port or the transport's text. `errors.Is` still reaches the transport's error, such as `context.DeadlineExceeded`.

## The flow cookie

A flow is one way to the provider and back. Its start seals the state, the nonce, the PKCE verifier and what the flow is for into one cookie, and answers the URL to send the browser to. The server stores nothing.

- **The name** is `__Host-<Name>_oidc`, made from your session cookie's config by `session.Derive("oidc", http.SameSiteLaxMode)`, so the two never meet. It is always the secure name, since every route of single sign-on needs HTTPS: over plain HTTP the browser drops the cookie, and the flow fails.
- **It is** `Secure`, `HttpOnly` and `SameSite=Lax`, since the provider sends the browser back from another site, and lives 10 minutes.
- **`Config.FlowSealer` seals it.** A provider built anew finishes a flow of the one before if it has the same sealer, issuer, client ID and redirect URL.
- **It always fits.** `Config.Validate` seals the largest flow there can be, with your sealer and clock, or with an ephemeral sealer and the time of now when they are unset. It refuses a configuration with `ErrConfigInvalid` if the cookie and its longest name would pass the 4096 bytes a browser keeps, or if the sealer finds the flow too large. The error then also matches `access.ErrSealTooLarge`. A long issuer, client ID or redirect URL is what gets there.

A start refuses each of these before it sets a cookie:

- a redirect longer than 512 bytes (`access.MaxOIDCRedirectBytes`), with `access.ErrOIDCRedirectTooLong`. An unsafe path becomes `/` (`access.ValidateRedirectURI`).
- a request whose `Sec-Fetch-Site` header is there and is not `same-origin`, with `access.ErrOIDCFlowInvalid`
- a flow that carries what does not belong to its purpose, or lacks what does, with `access.ErrOIDCFlowInvalid`. A link and a step-up carry the session, a SHA-256 digest of its stored token hash (32 bytes at most) and the user. An invite carries the invite's stored hash, by which the callback finds it and which never goes to the provider. A confirmation carries the subject that waits, 1 to 255 printable ASCII characters, and the attempt it renews (32 bytes at most). `account` fills all of it in.

A browser holds one flow cookie. A second start, in another tab for example, takes its place, so only the flow begun last can finish. The callback of the other one fails with `access.ErrOIDCFlowInvalid` and leaves the cookie alone. A sign-in or a sign-out ends a flow under way: `Service.EndPendingOIDC` clears the flow cookie and the pending cookie, each in a `Set-Cookie` line of its own, and `accesshttp` calls it with every response that sets or clears the session cookie.

## The callback

`OIDCFinish` first admits the request: it came over HTTPS, single sign-on is on, and its address has requests left. The start checks the same, and the origin besides, which the callback does not: it comes from another site. A refusal there neither reads nor clears the flow cookie. Then it takes these steps. It always clears the cookie, except when the state is not the cookie's:

1. **It opens the cookie.** One that is missing, forged, expired, there twice, cut off or sealed under another key fails with `access.ErrOIDCStateLost` (`auth_oidc_state_lost`, 400 where a route answers it). One that a provider with another issuer, client ID or redirect URL sealed fails with `access.ErrOIDCFlowInvalid`.
2. **It compares the state.** Another one fails with `access.ErrOIDCFlowInvalid` and leaves the cookie, since that is not this flow's (RFC 6749 section 10.12). A `code` and an `error` together fail the same way (sections 4.1.2 and 4.1.2.1). Only then it reads the provider's error, an `*access.OIDCProviderError` whose `Code` is one of RFC 6749 or `other`. It never reads the `error_description`.
3. **It exchanges the code,** with the PKCE verifier. A failure is `access.ErrOIDCExchange` ([The exchange error](#the-exchange-error)).
4. **It checks the ID token's signature,** then [its claims](#the-id-token-claims). A refused token is `access.ErrOIDCTokenInvalid`, another nonce `access.ErrOIDCNonceMismatch`, and a missing proof of a new sign-in `access.ErrOIDCStaleAuthentication`. A key set that is too old, or that could not be fetched when the token needed it, has [errors of its own](#the-key-cache).
5. **It asks UserInfo** for what the token leaves out ([What UserInfo adds](#what-userinfo-adds)).

When a link or a step-up fails from step 2 on, `OIDCFinish` also answers the redirect it sealed, so the browser gets back to where the flow began. Before that, and for every other flow, the redirect is empty, and `accesshttp` takes `Config.SignInPath`.

**A query with faults.** `code`, `state`, `error`, `error_description`, `error_uri` and `iss` may each be there once at most (RFC 6749 section 3.1 with erratum 5708, OpenID Connect, RFC 9207). For a query that repeats one, or holds one that cannot be read, `accesshttp` passes `Malformed` and the `state` alone, if that was there once and is well formed. It fails with `access.ErrOIDCFlowInvalid` before any call to the provider. If the state is the flow cookie's, the flow ends. A state that is there twice names no flow, so the cookie stays. Every other parameter, such as `session_state`, is ignored.

### The proof of a new sign-in

Every flow but a plain sign-in needs proof that the person signed in at the provider just now. Otherwise the provider's open session in a shared browser would answer for the wrong person. So the start sends `prompt=login`, which makes the provider ask, and `max_age=600`, for which a provider has to state `auth_time` (OpenID Connect Core 1.0 section 2). The ten minutes are those of the flow. The finish requires an `auth_time` no earlier than the second the flow began. A missing or earlier one is `access.ErrOIDCStaleAuthentication`.

- access trusts the signed `auth_time`. It cannot see the sign-in itself.
- A provider whose clock is behind by more than a person needs to sign in fails every such flow. Keep both clocks on NTP.
- A provider that ignores `prompt=login` can answer from a sign-in of the last ten minutes. access refuses one from before the flow, so the person signs out at the provider first.
- `max_age` is not 0, because Authelia 4.39.0 to 4.39.28 then asks for the password again and again and never comes back ([its repair](https://github.com/authelia/authelia/pull/13828)).

### The session a link or step-up finishes on

A link or a step-up finishes only under the session that began it: the same user, the same session, and the token it held then, whose digest the flow carries. The callback goes by the session that the browser sends with it.

- **The flow's own session:** a step-up gives it a new token there and then, by compare-and-swap on the one the request presented. A link writes nothing yet. It holds the identity for that session. `LinkPendingOIDC` writes the link later and gives the session a new token then, in the same way.
- **Another session, or none:** `account.ErrSessionRequired` (`person_required`), and nothing is linked, renewed or sealed. A session that got a new token since the start, by a step-up with a password for example, counts as another.
- **A session that ended meanwhile:** `account.ErrSessionGone`, and nothing is written. `accesshttp` passes on no principal for a cookie that does not verify, which counts as no session.

The way back from the provider is a navigation from another site. It carries a `SameSite=Lax` cookie and never a `SameSite=Strict` one ([RFC 6265bis section 5.2](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-5.2)), so `account.New` refuses a Strict session cookie while `Rules.OIDC` is wired.

A token that the admission rule refuses is written down for the flow's session and refused with `account.ErrNotAdmitted`. The write reads `Config.Rules` and the provider again in its transaction and decides there too. A link checks at its start, at the callback and when it is written that the session's own sign-in lies within `Rules.RecentAuth`, and answers `access.ErrRecentAuthRequired` otherwise.

## The session's sign-in time

A session that single sign-on creates or steps up takes its sign-in time from the token's verified `auth_time`, never from the time of the callback (OpenID Connect Core 1.0 section 2). A provider can answer silently from a session it opened days ago, so such a sign-in is not a recent one. The first action that needs a recent one answers `auth_recent_auth_required`, and a step-up through the provider renews the time.

- A token without `auth_time` gives the session no sign-in time. It is stored as the zero time, never counts as recent, and the session views leave `auth_time` out. An `auth_time` of `0` is 1 January 1970, a time like any other.
- A time ahead of now, within the 5 minutes the claims allow, counts as now.
- The security log has the time of the operation, not the provider's.

Each way takes the time from one place:

- **A sign-in, an invite and a step-up:** from their own callback.
- **An account created or linked from the pending screen,** which makes a new session: from the callback that last set the pending cookie.
- **A link by the account that is signed in:** from the sign-in at the provider behind it, if the link moves the session onto single sign-on. Otherwise the session keeps its time.

## Outbound calls

Discovery, the key set, the code exchange and UserInfo all use `Config.HTTPClient`, or a default client when it is nil. access works on a copy, which differs from yours in two ways: a zero `Timeout` is 10 seconds, and a body over 1 MiB is refused whatever length it declares. A negative `Timeout` is refused. `Jar`, and the transport's own dialer and TLS settings, stay as you set them. A transport of yours that guards against server-side request forgery sees every request.

**No call follows a redirect,** and none asks your `CheckRedirect`. For discovery and the key set, a redirect or any status but 200 is a failed fetch whose body nobody reads. Each request for the key set sends `Cache-Control: no-cache`, so no proxy serves an old one.

The code exchange follows none either, since a 307 or 308 would send the code, the PKCE verifier and the client secret again to wherever it points (RFC 9700 section 4.12). The client's credentials go in an `Authorization` header first. When the answer is an error that can be about that, a redirect among them, access sends the request once more to the same address with the credentials in the body, and an answer with a token completes the exchange. It does not when the provider has looked at the code already (`invalid_grant`, `access_denied`, `invalid_scope`), has a fault of its own (5xx) or gave no answer. A token endpoint that redirects both times fails with `access.ErrOIDCExchange`. When it moves, the provider's discovery document has to name the new address.

### The exchange error

A failed call to the token endpoint is an `*access.OIDCExchangeError`, which matches `access.ErrOIDCExchange`:

- `Status` is the HTTP status of an answer that was read as an error: one outside 2xx, or a 2xx that holds an OAuth `error` (RFC 6749 section 5.2). It is 0 when there was no answer, its body passed 1 MiB, or a good answer could not be used.
- `Code` is the answer's `error` when RFC 6749 section 5.2 has it, `other` for any other value, and empty when there was none. Those are `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type` and `invalid_scope`.

Nothing else is kept: no description, body, URL, request or transport error. A provider can fill its answer with the code, the verifier or the client secret, and the transport's error names the URL. So you can log the error as it is.

## Accepted algorithms

A token's header names one algorithm. The key that verifies it has to be of that algorithm's type and curve, and a key with an `alg` of its own has to name the same one.

| `alg` | Key | Hash | Signature |
| --- | --- | --- | --- |
| `RS256`, `RS384`, `RS512` | RSA | SHA-256, SHA-384, SHA-512 | RSASSA-PKCS1-v1_5, as long as the modulus |
| `PS256`, `PS384`, `PS512` | RSA | SHA-256, SHA-384, SHA-512 | RSASSA-PSS with a salt the size of the hash, as long as the modulus |
| `ES256`, `ES384`, `ES512` | EC on P-256, P-384, P-521 | SHA-256, SHA-384, SHA-512 | `R` and `S` side by side, exactly 64, 96 or 132 bytes, never DER |
| `EdDSA` or `Ed25519` | OKP on Ed25519 | none | 64 bytes |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | AKP, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) | none | 2,420, 3,309 or 4,627 bytes, with an empty context |

`EdDSA` and `Ed25519` name the same algorithm, so either verifies under a key that names the other. Every other name is refused, `none`, `HS256`, `HS384` and `HS512` among them, because a client secret is no signing key here. The provider's set is what its discovery document lists and this table has.

## Keys

`NewProvider` fetches the key set from `jwks_uri` and judges each key once. The first row that fits decides.

| The key | Result |
| --- | --- |
| an `RSA`, `EC` or `OKP` key that carries a private member: `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv` | the whole set is refused |
| an `AKP` key that carries `priv`, one of a kind outside the table above too | the whole set is refused |
| more than 100 keys, or an entry of `keys` that is not an object | the whole set is refused |
| a key type or curve outside the table above, such as `oct`, Ed448, X25519 or secp256k1 | skipped |
| a required member that is missing or of the wrong type | skipped |
| `use` present and not `sig`, or `key_ops` present and without `verify` | skipped |
| `alg` present and not an algorithm of the table, or one of another key type | skipped |
| RSA with a modulus under 2048 or over 4096 bits, an even exponent, or one below 3 or above 2^31 minus 1 | skipped |
| RSA whose modulus has the fingerprint of the Infineon key generator flaw, CVE-2017-15361, whose private key can be recovered | skipped |
| EC whose `x` or `y` is not exactly 32, 48 or 66 bytes for its curve, or whose point is not on the curve | skipped |
| Ed25519 whose `x` is not 32 bytes, or encodes one of the curve's eight small-order points, under which one signature verifies any message | skipped |
| ML-DSA without an `alg`, which names its kind, or whose `pub` is not exactly 1,312, 1,952 or 2,592 bytes for it or is zero behind its first 32 bytes, under which anybody can make a signature | skipped |
| any other key, one without `use` and `key_ops` too | usable |

A refused set, or one left with no usable key, fails `NewProvider`.

## Parsing a token

The finish checks the ID token in this order. Each refusal is `access.ErrOIDCTokenInvalid`.

1. It is at most 64 KiB, and holds only base64url characters and exactly two `.` separators. An encrypted token, which has five parts, ends here.
2. Each part decodes as base64url without padding and without stray bits, so a signature has only one form.
3. The header is a JSON object. `alg` is a required string, and `kid` an optional one. `crit` is refused in any form, `[]` and `null` included. A `typ`, if there is one, is `JWT` or `application/jwt`, in any case. `jku`, `jwk`, `x5u` and `x5c` are ignored, so no key is ever taken from a token.
4. The `alg` is in the provider's set, before any key is chosen.
5. The candidates are the usable keys that fit the `alg` and, when the header has a `kid`, carry it. Each is tried in turn. A token without a `kid` tries every key that fits.
6. When no key verifies the signature, the key set is fetched once more ([The key cache](#the-key-cache)). The result after that is final.
7. The payload, decoded only now, is a JSON object.

Every JSON document that access reads here, the header, the payload, the key set and the discovery document, has to be valid UTF-8 and hold no member twice at any depth, unread members included. Upper and lower case count in the names of members.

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
| `nonce` | yes | a string equal to the sealed nonce. Another string is `access.ErrOIDCNonceMismatch` |
| `auth_time` | for every flow but a sign-in | a time no later than now plus 5 minutes, and for every flow but a sign-in no earlier than the second the flow began |
| `email`, `preferred_username` | no | a string |
| `email_verified` | no | a boolean, or the string `"true"` or `"false"` |

- **A time** is a JSON number of seconds from 0 to 253402300799, the last second of the year 9999. Now is `Config.Now()`.
- **`null`** reads as absent on `nbf`, `auth_time`, `email`, `email_verified` and `preferred_username`, and as the wrong type on every other claim of the table.
- **Your rules** for admission and rights read any claim that is a string, as one element, or an array of strings, as given, and no claim of another shape. They read `amr` only as an array and `acr` only as a string (OpenID Connect Core 1.0 section 2). A token with either in another shape still verifies.
- **Any other claim,** `name` among them, is never checked for its type.
- **`at_hash`** is not checked. The access token comes in the same answer from the provider itself, and OpenID Connect Core 1.0 section 3.1.3.8 leaves that check to the client.
- **Google** documents two forms of its `iss`. With `Config.IssuerURL` exactly `https://accounts.google.com`, a token that says `accounts.google.com` is accepted too. The identity's issuer is always `Config.IssuerURL`, so both are one identity.

## What UserInfo adds

Once the token is verified, access asks the UserInfo endpoint if the provider's discovery names one and the token leaves something out: the claim of `Rules.OIDCAdmission` or `Rules.Provisioning.RightsClaim`, or a name (a verified `email`, or a `preferred_username`). A provider that puts everything into the token is never asked.

- **The request** is one `GET` with this sign-in's access token as a Bearer credential. The token is used for nothing else, and never stored or logged.
- **An answer** is a 200 of one `application/json` object whose `sub` is exactly the ID token's (OpenID Connect Core 1.0 section 5.3.2).
- **What counts from it** is what the token does not state, or states as `null`. An empty list in the token stands, and so does a claim of another shape. `email` and `email_verified` are taken together, so UserInfo never confirms an address of the token. `sub`, `iss`, `auth_time`, `amr`, `acr` and the other claims about the sign-in count from the ID token alone.
- **Without an answer** a claim that a rule reads is not known. The flow then fails as with a provider that is down, with an `*access.OIDCDiscoveryError` that has the status, 0 when no usable answer came. Nobody is refused by the rule, no right is taken, an invite stays good, and an identity that waits for a confirmation stays as it was. When only the name is missing, the flow goes on without one and access logs a warning.

When neither the token nor UserInfo has a claim that a rule reads, access logs a warning that names the claim.

## The key cache

The key set from `NewProvider` is used until a fetch replaces it. A fetch happens in two cases:

- **A token that no cached key verifies** fetches the set and is tried once more, so a new key works as soon as the provider publishes it. When that fetch fails, the token answers the fetch's error and not a missing key: `access.ErrOIDCDiscovery` for a set that could not be fetched, `access.ErrOIDCProviderInvalid` for one that is refused. So does every sign-in that waited for it.
- **A token that verifies from a set older than 24 hours** starts a fetch in the background, and does not wait for it.

**One attempt a minute.** All fetches share one gate, which lets one attempt through every 60 seconds of `Config.Now()`, whatever starts it and however it ends. The fetch of `NewProvider` does not count. A key that changes within a minute of an attempt verifies once the minute is over. Until then the finish answers `access.ErrOIDCTokenInvalid`, or that attempt's error if it failed. When the clock steps back, the next token may fetch at once, and the set does not count as 7 days old by that.

**One request for all.** Every sign-in that waits shares it, and none can cancel it. Each still returns when its own request ends. Nothing runs in the background once a fetch is over, so a `Provider` has no `Close`.

**A failed fetch keeps the last good set** and logs a warning. So does a set without a usable key. The warning has the Go type of the error as `error_type`, never its text, and for a provider that could not be reached the HTTP status as `status`, 0 for no answer. Every warning about keys names the provider as `issuer` and never the address of the key set, whose path or query can hold a secret. If the set in use is older than 24 hours, a second warning says so, once for each set, because a key that the provider withdrew still verifies.

**After 7 days without a good fetch the set verifies nothing.** Each token then starts a fetch through the gate, or waits for the one under way, and while none succeeds the finish answers `access.ErrOIDCKeysStale`. Each failed fetch logs one warning that says so, in place of the two above. This bounds how long a key can verify that the provider withdrew during an outage (OpenID Connect Core 1.0 section 10.1.1). The 7 days are no setting. Sessions stay, since `access` verifies them from its own store.

A key that the provider retires verifies from the cache until the first good fetch after the set is 24 hours old, or until an earlier fetch for an unknown key, and for 7 days at most. When two keys share a `kid` and fit one algorithm, both are tried, and a warning has the length of the `kid` as `kid_length`, since its text is the provider's.

## Asking whether somebody is still there

`Config.LastingKeys` makes a sign-in ask for a refresh token (RFC 6749 section 1.5) that outlives the person's session at the provider: by the scope `offline_access` where the discovery document lists it, or by `access_type=offline` at Google. If the provider gives one, `account` keeps it sealed and [asks with it](identity.md#is-somebody-still-there).

- A question is one refresh (RFC 6749 section 6), then UserInfo where the provider has it. The refresh token goes out once for each question, with the way of naming the client that worked at the sign-in.
- A new refresh token is stored before the rest of the answer is read, since many providers take a second use of the old one for a theft.
- The new ID token has to be of the same issuer, client and person (OpenID Connect Core 1.0 section 12.2).
- A claim counts from UserInfo first, then from the ID token. While UserInfo cannot be reached, the whole answer counts as none, since some ID tokens repeat what was true at the sign-in.
- Where a provider refuses a sign-in because of the scope, the person sees once that it did not work. That browser's sign-ins go without the scope for a week (the cookie `__Host-<Name>_oidc_hint`), and the log has a warning.

## Who gets an account

`oidc` knows no rule about people. `account.Rules` has them, and [Identity and single sign-on](identity.md#who-may-sign-in) explains them.

- **`OIDCAdmission`** admits a token whose claim holds one of `AllowedValues`, at every sign-in, link, invite and step-up. A refused one is `account.ErrNotAdmitted`. That is decided before any account is looked up, so the answer is the same for an identity that is linked, linked to a disabled account or not linked, also in an app of one person (OWASP Authentication Cheat Sheet, "Authentication and Error Messages"). Each refusal writes one `oidc_not_admitted` entry. It names the account only when the identity is linked to one, and at a link or a step-up the session's own user.
- **`Provisioning`** says whether an admitted identity without an account gets one. It is off at first.
- **The name** is the `email` when `email_verified` is true, or else the `preferred_username`, after `access.NormalizeUsername` and up to `account.MaxUsernameLength` bytes. The email has to look like an address. A `preferred_username` need not. A claim that the rule refuses gives no name, and the other one is not tried then.
- **When the name is taken, or there is none,** the identity waits with the offer of a new account, and the person types an address for `CreatePendingOIDC`. `suggested_username` proposes one, the name with `+2` before its `@`, when the name is an address and leaves room for it.
- **An invite** needs no provisioning. The callback creates the account it names, with its rights, linked to the identity. If an account took that name meanwhile, the answer is `access.ErrTokenInvalid`, as for a spent invite ([Invites](identity.md#invites)).
- **An app of one person** takes no identity but the owner's. Any other is `account.ErrInvalidCredentials`, and nothing waits.

### Getting back in under single sign-on alone

Under `account.SSOOnly` an account that is not linked has no sign-in of its own to link from, unless it is an owner's. An admin gives it a temporary password on the admin channel, with `SetTemporaryPassword`, or with `AdminRelinkOIDC`, which removes the link and gives a temporary password in the same step. Both take an `account.OutOfBand` caller alone.

The person then starts `OIDCStartRecover` (`authOIDCStartRecover`, `POST {OIDCPrefix}/start/recover`, no body). The provider signs them in again. It is admitted as `OIDCStart` is. The callback signs nobody in and creates no account, whatever `Rules.Provisioning` says:

- an identity that the admission rule refuses is `account.ErrNotAdmitted`
- one that is linked to an account is `account.ErrOIDCIdentityTaken`
- any other waits with a fresh proof and without the offer of a new account, and the browser comes to `Config.SignInPath` with `oidc=not_linked`

Somebody who came to the pending screen by a plain sign-in confirms the identity first ([Confirming a pending identity](#confirming-a-pending-identity)). Then the person enters the account's name and the temporary password. `LinkPendingOIDCByAdmin` (`authOIDCLinkByAdmin`) links the identity, spends the password and signs in. It never takes the account's own password. A wrong name or password, an owner's name and any other mode have one answer, `account.ErrInvalidCredentials`, and count against the waiting identity and not against the account. A pending cookie that does not open is `account.ErrNotFound`.

## The pending link

An identity without an account waits for 10 minutes in a cookie, sealed with `account.Config.PendingSealer`. One that does not fit is `account.ErrPendingTooLarge`, and no cookie is set. `PendingOIDC` shows it, without its subject. The cookie holds:

- the identity, and the name that a page shows of it ([The name of a linked account](identity.md#the-name-of-a-linked-account))
- the provider's `auth_time`, and whether the flow made the provider ask the person again
- the offer of a new account, if there is one
- the verified values of the claims that `OIDCAdmission.Claim` and `Provisioning.RightsClaim` named at the callback. A claim that was missing is noted as missing. It holds no rights.
- [the attempt](#the-attempt-a-write-names) and [the browser session](#the-browser-session-a-pending-link-belongs-to) it belongs to

**The rules count as they stand when the write commits.** `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` read `Config.Rules` and the provider again in the transaction that writes the account or the link, and decide there. So do a sign-in that creates an account and an invite, at the callback. Rules that come from outside the store can still change between that read and the commit.

| What changed meanwhile | The answer | The cookie |
| --- | --- | --- |
| Provisioning is off | `account.ErrProvisioningDisabled` for a creation | stays |
| The invite was withdrawn | `access.ErrTokenInvalid` | stays |
| Single sign-on is off | `account.ErrOIDCUnavailable` | stays |
| The rules are invalid | their `*account.RulesError` | stays |
| The admission rule admits the carried claims no longer | `account.ErrNotAdmitted`, logged as `oidc_not_admitted` | cleared |
| A rule names a claim that the cookie does not carry | `account.ErrConfirmRequired`. A confirmation carries what the rules read now | stays |
| The provider, its client ID or redirect URL is another | `account.ErrNotFound`. A read leaves the cookie, since it writes no response | cleared by a write |

- A new account gets the rights that the rules of that moment give the carried claims, or the invite's as stored then. The `Policy` is asked about them (`OpCreateUser`, `ViaInvite`) in the transaction that spends the invite. A refusal spends nothing.
- Claims too large for the cookie keep only the values that the callback's rules list, which decide those rules just as well. If a rule has changed since, the answer is `account.ErrConfirmRequired`.
- Claim values never stand in a log line, an error or the security log.

Every refusal that leaves the cookie lets the person try again within the 10 minutes.

### The browser session a pending link belongs to

The cookie also seals a SHA-256 over the issuer, client ID and redirect URL, and a SHA-256 digest of the stored token hash of the session that the callback came with, or none for a browser that was signed out. Every read, confirmation and write compares both with the request, and `LinkPendingOIDC` compares the session with the one it commits on. A cookie of another provider client, or beside another session cookie, reads as absent, `account.ErrNotFound`, and a confirmation or a write clears it.

So a sign-out or any sign-in in that browser ends the waiting identity, and the next person at a shared browser can neither read nor confirm nor use it (RFC 9700 section 4.7). `accesshttp` clears the cookie with every response that sets or clears the session cookie. An app that writes the session cookie itself calls `Service.EndPendingOIDC(w)` on each of those: a cookie set while the browser was signed out would otherwise count again once it is signed out once more. To link an account after such a sign-in, the person starts the session's own link (`OIDCStartLink`), for which the provider asks them again.

Every write checks the 10 minutes again in its own transaction, so one that waited past them, for a name, the hash budget or the store, writes nothing, answers `account.ErrNotFound` and clears the cookie, or `account.ErrConfirmRequired` if the proof for a link has run out as well. The waiting identity itself is not stored. A copy of the cookie is therefore good for those 10 minutes, also after an unlink or a deletion of the account, and only somebody who holds the browser's cookies, and so its session, has one. It is `HttpOnly`, `Secure` and host-only (`__Host-`).

### The attempt a write names

Each sign-in that leaves an identity waiting draws a random 128-bit attempt, seals it in the cookie and shows it as `PendingLinkView.Attempt` (`attempt` on the wire, base64url without padding). Every write takes it back: `CreatePendingOIDC`, `LinkPendingOIDC`, `LinkPendingOIDCByAdmin` and `OIDCStartConfirm` take an `account.PendingAttempt`, and their routes a required `attempt`.

- **Another attempt than the cookie's, or none,** is `account.ErrNotFound` (404 `not_found`), right after the request was admitted and the cookie, its provider and its session were found right. No try is counted, nothing is written, and the cookie stays, since a newer page may show it. So a page left open on one identity cannot link, create from or confirm one that a later sign-in left ("what you see is what you sign", OWASP Transaction Authorization Cheat Sheet).
- **A body without it, or with an empty one,** is 400 `invalid_body` with a `required` field at `attempt`.
- **A confirmation keeps the attempt,** since it renews the same identity's proof. Any other sign-in draws a new one. When a sign-in in another tab left a new attempt meanwhile, the confirmation's callback is `account.ErrNotFound` and keeps the newer cookie.

### Confirming a pending identity

A link is for good. So `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` take only a fresh proof: the flow made the provider ask the person again, the provider said when, and that time lies between `Rules.RecentAuth` before now and now. Both check it again in the transaction that writes the link. A time ahead of the callback counts as the callback's.

- Any other proof is `account.ErrConfirmRequired` (`auth_oidc_failed`, reason `confirm_required`), and the cookie stays.
- A link with a temporary password refuses it before it counts a try against the address or the identity and before it derives a hash, so the try after the confirmation is still there. The address's window of requests is charged, as at every operation of single sign-on without a session.
- A plain sign-in never makes the provider ask, so what it leaves is never fresh. A recovery and a link do. `PendingLinkView.Fresh` (`fresh` on the wire) says whether the proof is fresh now, so it turns false with time.
- `CreatePendingOIDC` needs no fresh proof, as an account that a sign-in creates needs none.

`OIDCStartConfirm` (`authOIDCStartConfirm`, `POST {OIDCPrefix}/start/confirm`, body `PendingAttemptRequest`) starts a flow for the subject that waits, admitted as `OIDCStart` is. It is `account.ErrNotFound` when no pending cookie opens or it holds another attempt, and it clears one of another provider client or browser session. Its callback signs nobody in:

| At the callback | The answer | The cookie |
| --- | --- | --- |
| The provider proves the identity that waits | `account.OutcomeConfirmed`, and `accesshttp` comes back with `oidc=confirmed` | sealed again for 10 minutes, with the new proof, the name and the claims the rules name now, and the same attempt, offer and suggested name |
| It proves another identity | `account.ErrInvalidCredentials` | stays |
| The cookie holds another attempt, of a later sign-in in another tab | `account.ErrNotFound` | stays |
| The browser signed in or out since the start | `account.ErrNotFound` | cleared |
| The admission rule admits it no longer | `account.ErrNotAdmitted`, logged as `oidc_not_admitted`, with the account's name only if the identity is linked to one | cleared |
| The cookie opens no more | `account.ErrNotFound` | |
| The flow, the exchange or the token is refused | as for every flow | stays |
