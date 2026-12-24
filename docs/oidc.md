# What signing in with a login service checks

Package `oidc` talks to one OpenID Connect provider. This page lists what it accepts, what it refuses and when it asks the provider. `door` uses it; an app sets the provider in the settings.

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

A time is a JSON number of seconds from 0 to 253402300799, the last second of the year 9999. Now is `Config.Now()`. A `null` reads as absent on `nbf`, `auth_time`, `email`, `email_verified` and `preferred_username`, and as the wrong type on every other claim the table names. A missing, `null` or non-string `nonce` is `access.ErrOIDCTokenInvalid`, and a different string is `access.ErrOIDCNonceMismatch`. The verified `auth_time`, when the person signed in at the provider, is handed on with the identity, `0` as the Unix epoch, and an absent one as unknown: a sign-in without it does not count as fresh. Any other claim, `name` among them, is never type-checked. The claims handed on are every claim whose value is a string, as one element, or an array of strings, as given, and no claim of another shape; `door` reads none of them but the identity, the name and the time. `amr` is read only as an array and `acr` only as a string, the shapes OpenID Connect Core 1.0 section 2 gives them, and a token carrying either in another shape still verifies. `at_hash` is not checked, because the access token is never used.

Google documents two forms of its ID tokens' `iss`. With `Config.IssuerURL` exactly `https://accounts.google.com`, a token whose `iss` is `accounts.google.com` is accepted too. The identity's issuer is always `Config.IssuerURL`, so both forms give one identity.

## The UserInfo answer

With `Config.UserInfo`, a sign-in also asks the provider's UserInfo endpoint (OpenID Connect Core 1.0 section 5.3) when the ID token leaves out `preferred_username`, or `groups` when `Config.Groups` is set. The access token goes into the `Authorization` header, and no redirect is followed.

- Only `preferred_username`, `email` with `email_verified`, and `groups` are taken over, and only where the ID token says nothing. Who somebody is, and when they proved it, comes from the ID token alone.
- An answer without the ID token's `sub`, or with another one, is `access.ErrOIDCTokenInvalid` and ends the sign-in.
- Any other failure is written to `Config.Logger`, without the token and the address, and the sign-in goes on without these claims: an endpoint that is missing or outside the https rule, an answer other than 200, one that is not JSON (a signed one is not supported), not one object, larger than 1 MiB, or with a claim of the wrong kind.

Claims that a provider keeps at a third place (aggregated and distributed claims, section 5.6.2) are not read.

## The key cache

The key set read at `NewProvider` is cached and used until a fetch replaces it. A fetch happens in two cases:

- A token no cached key verifies fetches the set again and tries it once more. A provider's new key therefore verifies as soon as the provider publishes it. When that fetch fails, the token answers the fetch's error, never a key miss: an `*access.OIDCDiscoveryError` matching `access.ErrOIDCDiscovery`, whose `Status` is the provider's answer, for a key set that could not be fetched, or an error matching `access.ErrOIDCProviderInvalid` for one it refuses. Every sign-in that waited for that fetch answers the same, and the callback lands on `auth_error=auth_oidc_unavailable`.
- A token that verifies from a set older than 24 hours starts a fetch in the background, and that sign-in does not wait for it.

Fetches share one gate, which allows at most one attempt every 60 seconds of `Config.Now()`, whatever starts it and whatever its result. The fetch at `NewProvider` does not count, so a key that rotates seconds after start verifies at once. A key that rotates within a minute of an earlier attempt verifies once the minute has passed, and the finish answers `access.ErrOIDCTokenInvalid` meanwhile. A clock that steps back opens the gate and the 24-hour age at once, and never makes a set stale.

Every sign-in waiting for a fetch shares one request, and none can cancel it. Each waiter still returns when its own request's context ends. Nothing runs in the background once a fetch ends, so a `Provider` has no `Close`.

A failed fetch keeps the last good set and logs a warning on `Config.Logger`, naming the error's Go type as `err_class`, never its text, and, for a provider that could not be reached, the answer's HTTP status as `status`, 0 when no answer came. Every key-set warning names the provider as `issuer`, `Config.IssuerURL`, never the key set's URL from the discovery document, whose path or query can carry a secret, and the warning about two keys sharing a `kid` names only its length, as `kid_length`, since a `kid` is the provider's own text. A set that holds no usable key counts as a failed fetch. When a failed fetch leaves a set older than 24 hours in use, a second warning says so, once per set, because a key the provider withdrew still verifies from it.

A set whose last good fetch was 7 days ago or more verifies nothing. Each token then starts a fetch through the gate, or waits on the one in flight, and while none succeeds the finish answers `access.ErrOIDCKeysStale`: a sign-in, link, step-up, invite, confirm or recovery through the provider lands on `auth_error=auth_oidc_unavailable` until a fetch succeeds. Each failed fetch then logs one warning saying so, in place of the two above. This bounds how long a key the provider withdrew during an outage can verify (OpenID Connect Core 1.0 section 10.1.1: a provider can withdraw a key at any time), with one provider too. Sessions already signed in are not affected, because `access` verifies them from its own store, never with the provider's keys. The 7 days are fixed, not a setting. The fetch also logs a warning when two keys share a `kid` and fit one algorithm, and both are tried.

A key the provider retires keeps verifying from the cache until the first successful fetch after the set is 24 hours old, or an earlier fetch for an unknown key.
