# Passwords, sessions and tokens

This page explains each building block of the root package and of the `totp` and `oidc` packages. For each one it says what it does, what it returns and the rule a caller must keep. Read it when you write the handlers around them. Signatures are on [pkg.go.dev](https://pkg.go.dev/github.com/cplieger/access), and the defaults are on the [Configuration](configuration.md) page.

## Secrets and hashes

Every plaintext credential the library hands you is an `access.Secret`, and every stored credential hash is an `access.Hash`. Every way of printing either one, the `fmt` verbs, `slog`, `encoding/json` and reflection-based printers included, shows `[redacted]` or masked bytes, so neither leaks into a log by accident. Only `Reveal()` returns the text: call it at the boundary where the value leaves your process, a cookie, a response body or a store column. `NewSecret` and `NewHash` wrap a string you decoded yourself.

`==` does not compile on either type. Compare hashes with `Hash.Equal`, which runs in constant time, and key an in-memory map on `Hash.Key()`. Neither type has a JSON or text decoder, so a struct holding one cannot be filled from untrusted JSON by accident.

## Sealed cookies

`access.Sealer` seals short payloads with AES-256-GCM under a ring of 1 to 4 keys of `SealerKeySize` bytes. The first key seals and every key opens, so you rotate by putting the new key first and keeping the old one second until every cookie it sealed has expired. `GenerateSealerKey` returns a new key to persist, and `NewSealer` builds the ring from your persisted keys. `NewEphemeralSealer` uses one random key that nobody else holds, so what it sealed cannot be opened after a restart. Each `Seal` binds a purpose and an expiry, and `Open` refuses a payload sealed for another purpose or past its expiry.

The OIDC flow cookie, the pending-link cookie and the trusted-device cookie are sealed this way. Pass a sealer over persisted keys where a restart should keep them working: `ratelimit.Config.Devices` requires one.

`SealAtRest` and `OpenAtRest` seal a value your store keeps, such as a TOTP secret or a secret of your app's own. An at-rest value has no expiry, and its purpose is bound apart from a cookie's, so neither ever opens as the other. `OpenAtRest` also reports `current`, which is false when a key other than the first opened the value: write it back sealed under the first key, so the old key can leave the ring. The at-rest format is stored data, so a later release that changes it keeps a reader for this one. Every value either pair seals takes a random 96-bit nonce, so seal at most 2^32 values under one first key before you put a new key first.

## Passwords

`Hasher.Hash` hashes a password with Argon2id and returns its PHC string as an `access.Hash`. `Hasher.Verify` checks a password against a stored hash and also reports whether the hash was made with other parameters, and `Hasher.NeedsRehash` reports that alone. `Hash` and `Verify` wait for room in the hasher's `HashBudget`, which bounds the memory all Argon2 work sharing it holds at once, and return `ErrHashBusy` when none comes in time.

When the username does not exist, verify the password against the zero `access.Hash`. That derives once at the hasher's parameters and fails, so an unknown username takes as long to refuse as a wrong password.

`ValidatePasswordLength` requires at least 15 characters and allows 128 at most, counted in runes after Unicode NFC normalization. A refused password returns a `*PasswordError` whose `Reason` is `too_short` or `too_long`, with the bounds in `Min` and `Max`. `accesshttp`'s `StateResponse` publishes the same bounds as `password_length`, so a form states the limit before it sends a password; an `auth_password_rejected` answer carries the reason and no bounds.

`ValidatePasswordContext` refuses a password that is a forbidden word or the username, or a simple variant of one: the word with digits, spaces or punctuation around it, or the word repeated. It compares the whole password after the NFC normalization `Hasher` applies and case folding, so every Unicode spelling of the same characters gets the same answer. A password that only contains the word is accepted, as is the word wrapped in symbols such as emoji. The username counts when it has four characters or more. A word or username made only of digits, spaces and punctuation refuses only a password equal to it. A refusal is a `*PasswordError` with `Reason` `contains_forbidden_word` or `contains_username`. Its zero `PasswordContext` checks nothing at all, so fill every field the account has.

`ValidatePasswordCommon` refuses a password on the package's built-in list of common passwords, with a `*PasswordError` whose `Reason` is `common`. The list holds the most frequent passwords of 15 characters or more from [SecLists](https://github.com/danielmiessler/SecLists) (MIT), and the comparison runs after NFC normalization and case folding, so neither case nor Unicode spelling changes the answer. It ships inside the package and reads nothing over the network; the copy names the SecLists commit it came from, `go generate` regenerates it from that commit, and a monthly job proposes a pull request when the list changes.

`CheckBreachedPassword` asks the Have I Been Pwned Passwords API whether a password appears in a breach. It sends only the first five characters of the SHA-1 hash of the password's NFC form, the k-anonymity range request, so two spellings of the same characters get the same answer. It never logs and never follows a redirect. When it gets no answer, because the client is nil, the request times out or fails, the status is not 200 or the body is over 2 MiB, it returns an error wrapping `ErrBreachCheckUnavailable` whose text names the cause. When your context was cancelled or its deadline passed, the error also wraps `context.Canceled` or `context.DeadlineExceeded`, so `errors.Is` tells a walk-away from an unavailable service. Your policy decides whether to accept the password.

## Usernames

`NormalizeUsername` decides whether two usernames are the same account. It applies the `UsernameCaseMapped` profile of the PRECIS IdentifierClass from RFC 8265, a standard rule for comparing usernames.

- Case folds across the whole of Unicode, so `Müller` and `MÜLLER` are one account.
- Nothing is transliterated, so `straße` and `strasse` stay two accounts.
- A username containing a space is refused. The characters `.`, `-` and `_` are allowed.
- An empty result returns `ErrUsernameEmpty`, and a refused character returns `ErrUsernameInvalid`.
- It sets no length limit and does not refuse a name that looks like another account's name in a different script. Both policies are yours.

Apply it on both sides of the comparison. Apply it to the key of your unique-username index, and again to the login input before the lookup.

## Display names

`NormalizeDisplayName(name, maxRunes)` checks a name people read rather than sign in with: a display name, a passkey or session name, a key label, the OIDC provider's name. It applies the Nickname profile of RFC 8266, over the PRECIS FreeformClass of RFC 8264, and returns the form to store and show. `account` runs it on every such name it writes, and `oidc.Config.Validate` on `Name`.

- Every space becomes U+0020, runs of spaces collapse to one, both ends are trimmed and NFKC applies, so `"  Alice  "` is stored as `Alice` and `Ｆｕｌｌ` as `Full`. Case and every script are kept.
- A name that is empty after that mapping returns `ErrDisplayNameEmpty`. `account` clears an optional name, such as a display name, and refuses a required one, such as a key label.
- A control, bidi-override, private-use or invisible character, or invalid UTF-8, returns `ErrDisplayNameInvalid`. That includes the variation selector and the joiner some emoji are written with, such as ❤️ and 👨‍👩‍👧, while plain emoji and skin tones pass (RFC 8264 §9.13 and §9.8).
- A mapped form of more than `maxRunes` code points returns `ErrDisplayNameTooLong`.

A value stored before this check is read back as it is; only a write must pass.

## Origins

`ParseOrigin` reads a browser origin, such as a request's `Origin` header, into an `access.Origin`: an `http` or `https` scheme, a host and an optional port. It folds ASCII case and drops a default port, as a browser does when it serializes an origin, so `String()` is that serialization, and `Scheme()` and `Host()` answer the lowercase parts. It refuses rather than repairs: a refusal is an `*OriginError` whose `Reason` is an `OriginRejection`, and `OriginRejections` lists every reason. The passkey begins take the origin a ceremony expects ([Passkeys](webauthn.md#the-origin-a-ceremony-expects)), and `Rules.HTTPSOrigin` must be an `https` origin in this form.

## Sessions

`GenerateSessionToken` returns a 256-bit random token and its SHA-256 hash, with no error. Put the token in the cookie and store only the hash. `SessionHash` turns the cookie value back into the hash you look up.

`ValidateSession` checks a session against a `SessionTimeouts` value holding the idle and absolute timeouts. A session's own `IdleCap` and `AbsoluteCap` lower them. `SessionDeadlines` returns the two instants after which the session expires. Fill both timeouts. A zero field expires every session, so a mistake locks users out instead of letting them in.

The session verifier inside `Authenticator` refuses a session whose user is disabled or missing, and a session past its idle or absolute deadline, which `ValidateSession` decides. A store failure is `ErrAuthBackend`, which `ErrorFor` answers with a 503.

## One-time tokens

`GenerateOpaqueToken` returns a random token and its SHA-256 hash, for password-reset and email-verification links. Send the token to the user and store the hash. `VerifyOpaqueToken` checks a token against the stored hash and its expiry time, and returns `ErrTokenInvalid` or `ErrTokenExpired`.

## API keys

`GenerateAPIKey` returns a `GeneratedKey`. Its `Plaintext` is the key, your prefix in front of 256 random bits, held as an `access.Secret`. Its `Hash` is the key's SHA-256 hash as an `access.Hash`. `DisplayPrefix` and `DisplaySuffix` are the first 8 and last 4 bytes of the key, for display. The prefix can be up to 16 ASCII letters, digits and underscores, so the display parts are ASCII too. Any other prefix returns `ErrInvalidKeyPrefix`. Store the hash and show the key once.

`VerifyAPIKey` hashes a key, looks it up in your store, compares the stored hash in constant time and checks the expiry. A missing or mismatched key returns `ErrInvalidAPIKey`, and so does a store that reports a match with no key. A key with an `ExpiresAt` is refused from that instant on, and `ExpiresAt` left at its zero value means the key never expires. A rotated key's `PreviousHash` verifies too, while `PreviousUntil` is ahead and `LastUsedAt` is zero. `VerifyAPIKey` writes nothing, so over a store of your own the old secret works until `PreviousUntil`.

The `Authenticator` reads an API key from an `Authorization: Bearer` header only, with the scheme matched in any case. A key in a URL query parameter ends up in server logs and browser history, CWE-598, so it is never accepted. A key it cannot use is refused with `ErrInvalidCredential`, whose `*InvalidCredentialError` carries nothing of the value presented. When the store found the key, the error names it by its `KeyID`: an expired key, or a key whose user is missing or disabled. It accepts only a value `GenerateAPIKey` could have returned: a valid prefix, then 64 lowercase hex characters. Any other Bearer value is refused without a store lookup. A use records the key's last use through `TouchAPIKey` once the stored last use is an activity-throttle window old.

After a rotation the key holds two secrets. The previous one, `PreviousHash`, verifies while `PreviousUntil` is ahead and the new secret is unused, and its use is never recorded. The new secret's first use is always recorded, whatever the throttle and `Passive` say, and that write ends the overlap. If that write fails while the previous secret still verifies, the request is refused with `ErrAuthBackend` and a retry succeeds once the store does, so a client never sees the new secret work while the old one still does. Any other failed write is logged and retried by the next request. `Key.PreviousSecretUsable(now)` reports whether a key's previous secret verifies at `now`, by the same rule.

A key principal's `KeyLabel` is the key's `Label`, empty for a key stored with none. `Principal.KeyHash` returns the hash of the secret presented, the previous one's during an overlap, and the zero `Hash` for every other principal, as `SessionTokenHash` does for sessions. It is the hash, never the secret.

`account.Service.RotateAPIKey(ctx, actor, id)` gives a key a new secret and keeps the rest of it: its ID, label, scopes, expiry, lineage and user, so state an app keeps by key ID needs no move. It returns the new plaintext once, in a `RotatedKey`. The superseded secret keeps working until the new one's first use, or until `Rules.KeyRotationOverlap` has passed (1 hour by default, at most 24 hours), whichever comes first. Rotating again while the superseded secret still works keeps it and its deadline and replaces only the new secret, which was never used, so the clients still on the old secret keep working and at most two secrets ever work. Rotation is for a planned replacement, where a client switches to the new secret at its own pace. A leaked key is revoked instead, because its old secret keeps working through the overlap. An `account.OutOfBand` actor may rotate any key. A full session signed in within `Rules.RecentAuth` may rotate one of its own user's keys, and its session rotates into `RotatedKey.Issued`. A key or any other principal cannot rotate a key and gets `ErrSessionRequired`. For a session, another user's key and a missing one are both `ErrNotFound`. The `Policy` then decides `OpRotateKey`, and an expired key is refused with the reason `key_expired`. Each rotation appends a `key_rotated` entry to the [security log](security-log.md). `accesshttp` serves it to a session as `POST {Prefix}/apikeys/{id}/rotate`, under recent auth, and answers a `KeyCreatedResponse` whose `details.previous_until` is the overlap's bound. A key listing carries `previous_until` only while the old secret still verifies, so a re-read of the list shows the overlap's end. `client.rotateKey` in `@cplieger/access` calls it.

A rotated key's old secret still verifies through the overlap, but it cannot mint or restore a way in. `CreateAPIKey`, `CreateUser`, `CreateInvite`, `SetTemporaryPassword`, `AdminUnlinkOIDC`, `AdminRelinkOIDC`, `ResetSecondFactor`, and an `UpdateUser` that enables a user each refuse a key principal whose presented secret is no longer the key's current one, with a `*PolicyError` whose reason is `key_retiring`. An unlink is on the list because under `SSOForLinked` it brings back the user's dormant local methods, and a second-factor reset because it lets the password alone sign in. The check reads the key inside the operation's transaction, so a request verified with the old secret just before a rotation commits is refused too. Everything else the key may do removes access or issues nothing, such as a disable, a role change alone, `DeleteUser`, `RevokeAnyAPIKey` or renaming or revoking its own keys, and still works through the overlap.

## Guards

`Authenticator.Authenticate` returns the request's `Principal`. It runs the session verifier, the `Config.Verifier` verifier if you set one, then the API-key verifier, and returns the first principal granted. A verifier error matching `ErrUnauthenticated` means a credential was presented but is no longer usable. The chain continues, and that error is the result if nothing later grants. `ErrInvalidCredential`, a refused credential, and `ErrAuthBackend`, a store failure, stop the chain. A plain request is refused with `ErrHTTPSRequired` before the bypass and before any verifier runs ([HTTPS only](plain-http.md)). A principal whose user is missing or disabled, or whose `Method` is empty, is refused with `ErrInvalidCredential`. The principal's `User` and `Scopes` are copies, so a handler may change them without reaching another request. `Authenticate` writes no response: `access/gate` answers its refusals for your routes ([Guarding your own routes](gate.md)), and `ErrorFor` maps them for a route you guard yourself.

`ErrorFor` maps an error `Authenticate` or `RequireRecentAuth` returned to the `access.Error` the library answers it with: no credential is `auth_required`, a session cookie whose session is gone `auth_session_expired`, a refused key `auth_key_invalid`, any other refused credential `auth_invalid_credentials`, a plain request 403 `auth_https_required`, a stale or missing recent sign-in 403 `auth_recent_auth_required` with the `Reason` the refusal carries, and a store failure 503 `auth_unavailable` with a five-second `RetryAfter`. Every other answer has an empty `Reason`, so it never says which keys or sessions exist. It reports false for any other error. `NewError` builds the `Error` for any code in `Codes()`, with the status, detail and `RetryAfter` of the code table, for an app that answers a refusal of its own in the same envelope. `StatusOf` is a code's status alone, 0 for a code `Codes()` does not list, for an app that declares access's codes in its own error catalog. `Authenticator.Challenge` sets the `WWW-Authenticate` header for a refusal's code before your `ErrorWriter` runs: `error="invalid_token"` only for a refused API key, `error="insufficient_scope"` with the scope for a key that lacks one, the bare `Bearer realm="R"` for every other 401 and for `auth_key_required`, and nothing for any other code. The realm is `Config.Realm`.

`Principal.IsSession` is true only for a full session from the built-in session verifier, so a custom verifier cannot pose as one. `RequireRecentAuth` passes only such a principal whose `AuthTime` is within the age you give and not in the future, so a single sign-on session whose provider stated no sign-in time, whose `AuthTime` is zero, never passes ([OIDC sign-in](oidc.md#the-sessions-sign-in-time)). A principal whose `Secure` is false, one your code built, gets `ErrHTTPSRequired` however fresh its sign-in, so plain HTTP never satisfies a recent sign-in. A handler of yours that guards its own sensitive action calls `RequireRecentAuth` with the age it needs and answers a refusal with `ErrorFor`, so the client sees the same code and reason as on the auth routes ([HTTPS only](plain-http.md#recent-auth-and-the-fresh-sign-in)). `Authenticator.ClientAddr` returns the answer `Authenticator.ResolveClient` carried on a request, or else the `Config.ClientAddr` resolver's answer for it. Its `Via` says how the request reached you and `IP()` is the client's address, as [the configuration page](configuration.md#authenticator-configuration) describes; `account.Locality` decides from it whether the client is local ([Local clients](configuration.md#local-clients)). A principal's `IP` and `Secure` are that answer's `IP()` and `Secure` for the request `Authenticate` verified, whichever verifier granted it, the bypass included, and `Recheck` keeps the ones it is passed.

A principal's `IdleDeadline` and `AbsoluteDeadline` are when it lapses. A session's come from its timeouts and caps, and a key's `AbsoluteDeadline` is its `ExpiresAt`, or, for a previous secret, the earlier of that and `PreviousUntil`. Wrap a request's context with `Passive` to verify it without counting it as activity, for polling and presence requests: a session's activity and a key's last use are not written, except a key's first use. `Authenticator.Recheck` checks a principal again for a long-lived connection, returns its current deadlines and writes nothing. A principal verified by a previous secret is refused by `Recheck` once that secret stops verifying, so a stream opened with it ends at the overlap's end.

`HasRole` checks a user's role. The two roles are `RoleUser` and `RoleAdmin`, and an admin passes every role check.

`ValidateRedirectURI` returns the path you pass when it is a safe relative path of 2048 bytes or fewer with no ASCII control character anywhere, its fragment included, and `/` for anything else. Pass the `next` value from a sign-in form through it before you redirect, and write the result as the `Location` header yourself, with each byte of 0x80 or above percent-escaped as `%XX`, since a `Location` holds ASCII only: `http.Redirect` escapes those bytes but also cleans dot segments inside a fragment, so `/settings#/../../admin` would land on `/admin`.

`CanDisableMethod` reports whether a user keeps at least one way to sign in after you turn one off. It takes a `MethodAvailability` value that describes what remains after the change: the password, the OIDC link and the passkeys other than the one you remove. A user with two passkeys can remove one of them. If you pass a count that includes the passkey being removed, that passkey counts as remaining. The zero value refuses every change.

`IsBrowserRequest` reports a request whose `Accept` header contains `text/html` and that carries no `Authorization` header.

## TOTP codes

The `totp` package computes and checks authenticator-app codes on Go's standard library, as [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) and RFC 4226 define them, at the one setting every authenticator app reads: HMAC-SHA-1, six digits and a 30-second step. `NewSecret` draws a 20-byte secret, `URI` writes the `otpauth://` URI a QR code carries, and `Text` writes the secret as unpadded base32.

`Match(secret, code, now, after)` accepts a code from the current step or the one before or after it, and returns the step it matched. Replay protection is yours: store that step and pass it back as `after`, so a code at or below it answers `Reused`. A value that is not six ASCII digits once spaces are removed answers `Malformed`. `account` keeps the step on each TOTP record ([Second factors and temporary passwords](totp.md)).

## OIDC sign-in

The `oidc` package signs a user in with an OpenID Connect provider and verifies its ID tokens with its own code on Go's standard library. `oidc.Method` wires a provider into `account.Config.OIDC`, and `account`'s operations run each flow: the begin seals it into a cookie and `OIDCFinish` completes it on the callback, so nothing is stored on the server. The [OIDC sign-in](oidc.md) page explains the flow, the link, step-up and invite checks, the accepted tokens and keys, and the outbound-call bounds.
