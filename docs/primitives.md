# Passwords, sessions and tokens

This page explains each building block of the root package and of the `totp` and `oidc` packages. For each one it says what it does, what it returns and the rule a caller must keep. Read it when you write the handlers around them. Signatures are on [pkg.go.dev](https://pkg.go.dev/github.com/cplieger/access), and the defaults are on the [Configuration](configuration.md) page.

## Secrets and hashes

Every plaintext credential the library hands you is a `masked.Secret` of [`core/masked`](https://github.com/cplieger/go/tree/dev/core/masked), and every stored credential hash is an `access.Hash`. Every way of printing either one, the `fmt` verbs, `slog`, `encoding/json` and reflection-based printers included, shows `[redacted]` or masked bytes, so neither leaks into a log by accident. Only `Reveal()` returns the text: call it at the boundary where the value leaves your process, a cookie, a response body or a store column. `masked.NewSecret` and `NewHash` wrap a string you decoded yourself.

`==` does not compile on either type. Compare hashes with `Hash.Equal`, which runs in constant time, and key an in-memory map on `Hash.Key()`. Neither type has a JSON or text decoder, so a struct holding one cannot be filled from untrusted JSON by accident.

## What access seals

access seals with the `sealed.Sealer` of [`core/sealed`](https://github.com/cplieger/go/tree/dev/core/sealed), AES-256-GCM under your app's key. Give it the one of your app's key file (`import "github.com/cplieger/go/core/sealed"`):

```go
keys, err := sealed.OpenKeyFile(ctx, "/data/keys/sealing.key")
if err != nil {
	log.Fatal(err)
}
// This makes no file. keys.Create(ctx) does, once, and only while nothing is sealed.
sealer := keys.Sealer()
```

[A whole small app](first-app.md) shows when to make the file, and what to do while it is missing.

- **One key file is enough** for access and for your app's own secrets. Each value is bound to a purpose, and those of access begin with `access/`, so no value opens in the place of another.
- **`TOTPConfig.Sealer` and `oidc.Config.LastingKeys` need the key file,** because what they seal lies in your store and has to open after a restart.
- **`oidc.Config.FlowSealer` and `account.Config.PendingSealer` seal cookies** that live for ten minutes. Leave them nil, and each gets a key of its own that ends with the process. Where a sign-in at the provider should survive a restart of your app, give them `keys.Sealer().Derive(label)`. The label holds a random value that your app keeps with the accounts and draws anew when older accounts come back, so no cookie from before opens then ([rule 7.5](app-security-standard.md#secrets)).
- **`access.Hash` seals nothing.** It holds the hash of a secret that nobody can turn back.

[Changing the key](totp.md#changing-the-key) says how a new key takes the place of the old one.

## Passwords

`Hasher.Hash` hashes a password with Argon2id and returns its PHC string as an `access.Hash`. `Hasher.Verify` checks a password against a stored hash and also reports whether the hash was made with other parameters, and `Hasher.NeedsRehash` reports that alone. `Hash` and `Verify` wait for room in the hasher's `HashBudget`, which bounds the Argon2 block memory, `HashCost` per derivation, that all work sharing it holds at once, and return `ErrHashBusy` when none comes in time. `Hasher.ReserveAnonymous` takes a share for a compare no proof backs, and `Hasher.HashAnonymous` hashes for work no proof backs, both without waiting, and anonymous work cannot take the reserve: the bytes of the largest verification share on the budget.

When the username does not exist, verify the password against the zero `access.Hash`. That runs the hasher's derivations and fails, so an unknown username takes as long to refuse as a wrong password, whichever listed parameter set your stored hashes were made with ([Password hasher](configuration.md#password-hasher)).

`ValidatePasswordLength` requires at least 15 characters and allows 128 at most, counted in runes after Unicode NFC normalization. A refused password returns a `*PasswordError` whose `Reason` is `too_short` or `too_long`, with the bounds in `Min` and `Max`. `accesshttp`'s `StateResponse` publishes the same bounds as `password_length`, so a form states the limit before it sends a password; an `auth_password_rejected` answer carries the reason and no bounds.

`ValidatePasswordContext` refuses a password that is a forbidden word or the username, or a simple variant of one: the word with digits, spaces or punctuation around it, or the word repeated. It compares the whole password after the NFC normalization `Hasher` applies and case folding, so every Unicode spelling of the same characters gets the same answer. A password that only contains the word is accepted, as is the word wrapped in symbols such as emoji. The username counts when it has four characters or more, and so does the part before the `@` of an address. A word or username made only of digits, spaces and punctuation refuses only a password equal to it. A refusal is a `*PasswordError` with `Reason` `contains_forbidden_word` or `contains_username`. Its zero `PasswordContext` checks nothing at all, so fill every field the account has.

`ValidatePasswordCommon` refuses a password on the package's built-in list of common passwords, with a `*PasswordError` whose `Reason` is `common`. The list holds the most frequent passwords of 15 characters or more from [SecLists](https://github.com/danielmiessler/SecLists) (MIT), and the comparison runs after NFC normalization and case folding, so neither case nor Unicode spelling changes the answer. It ships inside the package and reads nothing over the network; the copy names the SecLists commit it came from, `go generate` regenerates it from that commit, and a monthly job proposes a pull request when the list changes.

`CheckBreachedPassword` asks the Have I Been Pwned Passwords API whether a password appears in a breach. It sends only the first five characters of the SHA-1 hash of the password's NFC form, the k-anonymity range request, so two spellings of the same characters get the same answer. It never logs and never follows a redirect. When it gets no answer, because the client is nil, the request times out or fails, the status is not 200 or the body is over 2 MiB, it returns an error wrapping `ErrBreachCheckUnavailable` whose text names the cause. When your context was cancelled or its deadline passed, the error also wraps `context.Canceled` or `context.DeadlineExceeded`, so `errors.Is` tells a walk-away from an unavailable service. Your policy decides whether to accept the password.

## Usernames

A user's name is their mail address. `account` takes one wherever a person or an admin names a new account or renames one: one `@`, before it ASCII characters that need no quotes in a mail header (so no space and none of `"(),:;<>[\]`) and no empty part between dots, behind it a host name in its ASCII form, and at most 254 bytes. `me@home` is one too, so an app without mail asks for nothing real. A letter of another script is refused there, because it can make one address look like another. An account that has another name keeps it until somebody renames it. `User.ConfirmedAt` says when the user proved that mail to it reaches them, and a new name empties it. Until then a name does not prove whose address it is, so an admin does not approve an account by its name alone. A user of a login service whose provider gives no verified address keeps the provider's name.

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

access reads a browser origin, such as a request's `Origin` header, with `ParseOrigin` of [`core/urlform`](https://github.com/cplieger/go/tree/dev/core/urlform) into its `Origin`: an `http` or `https` scheme, a host and an optional port. `String()` is the origin as a browser writes it, so two of them are one origin when they are equal. An `access.OriginError` says why a passkey cannot be used at an origin, with one of the reasons in `OriginRejections`. A passkey ceremony expects the request's page origin, `account.Client.Origin` ([Passkeys](webauthn.md#the-origin-a-ceremony-expects)), and `Rules.HTTPSOrigin` must be an `https` origin in this form.

## Sessions

`GenerateSessionToken` returns a 256-bit random token and its SHA-256 hash, with no error. Put the token in the cookie and store only the hash. `SessionHash` turns the cookie value back into the hash you look up.

`account.Service.RenewSession` gives a session another cookie once its own is an hour old ([The cookie changes once an hour](configuration.md#the-cookie-changes-once-an-hour)). The new cookie is the same token with an addition behind it, so `SessionHash` gives the same hash for every cookie a session ever had, and the session keeps its `TokenHash`. A sign-in, a step-up and every other rotation give another token.

`ValidateSession` checks a session against a `SessionTimeouts` value: how long a session may sit unused, on any device and on a trusted one. A session's own `IdleCap` lowers its timeout, and its `AbsoluteCap`, when it has one, ends it that long after its sign-in. `SessionDeadlines` returns the two instants after which the session expires, the second one zero for a session with no fixed end. Fill both timeouts. A zero field expires every session, so a mistake locks users out instead of letting them in.

The session verifier inside `Authenticator` refuses a session whose user is disabled or missing, and a session past its idle or absolute deadline, which `ValidateSession` decides. An Authenticator an `account.Service` was built over also refuses, as expired, a session whose `MultiFactor` is false while that Service's `Rules.RequireSecondFactor` holds. A store failure is `ErrAuthBackend`, which `ErrorFor` answers with a 503.

## One-time tokens

`GenerateOpaqueToken` returns a random token and its SHA-256 hash, for password-reset and email-verification links. Send the token to the user and store the hash. `VerifyOpaqueToken` checks a token against the stored hash and its expiry time, and returns `ErrTokenInvalid` or `ErrTokenExpired`.

## API keys

`GenerateAPIKey` returns a `GeneratedKey`. Its `Plaintext` is the key, your prefix in front of 256 random bits, held as a `masked.Secret`. Its `Hash` is the key's SHA-256 hash as an `access.Hash`. `DisplayPrefix` and `DisplaySuffix` are the first 8 and last 4 bytes of the key, for display. The prefix can be up to 16 ASCII letters, digits and underscores, so the display parts are ASCII too. Any other prefix returns `ErrInvalidKeyPrefix`. Store the hash and show the key once.

`VerifyAPIKey` hashes a key, looks it up in your store, compares the stored hash in constant time and checks the expiry. A missing or mismatched key returns `ErrInvalidAPIKey`, and so does a store that reports a match with no key. A key with an `ExpiresAt` is refused from that instant on, and `ExpiresAt` left at its zero value means the key never expires. A rotated key's `PreviousHash` verifies too, while `PreviousUntil` is ahead and `LastUsedAt` is zero. `VerifyAPIKey` writes nothing, so over a store of your own the old secret works until `PreviousUntil`.

The `Authenticator` reads an API key from an `Authorization: Bearer` header only, with the scheme matched in any case and a token68 value ([RFC 6750 section 2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)); a value outside token68 is no credential, as no `Authorization` header is. A key in a URL query parameter ends up in server logs and browser history, CWE-598, so it is never accepted. A key it cannot use is refused with `ErrInvalidCredential`, whose `*InvalidCredentialError` carries nothing of the value presented. When the store found the key, the error names it by its `KeyID`: an expired key, or a key whose user is missing or disabled. It accepts only a value `GenerateAPIKey` could have returned: a valid prefix, then 64 lowercase hex characters. Any other token68 value is refused without a store lookup. `Authenticate` records no key use. Once a route's admission admits the key principal, before the route's handler runs, `Authenticator.RecordUse(ctx, p)` records the key's last use through `TouchAPIKey` once the stored last use is an activity-throttle window old; it writes nothing for a previous secret's principal or any principal that is not a built-in key's. So a key the admission refuses changes nothing, and a refusal by the handler after it keeps the record. `access/gate` and every `accesshttp` route call it after their class check. A handler of yours that calls `Authenticate` itself calls `RecordUse` after its own admission check and refuses the request on its error.

After a rotation the key holds two secrets. The previous one, `PreviousHash`, verifies while `PreviousUntil` is ahead and the new secret is unused, and its use is never recorded. The new secret's first use is always recorded by `RecordUse`, whatever the throttle and `Passive` say, and that write ends the overlap: every [held request](#held-requests) opened with the previous secret ends before `RecordUse` returns, and one opened with the new secret stays. If that write fails while the previous secret still verifies, `RecordUse` answers `ErrAuthBackend`, the request is refused, and a retry succeeds once the store does, so a client never sees the new secret work while the old one still does. Any other failed write is logged and retried by the next request. `Key.PreviousSecretUsable(now)` reports whether a key's previous secret verifies at `now`, by the same rule.

A key's `LastUsedAt` is therefore the time of the last use `RecordUse` wrote: the first use of a key or of a rotated key's new secret always, and after it a use that is not `Passive` once the stored time is `Config.ActivityThrottle` old, so while every write succeeds it lags the key's latest such use by less than the throttle. A previous secret's use never writes it, a failed write leaves the earlier time, `TouchAPIKey` never moves it backwards, and a rotation zeroes it with the new secret. At the default throttle of `0`, every admitted use that is not passive writes it.

`account.Service.KeyLive(ctx, tx, id)` answers whether key `id` would verify now, for an app's own decision about a key it holds the ID of, such as binding an agent to a key or moving a key's work to another. It takes no actor and serves no route. It reads the key by ID and its user through `tx`, the store or your own `Update`, so a binding you write in that `Update` cannot race a revoke, an expiry or a disable. It answers a `KeyLiveness`: the first check the key fails as its `State`, in the order the `Authenticator` checks a presented key (`KeyStateMissing`, `KeyStateExpired`, `KeyStatePaused`, `KeyStateOwnerMissing`, `KeyStateOwnerDisabled`), or `KeyStateLive`; the key's `UserID` and `Rights`, empty for a missing key; and `PreviousLive`, whether a live key's previous secret also verifies now. It carries no hash, prefix, suffix or secret.

A key principal's `KeyLabel` is the key's `Label`, empty for a key stored with none. `Principal.KeyHash` returns the hash of the secret presented, the previous one's during an overlap, and the zero `Hash` for every other principal, as `SessionTokenHash` does for sessions. It is the hash, never the secret.

`account.Service.RotateAPIKey(ctx, actor, id)` gives a key a new secret and keeps the rest of it: its ID, label, rights, expiry, lineage and user, so state an app keeps by key ID needs no move. It returns the new plaintext once, in a `RotatedKey`. The superseded secret keeps working until the new one's first use, or until `Rules.KeyRotationOverlap` has passed (1 hour by default, at most 24 hours), whichever comes first. Rotating again while the superseded secret still works keeps it and its deadline and replaces only the new secret, which was never used, so the clients still on the old secret keep working and at most two secrets ever work. Rotation is for a planned replacement, where a client switches to the new secret at its own pace. A leaked key is revoked instead, because its old secret keeps working through the overlap. An `account.OutOfBand` actor may rotate any key. A full session signed in within `Rules.RecentAuth` may rotate one of its own user's keys, and its session rotates into `RotatedKey.Issued`. A key or any other principal cannot rotate a key and gets `ErrSessionRequired`. For a session, another user's key and a missing one are both `ErrNotFound`. The `Policy` then decides `OpRotateKey`, and an expired key is refused with the reason `key_expired`. Each rotation appends a `key_rotated` entry to the [security log](security-log.md). `accesshttp` serves it to a session as `POST {Prefix}/apikeys/{id}/rotate`, under recent auth, and answers a `KeyCreatedResponse` whose `details.previous_until` is the overlap's bound. A key listing carries `previous_until` only while the old secret still verifies, so a re-read of the list shows the overlap's end. `client.rotateKey` in `@cplieger/access` calls it.

A rotated key's old secret still verifies through the overlap, but it cannot mint or restore a way in. `CreateAPIKey`, `CreateUser`, `CreateInvite`, `AdminUnlinkOIDC` and an `UpdateUser` that enables a user or gives a right each refuse a key principal whose presented secret is no longer the key's current one, with a `*PolicyError` whose reason is `key_retiring`. An unlink is on the list because under `SSOForLinked` it brings back the user's dormant local methods. No key reaches `SetTemporaryPassword`, `ResetSecondFactor` or `AdminRelinkOIDC`, which run only on the admin channel. The check reads the key inside the operation's transaction, so a request verified with the old secret just before a rotation commits is refused too. Everything else the key may do removes access or issues nothing, such as a disable, taking a right away, `DeleteUser`, `RevokeAnyAPIKey` or renaming or revoking its own keys, and still works through the overlap.

## Guards

`Authenticator.Authenticate` returns the request's `Principal`. It runs the session verifier, the `Config.Verifier` verifier if you set one, then the API-key verifier, and returns the first principal granted. A verifier error matching `ErrUnauthenticated` means a credential was presented but is no longer usable. The chain continues, and that error is the result if nothing later grants. `ErrInvalidCredential`, a refused credential, and `ErrAuthBackend`, a store failure, stop the chain. A plain request is refused with `ErrHTTPSRequired` before the bypass and before any verifier runs ([HTTPS only](plain-http.md)), unless it is an API key that `Config.PlainKeys` lets in, whose principal has `Secure` false. A guard of your own that refuses plain requests before it calls `Authenticate` asks `Authenticator.TakesPlainKey` first. Then a request carrying both the session cookie and a Bearer `Authorization` header, or two `Authorization` lines, with `ErrMixedCredentials`, whatever each value is ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)). A principal whose user is missing or disabled, or whose `Method` is empty, is refused with `ErrInvalidCredential`. The principal's `User` and `Rights` are copies, so a handler may change them without reaching another request. `Authenticate` writes no response: `access/gate` answers its refusals for your routes ([Guarding your own routes](gate.md)), and `ErrorFor` maps them for a route you guard yourself.

`ErrorFor` maps an error `Authenticate`, `Hold`, `RequireRecentAuth` or `RequireRecentFullAuth` returned to the `access.Error` the library answers it with: no credential is `auth_required`, a session cookie whose session is gone `auth_session_expired`, a refused key `auth_key_invalid`, any other refused credential `auth_required`, a plain request 403 `auth_https_required`, a stale or missing recent sign-in 403 `auth_recent_auth_required` with the `Reason` the refusal carries (`full_sign_in` from `RequireRecentFullAuth`), more than one credential on one request (a session cookie and a Bearer credential, or two `Authorization` lines) 400 `auth_mixed_credentials`, a store failure 503 `accounts_unavailable` with a five-second `RetryAfter`, and a credential past its cap on held requests 429 `held_limit` with no `RetryAfter` ([Held requests](#held-requests)). A session that ended because an old cookie of it came back answers with the reason `old_cookie`, and an API key that may manage people or API keys and came in clear with `key_manages`. Every other answer has an empty `Reason`, so it never says which keys or sessions exist. It reports false for any other error. `NewError` builds the `Error` for any code in `Codes()`, with the status, detail and `RetryAfter` of the code table, for an app that answers a refusal of its own in the same envelope. `StatusOf` is a code's status alone, 0 for a code `Codes()` does not list, for an app that declares access's codes in its own error catalog. `Authenticator.Challenge` sets the `WWW-Authenticate` header for a refusal before your `ErrorWriter` runs: `error="invalid_token"` only for a refused API key, `error="insufficient_scope"` with the right that is missing, `error="invalid_request"` for a cookie and a key on one request, the bare `Bearer realm="R"` for every other 401 and for `auth_key_required`, and nothing for any other code. The realm is `Config.Realm`.

`Principal.IsSession` is true only for a full session from the built-in session verifier, so a custom verifier cannot pose as one. A session principal carries two times: `AuthTime`, its last full sign-in (a sign-in, or a step-up by password, passkey or single sign-on), and `StepUpTime`, its last step-up of any kind, a step-up by an authenticator-app code alone included. `RequireRecentAuth` passes only such a principal whose `AuthTime` or `StepUpTime` is within the age you give and not in the future. `RequireRecentFullAuth` reads `AuthTime` alone, so a code's step-up never satisfies it, and refuses with `ErrRecentAuthRequired` carrying the reason `full_sign_in`; guard with it a change to how anyone signs in, who the app believes a client is, or where a secret goes. A single sign-on session whose provider stated no sign-in time, whose `AuthTime` is zero, passes neither until it steps up ([OIDC sign-in](oidc-checks.md#the-sessions-sign-in-time)). A principal whose `Secure` is false, one your code built, gets `ErrHTTPSRequired` however fresh its sign-in, so plain HTTP never satisfies a recent sign-in. A handler of yours that guards its own sensitive action calls `RequireRecentAuth` or `RequireRecentFullAuth` with the age it needs, or `account.Service`'s methods of the same names under `Rules.RecentAuth`, and answers a refusal with `ErrorFor`, so the client sees the same code and reason as on the auth routes ([HTTPS only](plain-http.md#recent-auth-and-the-fresh-sign-in)). `Authenticator.ClientAddr` returns the answer `Authenticator.ResolveClient` carried on a request, or else the `Config.ClientAddr` resolver's answer for it. Its `Direct` says whether the peer is the client and `IP()` is the client's address, as [the configuration page](configuration.md#authenticator-configuration) describes; `account.Locality` decides from it whether the client is local ([Local clients](configuration.md#local-clients)). A principal's `IP` and `Secure` are that answer's `IP()` and `Secure` for the request `Authenticate` verified, whichever verifier granted it, the bypass included, and `Recheck` keeps the ones it is passed.

A principal's `IdleDeadline` and `AbsoluteDeadline` are when it lapses. A session's come from its timeouts and caps, and a key's `AbsoluteDeadline` is its `ExpiresAt`, or, for a previous secret, the earlier of that and `PreviousUntil`. Wrap a request's context with `Passive` to verify it without counting it as activity, for polling and presence requests: a session's activity and the key use `RecordUse` records are not written, except a key's first use. `Authenticator.Recheck` checks a principal again for a long-lived connection, returns its current deadlines and writes nothing. It checks a bypass principal against `Config.Bypass`, which granted it, and refuses it with `ErrUnauthenticated` once the hook reports false; it hands `Config.Verifier`'s `Recheck` only that verifier's principals. A principal verified by a previous secret is refused by `Recheck` once that secret stops verifying, and a hold opened with it ends at the overlap's deadline or at the new secret's recorded first use, whichever comes first.

`Principal.May(right)` answers whether the caller may do what one of your [rights](configuration.md#rights) allows. An owner may do everything. A key may only while its user has the right too. `User.May` is the same question about a user alone. `RightRequired(right, err)` is the refusal that names the missing right, `auth_right_required`.

`ValidateRedirectURI` returns the path you pass when it is a safe relative path of 2048 bytes or fewer with no ASCII control character anywhere, its fragment included, and `/` for anything else. Pass the `next` value from a sign-in form through it before you redirect, and write the result as the `Location` header yourself, with each byte of 0x80 or above percent-escaped as `%XX`, since a `Location` holds ASCII only: `http.Redirect` escapes those bytes but also cleans dot segments inside a fragment, so `/settings#/../../admin` would land on `/admin`.

`CanDisableMethod` reports whether a user keeps at least one way to sign in after you turn one off. It takes a `MethodAvailability` value that describes what remains after the change: the password, the OIDC link and the passkeys other than the one you remove. A user with two passkeys can remove one of them. If you pass a count that includes the passkey being removed, that passkey counts as remaining. The zero value refuses every change.

`IsBrowserRequest` reports a request whose `Accept` header contains `text/html` and that carries no `Authorization` header.

## A use without a request

A session ends once nobody has used it for its time ([A trusted device](configuration.md#a-trusted-device)). A request that is not `Passive` counts as a use. Some uses send none: a film that plays, a command the person started and waits for. Your app decides which of these count, and reports each with `Authenticator.KeepAlive(ctx, p, reason)`, `p` being the principal the request was admitted as.

- Call it as often as you like. It writes the use at most about once a minute, or once per `ActivityThrottle` where that is longer, and one debug line with your `reason`.
- It answers a refusal when the session has ended, and it never brings one back. `ErrorFor` maps it as it maps `Authenticate`'s. A step-up or a new password gives the session a new token and ends its held requests, so go on with the principal of the request that comes next.
- It confirms nobody. An action that needs a recent sign-in asks again after it.
- It does nothing for an API key.
- Report what goes on for a person: a film that plays, a task or an agent they started that still runs. Stop when it ends: a timer that never stops keeps a session alive on a device its owner has left. A page that is open in front of them the browser client reports itself ([A page in front keeps its person signed in](configuration.md#a-page-in-front-keeps-its-person-signed-in)).

## Held requests

A held request is one your server keeps open: a long wait, a server-sent event stream or a WebSocket. Register each one with `Authenticator.Hold(ctx, p, admit)` once `Authenticate` has returned `p` and your route has admitted it. `ctx` is the request's context and `admit` is the route's own admission check, the same function the handler ran before the hold; it is required, and a nil `admit` returns an error `ErrorFor` does not map, so a miswired handler answers 500. `Hold` registers the request, then checks it again with `Recheck` and runs `admit` on the principal that answers, so a credential that ended between `Authenticate` and `Hold` holds nothing. It returns the held context, that principal and `release`. Serve the request as the principal `Hold` returns, never the one `Authenticate` returned: a change of rights or owner that committed between the two is in the principal `Hold` checked. That principal is your copy to change, as the one `Authenticate` returns is: the hold compares its rechecks with a copy of its own. A request whose context has already ended is refused with that context's cause. A change that ends the hold while it registers makes `Hold` register it once more from the start, so its check reads that change. Two changes no check of access's can see refuse the request instead, with `ErrHoldEnded`, so its client asks again: your `EndHolds` since the request authenticated, and any change to the user of a principal of `Config.Verifier`. When a second change ends that registration too, `Hold` refuses with the change's cause, which matches `ErrHoldEnded`. Serve the request until the held context is done, and defer `release`, which frees the request's place and may run more than once; the end of the request's context frees it too. `Hold` writes nothing and counts no activity.

One credential holds at most `Config.MaxHolds` requests at once, 16 by default, with waits, streams and WebSockets counted together. A credential is one session, one API key whichever of its secrets was presented, one custom verifier's method and user, or the bypass, which every bypassed request shares. The request one past the cap is refused with `ErrTooManyHolds` before it registers, which `ErrorFor` answers as 429 `held_limit` with an empty `Reason` and no `RetryAfter`: a place frees when one of the credential's holds ends, not after a set time, so the client retries once one of its open requests or streams has ended. Per-key request rates stay your app's to limit, in front of `Hold`.

A hold ends at its credential's deadlines, at the instant they fall. At the principal's `AbsoluteDeadline` (a session's fixed end, a key's expiry, or a previous secret's end of overlap) it ends from the deadline it already holds, with no store read. A hold opened with a previous secret also ends when `RecordUse` writes the new secret's first use, before `RecordUse` returns, so no recheck waits on it; a first use whose write fails ends nothing. At its `IdleDeadline` it checks the session again, so activity another request wrote meanwhile keeps it, and none ends it. Between deadlines it checks the credential and `admit` again every `Config.HoldRecheck`, 15 seconds by default, counted from the end of the last check. A check that your store does not answer within another `HoldRecheck`, or before the absolute deadline, ends the hold. `admit` runs on the principal that recheck answered, so it decides on the user's role and state as the store holds them now, and a route that no longer admits the request ends its hold with `admit`'s error as the cause. A recheck that answers other rights or another owner flag than the hold was admitted with ends it too (the order the scopes come in, or a repeat, changes no view), even where the route still admits it, with the cause `ErrHoldEnded` alone, so its reader reconnects with its new view. That interval is the bound on ending a hold after a change access sees no event for: a session, key or role your app changed in its own store, a narrowed `account.Policy`, a custom verifier's change, a reloaded timeout. A recheck that the store cannot answer ends the hold, so the client reconnects and gets 503 until the store is back. A lapsed step-up never ends a hold. A bypass hold ends at the first recheck after `Config.Bypass` reports false, so within one `HoldRecheck`.

A hold needs a principal access can check again: a session, a key, the bypass, or your `Config.Verifier`'s when it implements `Rechecker`. A verifier whose principal cannot be checked again, such as a key made at boot that lives as long as the process, implements `HoldLifetimer` instead: `HoldLifetime(p)` answers `until`, the instant the hold ends (zero for none), `done`, a channel whose closing ends it, and `ok`. With `ok` true and a non-nil `done`, `Hold` holds the request until `done` closes or `until` passes, and checks `admit` again every `HoldRecheck`. A verifier that implements both is rechecked and never asked for a lifetime. `Hold` refuses any other principal with `ErrNotRecheckable`, which `ErrorFor` does not map, and holds nothing. A lifetime's end, like a bypass hold's, has the cause `ErrUnauthenticated`, which `ErrorFor` answers as 401 `auth_required`.

Under an `account.Service`, a committed change ends the holds it affects in the change's own call: after its write commits, before the call returns and before `Config.OnEvent` receives its events, so nothing your hook publishes reaches a stream the change ended. [`EventKind.EndsStreams`](security-log.md#what-is-logged) reports which kinds end holds. A revoked, expired or rotated session ends its own holds and a revoked key ends its holds, with the refusal their next check would give (401 `auth_session_expired`, 401 `auth_key_invalid`). A change of how the user signs in, such as a new password, ends the holds of their sessions and leaves those of their API keys. Where it makes the API keys of somebody rest whom the login service refuses, the next check ends theirs. A change to the user, such as a disable, a deletion or a change of rights or owner, ends every hold acting as that user, even where the route would still admit it, so a reader whose view changed reconnects and is admitted with its new one. An applied session policy that lowers a session's timeouts ends that session's holds too, so each reconnects under the lowered deadlines. A sweep that deletes expired sessions ends their holds before it reports them.

When your app narrows its own authorization of a user, such as a share list it keeps beside access's, call `Authenticator.EndHolds(userID)` after that change commits. It ends every hold acting as that user, whatever its credential: their held contexts are done before it returns, so a handler that checks its held context before each write sends nothing your app publishes after the call. Their clients reconnect and are admitted under the narrowed authorization. A request that authenticated before the call and reaches `Hold` after it is refused with `ErrHoldEnded`, since it may have read your rule before you changed it. It only cancels each held context and frees its place, so a handler that is busy elsewhere does not delay it. A change that ends holds checks the same registry `Hold` registers in, under one lock, and `Hold` checks the store again after it registers and returns the principal that check answered, so a hold registering while a change commits is admitted on the changed state, refused or ended. The bypass acts as user 0, so `EndHolds(0)` ends the bypass holds.

When a hold ends, its held context's cause matches `ErrHoldEnded` and wraps the refusal that ended it, which `ErrorFor` maps, so `errors.Is(context.Cause(held), access.ErrSessionExpired)` tells you why. A hold `EndHolds` ended, or one an account change to its user, a lowered timeout or a recheck ended that answers other rights or another owner flag, or finds that the session's cookie changed and the one of this request is over ([The cookie changes once an hour](configuration.md#the-cookie-changes-once-an-hour)), has a cause matching `ErrHoldEnded` that wraps no refusal, which `ErrorFor` does not map: its credential may still be good, so close the stream, or answer the wait so its client asks again and its next request's check answers. `Hold` refusing with that cause is answered the same way, never as a 500: a stream answers an empty `text/event-stream` with status 200, which an `EventSource` reopens, since it never reopens a connection answered with any other status ([WHATWG HTML, server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html#the-eventsource-interface)); a long wait or a WebSocket handshake answers 503 with a `Retry-After`.

### A held stream on net/http

An app that serves its own routes on `net/http` holds a stream in this order: mark the request `Passive`, so a stream the browser reopens on its own never counts as activity; `Authenticate` it; run the route's `admit`; `Hold` it and defer `release`; then write until the held context is done, and read `context.Cause(held)` for why it ended. This handler serves a server-sent event stream of the events your `account.Config.OnEvent` hands to `events` without blocking, and the `account` package's `Example_heldStream` runs it, handing the cause to its caller where this logs it, against an `account.Service` and ends it with a revoke:

```go
mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(access.Passive(r.Context()))
	p, err := authn.Authenticate(r)
	if err == nil {
		err = admit(p)
	}
	var held context.Context
	var release func()
	if err == nil {
		held, p, release, err = authn.Hold(r.Context(), p, admit) // serve the p Hold checked
	}
	if err != nil {
		e, ok := access.ErrorFor(err)
		switch {
		case ok:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(e.Status)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": string(e.Code)})
		case errors.Is(err, access.ErrHoldEnded):
			// An empty stream, which EventSource reopens; it never
			// reopens one answered with another status.
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}
	defer release()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	if held.Err() != nil { // ended since Hold returned: an empty stream
		log.Printf("stream ended: %v", context.Cause(held))
		return
	}
	ready, _ := json.Marshal(map[string][]string{"rights": p.User.Rights})
	_, _ = fmt.Fprintf(w, "event: ready\ndata: %s\n\n", ready)
	_ = rc.Flush()
	for {
		select {
		case <-held.Done():
			log.Printf("stream ended: %v", context.Cause(held))
			return
		case ev := <-events:
			if held.Err() == nil {
				_, _ = fmt.Fprintf(w, "event: %s\ndata: {}\n\n", ev.Kind)
				_ = rc.Flush()
			}
		}
	}
})
```

The recipe names each event's kind and nothing else. Before you send what an event says, check that this reader may see it, as rule 3.11 of the [security standard](app-security-standard.md) asks.

Check the held context before each write, as the recipe does before its ready event and in the `events` case: a change can end the hold after `Hold` returns and before the first write, an event and the hold's end can be ready at once, and a change ends its holds before `OnEvent` sees it, so the check keeps anything published after the change off the ended stream. Returning closes the stream, which the client's `EventSource` reads as the end of the connection and reopens; that next request is checked from the start, so for a revoked session it answers 401. A long wait answers instead of returning: `ErrorFor(context.Cause(held))` gives its refusal where the cause wraps one, and a cause that wraps none answers 503 with a `Retry-After`. A WebSocket sends a close frame, such as 1008 (policy violation, [RFC 6455 section 7.4.1](https://www.rfc-editor.org/rfc/rfc6455#section-7.4.1)), once the held context is done.

## TOTP codes

The `totp` package computes and checks authenticator-app codes on Go's standard library, as [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) and RFC 4226 define them, at the one setting every authenticator app reads: HMAC-SHA-1, six digits and a 30-second step. `NewSecret` draws a 20-byte secret, `URI` writes the `otpauth://` URI a QR code carries, and `Text` writes the secret as unpadded base32.

`Match(secret, code, now, after)` accepts a code from the current step or the one before or after it, and returns the step it matched. Replay protection is yours: store that step and pass it back as `after`, so a code at or below it answers `Reused`. A value that is not six ASCII digits once spaces are removed answers `Malformed`. `account` keeps the step on each TOTP record ([Second factors and temporary passwords](totp.md)).

## OIDC sign-in

The `oidc` package signs a user in with an OpenID Connect provider and verifies its ID tokens with its own code on Go's standard library. `oidc.Method` puts a provider into `account.Rules.OIDC`, and `account`'s operations run each flow: the begin seals it into a cookie and `OIDCFinish` completes it on the callback, so nothing is stored on the server. [Sign-in through a login service](oidc.md) says what you wire, and [What access checks at a login service](oidc-checks.md) has the rules for a flow, a token, a key and an outbound call.
