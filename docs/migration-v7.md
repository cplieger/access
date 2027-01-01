# Migrating from auth v6

access changes the API of every package of auth v6, so a v6 caller does not compile against it unchanged. This page lists what was removed, renamed or changed, and what replaces each, for a developer moving a service from `github.com/cplieger/auth/v6`. `account`, which runs sign-in, sessions, keys and the user set over your store, `accesshttp`, which serves those operations as HTTP routes you mount yourself, and `totp`, which computes and checks authenticator-app codes, are new packages, and every symbol in them is new.

Change every import from `github.com/cplieger/auth/v6` to `github.com/cplieger/access`. The root package `auth` is now `access`, and `authtest` is now `accesstest`.

## Construction takes config structs

Functional options are gone. Each constructor takes one struct whose zero values are the defaults ([Configuration](configuration.md) lists every field).

| auth v6 | access |
| --- | --- |
| `New(store, opts...)` and `Option` | `New(store, access.Config{...})`. `New` refuses a nil store and a `Verifier` holding a nil value |
| `WithLogger`, `WithIdleTimeout`, `WithAbsTimeout`, `WithActivityThrottle`, `WithTimeoutSource` | `Config.Logger`, `IdleTimeout`, none ([A trusted device](configuration.md#a-trusted-device)), `ActivityThrottle`, `TimeoutSource`. The throttle also covers API-key touches |
| `WithUnauthorizedResponse(func(w, r))` and `WithLoginPath` | none. `access/gate` answers a refused request through your `ErrorWriter`, which can redirect a browser itself with `IsBrowserRequest` |
| `WithVerifiers([]CredentialVerifier)` | `Config.Verifier`, one verifier run between the session cookie and the API key |
| `WithBypass` | `Config.Bypass` |
| `WithCookie` | `Config.Cookie` |
| `NewSessionVerifier`, `NewAPIKeyVerifier`, `SessionVerifier`, `APIKeyVerifier` and their store interfaces | built inside `New` from its `Config`; the store side is `AuthenticatorStore` |
| `NewHasher(params, opts...)`, `HasherOption` | `NewHasher(access.HasherConfig{Params, Budget, Wait})` |
| `WithPepper` | none |
| `oidc.NewProvider(ctx, cfg, opts...)`, `oidc.Config = auth.OIDCConfig` | `oidc.NewProvider(ctx, oidc.Config{...})` with its own struct. `RedirectURI` is renamed `RedirectURL`, `ClientSecret` is a `masked.Secret`, and `HTTPClient`, `FlowSealer` and `Now` are fields. `Name`, the provider's display name, is required |
| `oidc.ValidateConfig(cfg)` | `oidc.Config.Validate()` |
| `ratelimit.New(ctx, cfg) *RateLimiter` | `ratelimit.New(ctx, cfg) (*Limiter, error)`. |

## Secrets and hashes are their own types

Every plaintext credential is a `masked.Secret` and every stored hash an `access.Hash`. Both print as redacted, neither compiles under `==`, and neither has a JSON or text decoder. Call `Reveal()` where the value leaves your process, and wrap a string you decoded with `NewSecret` or `NewHash`. Compare hashes with `Hash.Equal` and key a map on `Hash.Key()`.

| auth v6 | access |
| --- | --- |
| `User.PasswordHash`, `Session.TokenHash`, `Key.KeyHash` as `string` | `access.Hash` |
| `GenerateSessionToken`, `SessionHash`, `APIKeyHash` | the hash is an `access.Hash`, and `GenerateSessionToken`'s token a `masked.Secret` |
| `GenerateOpaqueToken`, `VerifyOpaqueToken` | `GenerateOpaqueToken() (masked.Secret, access.Hash)`; `VerifyOpaqueToken` takes the stored `access.Hash` |
| `GenerateAPIKey(prefix)` returning four strings | `GenerateAPIKey(prefix) (GeneratedKey, error)`, with `Plaintext` a `masked.Secret` and `Hash` an `access.Hash` |
| `SessionReader.SessionByHash`, `APIKeyReader.APIKeyByHash` | take an `access.Hash` |

## Authentication returns a Principal

| auth v6 | access |
| --- | --- |
| `Authenticate` returning the user and the session hash | returns a `Principal`: the user, the method, the session or key behind it, its scopes and its deadlines |
| `RequireAuth` | `access/gate`, which guards a table of your routes and answers each refusal through your `ErrorWriter` ([Guarding your own routes](gate.md)); for a route you guard yourself, `Authenticate` and `ErrorFor` |
| `CredentialVerifier.Verify` | returns `(Principal, bool, error)`. `ok` false with a nil error means "not my credential". An error wrapping `ErrUnauthenticated` lets the chain continue |
| `ErrUnauthenticated` for every refusal | only "no usable credential". A presented key that is refused, or whose user is missing or disabled, returns `ErrInvalidCredential` with an `*InvalidCredentialError`, which names the key's ID when the store found the key |
| `HeaderXAPIKey`, the `X-Api-Key` header | `Authorization: Bearer` only |
| `AuthenticatorStore` | adds `APIKeyToucher`; activity takes a `SessionActivity` |
| `SessionActivityUpdater.UpdateSessionActivity(ctx, hash, now)` | `(ctx, access.Hash, SessionActivity)`. An older or equal time writes nothing |

New in the root package: `Principal`, `Rechecker`, `Authenticator.Recheck`, `RequireRecentAuth`, `Passive`, `ErrAuthBackend`, `ErrInvalidCredential`, `MethodAPIKey`, `MethodBypass`, `SessionRef`, `OIDCIdentity`, `OneTimeToken`, `TokenPurpose`, `KeyAttribution`, `Sealer` with `SealAtRest` and `OpenAtRest`, `TOTP`, `RecoveryCode`, `TemporaryPassword`, `MethodTOTP`, `MethodRecoveryCode`, `NormalizeDisplayName` with `ErrDisplayNameEmpty`, `ErrDisplayNameInvalid` and `ErrDisplayNameTooLong`, `StatusOf`, `ClientAddr`, `Config.ClientAddr` and `CookieConfig.Derive`. `Via` is new too, with its constants `ViaUnknown`, `ViaDirect`, `ViaUntrustedForwarding`, `ViaProxy` and `ViaProxyNoClient`.

The refusal vocabulary is in the root package as well, so an app that guards its own routes imports neither `accesshttp` nor the passkey and OIDC packages behind it: `Code`, every `Code…` constant and `Codes`, `Error`, `ErrorWriter`, `AuditEvent`, `NewError`, `ErrorFor`, and `Authenticator.Challenge` with its `Config.Realm`. A service built on an earlier access dev tag renames `accesshttp.Code…`, `accesshttp.Codes`, `accesshttp.Error`, `accesshttp.ErrorWriter` and `accesshttp.AuditEvent` to these `access.` names. The wire strings are unchanged. A service built on an earlier dev tag also replaces `Authenticator.RequireAuth` with `access/gate`, and drops `Config.Unauthorized`, which is gone with it. Every 401 the auth routes answer now carries a `WWW-Authenticate` challenge, and `account.New` and `Rules.Validate` refuse a key scope that is not one RFC 6750 scope-token (printable ASCII other than space, `"` and `\`). Two codes are new: 403 `auth_key_required`, a gate `Key` row reached without an API key, and 409 `auth_key_label_taken`, a key label the same user's keys already carry.

## Plain HTTP and the request's transport

Each request now carries its transport, and access takes no credential over plain HTTP ([HTTPS only](plain-http.md)). A service built on an earlier dev tag makes the changes below.

### Before you upgrade

Set `ClientAddr.Secure` in your resolver as the mapping in [Authenticator configuration](configuration.md#authenticator-configuration) does, with `github.com/cplieger/go/httpserver` v1.5.0-dev.1 or later: `res.ForwardedHTTPS` for a peer you trust, which reads the `X-Forwarded-Proto` that proxy sets, and `r.TLS != nil` for any other peer. List every proxy that ends TLS for you among its trusted peers. A resolver that leaves `Secure` false, or a request through a proxy it does not list, reads as plain HTTP. Every such request is refused with `auth_https_required`. The warning `Authenticate` logs for a request that claims HTTPS but is not secure names such a proxy's address.

`Principal.Secure` carries the transport, set by `Authenticate` and kept by `Recheck`. The default resolver answers `Secure` from `r.TLS`, and reads an `X-Forwarded-Proto` from any peer as `ViaUntrustedForwarding`.

### Cookies

The cookie methods no longer take the request, as the cookie rows of [Tokens, cookies and checks](#tokens-cookies-and-checks) show, with the removal of `PostureInsecureLAN`, `PostureForceSecure`, `CookieConfig.Path` and `CookieConfig.Domain`: every cookie is `__Host-<Name>` with Secure. `CookieConfig.HTTPS` and `RequestIsHTTPS` are removed too, since no cookie depends on the transport, and `CookieConfig.Persistent` is removed, since every cookie keeps the `maxAge` it is set with. `CookieConfig.EffectiveName` is replaced by `CookieName()`. The single sign-on begins and `account`'s `OIDCFinish` always use the flow cookie's secure name.

### HTTPS required

`Authenticate` refuses every plain request with the new `ErrHTTPSRequired`, before the bypass and every verifier, and revokes nothing ([Session cookie](configuration.md#session-cookie)). `ErrorFor` answers it with the new code 403 `auth_https_required`, which every authenticating route of the gate and every `accesshttp` route but `authState` and `authLogout` lists. Every `account` operation that takes a `Client`, a `Principal` or an `Actor` refuses a plain one, except `State` and `Logout` ([HTTPS only](plain-http.md)). A `Client` or `Principal` built without `Secure` reads plain. Serve your app's own port over HTTPS, with a self-signed certificate when it has no other, for an admin's way in while the proxy is down. `Service.OIDCProvider` is removed: the link and step-up starts are `Service.OIDCStartLink` and `OIDCStartStepUp`, and the pending-link read (`authOIDCPending`, `Service.PendingOIDC`) is admitted like the sign-in start, `OIDCStart`, so it now also answers `auth_https_required`, `auth_oidc_unavailable`, `auth_rate_limited` and `auth_unavailable`, and each read counts against the per-IP request limit.

### Recent auth and the fresh sign-in

`RequireRecentAuth` keeps its signature, and refuses a principal whose `Secure` is false with `ErrHTTPSRequired` ([HTTPS only](plain-http.md#recent-auth-and-the-fresh-sign-in)). `ErrorFor` now maps `ErrRecentAuthRequired` to 403 `auth_recent_auth_required` with the reason the refusal carries, so a handler that guards its own action renders it like the auth routes do. `account.Client` gains `Presented`, the hash of the session cookie the request carried: a full sign-in deletes that session when it is the same user's, and journals a `session_revoked` whose `Detail` is `signed_in_again` (`account.LogDetailSignedInAgain`). An app that builds its own `Client` sets `Presented` from `CookieConfig.ReadCookie`, or every sign-in from a signed-in browser keeps the old session too.

### The state answer and the wire

`account.Service.State` takes the request's `Client`, `State(ctx, c)`, and answers what the sign-in screen can offer over that transport ([HTTPS only](plain-http.md#what-the-screens-learn)): `account.State` gains `Secure`, `HTTPSRequired` (a list of the new `account.HTTPSFeature`) and `HTTPSOrigin`, from the new `Rules.HTTPSOrigin`, which `Rules.Validate` refuses unless it is an `https` origin with no path, query or fragment. On the wire, `StateResponse` gains `secure`, `https_required` and `https_origin`. In `@cplieger/access` the same fields join `StateResponse`, and `CODES` gains `auth_https_required`.

## Local clients

`account.SetupLocality` is renamed `account.Locality`, and its `Local` field is replaced by the method `Local(access.ClientAddr)`, the library's one rule for a local client ([Local clients](configuration.md#local-clients)). Pass the new `Forwarder` field, `httpserver.NewForwarderCheck(...).IsForwarder` from `github.com/cplieger/go/httpserver` v1.5.0-dev.2 or later: a nil `Forwarder` makes no client local, so `TokenRequired` then always asks for a setup token. A forwarded client is never local. Code that judged locality itself calls `Local(c.ClientAddr)` instead. `access.ClientAddr.ClientKnown` is removed; `Local` reads `Via` and `Peer` itself.

## Records

| auth v6 | access |
| --- | --- |
| `User.OIDCSub`, `User.OIDCIssuer` | `User.OIDC`, an `access.OIDCIdentity` |
| `Session.OIDCExpiry` | none; a session lives by your idle timeouts and `Rules.SessionCaps` |
| `Session.IPAddress` | `Session.LastIP` |
| `User` | gains `Owner`, an [owner's](identity.md#owners) flag, and `WaitingApproval`, a registration an admin has not approved |
| `Session` | gains `ID`, `AuthTime`, `UserAgent`, `Label`, `IdleCap` and `AbsoluteCap`, and its JSON tags are dropped |
| `Key` | gains `Scopes`, `LastUsedAt` and `LineageIDs`, and the `ParentKeyID()` method, the key that minted it |
| `PasskeyCredential` | gains `LastUsedAt` |
| `PasskeyFlags` | `PasskeyLoginUpdate` and `DecodePasskeyFlags` |
| `OIDCConfig` | `oidc.Config` |

## Passwords

| auth v6 | access |
| --- | --- |
| `HashPassword`, `VerifyPassword`, `NeedsRehash` (functions) | `Hasher` methods |
| `Hasher.Hash(pw) string` | `Hash(ctx, pw) (access.Hash, error)` |
| `Hasher.Verify(pw, enc) (bool, error)` | `Verify(ctx, pw, enc) (ok, needsRehash bool, err error)` |
| `DummyHash` | `Hasher.Verify(ctx, pw, access.Hash{})`, which costs the same work |
| `ValidateSoloPasswordLength`, `PasswordMinLengthSolo` | `ValidatePasswordLength`, `PasswordMinLength` |
| `ValidateMultiFactorPasswordLength`, `PasswordMinLengthMultiFactor` | `ValidatePasswordLength` |
| `ValidatePasswordContext` | compares the whole password, and returns a `*PasswordError` |
| `CheckBreachedPassword` | returns an error on every failure, never logs, and treats a nil client as an error |
| `Argon2Params.Validate` | adds upper bounds and OWASP's minimum Argon2id table as the floor |

Every derivation now draws on a `HashBudget` (`NewHashBudget`, `HashCost`, `ErrHashBusy`, `ErrHashBudgetTooSmall`).

## Tokens, cookies and checks

| auth v6 | access |
| --- | --- |
| `CSRFToken`, `VerifyCSRFToken` | the cross-origin check of every unsafe auth route and `access/gate` row ([Guarding your own routes](gate.md#the-classes)) |
| `RotateSessionToken` | `account` rotates sessions through `SessionStore.RotateSession` |
| `ValidateSession` | has no OIDC expiry arm, and applies a session's own caps through `SessionDeadlines` |
| `CookieConfig.TrustForwardedHeaders` | the `ClientAddr.Secure` your resolver answers, on which `Authenticate` refuses a plain request |
| `PostureInsecureLAN` | none; access takes no credential over plain HTTP, and every cookie is `__Host-<Name>` with Secure |
| `CookieConfig.Path`, `CookieConfig.Domain` | none; every cookie has `Path=/` and no `Domain`, as the `__Host-` prefix requires |
| `PostureForceSecure` | none; it is the one behaviour |
| `CookieConfig.Validate`, `ReadCookie` | `Validate` applies `http.Cookie.Valid` and refuses `SameSite=None`; a duplicated cookie reads as no session |
| `CookieName(r)`, `SetCookie(w, r, token, maxAge)`, `ReadCookie(r)`, `ClearCookie(w, r)` | `CookieName()`, `SetCookie(w, value, maxAge)`, `ReadCookie(r)`, `ClearCookie(w)` |
| `ValidateRedirectURI` | returns `/` for input over 2048 bytes or holding an ASCII control character, in the fragment too |
| `IsBrowserRequest` | any `Authorization` header means a non-browser request |
| `CanDisableMethod` | the `MethodAvailability` you pass is what remains after the removal, so a user with two passkeys can remove one |
| `VerifyAPIKey` | a store that reports a match with no key returns `ErrInvalidAPIKey` |

## The store

The store interfaces move to `account`, and the store contract changes ([Implementing the store](storage.md)).

| auth v6 | access |
| --- | --- |
| `UserStore`, `SessionPersister`, `PasskeyStore`, `KeyStore` | `account.UserStore`, `account.SessionStore`, `account.PasskeyStore`, `account.KeyStore`, grouped in `account.Store` with `Update` and `account.Tx` |
| `UserStore.UserByEmail` | none |
| `UserStore.UserByOIDCSub` | `account.UserStore.UserByOIDC(ctx, access.OIDCIdentity)` |
| `UserByUsername`, `CreateUser`, `UpdateUser` normalising usernames | the store compares bytes exactly, because `account` normalises. Remove any `NormalizeUsername` call from your store |
| `CreateUser`, `UpdateUser` errors | `account.ErrUsernameTaken`, `account.ErrOIDCIdentityTaken` and `account.ErrNotFound` |
| `DeleteUser` | cascades, in one transaction, to the user's sessions, passkeys, keys, key attributions, TOTP record, recovery code and temporary password |
| `CreatePasskey` | refuses a credential ID registered to any user with `account.ErrDuplicateCredential` |
| `PasskeyByCredentialID`, `PasskeyCountForUser` | `ErrDuplicateCredential` from `CreatePasskey`; `len(PasskeysByUserID(...))` |
| `UpdatePasskeyAfterLogin(ctx, credID, signCount, flags)` | `(ctx, userID, credID, access.PasskeyLoginUpdate)`, scoped to the user |
| `DeleteUserSessions(ctx, userID, exceptHash)` | `(ctx, userID, exceptID) ([]string, error)` |
| `DeleteSession(ctx, hash)` | `DeleteSession(ctx, access.SessionRef)` and `DeleteSessionByHash(ctx, access.Hash)` |
| `CleanupExpiredSessions(ctx, now, timeouts) (int64, error)` | `account.Sweeper.CleanupExpiredSessions(ctx, now, timeouts, limit) ([]access.SessionRef, error)`, returning the refs it deleted |
| `CreateAPIKey` | appends the ID it assigns to `Key.LineageIDs` |
| `OIDCStateStore`, `OIDCState`, `OIDCNonce`, `OIDCCodeVerifier` | none; the OIDC flow travels in a sealed cookie |

New roles: `account.FailureStore` for the durable failure cap, `account.AttributionStore` for key attribution, `account.LogStore` for the security log, `account.SecondFactorStore` and `account.TemporaryPasswordStore` for the [per-user records](storage.md#second-factors-temporary-passwords-and-the-sso-mode), and `account.SSOModeStore` for the stored SSO mode. `UserStore` gains `UsersWaiting`.

Key rotation adds to the key store, under contract rule 23 ([Key secrets](storage.md#key-secrets)). A store built on an earlier access dev tag adds these:

- `access.Key` gains `PreviousHash`, `PreviousUntil` and the `PreviousSecretUsable(now)` method, and `APIKeyByHash` finds a key by its `KeyHash` or its non-zero `PreviousHash`, so the store indexes both.
- `TouchAPIKey(ctx, keyID, at)` becomes `TouchAPIKey(ctx, keyID, hash, at)`, on `access.APIKeyToucher` and `account.KeyStore`, and writes only when the stored `KeyHash` equals `hash`.
- `account.KeyStore` gains `UpdateAPIKeySecret(ctx, access.KeyRef, access.KeySecret)`, which writes the new secret and zeroes `LastUsedAt` in one write, and `UpdateAPIKeyLabel(ctx, access.KeyRef, label)`.
- `account.Sweeper` gains `ClearRetiredAPIKeySecrets(ctx, now, limit) (int, error)`.

`account.Service.RotateAPIKey(ctx, a, id)` is the operation that writes them: it gives a key a new secret, keeps its ID and everything else, and lets the superseded secret work for `Rules.KeyRotationOverlap` (1 hour by default) or until the new secret's first use. `Rules.Validate` refuses an overlap below 1 minute or above 24 hours. `accesshttp` serves it as `authKeyRotate` (`POST /apikeys/{id}/rotate`, a session under recent auth, `client.rotateKey` in `@cplieger/access`), which answers a `KeyCreatedResponse`, and `KeyView` gains `previous_until`, set while the superseded secret still verifies. An app's own `Policy` receives the new `OpRotateKey`, with the key's user as `Target`, from an out-of-band actor or that user's own session, and the log gains the `key_rotated` kind. The sweep now clears retired previous secrets, and its finished line counts them as `keys`. A key principal presenting a superseded secret is refused by `CreateAPIKey`, `CreateUser`, `CreateInvite`, `SetTemporaryPassword`, `AdminUnlinkOIDC`, `AdminRelinkOIDC`, `ResetSecondFactor` and an enabling `UpdateUser`, with the new reason `key_retiring`; `PolicyReasons` gains it and `key_expired` after `key_not_current`.

`Service.AllAPIKeys(ctx, a)` and `Service.RevokeAnyAPIKey(ctx, a, id)` take an `account.Actor` in place of an `access.Principal`. Pass `account.As(p)` for a request's principal, or `account.OutOfBand(channel)` for an admin socket or a CLI. Both answer `ErrServiceClosed` after `Shutdown` for every actor, and `ErrSessionRequired` for the zero `Actor`. A key principal's authority is re-read in the operation's transaction, so a revoked or expired key gets a `*PolicyError` with `ReasonKeyNotCurrent` from `AllAPIKeys` as well. The built-in policies allow `OpManageAllKeys` to an out-of-band actor, and an app's own `Policy` now receives it with one. `AllAPIKeys` answers `ListedKey{Username, Key}`, the key's user's name in `Username`, and the admin key list's `KeyView` carries it as `username`, set on that list only; `owner` on the wire always means the owner flag.

## The security log

`account` keeps an append-only [security log](security-log.md), written in the same `Update` as each change it records.

- `account.Tx` embeds the new role `account.LogStore`, so every store implements its four methods: `AppendLog`, `ListLog`, `PruneLog` and `LogStats`, under contract rule 22 ([Implementing the store](storage.md#the-security-log)).
- `access.Principal.IP` holds the client address of the request `Authenticate` verified, for every principal it returns, the bypass principal included. `Recheck` copies it into the principal it returns, and a principal built elsewhere holds the zero address.
- `Service.AppendLog` appends an app's own entry, and `Service.SecurityLog` reads the log, which `accesshttp` serves as `GET {Prefix}/security-log`.

Code written against an earlier development release, one that predates the security log, also changes here:

| Before | Now |
| --- | --- |
| `account.Event` | gains `Seq`, the `Seq` of the event's log entry (0 for `EventSessionsExpired`), and `Role`, the role of an `EventRoleChanged`, `EventUserCreated` or `EventInviteIssued` |
| `CreateInvite` reporting no event | reports the new `EventInviteIssued`, with the invite's role |
| first-user setup reporting `EventSignedIn` only | reports `EventUserCreated` with the admin role, then `EventSignedIn` |
| `EventSessionRotated` | removed. Nothing sent it: each rotation is reported by the event of the operation that rotates, whose `SessionIDs` name the session |
| `account.Tx` without `LogStore` | embeds `LogStore`, so a store without the four methods no longer compiles |

## Tokens and display text in account

`account.Service.CreateInvite` returns an `account.IssuedToken{Plaintext, ExpiresAt}` in place of a `masked.Secret`. `ExpiresAt` is the stored expiry, which an API key's own `ExpiresAt` caps when a key issues the token, so the expiry you show is the one the token has. `accesshttp` copies it into `TokenResponse.ExpiresAt`.

A label (a key or session label, or a passkey name) and a display name follow RFC 8266's Nickname profile, `access.NormalizeDisplayName`: a valid one is stored in its mapped form, with its spaces trimmed and collapsed and NFKC applied, and one that is too long, or that holds a disallowed character, returns an `*account.TextError{Field, Reason}` before any write. A disallowed character is invalid UTF-8, a control, or an invisible, bidi-override or private-use character, which includes an emoji written with a variation selector or a joiner. A display name, session label or passkey name that maps to empty clears the field. `Field` is `label` or `display_name`, and `Reason` is `empty`, `too_long` or `disallowed_character`; `account.TextErrors()` lists the pairs an operation returns. `accesshttp` answers it with 400 `auth_bad_request` and the `Reason` `<field>_<reason>`, for example `label_too_long`, never with a 500.

A key label is required and unique per user. `CreateAPIKey` refuses an empty label with `TextError{label, empty}` (wire reason `label_empty`), and a label one of the same user's unexpired keys already carries, compared after NFC normalisation and Unicode case folding, with `account.ErrKeyLabelTaken`, answered 409 `auth_key_label_taken`. An expired key's label is free again. A full session renames one of its own keys with `account.Service.RenameAPIKey`, served as `authKeyRename` (`POST /apikeys/{id}/rename`, a `NameRequest` body, `client.renameKey` in `@cplieger/access`): the new label meets the same rule, the key's own label aside, and another user's key or a missing one is `ErrNotFound`. A rename logs no event. The rule applies when a key is created or renamed: keys already stored with an empty or a repeated label stay as they are, addressable by ID, and a store adds no unique index.

## ratelimit

| auth v6 | access |
| --- | --- |
| `Checker`, `RateLimiter` | `*Limiter` |
| `Allow`, `Record`, `Reset` | `Attempt`, settled with `Reservation.Succeed`, `Fail` or `Cancel`; `Request` for begin routes; `Known` for a browser the account knows |
| `ClientIP`, `Username` as string keys | `IPKey(netip.Addr)` and `AccountKey(string)` |
| `Config{IPLimit, IPWindow, AcctLimit, AcctWindow, PruneInterval, MaxEntries}` | `Config{IP, Account, Known, Request, Lookup, MaxEntries, Prune, Logger}` |
| `DefaultConfig` | returns the new `Config` |

`Attempt.OmitIP` leaves the IP dimension out of an attempt, for a password check on a request that is already signed in.

## webauthn

| auth v6 | access |
| --- | --- |
| `RPConfig` accepting every subdomain by default | accepts only the relying party's exact origin by default. `AllowSubdomains` restores the auth v6 behaviour ([Passkeys](webauthn.md#the-origin-policy)) |
| `FinishRegistration(..., *http.Request)` | none; `account`'s registration finishes, such as `PasskeyRegisterFinish`, read the response from an `io.Reader`, capped at `access.MaxPasskeyResponseBytes` (64 KiB) |
| `CompleteLogin(..., *http.Request) (*auth.User, error)` | `account.Service.PasskeyLoginFinish`, which reads the response from an `io.Reader` and answers an `account.SignedIn` |
| `Store` | `account.PasskeyStore` and `account.UserStore.UserByWebAuthnHandle`, which `account` calls. `UpdatePasskeyAfterLogin` is scoped to the user, with `access.PasskeyLoginUpdate` |
| `KnownAAGUIDs`, `AAGUIDEntry`, `AuthenticatorName`, `PasskeyFriendlyName` | none; `account` names each new passkey from its AAGUID ([Passkeys](webauthn.md#running-a-ceremony)) |
| `ErrUnknownCredential` | `access.ErrUnknownCredential`, now also returned on the discoverable path |
| `Origin`, `ParseOrigin`, `OriginError`, `OriginRejection` and the `Reject…` constants | `access.Origin`, `access.ParseOrigin`, `access.OriginError` and `access.OriginRejection`, whose constants take the type's name (`RejectNotAllowlisted` is `access.OriginRejectNotAllowlisted`) with their string values unchanged; `access.OriginRejections` lists them |
| `New`, `RelyingParty`, `RelyingParty.ID`, `RelyingParty.CheckOrigin`, `ValidateRPID`, `ErrIllegalRPID`, `OriginsError` | stay in `webauthn`; `CheckOrigin` takes an `access.Origin` |
| `ErrNotDiscoverable`, `CeremonyTimeout` | `access.ErrNotDiscoverable`, `access.PasskeyCeremonyTimeout` |
| `ErrCeremonyUnbound` | none; every begin binds its ceremony to the `access.Origin` it takes, and refuses a zero one with an `*access.OriginError` whose `Reason` is `access.OriginRejectNoOrigin` |
| `BeginRegistration`, `BeginLogin`, `BeginConditionalLogin`, `Ceremony`, `User`, `NewUser`, `Mediation`, `Base64URL`, and the options types `CredentialCreation` and `CredentialAssertion` with the types and constants their fields use (`CredentialCreationOptions`, `CredentialRequestOptions`, `CredentialDescriptor`, `CredentialParameter`, `CredentialType`, `PublicKeyCredentialType`, `CredentialHint`, `AuthenticatorSelection`, `AuthenticatorTransport`, `AttestationStatementFormat`, `ConveyancePreference`, `UserVerificationRequirement`, `ResidentKeyRequirement`, `COSEAlgorithm`, `RelyingPartyEntity`, `UserEntity`, `RegistrationExtensions`) | none; `account`'s begins, such as `PasskeyLoginBegin` and `PasskeyRegisterBegin`, answer an `account.PendingCeremony` whose `Options` is the WebAuthn L3 JSON dictionary. The page sets the mediation, so a modal and a conditional sign-in begin the same ceremony |
| `NewSignals`, `Signals`, `SignalCurrentUserDetails`, `SignalAllAcceptedCredentials` | `account.Service.WebAuthnSignals`, which answers the payloads as JSON |

New: `Method`, which wires a relying party into `account.Config.Passkeys`. The ceremonies run only through `account`'s passkey operations ([Passkeys](webauthn.md#running-a-ceremony)).

## oidc

| auth v6 | access |
| --- | --- |
| `Provider`, `NewProvider`, `Config`, `ValidateConfig`, `ErrConfigInvalid` | `Provider`, `NewProvider` and `ErrConfigInvalid` stay in `oidc`; `NewProvider` takes the new `oidc.Config`, and `ValidateConfig` is `Config.Validate` ([Construction takes config structs](#construction-takes-config-structs)) |
| `Provider.AuthorizationURL`, `Provider.Exchange` | `account`'s single sign-on operations, the begins (`OIDCStart`, `OIDCStartLink`, `OIDCStartStepUp`, `AcceptInviteOIDCBegin`) and `OIDCFinish` with an `access.OIDCCallback`, run on the provider `oidc.Method` wires |
| `GenerateState`, `GeneratePKCE` and the `State`, `Nonce`, `CodeChallenge`, `Code`, `CodeVerifier` types | none; the begins and `OIDCFinish` handle them |
| `Claims` and its JSON tags | none; `account` reads the verified claims itself and links the identity as an `access.OIDCIdentity` |
| `ResolveUser` | `account.Rules.OIDCAdmission` and `account.Rules.Provisioning`, which `account` applies itself |
| `ErrDiscovery`, `ErrExchange`, `ErrTokenInvalid`, `ErrNonceMismatch` | `access.ErrOIDCDiscovery`, `access.ErrOIDCExchange`, `access.ErrOIDCTokenInvalid`, `access.ErrOIDCNonceMismatch`, and `ErrOIDCDiscovery` now means only a provider that could not be reached ([What a check does differently](#what-a-check-does-differently)) |
| `ErrNoUsername` | none; an identity provisioning cannot name gets the pending link with a create offer ([Who gets an account](oidc-checks.md#who-gets-an-account)) |
| a discovery document with `http` endpoints | refused with `access.ErrOIDCProviderInvalid` unless the issuer is a loopback `http` URL |

New: `Provider.Issuer`, `Config.Name` and `Method`, which wires a provider into `account.Config.OIDC`. New in the root package: `access.OIDCCallback`, `OIDCProviderError`, `MaxOIDCRedirectBytes`, and the errors `ErrOIDCProviderInvalid`, `ErrOIDCFlowInvalid`, `ErrOIDCStaleAuthentication` and `ErrOIDCRedirectTooLong` ([Sign-in through a login service](oidc.md)).

### What a check does differently

auth v6 verified tokens with `coreos/go-oidc`. access does it [by itself](oidc-checks.md), and these checks have changed:

- `NewProvider` also fails when the key set cannot be fetched or holds no usable key, and when the provider's algorithms share nothing with [the accepted ones](oidc-checks.md#accepted-algorithms).
- A provider that answers with a document or key set access refuses fails `NewProvider` with `access.ErrOIDCProviderInvalid`, where it failed with `access.ErrOIDCDiscovery`, which now means only that the provider could not be reached.
- `Config.Validate` refuses a configuration whose largest flow cookie does not fit, which only `NewProvider` refused before.
- A provider that signs with an algorithm that is not accepted, with `HS256` or EdDSA on Ed448, while it lists an accepted algorithm, now fails at the finish with `access.ErrOIDCTokenInvalid`.
- `exp` gains 5 minutes of grace, and an `iat` that is missing or more than 5 minutes ahead is now refused. `nbf` keeps its 5 minutes.
- A `sub` that is not 1 to 255 ASCII characters is refused. A provider set to send a username as `sub`, such as Authentik's mode based on the user's username, can produce one.
- A token with no `nonce`, or a `null` one, now fails with `access.ErrOIDCTokenInvalid` where it failed with `access.ErrOIDCNonceMismatch`. Both are refused on every intent.
- Discovery and key-set redirects are refused, and a status other than 200 is a failed fetch.
- PS256, PS384 and PS512 accept only a salt the size of the hash, where any salt length passed before.
- A key set that holds a key access cannot use, such as an `oct` key or a malformed RSA, EC or Ed25519 key, now verifies with that key skipped, where it failed the whole set before.
- An RSA key with a modulus under 2048 bits is now skipped (RFC 7518 §3.3). A provider that has no other key fails `NewProvider` with `access.ErrOIDCProviderInvalid`, and one that has others and signs with this one fails each sign-in, so rotate it to a key of 2048 bits or more.
- An RSA key with the CVE-2017-15361 fingerprint, and an Ed25519 key of small order, are now skipped.
- A key whose `alg` names another algorithm than the token's header no longer verifies it, where any key of the right type did before (RFC 8725 §3.1). Publish the key with the algorithm the provider signs with, or without an `alg`.
- An ID token over 64 KiB is refused with `access.ErrOIDCTokenInvalid`.
- A token under an unknown key fetches the key set at most once a minute, where every such token fetched it before. A key a provider serves late verifies once the minute has passed, and the finish answers `access.ErrOIDCTokenInvalid` meanwhile, or that attempt's error where it failed.
- A header `kid` of `""` is a key ID and matches only a key whose `kid` is `""`, where every key was tried before.
- A Google user's two `iss` forms are one identity. An identity stored with `Issuer` set to `accounts.google.com` no longer matches. That user signs in as new, unless you rewrite the stored issuer to `https://accounts.google.com`.
- A header `kid` or `typ` of `null`, a `typ` other than `JWT` or `application/jwt`, and a `crit` header in any form are refused.
- A header or payload with a duplicate member name or invalid UTF-8 at any depth is refused, a custom claim included.
- A retired key verifies from the cache until the first successful fetch after the set is 24 hours old, or an earlier fetch for an unknown key, and for 7 days at most. A failed fetch keeps it.
- A `name` claim is no longer read, so a token whose `name` is not a string, which was refused, now verifies.

These stay as they were:

- the discovery URL for an issuer with a trailing slash
- Google's `iss` without a scheme
- a token without a `kid`, tried against every key that fits, and a shared `kid`, tried across its keys
- `null` read as absent on `nbf`, `auth_time`, `email`, `email_verified` and `preferred_username`
- no type check on any claim that [the table of claims](oidc-checks.md#the-id-token-claims) does not name

## accesstest

| auth v6 | access |
| --- | --- |
| `MemStore` | implements `account.Store`, `Update` included, and copies on every read and write |
| `MemStore.AddUser`, `AddSession`, `AddAPIKey` | the `account.Store` methods `CreateUser`, `CreateSession` and `CreateAPIKey` |
| `AuthenticatorStoreContractSuite` | `accesstest.StoreContract(t, newStore, accesstest.ContractConfig{...})`, which checks every store contract rule |

New: `DurabilityFaults`, `NewIdP` with `IdP` and `IdPOptions`, an in-process OIDC provider for tests, and `NewPasskeyDevice`, a software passkey.
