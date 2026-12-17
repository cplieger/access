# Configuration

This page lists every field of `access.Config`, the session cookie settings, `access.HasherConfig`, the rate limiter, `oidc.Config`, `account.Config`, `account.Rules` and `accesshttp.Config`, each with its zero-value default. Read it when you wire the library into your service.

Every setting is a field of a configuration struct or a function argument. The library reads no environment variables, keeps every setting on the value you construct and does nothing when it is imported.

## Authenticator configuration

`New(store, cfg)` takes an `access.Config` with these fields.

| Field | What it sets | Default |
| --- | --- | --- |
| `Logger` | The `*slog.Logger` for warnings and debug lines. A failed session activity write or key touch logs its error's Go type as `err_class`, never its text | `slog.Default()` |
| `Realm` | The realm of every `WWW-Authenticate` challenge, described below | `access` |
| `Cookie` | The session cookie, described below | the zero `CookieConfig`, which behaves as `DefaultCookieConfig()` |
| `IdleTimeout` | How long a session may sit unused | 1h |
| `AbsTimeout` | How long a session may live at most | 24h |
| `ActivityThrottle` | Writes an API key's last use (`Authenticator.RecordUse`, once a route's admission admits the key, before its handler runs) once the stored one is this old, and always on its first use, and a session's activity once the stored one is as old as the lesser of this and half that session's idle limit | `0`, a write on every request |
| `TimeoutSource` | Reads the two timeouts from a callback on every verification, for settings you reload at run time | _(unset)_ |
| `Verifier` | Adds your own `CredentialVerifier` between the session cookie and the API key | _(unset)_ |
| `ClientAddr` | Your resolver for how a request reached you, from which address and whether over TLS, behind `Authenticator.ClientAddr`, the rate limiter, each session's last IP, each principal's transport and the setup rule | the socket peer, with no proxy trusted and only TLS at your server secure |
| `Bypass` | A development hook that grants a synthetic admin user while it returns true | _(unset)_ |

`New` returns an error for a configuration that cannot work. That is a timeout or throttle below zero, an activity throttle at or above the idle timeout, a realm holding `"`, `\` or a control character, or a cookie configuration that `CookieConfig.Validate` refuses. `New` also refuses a nil store, and a `Verifier` that holds a nil pointer, map, slice, func or chan; a nil `Verifier` means none.

The activity throttle exists to cut store writes. An API key's last use is written once the stored time is `d` old. A session's activity is written once the stored time is one window old. That window is the lesser of `d` and half the session's idle limit, which the session's own `IdleCap` can lower, so a session in use never expires between two writes. The window runs from the time the store holds, so it holds across restarts, and requests that arrive together as a window ends may each write once. A failed write leaves the stored time old, so the next request tries it again. A failed write logs a warning at most once a minute for sessions and once a minute for keys. The next warning after that minute carries `suppressed`, the count of failures held back, when there were any. The stored last-activity time lags real activity by up to that window, which is why the throttle must stay below the idle timeout.

With `TimeoutSource`, a value at or below zero from the callback falls back to the matching static field. The same cap on the throttle window applies to the idle timeout the callback returns.

The idle and absolute timeouts may come in either order. A session ends at whichever deadline it reaches first, so an idle timeout above the absolute one never extends a session past its absolute deadline. The same holds for the static fields, a `TimeoutSource` value and the per-session limits of `Rules.SessionCaps`.

`account` stores the timeouts in force when it creates a session as that session's own `IdleCap` and `AbsoluteCap`, each lowered by `Rules.SessionCaps`, so a timeout raised later reaches only the sessions created after it. Under an `account.Service`, a changed timeout applies in one store write that records it as the applied session policy (`account.SessionPolicyStore`): a lowered timeout lowers every live session's `IdleCap` and `AbsoluteCap` to it and ends the sessions it expires in that write, and a raised one writes only the record. The first verification, sign-in or sweep that reads the change runs that write, and `account.New` runs it at start, so a restart or a release that changes a static timeout applies the same write. Until it commits every verification and `Authenticator.Timeouts` keep the applied timeouts. A failed write leaves the change waiting, with a warning at most once a minute, and the next verification tries again. `TimeoutSource` is read at every verification and must not block. An `Authenticator` with no `account.Service` applies a changed value at once.

The `Authenticator` writes no response itself. `access/gate` answers a request it refuses through your `ErrorWriter`, as [Guarding your own routes](gate.md) describes, and `access.ErrorFor` maps an `Authenticate` error to the same answer for a route you guard yourself.

`Authenticator.Challenge` writes the [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) `WWW-Authenticate` header for a refusal, an `access.Error`, from its code and reason, where `R` is `Realm` and `S` the scope the route requires. A refused API key (`auth_key_invalid`) gets `Bearer realm="R", error="invalid_token"`, a key that lacks the route's scope (`auth_scope_required`) gets `Bearer realm="R", error="insufficient_scope", scope="S"`, a request carrying more than one credential (`auth_mixed_credentials`) gets `Bearer realm="R", error="invalid_request"`, every other 401, and `auth_key_required` (a route that needs an API key the request does not carry), gets `Bearer realm="R"`, and every other code gets none. A failed password sign-in or an expired session cookie is not a refused Bearer token, so it never tells a client to discard its token. accesshttp and `access/gate` call it before your `ErrorWriter`, so every 401 they answer carries a challenge, as [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2) requires.

The `Verifier` runs after the session cookie and before the API-key verifier, which refuses every Bearer value it cannot find. A request carrying the session cookie and a Bearer credential, yours included, or two `Authorization` lines, reaches no verifier: `Authenticate` refuses it with `access.ErrMixedCredentials` ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)). A verifier for another Bearer credential answers `ok` false and a nil error for every value that is not its own. Its principal may carry a user your app made up with no stored row. That user must be non-nil and enabled, the `Method` must be non-empty, and the `Authenticator` never looks the user up in the store.

`ClientAddr` returns an `access.ClientAddr`. `Peer` is the connection's remote address, `Forwarded` is the client a proxy you trust sent, `Direct` says the peer is the client, and `Secure` says whether the request crossed no network in clear. Set `Direct` only when the request carries no forwarding header (`Forwarded`, `X-Forwarded-For`, `X-Real-IP` or `X-Forwarded-Proto`) and the peer is not a proxy you trust. Set `Forwarded` only to the client address such a proxy sent. The zero value is no known client, neither direct nor secure.

`IP()` is the client's address: `Forwarded` when it is valid, and `Peer` otherwise. The rate limiter, each session's last IP and a principal's IP read it. Whether a client counts as local is `account.Locality`'s rule, which reads `Direct`, `Forwarded` and `Peer` ([Local clients](#local-clients)).

`Secure` is true when the client's own connection used TLS, ending at your server or at a proxy you trust. Each principal carries it as `Principal.Secure`. A resolver that leaves it false reads every request as plain HTTP.

`Authenticator.ResolveClient(r)` asks your resolver once and returns `r` carrying the answer, with the answer. Every reader of that request, or of one derived from its context, gets the same answer: `Authenticator.ClientAddr`, `Authenticate` and each verifier, the rate limiter, each session's last IP and the audit events. The gate and each `accesshttp` route call it on entry, so your resolver runs once per request there, and a resolver over a trusted-proxy list you reload at runtime cannot answer two ways for one request. Middleware of yours that reads the client address calls `ResolveClient` first and passes on the request it returns. On a request `ResolveClient` did not return, each `ClientAddr` and `Authenticate` call asks your resolver again.

With the `github.com/cplieger/go/httpserver` resolver, v1.5.0-dev.1 or later, map its `ClientResolution` in one function:

```go
func clientAddr(r *http.Request, res httpserver.ClientResolution) access.ClientAddr {
	c := access.ClientAddr{Peer: res.Peer, Secure: r.TLS != nil}
	switch {
	case res.Forwarded:
		c.Forwarded, c.Secure = res.IP, res.ForwardedHTTPS
	case res.PeerTrusted:
		c.Secure = res.ForwardedHTTPS
	case !res.UntrustedForwarding:
		c.Direct = true
	}
	return c
}
```

Keep `Direct` as the last arm. Without the `PeerTrusted` arm, a trusted proxy that forwards no client address reads as a direct client, often a loopback one. Anything else you distrust from an untrusted peer, such as its `X-Forwarded-Proto`, also leaves `Direct` false. Test your resolver with whole requests: a trusted peer with no `X-Forwarded-For` must answer `Direct` false with no `Forwarded`, and so must a trusted peer whose `X-Forwarded-For` holds only trusted hops.

Your proxy must pass the browser's Host unchanged, its port included: access builds the request's page origin from it, the origin a passkey is offered at and a passkey ceremony binds to ([Passkeys](webauthn.md#the-origin-a-ceremony-expects)).

For a proxy you trust, `Secure` is the scheme the client used to reach that proxy, never the proxy's own hop to you: a proxy that takes plain HTTP from the client and reaches you over TLS still forwards a plain request. `ForwardedHTTPS` is true only when a trusted peer sent exactly one `X-Forwarded-Proto` field holding the one token `https`, in any case. A missing field, a list such as `https, http`, a repeated field and an untrusted peer all read as plain, so the check fails closed, and `Forwarded: proto=` is not read. A proxy you trust must set `X-Forwarded-Proto` itself, replacing the client's value rather than appending to it. Caddy does. A peer you do not trust, and a direct client, are secure only when TLS ended at your server, `r.TLS`.

An app that serves a loopback origin by configuration, such as `http://localhost`, may also set `Secure` for a loopback request, because a browser treats that origin as secure. Set it only when `Direct` is true, the peer is a loopback address, and the hostname of `r.Host` is exactly `localhost`, an IPv4 literal in 127.0.0.0/8 or `[::1]`, since the browser decides by the origin it was given. These are the hosts the W3C Secure Contexts specification treats as potentially trustworthy, and the browser client `@cplieger/access` sends a credential over plain `http:` to these alone. `localhost.`, a name under `localhost` and an IPv4-mapped IPv6 literal such as `[::ffff:7f00:1]` are not among them. Requiring the `Host` refuses a relay on the same host that delivers LAN traffic over loopback with a LAN `Host`, such as socat, `ssh -R` or a tunnel daemon. The library does not make this call itself, because it cannot see a forwarder on the same host.

Without `ClientAddr`, no peer is treated as a proxy. `Peer` is the connection's address, with an IPv4-mapped IPv6 address unmapped. `Direct` is false when the request carries `Forwarded`, `X-Forwarded-For`, `X-Real-IP` or `X-Forwarded-Proto`, which the default ignores, and true otherwise. `Forwarded` is never set. `Secure` is true only for a request that reached your server over TLS.

When a request is not `Secure` but the first token of its `X-Forwarded-Proto` is `https`, `Authenticate` logs a warning with the request's `peer`: that peer is most likely a TLS proxy missing from your resolver's trusted set. The warning logs at most once a minute, and the next one carries `suppressed`, the count held back, when there were any. The header decides nothing.

`Bypass` logs one info line when `New` installs it. It logs a warning on each request that finds the hook on after a request that found it off, the first request included. The synthetic user's ID is 0, which no stored user has. Keep it off in production.

## Session cookie

`CookieConfig` holds the cookie's attributes. Declare the configuration your deployment needs instead of relying on a default, so it is visible where you call `New`.

| Field | What it sets | Default |
| --- | --- | --- |
| `Name` | The base cookie name, without the `__Host-` prefix | `auth_session` |
| `SameSite` | The cookie's SameSite attribute: Lax, or Strict while single sign-on is not wired | `http.SameSiteLaxMode` |

Every cookie is `__Host-<Name>` with Secure and HttpOnly, with `Path=/` and no `Domain`, as the `__Host-` prefix requires ([RFC 6265bis §4.1.3.2](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-4.1.3.2)), whatever the request's transport. A browser never sends it over plain HTTP, and a cookie set over plain HTTP cannot shadow it. [Cookies](migration-v7.md#cookies) lists the fields an earlier release had and what replaces each.

Give the cookie a name of your app's own. Browsers do not keep cookies apart by port ([RFC 6265 §8.5](https://www.rfc-editor.org/rfc/rfc6265#section-8.5)), so two apps on one host, such as `https://192.168.1.10:8080` and `https://192.168.1.10:8081`, receive each other's cookies, and under one name they overwrite each other's session. `New` logs one warning while the name is `auth_session`, set or left empty. Separate hostnames, one per app behind your proxy, keep the cookies apart for good.

While `account.Config.OIDC` is wired, `account.New` refuses a `SameSite=Strict` session cookie: the single sign-on provider's return is a cross-site navigation, which carries no Strict cookie, so a link or step-up callback would never see the session that began it ([The session a link or step-up finishes on](oidc.md#the-session-a-link-or-step-up-finishes-on)). Keep Lax, the default, with single sign-on.

```go
cfg := access.CookieConfig{
	Name:     "my_session",
	SameSite: http.SameSiteLaxMode,
}
authenticator, err := access.New(myStore, access.Config{Cookie: cfg})
if err != nil {
	log.Fatalf("access: %v", err) // CookieConfig.Validate refused cfg
}
```

`Authenticate` refuses every plain request with `access.ErrHTTPSRequired`, which `ErrorFor` answers with 403 `auth_https_required`. It does so before the bypass and before any verifier, so a plain request reads no session, writes no activity and revokes nothing ([HTTPS only](plain-http.md)). Behind a TLS proxy your resolver does not trust, every request reads plain and is refused, and the warning in [Authenticator configuration](#authenticator-configuration) names the proxy's address.

The cookie methods are `CookieName()`, `SetCookie(w, value, maxAge)`, `ReadCookie(r)` and `ClearCookie(w)`. `SetCookie` always sets HttpOnly and Secure and sends `Cache-Control: no-store`; a clear sends `Max-Age=0`. `ReadCookie` reads the cookie only when the request carries exactly one of that name. With single sign-on wired, an app that sets or clears the session cookie through these methods itself calls `account.Service.EndPendingOIDC(w)` on the same response; `accesshttp`'s routes do this for you ([The browser session a pending link belongs to](oidc.md#the-browser-session-a-pending-link-belongs-to)).

`Validate` refuses a `Name` that `http.Cookie.Valid` refuses or that is longer than 64 bytes, and a `SameSite` other than unset (which means Lax), Lax or Strict. It refuses a `Name` that starts with `__Secure-`, `__Host-` or `__Http-` in any letter case, because the prefix is added for you. Browsers also drop a cookie whose name and value together pass 4096 bytes; `Validate` never sees the value, so keep the name short.

access sets the session cookie and three companion cookies derived from it: `__Host-<Name>_device` for the trusted device, and `__Host-<Name>_oidc` and `__Host-<Name>_oidc_pending` for a single sign-on flow and its pending identity. `Names()` returns all four exact names, the session cookie's first. A listener that must see none of them, such as a plain listener beside the app's HTTPS port, takes the cookie names it refuses from `Names()`, so a companion added in a later release is refused there with no change of yours.

`Derive(suffix, sameSite)` returns the configuration of the companion cookie named `<Name>_<suffix>`. The suffix must be one of the companions access sets, `device`, `oidc` or `oidc_pending`, and `sameSite` must be unset (Lax), Lax or Strict. Any other value panics.

## Password hasher

`NewHasher(access.HasherConfig{})` uses `DefaultArgon2Params()`: 19456 KiB of memory, 2 iterations, 1 thread, a 16-byte salt and a 32-byte key. Each hash is a PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`, held as an `access.Hash`.

Every derivation draws on a `HashBudget`, which bounds the memory Argon2 may hold at once. `HashCost(params)` is one derivation's share, 19 MiB at the defaults. With a nil `HasherConfig.Budget`, each hasher gets a private budget of four verifications' shares. Build one budget per process and pass it to every hasher, so they share one bound:

```go
budget, err := access.NewHashBudget(256 << 20) // four 64 MiB derivations at a time
if err != nil {
	log.Fatal(err)
}
hasher, err := access.NewHasher(access.HasherConfig{
	Params: access.Argon2Params{
		Memory: 65536, Iterations: 3, Parallelism: 2,
		SaltLength: 16, KeyLength: 32,
	},
	Budget: budget,
	Wait:   time.Second,
})
if err != nil {
	log.Fatal(err) // a parameter is out of bounds, or the budget cannot hold one derivation
}
hash, err := hasher.Hash(ctx, "my-secure-password")
ok, needsRehash, err := hasher.Verify(ctx, "my-secure-password", hash)
```

A budget bounds the derivations charged to it, never a process: each `NewHasher` with a nil `Budget` makes its own, so two hashers in one process share a budget only when you pass both the same `HashBudget`. What it bounds is Argon2's block memory, `HashCost` per derivation, which leaves out the derived key, the goroutine stacks and Go's allocator overhead. Apps that share a host each hold their own, so the sum of every budget on the host bounds its concurrent Argon2 block memory: size each app's budget so that the sum fits the host's memory beside everything else it runs, or so that each fits its container's memory limit, and leave headroom for the rest of each process.

When the budget has no room, `Hash`, `Verify` and `Reserve` wait for it. They return `ErrHashBusy` once the budget wait ends, 2 s by default, or once the context ends. Every verification holds one share, the largest `HashCost` of `Params` and the `Previous` sets, whatever hash is stored, so a full budget answers every account and an unknown username alike. Once `Verify` holds its share, it runs to completion even if the context ends.

Every verification derives at `Params`, then at each set in `HasherConfig.Previous`, in order, whatever hash is stored: the stored hash's salt and key fill the slot of its own set, and zero bytes every other. The zero `Hash`, a malformed or out-of-bounds hash, an unknown username and an attempt `account` refuses without checking the password, a locked method or a full account window, so cost the same work as a wrong password, whichever set an account's hash was made with. The derivations run one after another, so a verification holds the largest share for as long as they all take, and `Hash` holds `HashCost(Params)`.

A stored hash of a set the hasher does not run never verifies: `Verify` returns `ErrHashInvalid`, and `account` answers the sign-in, admin link or recovery code as a wrong secret and logs an ERROR naming `HasherConfig.Previous`. When you change `Params`, list the old set in `Previous`, at most two sets, until no stored hash was made with it: a password is rehashed at `Params` at its user's next sign-in, a recovery code goes when it is used or its user makes a new one, and a temporary password when it is used, expires or is replaced. Each set you list adds one derivation at that set's own cost, and its time, to every verification, so every sign-in takes the time of `Params` plus that of each listed set. A verification still holds only the largest share, because the budget bounds the memory held at once and the derivations never overlap. So the budget caps how many verifications run at once, not how long each takes.

`Argon2Params.Validate`, and so `NewHasher`, refuses parameters outside these bounds:

- memory of at most 4 GiB;
- memory of at least [OWASP's Argon2id minimum](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id) for the iterations: 47104 KiB at 1 iteration, 19456 KiB at 2, 12288 KiB at 3, 9216 KiB at 4, and 7168 KiB at 5 or more;
- iterations from 1 to 100, and parallelism from 1 to 16;
- a salt and a key of 16 to 64 bytes each.

A stored hash outside the same bounds, or not in canonical PHC form, never matches. `NewHasher` also refuses a `Previous` set outside them, more than two sets, a set listed twice or equal to `Params`, a negative wait, and a budget smaller than one verification's share with `ErrHashBudgetTooSmall`. Passwords are NFC-normalised before hashing and verifying.

`needsRehash` reports a hash of a `Previous` set, and `NeedsRehash` any hash not made with `Params`, so you can rehash the password at the user's next sign-in. `account` rehashes on a successful password sign-in.

## Rate limiter

`ratelimit.DefaultConfig()` returns the rates and bounds below. Each rate is a limit per sliding window, per key: the limiter bounds the failed attempts, and the anonymous-route requests, each key makes in a window. Its windows live in memory, so a restart clears them.

| Field | Default | Bounds |
| --- | --- | --- |
| `IP` | 10 per 15m | failed attempts per IP key |
| `Account` | 20 per 1h | failures from untrusted clients per account |
| `Device` | 10 per 1h | failures per account and device cookie |
| `Request` | 60 per 1m | requests on an anonymous passkey begin route, `authRegisterPassword`, a pending sign-in's step that charges it (`authLoginSecondPasskeyBegin`, `authLoginSetPasskeyBegin`, `authPendingPasskeyBegin`, `authPendingTOTPBegin`, `authPendingTOTPFinish`) or an anonymous OIDC route (`authOIDCStartSignIn`, `authOIDCStartConfirm`, `authOIDCStartRecover`, `authInviteAcceptOIDC`, `authOIDCCallback`, `authOIDCPending`, `authOIDCCreatePending`, `authOIDCLinkByAdmin`) per IP key |
| `IPv6Prefix` | 64 | the IPv6 prefix one IP key covers, 48 to 128 |
| `MaxEntries` | 10000 | the keys, and so the memory, each dimension tracks |
| `Prune` | 5m | how often windows with no live entry are dropped, and the eviction warning's interval |
| `Devices` | none | the `*access.Sealer` that seals device cookies, required |
| `Logger` | `slog.Default()` | where the eviction and unknown-address warnings go |

`New` refuses a limit or window at or below zero, an `IPv6Prefix` outside 48 to 128, a `MaxEntries` or `Prune` at or below zero, and a nil `Devices`. The error is a `*ConfigError` naming the field, and it matches `ErrConfigInvalid`.

`IPKey` keys an IPv4 address by all 32 bits and an IPv6 address by its first `IPv6Prefix` bits. A 4in6 address keys as its IPv4 address, and the zero address is one shared "unknown" key. A resolver that answers no client address puts every such client in that key, which reads as random lockouts, so every attempt or request on it logs a warning through `Logger`, at most once a minute, the next carrying `suppressed`, the count held back. Make your resolver answer each client's address, trusting the proxy that forwards it. `UserKey` keys a known user by its ID, which never changes, so a rename keeps the user's failures and trusted browsers and a new user given a freed name inherits neither. `NameKey` keys a typed name no user holds by its `access.NormalizeUsername` form, so `admin`, `ADMIN` and `ａｄｍｉｎ` are one name. A username that `NormalizeUsername` refuses keys by its first 256 bytes, apart from every accepted name. Every stored account key is a fixed-size digest, so the limiter's retained state does not grow with username length. `CheckIP` refuses an IP whose failure window is full and reserves nothing: `account` calls it before it reads the store for a typed name.

`Attempt` checks and reserves a slot in every window that applies, under one lock, so concurrent attempts never pass a limit. The IP window applies unless `Attempt.OmitIP` is set, which `account` sets for a password step-up and for the current-password check of `SetPassword` and `RemovePassword`. A browser with a valid device cookie for the account counts against its own device bucket, and any other client against the account's untrusted bucket. A full window refuses with `*RefusedError`, which matches `ErrRefused` and names the `Dimension` that waits longest and the exact `RetryAfter`. An attempt with `Attempt.MaskAccountLimit`, which `PasswordLogin` sets, needs an account and the IP window: when the account's untrusted bucket is full it is admitted masked instead (`Reservation.Masked`), charging the IP window alone, so a refusal never carries that bucket's wait. A masked reservation verified nothing, so `Succeed` settles it as `Fail`. The default `Account` rate, 20 per hour, sits below the lock at 100 consecutive failures (`account.FailureCap`), so within one retained window attempts without a device cookie add at most 20 an hour to the failure count: past 20 in an hour, a password sign-in is masked and adds nothing to it. The window lives in the limiter's memory, so a restart, or the account's key evicted past `MaxEntries`, starts it over while the stored count stays. A rate at or above 100 lets one window reach the lock. The same `Account` rate also bounds, without a device cookie, a sign-in's second step, a step-up or another signed-in code check, the current-password check of `SetPassword` and `RemovePassword`, and the OIDC admin link per identity.

A password sign-in that the account's untrusted bucket refuses does not answer that refusal. Its status and `Retry-After` would tell an anonymous caller that others failed on the name, and when. `PasswordLogin` answers it as a wrong password instead: `ErrInvalidCredentials` (401 `auth_invalid_credentials`), after the same store calls and the same derivations ([Password hasher](#password-hasher)), even for the right password. The attempt takes its IP slot as a failed attempt does and adds nothing to the failure count. A full IP window, a valid device cookie's full bucket and a spent allowance still answer `*RefusedError` (429 `rate_limited`). The audit event is `login.failure` with `Reason` `account_limited`.

The reservation counts as a failure until it is settled, so an abandoned one still counts:

- `Succeed` is for the step that completes a sign-in. It removes its own entries and forgives the settled failures in the account's device bucket for a trusted browser, else in its untrusted bucket. Attempts on that bucket still being checked stay counted, and other accounts' failures in the IP window stay.
- `Fail` settles it as the failure it already counts.
- `Cancel` removes it without crediting a success, so the attempt neither counts nor forgives and earlier failures stay. It is for a refusal before the password was checked, and for a correct password that signed nobody in: a pending sign-in, a temporary password's replacement, or a refusal after it. A sign-in the SSO mode refuses settles with `Fail`, as a wrong password.

Only the first of the three acts. `Request` counts one request on an anonymous passkey begin route, `authRegisterPassword`, a pending sign-in's step that charges it (`authLoginSecondPasskeyBegin`, `authLoginSetPasskeyBegin`, `authPendingPasskeyBegin`, `authPendingTOTPBegin`, `authPendingTOTPFinish`) or an anonymous OIDC route (`authOIDCStartSignIn`, `authOIDCStartConfirm`, `authOIDCStartRecover`, `authInviteAcceptOIDC`, `authOIDCCallback`, `authOIDCPending`, `authOIDCCreatePending`, `authOIDCLinkByAdmin`) against the IP key's request window. On `RegisterPassword` and `RegisterPasskeyBegin` it counts every call after the transport check and before any other check, a refused one included, so one address makes at most that many registrations a window whether each succeeds or fails, and so at most that many breach lookups, store reads and hashes; `RegisterPassword`'s IP attempt still counts its failures. `RegisterPasskeyFinish` charges nothing, since it completes only the one ceremony a charged begin stored.

`DeviceCookie(acct, presented)` is the only place a device cookie is sealed: call it after every completed sign-in, set the cookie it returns for 180 days, and pass the browser's cookie back in `Attempt.Device`. It keeps the device of a valid cookie the browser presented. `Reservation.Trusted` reports a valid cookie for the attempt's account, and `Limiter.Trusted(acct, presented)` reports the same without an attempt. A cookie is sealed for, and trusted on, a `UserKey` only: `DeviceCookie` answers the zero `Secret` for any other key. The device protocol follows OWASP's [device cookies](https://owasp.org/www-community/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies): locking an account for untrusted clients leaves its holder's trusted browsers working. With a `Devices` sealer over persisted keys, that trust survives a restart. With `access.NewEphemeralSealer()`, a restart makes every browser untrusted until it signs in again.

Each dimension keeps at most `MaxEntries` keys, which bounds the limiter's memory. Keys are ordered by when each was last used. An admitted attempt or request counts one entry under every key it checks, and marks each as used. A refused one counts nothing, starts tracking no new key and evicts none. It only marks as used the keys it checks that the limiter already tracks. A key's limit is exact while it is among its dimension's `MaxEntries` most recently used keys. A new key past that is never refused for capacity. It evicts the least recently used key whatever its count, and that key starts over. A key that keeps trying is evicted last: it is forgotten only when a new key arrives after `MaxEntries - 1` other keys have been used since its last attempt.

Past those keys, the limiter bounds no spray of new keys. What bounds one depends on the route:

- Password attempts on an account (`PasswordLogin`, `StepUpPassword`, and the current-password check of `SetPassword` and `RemovePassword`). The durable failure cap, `account.FailureCap`, locks the password for a name and trust context after 100 consecutive failures, so a spray gets at most 100 consecutive guesses at each account in each context. The lock ends only when a new password is bound: `SetPassword` from a browser where it is not locked, or a temporary password from your admin socket. A correct password clears only its own context's count, so a sign-in with a device cookie does not give back the guesses spent without one. Every password hash draws on the `access.HashBudget`, which bounds how many hashes run at once.
- Attempts with no account (`SetupWithPassword` and `AcceptInvitePassword`). Nothing beyond the IP limit bounds their rate. Those that hash a password draw on the `access.HashBudget`.
- Registration (`RegisterPassword` and `RegisterPasskeyBegin`). Nothing beyond the `Request` limit bounds their rate, so a bound across many addresses (a CAPTCHA, a proof of work) is the app's, in front of the routes. `RegisterPassword` draws on the `access.HashBudget`.
- Begin routes that hold a passkey ceremony (`PasskeyLoginBegin` and `RegisterPasskeyBegin`). Their ceremonies are in-memory entries ([In-flight entries](#in-flight-entries)), whose bounds limit memory, not the request rate.
- The OIDC sign-in, recovery, invite and confirm starts, the callback, and the pending-link read and create (`authOIDCPending`, `authOIDCCreatePending`). `OIDCStart`, `OIDCStartRecover`, `AcceptInviteOIDCBegin`, `OIDCStartConfirm` and `OIDCFinish` charge the IP request limit before the provider's begin or finish runs, and `PendingOIDC` and `CreatePendingOIDC` before they read the pending-link cookie, and nothing beyond that limit bounds their rate. A callback without a flow cookie that a start sealed fails when the cookie is opened, before any call to the identity provider. The admin link (`LinkPendingOIDCByAdmin`, `authOIDCLinkByAdmin`) is charged the same way, then counts an attempt under the IP and the pending identity, never the account, and its one hash draws on the `access.HashBudget`.

Once per `Prune` interval, each dimension that evicted keys at their limit logs one warning with their count, after the limiter's locks are released. The prune goroutine stops when the context given to `New` ends, after logging the warnings its last interval had not yet logged. `Shutdown` stops it and blocks until it has exited, or until the context given to `Shutdown` ends.

## OIDC provider

`oidc.NewProvider(ctx, cfg)` takes an `oidc.Config`, runs discovery and fetches the provider's key set. It refuses a discovery document whose authorization, token or JWKS endpoint is not an absolute `https` URL. Plain `http` is accepted only on a loopback host while the issuer is itself a loopback `http` URL.

| Field | What it sets | Default |
| --- | --- | --- |
| `IssuerURL` | The identity provider's issuer | required |
| `ClientID`, `ClientSecret` | The client registration; the secret is an `access.Secret` | required |
| `RedirectURL` | The callback URL registered with the provider | required |
| `Name` | The provider's display name, which the sign-in screens show. It must pass `access.NormalizeDisplayName` at 64 code points, and the provider keeps the mapped form | required |
| `Scopes` | The requested scopes, which must include `openid` | `openid`, `profile` and `email` |
| `HTTPClient` | The client for discovery, JWKS and token calls. The provider uses a copy, wraps its transport to refuse a body over 1 MiB, and refuses a negative timeout. No call follows a redirect, and `CheckRedirect` is never asked | a client with a 10 s timeout |
| `FlowSealer` | The `*access.Sealer` for the flow cookie | a new ephemeral sealer per provider |
| `Now` | The clock for the flow cookie, the ID token's time claims and the key set's refresh timing | `time.Now` |
| `Logger` | The `*slog.Logger` for the key set's warnings. A failed fetch logs its error's Go type as `err_class`, never its text | `slog.Default()` at each call |

An ephemeral `FlowSealer` means a flow begun under one provider cannot finish under a rebuilt one. An app that rebuilds its provider when its settings change passes one sealer that outlives them. The flow cookie lives 10 minutes, the return path is at most 512 bytes, and every flow but a sign-in takes an `auth_time` no earlier than the second the flow began, so the provider's clock must not run behind the app's. [OIDC sign-in](oidc.md) explains the flow.

## Account service

`account.New(ctx, cfg)` takes an `account.Config`. It refuses a nil `Store`, `Policy`, `Authenticator`, `Hasher`, `Limiter` or `Rules`, a `FailureKey` that is not 32 bytes, a half-set `TOTP`, a `PendingSealer` with no key, a non-empty `AdminScope`, `ManageUsersScope` or `CreateKeysScope` that is not one [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) scope-token (printable ASCII other than space, `"` and `\`), two equal non-empty scopes, a `FirstOwner` whose `OwnerCodes()` is empty, holds a code that is not of `a-z`, `0-9` and `_`, or holds one twice, a negative `CleanupInterval`, `MaxPending`, `LogMaxAge`, `LogMaxChanges` or `LogMaxSessions`, and a `Rules()` value that the service's rules check refuses ([Rules](#rules)). `New` calls `Rules()` once and validates, warns and marks the owner under that one value. Before it returns, it trims the [security log](security-log.md) to its caps and `LogMaxAge`, moves the failure records of a store from before user-ID names once ([Key the limiter on the user](migrating.md#30-key-the-limiter-on-the-user-not-the-name)), and sweeps the failure records, and it returns a store error from the trim or the sweep. A move your store does not confirm answers a fixed refusal, matching the error of the context you passed once it has ended, else `access.ErrAuthBackend`; a later start that succeeds completes the move, or reads the marker if your store kept the move after reporting an error.

| Field | What it sets | Default |
| --- | --- | --- |
| `Store` | Your `account.Store` ([Implementing the store](storage.md)) | required |
| `Policy` | Who may do what: `RolePolicy{}`, `SingleOwnerPolicy{}` or your own | required |
| `Authenticator` | The `*access.Authenticator` whose cookie and timeouts `account` reads; it keeps no copy. `New` installs the second-factor rule into it, so it serves one `Service` | required |
| `Hasher` | The `*access.Hasher` for every password | required |
| `Limiter` | The `*ratelimit.Limiter` every attempt goes through | required |
| `Rules` | A function returning the app's `Rules`, read once per operation, again when a single sign-on write commits, and at every session verification; it must not block | required |
| `FailureKey` | The 32-byte HMAC key that names failure records. Persist it beside the device-cookie key ring: a new key resets every count and clears every lock, with no event | required |
| `Passkeys` | `webauthn.Method(current)`, `current` returning the passkey relying party; a nil answer is passkeys off for that operation | zero: passkeys unwired |
| `TOTP` | `TOTPConfig{Sealer, Issuer}`: the sealer that keeps each TOTP secret at rest, and the app's name in an authenticator. `New` refuses a half-set value, a sealer with no key, and an issuer holding a colon | zero: TOTP off |
| `OIDC` | `oidc.Method(current)`, `current` returning the OIDC provider; a nil answer is single sign-on off for that operation | zero: single sign-on unwired |
| `PendingSealer` | The `*access.Sealer` for the pending-link cookie a not-linked single sign-on callback sets. `New` refuses a sealer with no key | nil: an ephemeral sealer, so a restart drops a pending link |
| `OnEvent` | Receives every event after its commit, in the committing goroutine, with the `Seq` of its security-log entry, or 0 for `EventSessionsExpired`, which the log does not hold. It must not block. It is called at most once per event: a crash after the commit loses the call, never the log entry | nil: none |
| `Breach` | The HTTP client for the breached-password check | nil: required only when `Rules.Breach` is not `BreachOff` |
| `AdminScope` | The key scope that lets an admin's key list users, every user's keys and the live invite tokens, read the security log and the SSO readiness, and revoke its own user's keys and any regular user's (another admin's or an owner's answers `admin_target`) | empty: session only |
| `ManageUsersScope` | The key scope that lets a key manage `RoleUser` accounts, described below | empty: session only, under recent sign-in |
| `CreateKeysScope` | The key scope that lets a key mint, list, rename and revoke its own user's keys, described below | empty: session only, minting under a recent full sign-in |
| `CleanupInterval` | How often expired sessions, tokens, pending ceremonies, stale failure records and security-log entries past `LogMaxAge` are swept and locks reported. A pass that a panic from your store ends logs one ERROR with the panic's type (`panic_type`) and the function names on its stack (`frames`), and the next interval runs every part again | 5m |
| `MaxPending` | The most pending WebAuthn ceremonies in each of two lists, anonymous begins and a user's or setup's own ([In-flight entries](#in-flight-entries)) | 10000 |
| `LogMaxAge` | How long a security-log entry is kept; the sweep removes older ones | `account.DefaultLogMaxAge`, 365 days |
| `LogMaxChanges` | The most entries of the security log's change class; each append removes the oldest beyond it | `account.DefaultLogMaxChanges`, 10000 |
| `LogMaxSessions` | The most entries of the security log's session class, with the same rule | `account.DefaultLogMaxSessions`, 10000 |
| `FirstOwner` | A hook that runs around the write creating the first owner ([First setup's hook](#first-setups-hook)), such as bolttable's `*lifecycle.Setup` | nil: none |
| `Logger` | The `*slog.Logger`. A line about a failed store call carries the error's Go type as `err_class` and never its text, which a driver fills with connection strings and record data; a recovered panic, from your store or `OnEvent`, carries `panic_type` and `frames`, never the panic's value or a frame's arguments | `slog.Default()` at each call |
| `Now` | The clock | `time.Now` |

Each sign-in method beside the password is optional: wire TOTP with `Config.TOTP`, passkeys with `Config.Passkeys` and OIDC with `Config.OIDC`, or leave the field unset. `New` refuses two settings an unwired method cannot meet: `Rules.RequireSecondFactor` with neither TOTP nor passkeys wired, and a stored SSO mode other than `SSOAlongside` with `Config.OIDC` unset. [Second factors and temporary passwords](totp.md) and [Identity and single sign-on](identity.md) explain the methods and the recovery paths.

### Pending sign-ins

A usable TOTP is one `Config.TOTP` wires while `Rules.DisableTOTP` is off; a usable passkey is one registered under the published relying party's ID while `Rules.MethodUsable` allows passkeys.

After a correct password, `PasswordLogin` answers either a session or an `account.Pending`: a ticket, the next step and the methods that step accepts. It answers `Pending` when the user holds a usable TOTP, or, under `RequireSecondFactor`, when the user holds a usable passkey (`NextSecondFactor`) or neither (`NextEnrol`). Passkey and OIDC sign-ins never pend. The ticket lives ten minutes in memory, rides the response body only, and finishes only on the transport that minted it, so a restart drops it and the person signs in again. A new password sign-in of the same user replaces its earlier ticket, and `SetPassword`, `RemovePassword`, `ResetSecondFactor`, `SetTemporaryPassword`, disabling, deleting, `AdminUnlinkOIDC` and `AdminRelinkOIDC` drop it, as do an OIDC link, `ApplySSO`, `MigrateSSO` and `SetOwner` removing an owner whenever they leave the user's local methods dormant. Every second step reads the rules as they stand: once `DisablePasswordLogin` is on, a password's ticket ends at its next step with `access.ErrTokenInvalid`, while a temporary password's ticket still finishes, since it is the recovery that rule leaves open.

A correct password resets the password's failure count, whatever step 1 answers next, and `Cancel`s the limiter's reservation until the step that completes the sign-in. Under `RequireSecondFactor`, a user with no second factor reaches `NextEnrol` only from a known device (`Reservation.Trusted`); from any other device step 1 answers `ErrEnrolNeedsKnownDevice`, which matches `ErrSecondFactorRequired`. A step the app's rules leave no method for answers `ErrNoUsableMethod`. A plain request is refused with `access.ErrHTTPSRequired` before any step reads anything ([HTTPS only](plain-http.md)).

A live temporary password at step 1 is spent and answers `Pending` `NextSetCredential`: its methods are `password`, unless `DisablePasswordLogin` is on or `RequireSecondFactor` leaves nothing to enrol, and `passkey` while passkeys are allowed. `SetCredentialPassword` (`authLoginSetPassword`) checks the chosen password, NFC-normalised as it is hashed, as every password write does, refuses the temporary password itself in any spelling that normalises to it with `is_temporary_password`, and writes it; under `RequireSecondFactor` it writes nothing and answers a `NextEnrol` ticket holding it, which the enrolment finish writes with the factor and a recovery code. `SetCredentialPasskeyBegin` and `SetCredentialPasskeyFinish` (`authLoginSetPasskeyBegin` and `authLoginSetPasskeyFinish`) register a passkey under either setting. Whichever step writes the replacement answers `account.CredentialSet` (the `LoginResult` and `EnrolmentResult` arm, `credential_set` on the wire, with the recovery code an enrolment issued) and creates no session, so the person signs in with the new credential next ([Using it](totp.md#using-it)).

A temporary password's ticket carries the user's `RecoveryGeneration` as step 1 read it and finishes only while the stored value still matches. A new issue, `SetPassword`, a role, owner or enabled-state change and the ticket's own finish raise it in their transaction, so a request that read the ticket before any of them, one hashing a chosen password included, answers `access.ErrTokenInvalid` and writes nothing.

Under `RequireSecondFactor`, `SetupWithPassword`, `AcceptInvitePassword` and `RegisterPassword` create nothing at first: they answer `Pending` `NextEnrol` with the new account held in the ticket (a draft, ten minutes, bounded as [In-flight entries](#in-flight-entries) says), and `PendingTOTPFinish` or `PendingPasskeyFinish` creates it, with its password, the factor and a recovery code, in one Update. Only that Update spends the setup token or the invite, so an abandoned draft leaves either usable, and it re-checks the draft's admission: a setup completed since answers `ErrSetupComplete`, a setup begun with no token whose finish `SetupTokenRequired` now asks one of `ErrSetupTokenRequired`, a spent invite, or one whose name an account took, `access.ErrTokenInvalid`, a registration turned off or full `ErrRegistrationClosed` or `ErrRegistrationFull`, a registration's taken name `ErrUsernameTaken`. Setup's account is an owner on this path too. Over plain HTTP a draft is refused before anything is created. Passkey registration meets the rule by its passkey and never pends.

### In-flight entries

Begun ceremonies, pending sign-ins, enrolments and drafts live in memory, never in the store, so a restart drops them. Each table has one lifetime and a bound:

| Entries | Begun by | Lifetime | Bound | When full |
| --- | --- | --- | --- | --- |
| Passkey sign-in and registration ceremonies (`PasskeyLoginBegin`, `RegisterPasskeyBegin`) | anyone | 5 minutes | `MaxPending` | evicts the oldest |
| Registration drafts | anyone | 10 minutes | 1,000 | evicts the oldest |
| Passkey add and step-up ceremonies (`PasskeyRegisterBegin`, `StepUpPasskeyBegin`) | a user, one of each kind per user | 5 minutes | `MaxPending` | refuses a newcomer |
| Pending sign-ins of existing users | a user, one per user | 10 minutes | 10,000 | refuses a newcomer |
| TOTP enrolments from a session (`BeginTOTP`) | a user, one per user | 10 minutes | 10,000 | refuses a newcomer |
| Setup and invite drafts | one per setup or invite token, or one for a setup that asks for none | 10 minutes | 1,000 | refuses a newcomer |
| A pending sign-in's passkey ceremony (`SecondFactorPasskeyBegin`, `PendingPasskeyBegin`, `SetCredentialPasskeyBegin`) | the ticket, one per ticket | 5 minutes, ending with its ticket | the ticket tables | never full |

An anonymous table evicts its oldest entry, and the IP `Request` limit bounds how fast one address fills it. A table whose entries belong to a user or a token holds one entry per owner: a new begin replaces the owner's earlier entry, whose ticket or ceremony then answers as unknown (`access.ErrTokenInvalid`, `access.ErrCeremonyInvalid`). While such a table is full it refuses a newcomer with a `*ratelimit.RefusedError` (`rate_limited`, 429), whose `RetryAfter` is the time until the table's earliest entry expires, and it never evicts anyone's entry, so one user's begins never void another's work.

A step that spends something single-use and then needs a place holds that place first: step 1 with a temporary password holds its ticket's place, and `PasskeyRegisterBegin` holds its ceremony's place and checks the origin before it reads the proof. So a refusal spends nothing: the temporary password stays live, and the same code or step-up ceremony proves again once a place frees. A step that replaces its own ticket (the recovery code's step, and `SetCredentialPassword` under `RequireSecondFactor`) takes that ticket's place, so a full table never refuses it, and a ticket that ended meanwhile answers `access.ErrTokenInvalid`.

Before an app saves `RequireSecondFactor` on, it calls `Service.CheckSecondFactorReady(ctx, c, p)`, which answers `ErrEnableWithoutSecondFactor` (matching `ErrSecondFactorRequired`) unless `p` is a full session on a secure request whose user holds a usable TOTP or a usable passkey; a dormant record counts for nothing. A session without a recent full sign-in, one stepped up by a code alone included, gets `access.ErrRecentAuthRequired` with the reason `full_sign_in` first.

`Service.SecurityLog` returns `account.DefaultLogPage` (50) entries when `LogFilter.Limit` is zero, and at most `account.MaxLogPage` (500). [The security log](security-log.md) explains the classes, the caps and reading the log.

`Passkeys` and `OIDC` are read once per operation, `OIDC` again when a single sign-on write commits, which refuses a provider other than the one its operation began on, so an app that swaps its relying party or provider at run time does so by returning the new value. A passkey ceremony finishes under a relying party rebuilt from the same `RPConfig`. It fails under one with another RP ID, as `access.ErrCeremonyInvalid` whatever the response hashed, and under one that no longer accepts the origin it began at. A single sign-on flow finishes under a provider rebuilt with the same issuer, client ID, redirect URL and `FlowSealer`, under a rotated client secret too, and fails closed under one that differs in any of the four.

`RolePolicy` has one field. `KeysAdminOnly` lets only admins mint keys for themselves, and rotate their own keys; by default any enabled user may. An out-of-band actor may rotate the key of any enabled user. `SingleOwnerPolicy` keeps one user, the owner, and refuses every change to the user set; the owner and an out-of-band actor may rotate the owner's keys.

A Policy declares through `SingleUser()` whether it admits one account. `account.New` reads the answer once and keeps it, so a Policy must give the same answer for its whole life. Under a single-user Policy, account itself refuses every user creation but first setup, every invite, every invite acceptance and every enable of a disabled account (`single_owner`), whatever `Authorize` would answer, and `Service.Owner` returns the one account.

### First setup's hook

`account.FirstOwner` has two methods: `Owner(ctx, choice, commit)` and `OwnerCodes()`. Setup calls `Owner` once every refusal of its own has passed and its IP attempt is reserved, before any user exists, with the request's `setup_choice` bytes (nil when it has none) and `commit`. `commit` runs setup's one write, which spends the setup token and creates the owner, and answers the new owner's person ID, `account.PersonID(user.ID)`, the decimal form of its `ID`. Under `Rules.RequireSecondFactor` setup answers a draft as usual, and `Owner` runs at the enrolment finish that creates the account, with the choice the setup request carried. `commit` writes at most once and only before `Owner` returns: a second call, concurrent or not, and a call after `Owner` returned answer an error and write nothing. `Owner` must run `commit` once:

- `Owner` answers nil: setup answers `commit`'s outcome.
- `Owner` answers `commit`'s own error unchanged, the very value `commit` answered, neither wrapped nor joined: setup answers it as it would with no hook, such as `ErrSetupComplete` for a setup another one beat.
- `Owner` answers any other error or answers nil without running `commit`: setup answers an `*account.OwnerError` wrapping it.
- `Owner` runs `commit` twice: setup answers an `*account.OwnerError` naming the second call, whatever `Owner` answers, also the first call's own error. A `commit` that succeeded stands: the owner exists even when `Owner` then refuses or runs `commit` again.

A refusal names its code with an `*access.Error` on its chain whose `Code` `OwnerCodes()` lists. accesshttp answers it with that code, as for an `Admit` refusal ([HTTP handlers](#http-handlers)), on the setup route and the two pending enrolment finishes, whose `Descriptor.Codes` list `OwnerCodes()` and `internal_error`; any other `OwnerError` answers 500 `internal_error`, logged at ERROR. A hook's refusal is never audited, and at an enrolment finish it keeps the draft's ticket, whatever its error wraps, so the person can retry. The setup route reads `setup_choice` only with a hook set (`invalid_body` with an `unknown` field at `setup_choice` otherwise), as a JSON object of at most 1 KiB, never logged.

### Changing an account

`Service.UpdateUser(ctx, p, id, change)` sets any of `UserChange`'s `Role`, `Enabled` and `Username` for an admin session or a `ManageUsersScope` key, asking the Policy `OpSetRole`, `OpSetEnabled` and `OpRename` for the fields it sets, in that order. A new username meets the rule every creation path applies (`*UsernameError`, 400 `auth_username_invalid`) and must be free (`ErrUsernameTaken`, 409 `auth_username_taken`), with nothing written on either refusal. The account keeps its passkeys, which bind to its WebAuthn user handle, its sessions and its keys; its old name then signs in no one, and the rename journals `user_renamed`. `RolePolicy` decides a rename as a role change, and `SingleOwnerPolicy` refuses it. `accesshttp` serves it as `authAdminUserUpdate` (`POST {Prefix}/users/{id}/update`) with `username` in `UserUpdateRequest`.

### Owners

An owner is an enabled admin that carries `access.User.Owner`, the break-glass account ([Identity and single sign-on](identity.md#owners) gives the practice). Setup creates its account as an owner. `account.New` makes sure one exists: in a store with users and no owner it marks the enabled admin created first, preferring one that holds the break-glass path ([Break-glass sign-in](identity.md#break-glass-sign-in)), and journals `owner_set` with the actor `migration`. When no admin holds the path, it marks the first anyway, its `owner_set` carries `Detail` `owner_needs_break_glass`, it logs an ERROR naming the repair, a temporary password at the admin socket, and `New` starts. A single-user app's one admin, marked owner, gets the same `Detail` and ERROR when it lacks the path, and `Service.BreakGlass` reports such an owner either way. A store with users and no enabled admin makes `New` return `account.ErrNoOwner`; stop the app and enable an admin or make an enabled account an admin in the store, or restore a backup.

Under a single-user Policy the store must hold exactly one enabled account, an admin, and `New` refuses any other store with one error naming what it found and the repair. `New` leaves the owner flag on that one account and clears it everywhere else.

`Service.SetOwner(ctx, actor, id, owner)` adds or removes an owner, for an owner's session within `Rules.RecentAuth` or an out-of-band actor, under `OpSetOwner`. An owner needs an enabled admin holding the break-glass path, a passkey not counting (`owner_needs_break_glass`), and `UpdateUser` refuses to enable an owner that lacks it with the same reason. For every Policy, account refuses a principal that is no owner acting on an owner (`owner_target`), a role change of an owner (`owner_role`), and a change that leaves no enabled owner (`last_owner`).

`Service.Owner(ctx)` returns a single-user app's owner for its admin socket: `ErrNotFound` before setup, and an error naming the repair when the store was changed under the running app. Under a multi-user Policy it answers `ErrNotSingleUser`.

`Service.CheckSetupToken(ctx, c, token)` reports whether `token` is the live setup token without spending it; `CheckSetupTokenTx(ctx, tx, c, token)` reads it in your own transaction. A wrong, expired or empty token answers false and charges `c` one attempt against the IP limit setup's own refusals charge, so a refused reservation answers a `*ratelimit.RefusedError`. A plain `c` answers `access.ErrHTTPSRequired`. The charge is per call and outside `tx`, so a callback your store runs more than once charges once per run: call `CheckSetupTokenTx` from a read transaction, or from a callback that runs once. `account.PersonReader(principal)` turns your principal source, such as `gate.Principal`, into a reader of the signed-in person's ID in `commit`'s encoding: a session principal answers `PersonID` of its user, and a key, a custom verifier's principal, the bypass and no principal answer `"", false`.

### The SSO mode

The store holds one `account.SSOMode` that sets how single sign-on sits beside local sign-in for every account but the owners, who keep their password and passkeys under every mode. No `Rules` or `Config` field carries it, so a reload never changes it.

| Mode | A linked account | An account with no link |
| --- | --- | --- |
| `SSOAlongside`, the default | signs in by single sign-on or with its own password or passkey | signs in locally |
| `SSOForLinked` | signs in only by single sign-on; its password and passkeys are dormant | signs in locally |
| `SSOOnly` | signs in only by single sign-on; its password and passkeys are dormant | cannot sign in until an admin links it; its password and passkeys are dormant |

A dormant method is kept, never deleted, and a looser mode brings it back. A local sign-in with a dormant method answers `ErrInvalidCredentials` after the same work and the same failure count as a wrong password. From a session, adding a password or a passkey and stepping up by either answer `ErrSSOOnly` (`auth_sso_only`), and `Me.SSOOnly` tells the screen to hide those forms. Under `SSOOnly` a password invite acceptance answers `ErrSSOOnly` too, and the invite is accepted by single sign-on instead (`AcceptInviteOIDCBegin`, then the callback). The last-method guard counts no dormant method, and never an owner's single sign-on link.

- `Service.SSO(ctx)` returns the stored mode, and whether any write ever set it.
- `Service.ApplySSO(ctx, actor, mode)` changes it, for an owner's secure session whose last full sign-in is within `Rules.RecentAuth` (`RequireRecentFullAuth`) or an out-of-band actor. It resolves `Config.OIDC` before its transaction opens, then in one transaction writes the mode, ends each non-owner session the mode now forbids, deletes the dormant temporary password of each account it brings back, and journals `sso_mode_changed`. A refusal writes nothing.
- `Service.MigrateSSO(ctx, mode)` is the same write by the out-of-band actor `migration`, which writes nothing once any write has set the mode. An app moving from an older release's setting calls it wherever it configures its provider, and never reads first.
- `Service.SSOReadiness(ctx, actor, mode)` is an admin read of the counts the settings screen shows: the accounts left unable to sign in, the accounts whose local methods turn dormant or come back, and the temporary passwords withdrawn. It admits what `Service.Users` admits, a session or an API key with `AdminScope` whose authority it re-reads, of a user whose `Policy` allows `OpListUsers`, with no owner check and no recent sign-in, and it needs HTTPS. A refusal for a state the owner fixes elsewhere is `Readiness.Refusal`: `ErrOIDCUnavailable` while the provider is off, `single_owner` for any mode but `SSOAlongside` under a single-user Policy, `registration_enabled` for `SSOOnly` while `Rules.Registration` is on, and `owner_needs_break_glass` for `SSOOnly` while no owner holds the break-glass path. For an owner's session the refusal is that owner's own `ApplySSO` answer, so `owner_needs_break_glass` names its own account; every other reader sees the out-of-band answer.
- `Service.CheckRules(ctx, tx, rules)` answers the `Rules` check every operation makes. Call it inside the `Update` that writes the rules, passing its `Tx`: every stored fact it reads (the owners' break-glass paths, the stored SSO mode) is read there, so a factor removal that commits first refuses the save in the save's own write. For a reload from outside the store, pass the `Store`.
- `Service.MethodReadiness(ctx)` answers, for password, TOTP, passkeys and single sign-on in that order, `ReadyStateReady` or `ReadyStateUnavailable` with its cause: `CauseUnwired` (the method's `Config` field is unset), `CauseOff` (`DisablePasswordLogin`, `DisableTOTP`), `CauseUnresolved` (passkeys or single sign-on wired but resolving nothing now) or `CauseMultiFactorUnset` (single sign-on held off: `RequireSecondFactor` on and `OIDCMultiFactor` naming no claim). It reads the rules and engines as every operation does, so a method it calls ready is one sign-in offers. `Since` is when this `Service` first saw the method in its current state, counted from `account.New`, so a restart starts it again. Read it for a settings or sign-in screen instead of recombining the rules.
- `Service.RelyingParty(ctx)` answers the passkey relying party operations run under now, its `ID` and the COSE `Algorithms` a registration offers in its order, with `ok` false while passkeys are not ready; it answers `ErrServiceClosed` and `ErrRulesInvalid` as `MethodReadiness` does. `accesshttp`'s passkey-endpoints document reads it.

`account.New` refuses to start on a stored mode other than `SSOAlongside` under a single-user Policy, or with `Config.OIDC` unset, naming the repair: wire the provider and apply `SSOAlongside`, or set the stored mode to `SSOAlongside` with the app stopped. An app that removes its provider calls `ApplySSO(ctx, actor, account.SSOAlongside)` first. A `Config.OIDC` that is set but whose `current` returns nil, such as a provider whose issuer is down at start, starts, and the stored mode stays in force; `ApplySSO` then refuses every mode with `ErrOIDCUnavailable`, which `SSOReadiness` reports as its `Refusal`.

### Rules

`account.Rules` is your policy as data. `Config.Rules` is read once per operation, and once by `account.New`, so a reloaded value applies from the next operation on. A single sign-on write (a sign-in that provisions or signs in, an invite acceptance, a link, a step-up, the pending screen's create and links) reads it once more inside the transaction that writes and decides admission, provisioning, the role mapping and the proof's freshness on that value; a value your source publishes between that read and the commit applies from the next operation. The zero value of every field is its default.

`Rules.Validate` checks the value alone: every bounded field, `KeyPrefix`, `Scopes`, `OIDCAdmission`, `OIDCMultiFactor`, `Provisioning`, `Registration`, and `HTTPSOrigin`'s and `Origins`' form. It cannot see your wiring. `account.New`, every operation and `Service.CheckRules` add the checks that need it: a breach mode needs `Config.Breach`, `RequireSecondFactor` needs `Config.TOTP` or `Config.Passkeys`, and a single-user Policy refuses `Provisioning.Enabled` and either registration mode. `CheckRules` also refuses a registration mode while the stored SSO mode is `SSOOnly`, and a save that would hold OIDC configured and on now (`Config.OIDC` resolves a provider) off for want of `OIDCMultiFactor`: one turning `RequireSecondFactor` on, or clearing the claim while it is on, with no claim, and accepts any other save of an install already held off, a state `New` starts in ([Multi-factor evidence](identity.md#multi-factor-evidence)). Call `CheckRules` before you publish a settings write or a reload.

| Field | What it sets | Default |
| --- | --- | --- |
| `SetupTokenRequired` | Whether a first-user setup from a client needs a setup token; `account.Locality`'s `TokenRequired` asks none of a local client ([Local clients](#local-clients)). A setup that finishes in a later request (password setup under `RequireSecondFactor`) asks it again at the finish: one begun with no token, whose finish it now asks a token of, answers `ErrSetupTokenRequired`, creates nothing and ends, and setup starts again with the token | nil: always |
| `MethodUsable` | Whether a held method can sign the user in now under your own rules, ANDed into the last-method guard and `Service.UsableMethods` ([Your own rules inside the transaction](storage.md#your-own-rules-inside-the-transaction)) | nil: every held method is usable |
| `SessionCaps` | Per-session idle and absolute limits for a new session, given the sign-in method it is created with and read once, never again at a step-up; a positive value lowers that limit for the session's life, never above the timeout in force | nil: the timeouts in force |
| `KeyPrefix` | The prefix of every minted key's plaintext | empty |
| `ForbiddenWords` | Words refused in a password, beside the username | none |
| `Scopes` | The key-scope vocabulary; `CreateAPIKey` refuses any other scope. `Validate` refuses a scope that is not one scope-token | none |
| `OIDCAdmission` | A claim (`Claim`, `AllowedValues`) every OIDC sign-in, link, invite acceptance and step-up must hold, owners' included; a string or an array of strings, anything else not admitted. `Validate` refuses a `Claim` without `AllowedValues`, and `AllowedValues` without a `Claim` | zero: every identity |
| `OIDCMultiFactor` | The provider's evidence of a multi-factor sign-in, `amr` (an array of strings) or `acr` (a string) holding one of `AllowedValues`, which every OIDC sign-in, link, invite acceptance and step-up needs while `RequireSecondFactor` is on, owners' included (`ErrOIDCAssurance`). With the rule on, OIDC wired and no claim, OIDC is off (`ErrOIDCMultiFactorUnset`) ([Multi-factor evidence](identity.md#multi-factor-evidence)). `Validate` refuses another claim and the pairs `OIDCAdmission` refuses | zero: no claim |
| `Provisioning` | Account creation at an admitted identity's first OIDC sign-in (`Enabled`, `Role`), the role mapping (`RoleClaim`, `AdminValues`) and `SyncRole`, which re-applies the mapping to a linked non-owner at each OIDC sign-in, admin link's sign-in and step-up, a claim absent or of another shape mapping to `Role`; `Validate` refuses a `Role` other than empty, `access.RoleUser` or `access.RoleAdmin`, `AdminValues` or `SyncRole` without `RoleClaim`, and `SyncRole` with `Role` `access.RoleAdmin`, and a single-user Policy refuses `Enabled` | off |
| `RecentAuth` | How recent a sign-in or step-up must be for a sensitive operation, and a full sign-in for one that needs it (`RequireRecentFullAuth`), a passkey's counted from its challenge's issuance; below 1m is invalid | 10m |
| `KeyRotationOverlap` | How long `RotateAPIKey` lets a key's superseded secret keep working while the new one is unused; below 1m or above 24h is invalid | 1h |
| `Breach` | The breached-password check: `BreachOff`, `BreachFailOpen` or `BreachFailClosed` | `BreachOff` |
| `Registration` | Who may create their own account: `RegistrationOff`, `RegistrationOpen` (an enabled regular account) or `RegistrationApproval` (a regular account that waits, disabled, until an admin enables it), through `RegisterPassword` and `RegisterPasskeyBegin`/`Finish`, over HTTPS only. Registration opens once owner setup is done: while the store holds no user, both registrations and their finishes answer `ErrRegistrationClosed` and `Service.State` reports registration off, so the first account is always setup's owner. Under `RequireSecondFactor` a password registration creates nothing until the second factor is bound. A single-user Policy refuses either mode at every operation as a `*RulesError` for `Registration`, `CheckRules` refuses either mode while the stored SSO mode is `SSOOnly`, and the registration operations refuse it there at use with `ErrSSOOnly` | `RegistrationOff` |
| `MaxWaitingRegistrations` | The most accounts waiting for approval; at it, a registration under `RegistrationApproval` answers `ErrRegistrationFull`, which `accesshttp` answers 403 `auth_registration_closed` with reason `full`. The sweep deletes an account that has waited 30 days, freeing its name; negative is invalid | 50 |
| `MaxSessionsPerUser` | The most sessions per user; a new one past it ends the user's least recently active | 0: unlimited |
| `DisablePasswordLogin` | Refuses password step-up; password sign-in then accepts only a live temporary password, any other value fails as a wrong password, and a password's pending sign-in ends at its next step | false: allowed |
| `DisableTOTP` | Turns TOTP enrolment and the code step off. A stored TOTP record is kept, counts as absent, and works again once this is off | false: TOTP offered where `Config.TOTP` wires it |
| `RequireSecondFactor` | Every password sign-in proves a second factor, or binds one first ([Pending sign-ins](#pending-sign-ins)); a passkey sign-in meets it already, and an OIDC one on `OIDCMultiFactor`'s evidence. Turning it on ends every session whose sign-in proved no second factor in the store write that applies it, and while it is applied no such session authenticates or is created ([Requiring a second factor](totp.md#requiring-a-second-factor)). It needs `Config.TOTP` or `Config.Passkeys` set: `New`, every operation and `CheckRules` refuse it with neither factor wired. Each refusal is a `*RulesError` for `RequireSecondFactor` whose reason names what is missing | false |
| `RevokeKeysOnCredentialChange` | Deletes the user's API keys, and the tokens they issued, when `SetPassword` sets or changes the password. Disabling and deleting a user always delete the keys | false |
| `HTTPSOrigin` | The app's HTTPS address, `https://host` or `https://host:port`, where a plain sign-in screen sends its visitor. `Service.State` answers a plain request with it as `https_origin` ([HTTPS only](plain-http.md#what-the-screens-learn)), and a temporary-password issue answers it beside the secret. With `Origins`, it is what `Service.Origins` answers, the origins an unsafe request may name in its `Origin` header when it sends no `Sec-Fetch-Site`; it grants nothing else. `Validate` checks its form only, never that the address answers: it refuses any other scheme, user info, a host that is not a hostname or an IP address in its browser form, an invalid port, the default port `:443`, an uppercase host, a path (`/` included), a query and a fragment | empty: none |
| `Origins` | Your app's other public addresses, such as the URL your reverse proxy serves, each an origin in `HTTPSOrigin`'s form, which `Validate` checks the same way and names by its index when it refuses one | none |

`Service.Origins()` answers `HTTPSOrigin` and every `Origins` entry as `access.Origin` values, read from `Config.Rules` at each call, and none while the rules are invalid. Every unsafe auth route reads it for its cross-origin check ([HTTP handlers](#http-handlers)); give it to `gate.Config.Origins` so your own rows admit the same origins ([Guarding your own routes](gate.md#the-classes)).

An app may refuse a sign-in method in its own gate before `account` sees the attempt. `Rules` has no sign-in hook for that, and `MethodUsable` keeps the last-method guard from counting a method the app refuses.

### Key permissions

`ManageUsersScope` and `CreateKeysScope` are empty by default, and a key holds either only when the admin grants that scope when creating it. No other scope implies them, full access included.

- A `ManageUsersScope` key creates, updates and deletes `RoleUser` accounts, invites `RoleUser` accounts, withdraws the invites it or a key below it issued, and unlinks their single sign-on identity, each act that adds a way in only with the key's current secret. It recovers no one: `SetTemporaryPassword`, `ResetSecondFactor` and `AdminRelinkOIDC` run only on the admin channel ([The admin's reset](totp.md#the-admins-reset)). It never reaches an admin account or an owner: it cannot create, promote, invite, disable or delete one. A person's own changes need that person's session, never a key: `SetPassword`, `RemovePassword`, `BeginTOTP` and `FinishTOTP`, `RemoveTOTP`, `RegenerateRecoveryCode`, `PasskeyRegisterBegin` and its finish, `RenamePasskey`, `RemovePasskey`, `RevokeSession`, `RevokeOtherSessions`, `OIDCStartLink` and `UnlinkOIDC`.
- A `CreateKeysScope` key mints, lists, renames and revokes keys of its own user only, itself included, each under the `Policy`'s `OpCreateOwnKey` and so `KeysAdminOnly`. Each key it mints carries a subset of its scopes and expires no later than it does, so a key can pass on a permission only when it holds it. No key rotates a key: rotation needs a session under a recent full sign-in, since a stolen key that could rotate itself would keep the attacker in and lock the key's user out.
- The invite links a key issues expire no later than the key and are re-checked against it when used.
- An admin withdraws an unspent invite with `Service.RevokeInvite` (`authAdminInviteRevoke`, `DELETE {Prefix}/invites/{id}`), by the `id` the token list (`authAdminTokens`) answers. A key withdraws only an invite it or a key below it issued. A withdrawn, spent or expired invite, and one the caller cannot reach, answers `ErrNotFound` (`not_found`), and the withdrawal journals `invite_revoked`.
- A key's expiry needs no cleanup: its descendant keys and every link they issued expire no later than it does, and every use refuses an expired key or link.
- Revoking a key revokes every key minted below it and deletes their unused invite links, in one transaction.
- The accounts the key or any key below it created or invited stay, with their credentials. Each is attributed by an append-only record that carries the acting key's whole lineage, which `Service.Users` with `UserFilter.AttributedToKey` (`GET /users?key=`) filters by any key in that lineage, a revoked one included. Review and disable those accounts after revoking a leaked key.
- A key's lineage holds at most `account.MaxKeyLineage` IDs, 8: a root key and seven generations of keys minted by keys. Minting below a full lineage is refused with the reason `lineage_too_deep`.

Every key-authorized write re-reads the key and its user inside its own transaction, so a key revoked or expired, or its user disabled, deleted or demoted, authorises nothing that commits after the change. Leaving both scopes empty keeps all of these operations session-only under a recent sign-in.

### Local clients

`account.Locality` decides whether a client is local, one that a decision may trust more. Its `TokenRequired`, passed as `Rules.SetupTokenRequired`, lets a local client set up the first user with no setup token, and your app calls `Local(c.ClientAddr)` for any other such decision, since `account.Client` embeds the `access.ClientAddr`.

```go
check := httpserver.NewForwarderCheck()
locality := account.Locality{Forwarder: check.IsForwarder, Hosts: []string{"nas.lan"}}
rules.SetupTokenRequired = locality.TokenRequired
```

`Local` is true only when all of these hold:

- `Direct` is true and `Forwarded` is not set, so the client reached your app directly. A request that carried a forwarding header, or that a proxy forwarded, is never local.
- `Forwarder` is set.
- `Peer` is a valid loopback or private address: 127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7, Go's `IsLoopback` and `IsPrivate`. An IPv4-mapped peer is judged as IPv4. Carrier-grade NAT (100.64.0.0/10), which providers share between customers, and link-local addresses (169.254.0.0/16, fe80::/10) are not local.
- `Forwarder` answers false for the peer, which it receives unmapped and with no zone.

`TokenRequired` asks for a token unless `Local` holds and the request's `Host`, with its port removed, lower-cased and one trailing dot dropped, is an IP literal with no zone, `localhost` or one of `Hosts`. The `Host` rule refuses DNS rebinding, where a page rebinds its own name to your server and sends that name from a local peer.

The rule reads the socket peer and never a forwarded address. A forwarded address is only the peer your proxy saw: a forwarder in front of the proxy, or a proxy misconfigured to forward a private address, would make a remote client local. The peer depends only on the connection, and `Forwarder` refuses the forwarders your app's network namespace can see: a container bridge's gateway, the host's own addresses through a port proxy, a Swarm ingress. `Forwarder` is yours, since only your app can read its routes and interfaces. With `github.com/cplieger/go/httpserver` v1.5.0-dev.2 or later, pass the `IsForwarder` method of `httpserver.NewForwarderCheck(...)`, which answers true, so not local, on a failed read of the host's network, an invalid address or a nil check. An app with no forwarder at all passes `func(netip.Addr) bool { return false }`. A nil `Forwarder`, as in the zero `Locality`, makes no client local.

Some peers look local and are not, and no address rule can tell them apart:

- a relay on loopback, such as `ssh -R`, socat, frp, rathole or a TCP tunnel daemon, delivers a remote client as 127.0.0.1;
- a NAT outside your app's namespace, such as a router's port forward that rewrites the source or a Kubernetes node's SNAT under `externalTrafficPolicy: Cluster`, delivers one as a private address your container never sees as a gateway;
- an overlay network over IPv6 delivers its peers as unique-local addresses inside fc00::/7, such as Tailscale's fd7a:115c:a1e0::/48, so a tailnet peer is local over IPv6, though not over IPv4, whose 100.64.0.0/10 is excluded.

The library adds no vendor prefixes, since no list could be complete. A peer behind one of these paths is local, so it may set up a fresh instance with no token, and use whatever else your app opens to a local client. Complete setup before you expose an instance through such a relay, NAT or overlay: a set-up instance asks no setup question. Your app may also give its operator a setting that passes a nil `Forwarder`, which makes no client local; that choice is your app's, since the library cannot see these paths. A client that reaches a fresh instance only through your reverse proxy is never local, so its admin pastes the setup token your app prints at start, once.

## HTTP handlers

`accesshttp.New(cfg)` takes an `accesshttp.Config` and refuses a nil `Account` or `Errors`, an `Admit` without `AdmitCodes` or `AdmitCodes` without `Admit`, an `AdmitCodes` entry that is not a code of `a-z`, `0-9` and `_`, is listed twice, or is one access answers at its own stages around the hook (`auth_mixed_credentials`, `bad_body`, `invalid_body`, `bad_query`, `body_too_large`, `unsupported_media_type`, `not_found`, `method_not_allowed`, `rate_limited`, `accounts_unavailable`, `internal_error`, `auth_https_required`, `auth_cross_origin`) or `bad_request`, which the fleet's decoder answers inside a handler, an `account.Config.FirstOwner` code that is one of those, one `AdmitCodes` lists, or one the setup route or a pending enrolment finish answers itself, a `Pages` path that is not a local absolute path, and a `Prefix` or `OIDCPrefix` that is not a path to mount the routes under. Each prefix is `/` followed by one or more segments, such as `/api/auth`. A segment is not empty, not `.` or `..`, and holds only RFC 3986 path characters other than `%`, so an empty prefix, `/`, a trailing slash, `//`, a space, a brace and a percent-encoded byte are refused.

| Field | What it sets | Default |
| --- | --- | --- |
| `Account` | The `*account.Service`, which also supplies the cookie and timeouts | required |
| `Errors` | Your `ErrorWriter`, which renders every refusal | required |
| `Audit` | Receives an `access.AuditEvent` for every refusal made once a credential was read, on every route, and for each sign-in and step-up, described below | nil: none |
| `Prefix` | The path every route not under `OIDCPrefix` starts with, such as `/api/auth` | required |
| `OIDCPrefix` | The prefix of the OIDC start and callback routes, such as `/api/auth/oidc` | required |
| `SignInPath` | Where the OIDC callback sends a browser on a not-linked outcome and on a failure, except a failed link or step-up, which returns to the page its flow began on. A value that is not a safe relative path, as `access.ValidateRedirectURI` judges it, is replaced by `/` | `/` |
| `Admit` | `func(r *http.Request, route string) error`, run on every route with the route's name after the plain, method, cross-origin and cookie-and-key refusals and before any credential or body is read, described below | nil: none |
| `AdmitCodes` | Every code `Admit` answers, required with `Admit`; each joins every route's `Codes` | nil |
| `Pages` | Your own account pages the two `.well-known` routes name: `ChangePassword`, `PasskeyEnroll` and `PasskeyManage`, each a local absolute path such as `/account/password` (`/` first, not `//`, RFC 3986 path characters other than `%`, so no scheme, host, query or fragment), described below | empty: each route or member left out |
| `Logger` | The `*slog.Logger`. A contract break logs at ERROR with the route, the code and the error's Go type as `err_class`, never its text; an `Authenticate` error logs as on a gate row ([The classes](gate.md#the-classes)) | `slog.Default()` at each call |

`Audit` is called synchronously, before your `ErrorWriter` runs, once for every refusal made once a credential was read, on every route. A refusal made before any credential is read sends none, and your request log records it with its status and code: a cross-origin request (`auth_cross_origin`), a method the route does not serve (`method_not_allowed`), a plain request (`auth_https_required`), a request with no credential on a route that needs one (`auth_required`), and on a public route a malformed request (`unsupported_media_type`, `bad_body` or `invalid_body` for its body, `not_found` for its path value, `bad_query` for its query, `body_too_large`), whose credential is in the part that could not be read. A 503 `accounts_unavailable` sends none either, nor does a refusal by `Admit`, which comes before any credential is read. A sign-in whose failure count the store did not write is no failed attempt and spends nothing from the rate limits. One whose count the store may hold stays counted and keeps its rate-limit and allowance charges: its `Update` failed only after the callback's final run returned nil, which a store may report once it has published the writes ([storage rule 10](storage.md#the-contract-rules)). So does one whose store write fails after the secret was compared, so a 503 that only a right secret reaches is still limited. The event's `Kind` is `<name>.failure`, or `<name>.rate_limited` for a limiter refusal, except a password sign-in the account's untrusted bucket refused, which answers as a wrong password and sends `login.failure` with `Reason` `account_limited` ([Rate limiter](#rate-limiter)); a sign-in or step-up that succeeds sends `<name>.success`, a sign-in step that leaves the sign-in pending `<name>.pending`, a temporary password's replacement, which signs nobody in, `<name>.credential_set`, and an account that waits for approval `<name>.waiting`. The routes of one flow share a name: `setup`, `login`, `stepup`, `register`, `invite.accept`, `password.set`, `password.remove`, `oidc.start`, `oidc.invite`, `oidc.callback`, `oidc.create` and `oidc.admin_link`. Every other route uses its own, such as `authKeyCreate.failure`. `accesshttp.AuditKinds()` lists every kind a route can send, each once, in route order, and `AuditFailure`, `AuditRateLimited`, `AuditSuccess`, `AuditPending`, `AuditCredentialSet` and `AuditWaiting` are the suffixes; the client exports the same list as `AUDIT_KINDS`. A refusal's `Reason` is its internal failure reason where one exists, such as `method_locked` or `account_limited`, else the answer's `Reason`, else its code without the `auth_` prefix; a credential `Authenticate` refused carries the reason a gate row's `gate.failure` event carries, `credential_invalid` for one your custom verifier refused ([The audit](gate.md#the-audit)). A refusal of a signed-in request names its principal: the `Method`, the `UserID`, the `KeyID` of a key and the `SessionID` of a session. A refused API key, an expired or retired one included, leaves no principal, and its event names the `Method` and, once the store found the key, its `KeyID`. These events are request-level and none is written to the security log.

`Handler.Routes()` returns every route as a `Descriptor` and an `http.Handler`. accesshttp registers nothing itself: mount the routes on your own mux, behind your own gate. You may mount any subset, and no route depends on another being mounted. `Handler.Select(names...)` returns only the routes named, a closed surface that a route a later version adds never joins; `Handler.Without(names...)` returns every route but those named, so a route a later version adds is mounted. An app that must not serve a route it has not reviewed uses `Select`. Both refuse an unknown or repeated name with an error naming each one, so handle it before you listen. An unmounted pending-link pair leaves only an unread 10-minute cookie. Each handler but `authState`'s refuses a plain request before anything else ([HTTPS only](plain-http.md)), and each applies its own class guard, then records an admitted key's use (`Authenticator.RecordUse`), its own body cap on a route that reads a body, and, on an unsafe (non-GET) method, its own cross-origin check, which `gate` runs too ([Guarding your own routes](gate.md#the-classes)): it passes `Sec-Fetch-Site: same-origin`, or with no `Sec-Fetch-Site` one `Origin` equal to an origin `Service.Origins` answers, and on a route that authenticates a request with neither header and an `Authorization: Bearer` credential, and refuses any other request with 403 `auth_cross_origin` before its credential is read. A sign-in, setup or other public route takes no Bearer exception, so a client outside a browser sends `Sec-Fetch-Site: same-origin` there. The single sign-on callback is a GET and the one cross-site request accepted. Your gate adds to them and never replaces them. Each route serves its `Descriptor.Method` alone and answers any other 405 `method_not_allowed` with `Allow`: a read is a GET, which also answers HEAD with no body, but the callback, whose GET spends its flow; any other change is a POST, its last path segment naming the act, such as `POST {Prefix}/passkeys/{id}/rename`, and only a removal that carries no body is a DELETE. Mount the routes by path, `for path, h := range accesshttp.ByPath(routes) { mux.Handle(path, h) }` as the README does, so access answers every method itself: `/users`, `/apikeys` and `/oidc/link` each carry two routes, and a wrong method gets the path's 405 with every method it serves in `Allow`, after the plain refusal and before the cross-origin check. A router that matches the method in its pattern answers a wrong method with its own 405 instead. A create, `authKeyCreate`, `authAdminUserCreate` or `authAdminInvite`, answers 201 with a `Location` naming the item it made, the path its other routes take, such as `{Prefix}/apikeys/42`. A route whose `Descriptor.FullSignIn` is set, `authKeyCreate`, `authKeyRotate` and `authAdminSSOApply`, answers a session without a full sign-in within `Rules.RecentAuth` 403 `auth_recent_auth_required` with reason `full_sign_in` at its guard (`Service.RequireRecentFullAuth`), so a client asks for a password, passkey or single sign-on step-up and never a code; a key on `authKeyCreate` keeps its class's scope check.

A JSON body is one `application/json` object of the route's request type; another `Content-Type` is refused 415 `unsupported_media_type`, reason `content_type`, and a body past the route's cap 413 `body_too_large`. The body is then read in two stages. A body that is not one JSON value every reader sees alike answers 400 `bad_body`: an unreadable one with reason `body`, anything after the first value with `trailing_data`, and a body that is not one JSON value, that repeats a member name at any depth, or that holds invalid UTF-8 or a lone `\ud800`-style surrogate escape with `malformed_json`, with a `malformed` field at the member where the fault is: [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259#section-4) leaves a repeated name and an unpaired surrogate to each reader, so two readers of one body could see different values. A Unicode noncharacter such as U+FFFF decodes, as [Unicode Corrigendum #9](https://www.unicode.org/versions/corrigendum9.html) allows; a username or display name refuses it with that field's own refusal. A value the request type refuses answers 400 `invalid_body` with a field for every failing member: `unknown` for a member the type lacks (reason `unknown_field`; names match exactly, case included), `required` for a missing required member, an empty password, token, ticket or attempt the request always needs, or a missing member of the one second-factor proof arm a body sets, `union` at the first member of a second arm set beside it, `malformed` for a mistyped value or a `null`, at a member or an array element, which no member takes, or for a `setup_choice` or a proof's `assertion` that is not a JSON object, and `range` for a `setup_choice` over 1 KiB, all in one answer. A JSON value that is not an object, `null`, an array, a number, a string, `true` or `false`, answers `invalid_body` with reason `body` and no field. A passkey finish's body is the authenticator's response. Its `Content-Type`, its size, `access.MaxPasskeyResponseBytes`, the first stage and an object at its root are checked here, before the ceremony is taken, so a `bad_body`, or an `invalid_body` with reason `body` for a root that is not an object, leaves the ceremony usable. A second-factor proof refused `invalid_body` leaves its ceremony usable too. Its members are the ceremony's to read: a response the ceremony cannot use is its refusal, `auth_assertion_failed` for a sign-in, step-up or proof and `auth_registration_failed` for a registration ([Passkeys](webauthn.md#errors-you-can-branch-on)).

A path value outside its grammar, such as a key ID that is not a canonical positive decimal, answers 404 `not_found`, as an unknown one does. A query key that is malformed or refused answers 400 `bad_query` with a `malformed` field at the key, a repeated one with a `duplicate` field, a key the route does not take an `unknown` field at the key (the callback aside, which ignores any key it does not read, as [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749#section-3.1) asks), and a token in the query of a route that takes it in its body answers `bad_query` with reason `token_in_query` and an `unknown` field at `token`.

`Admit` refuses a request with an `*access.Error` on its error's chain whose `Code` `AdmitCodes` lists, and admits it with nil. A code of access's own table answers with that table's status and detail, such as 403 for `auth_password_login_disabled`; any other code answers the `*access.Error`'s own `Status`, which is 400 to 599, `Detail`, `Reason` and `RetryAfter`. Any other error, an undeclared code, or another status answers 500 `internal_error` and is logged at ERROR with the route and `err_class`. A hook's refusal reaches your `ErrorWriter` and your request log, never `Audit`. Its `Err` holds the hook's error for `errors.Is` and `errors.As`, behind fixed text, since a hook's error may quote the request; a `FirstOwner` refusal's `Err` and `*account.OwnerError`'s text are fixed the same way. Every route's `Codes` then lists the declared codes and `internal_error`.

```go
cfg.Admit = func(r *http.Request, route string) error {
	if passwordOff() && route == "authLoginPassword" {
		return &access.Error{Code: access.CodePasswordLoginDisabled}
	}
	return nil
}
cfg.AdmitCodes = []access.Code{access.CodePasswordLoginDisabled}
```

### The `.well-known` routes

Two routes sit at fixed paths at your app's root, outside both prefixes, for password and credential managers ([RFC 8615](https://www.rfc-editor.org/rfc/rfc8615)); their `Descriptor.WellKnown` is set. Route `/.well-known/` on your mux to them as you route `OIDCPrefix`. Each is public, reads no credential, answers GET and HEAD as every GET route does, refuses a plain request with `auth_https_required` as every route does, sends `Content-Security-Policy: default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` and `X-Content-Type-Options: nosniff` itself, and sends no `Audit` event. Anything it cannot serve answers 404 `not_found`.

- `authWellKnownChangePassword`, `GET /.well-known/change-password`, redirects 302 to `Pages.ChangePassword` as a path, never built from `Host`, while that page is set and `MethodReadiness` reports password sign-in ready ([W3C, A Well-Known URL for Changing Passwords](https://w3c.github.io/webappsec-change-password-url/)). It never serves the page itself.
- `authWellKnownPasskeyEndpoints`, `GET /.well-known/passkey-endpoints`, answers 200 `application/json` while passkeys are ready, the request's host is the relying party ID on the default port, and the relying party accepts that page origin, `https://<relying party ID>`, so the document names pages where a passkey works, and never redirects ([W3C, A Well-Known URL for Relying Party Passkey Endpoints](https://w3c.github.io/webappsec-passkey-endpoints/)). `enroll` and `manage` are `https://<relying party ID>` followed by `Pages.PasskeyEnroll` and `Pages.PasskeyManage`, each present only when set, and `capabilities.pubKeyCredParams` lists the algorithms a registration offers in its order, read from the same source as the creation options (`Service.RelyingParty`). A document with nothing to say answers 404.

accesshttp and `access/gate` write no error body themselves. Every refusal reaches your `access.ErrorWriter` as an `access.Error`, with `Cache-Control`, the `WWW-Authenticate` challenge `Authenticator.Challenge` sets for its code, and, when `RetryAfter` is set, `Retry-After` already on the response. Render it in your own envelope:

- `Status` is the HTTP status, and `Code` is the stable code a client branches on.
- `Reason` is a stable sub-reason a client may branch on, such as `label_too_long`.
- `Detail` is safe to show and never holds a secret or a raw cause.
- `Fields` are the refused members of a `bad_body`, `invalid_body` or `bad_query` refusal, as an [`errcode.FieldErrors`](https://pkg.go.dev/github.com/cplieger/go/errcode#FieldErrors). Write them as `"fields": access.FieldViews(e.Fields)` when it is not empty: each item is `{"path", "code", "message", "range"?: {"min"?, "max"?, "of"}}`, at most `access.MaxFields` (100) of them. `code` is one of errcode's eight field codes or an access code, and `message`, from `access.FieldMessage`, is safe to show. A refusal of the request as a whole carries none, and a client's member name outside errcode's path grammar is left out while its code and reason still answer.
- `Err` is the cause, for your code to branch on with `errors.Is` and `errors.As` inside the process. Never send it, and never log its text: a store driver's or an HTTP client's error can hold a connection string, a URL or record data. Log the `Code`, the `Reason` and the error's Go type instead, as access's own log lines do (`err_class`).

```go
func writeError(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Code   access.Code        `json:"code"`
		Detail string             `json:"detail"`
		Reason string             `json:"reason,omitempty"`
		Fields []access.FieldView `json:"fields,omitempty"`
	}{e.Code, e.Detail, e.Reason, access.FieldViews(e.Fields)})
}
```

The browser client `@cplieger/access` reads `code` and `reason` at the top level of this body, and `fields` beside them. An `ErrorWriter` that nests them, such as `{"error": {"code", "reason"}}`, gives the client's `createAuthClient` a `refusal` function that reads them from the parsed body.

The client sets `redirect: "error"` on every call and sends a credential call only to an `https:` URL, or a loopback origin the browser treats as secure (see [Authenticator configuration](#authenticator-configuration)), on the page's own origin. Middleware in front of the routes answers a route's request, never a redirect: the client reads any redirect as the refusal `redirect`.

A domain refusal that concerns one member names it in a field too: a too-long label `range` with `{"max": 128, "of": "characters"}`, a disallowed character `pattern`, a malformed code `pattern` at `code` or `current_code`, an invite's `hours` or a key's `expires_in_days` outside its bounds `range`, an overlong single sign-on `redirect` `range` in bytes, a missing `current_password` `required`, an unknown single sign-on `mode` `enum`, and on the security log a `limit` outside 0 to 500 `range` and an unknown kind `enum` at `kinds`.

`access.Codes()` returns every code the library answers, and each route's `Descriptor.Codes` lists the subset that route can answer, in the same order, then the codes of `AdmitCodes` access does not have, in their order, and on the routes that may create the first owner those of `FirstOwner.OwnerCodes()`. `Descriptor.Answers` gives each of those codes with the `Reason` values the route fixes for it, `""` being the answer with none, and `Open` where the code also carries one the route cannot fix: the identity provider's error code on `auth_oidc_failed`, a `Policy`'s reason on `auth_forbidden` and an `Admit` or `FirstOwner` hook's on each code it declares. `accesshttp.Reasons()` returns every fixed `Reason`, each once. One family stays open and is not listed: `provider_error:` followed by the identity provider's error code on `auth_oidc_failed`. A refused member is named in `fields`, never in `Reason`. A client that labels each code and reason can check its table against both lists.

A `Descriptor` carries what a generator needs to write an API reference or a client without reading accesshttp's code:

- `Class` and `Scope` are who the route admits, and `PersonOnly` is set where only a signed-in person's session is admitted, never a key (classes `session` and `recent_auth`).
- `Params` gives each `{name}` wildcard of `Path` with its type: `integer`, a canonical positive decimal, `session_id`, a session's 32 lowercase hex characters, or `invite_id`, an invite's 32 lowercase hex characters. Any other value answers 404 `not_found`.
- `Request`, `Query` and `Response` are the body, query and answer types. A passkey finish's `Request` is `RegistrationResponseJSON` or `AuthenticationResponseJSON`, the browser's `PublicKeyCredential.toJSON()` ([WebAuthn Level 3 §5.1.8 and §5.1.9](https://www.w3.org/TR/webauthn-3/#dictdef-registrationresponsejson)) as plain structs of access's own: the ceremony still reads the body as it came.
- `Status` is what a success answers: 200, 201 with a `Location` naming the item made, 204 with no body, or 302 to its `Location`. `ResponseHeaders` names the headers a success carries for the client to read: `Location` on a 201 or a 302.
- `RequestHeaders` names the headers the route requires beyond its credential and `Content-Type`: `accesshttp.CeremonyHeader` (`X-Auth-Ceremony`) on each passkey finish, carrying the `ceremony` its begin route answered. A finish without it is refused with `auth_ceremony_invalid`.
- `Markers` gives each query key a redirect route adds to its target with every value it takes: the single sign-on callback's `oidc` (`confirmed`, `linked`, `not_linked`, `stepped_up`) and `auth_error` (one of the callback's codes).
- `PlainHTTP` is set on the one route served over plain HTTP, `authState`, which takes, presents and issues no credential.
- `Resend` is what sending a write route's request a second time does, as a client that lost the first answer would; a GET route states none. `replaces_secret`: a new secret or ceremony replaces the last, and only the newest is live (`authKeyRotate`, `authTOTPBegin`, every single sign-on start). `creates_revocable`: another item the user sees and can revoke (`authLoginPassword`'s session, `authAdminInvite`'s invite). `single_use`: the resend is refused and stores no session cookie (`authLoginCode` answers `auth_token_invalid`; `authPasswordSet` refuses the old current password, counted as a wrong one, and a change to the current password itself with `unchanged`, before any count or write; `authRecoveryCodeRegenerate` refuses its spent proof, so a new code needs a new proof). `rotates_session`: the session is rotated again (`authStepUpPassword`). `converging`: the resend reaches the same state or is refused (`authSessionRevoke` answers `not_found`, and `authKeyCreate` with the same label `auth_key_label_taken`). A route that rotates the caller's session, such as `authKeyCreate`, answers the rotated cookie, so a resend from a browser carries it.

The repository's `web/testdata/wire/routes.json` is these descriptors under the `{prefix}` and `{oidcPrefix}` placeholders, one row per route, with `codes` as `[{code, reasons, open}]` and `status`, `request_headers` and `response_headers` as on the `Descriptor`.
