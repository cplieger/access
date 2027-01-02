# Configuration

This page lists every field of `access.Config`, the session cookie settings, `access.HasherConfig`, the rate limiter, `oidc.Config`, `account.Config`, `account.Rules` and `accesshttp.Config`, each with its zero-value default. Read it when you wire the library into your service.

Every setting is a field of a configuration struct or a function argument. The library reads no environment variables, keeps every setting on the value you construct and does nothing when it is imported.

## Authenticator configuration

`New(store, cfg)` takes an `access.Config` with these fields.

| Field | What it sets | Default |
| --- | --- | --- |
| `Logger` | The `*slog.Logger` for warnings and debug lines. A failed session activity write or key touch logs its error's Go type as `error_type`, never its text | `slog.Default()` |
| `Realm` | The realm of every `WWW-Authenticate` challenge, described below | `access` |
| `Cookie` | The session cookie, described below | the zero `CookieConfig`, which behaves as `DefaultCookieConfig()` |
| `IdleTimeout` | How long a session may sit unused | 30 minutes |
| `TrustedIdleTimeout` | How long a session may sit unused on a device the person called trusted at the sign-in ([A trusted device](#a-trusted-device)) | 7 days |
| `ActivityThrottle` | Writes an API key's last use (`Authenticator.RecordUse`, once a route's admission admits the key, before its handler runs) once the stored one is this old, and always on its first use, and a session's activity once the stored one is as old as the lesser of this and half that session's idle limit | `0`, a write on every request |
| `TimeoutSource` | Reads both timeouts from a callback on every verification, for settings you reload at run time | _(unset)_ |
| `Verifier` | Adds your own `CredentialVerifier` between the session cookie and the API key. A verifier whose principals may be held implements `Rechecker` or `HoldLifetimer` ([Held requests](primitives.md#held-requests)) | _(unset)_ |
| `ClientAddr` | Your resolver for how a request reached you, from which address and whether over TLS, behind `Authenticator.ClientAddr`, the rate limiter, each session's last IP, each principal's transport and the setup rule | the socket peer, with no proxy trusted and only TLS at your server secure |
| `Bypass` | A development hook that grants a synthetic admin user while it returns true | _(unset)_ |
| `MaxHolds` | The most requests one credential may hold open at once through `Authenticator.Hold`, waits, streams and WebSockets together ([Held requests](primitives.md#held-requests)) | 16 |
| `HoldRecheck` | How often each held request is checked again, the bound on ending one after a change access raises no event for. Set it at or below the shortest keepalive your streams send | 15s |

`New` returns an error for a configuration that cannot work. That is a timeout, throttle or hold cap below zero, a hold recheck under 1s or over 15s, an activity throttle at or above either idle timeout, a realm holding `"`, `\` or a control character, or a cookie configuration that `CookieConfig.Validate` refuses. `New` also refuses a nil store, and a `Verifier` that holds a nil pointer, map, slice, func or chan; a nil `Verifier` means none.

The activity throttle exists to cut store writes. An API key's last use is written once the stored time is `d` old. A session's activity is written once the stored time is one window old. That window is the lesser of `d` and half the session's idle limit, which the session's own `IdleCap` can lower, so a session in use never expires between two writes. The window runs from the time the store holds, so it holds across restarts, and requests that arrive together as a window ends may each write once. A failed write leaves the stored time old, so the next request tries it again. A failed write logs a warning at most once a minute for sessions and once a minute for keys. The next warning after that minute carries `suppressed`, the count of failures held back, when there were any. The stored last-activity time lags real activity by up to that window, which is why the throttle must stay below the idle timeout.

With `TimeoutSource`, a value at or below zero from the callback falls back to the matching static field. The same cap on the throttle window applies to the timeouts the callback returns.

A session in use has no fixed end. `Rules.SessionCaps` can give one session an end counted from its sign-in, and the session then ends at whichever comes first.

### A trusted device

Show a tick on your sign-in screen, "This is a trusted device", off at first. A session signed in with it lasts `TrustedIdleTimeout` since its last use and outlives the browser's close. Without it a session lasts `IdleTimeout`, and the browser drops the cookie when it closes. A browser that brings back its last session brings the cookie back too, so the time without use is what counts, and signing out ends the session at once. The tick changes nothing else: the second factor is asked at every sign-in, and a change that needs a recent sign-in asks again.

- Over HTTP, the request that completes the sign-in, or starts one at the provider, carries `X-Auth-Trusted-Device: true` (`accesshttp.TrustedDeviceHeader`). `Descriptor.TrustsDevice` marks these routes. The way back from the provider keeps what the start said. The browser client sends the header when its `trustedDevice` option answers true.
- In Go, set `account.Client.TrustedDevice` on the call that signs in.
- `SessionView.trusted_device` says it in the list of sign-ins, where the person can end each one. A session never becomes trusted later: the person signs in again.
- Put both times into your app's settings, changed by an owner, and read them with `TimeoutSource`. The longest time your form offers is the longest possible.

This is not the browser that access remembers for 180 days to tell a known person's wrong password from a stranger's. That mark keeps nobody signed in.

### A page in front keeps its person signed in

Somebody who reads a long page sends no request, and is there all the same. A page that can be seen counts as a use, and one in the background does not.

- **Mount `authSessionPresent`.** The browser client does the rest. After a `me()` it reports a page that can be seen every 20 seconds, and at once when it is shown again. It stops while the page is hidden, after a `logout()` and once the session has ended.
- **It confirms nobody.** An action that needs a recent sign-in asks again.
- **What goes on without a page is your app's to report,** such as a film that plays or a task that runs ([A use without a request](primitives.md#a-use-without-a-request)).
- **A page left open in front stays signed in,** also on a device without the tick. Say so beside the tick "This is a trusted device".

### The cookie changes once an hour

While somebody uses the page, their session gets another cookie about once an hour, and they see nothing of it. A copy of the cookie that somebody took is then noticed: one of the two comes with an old one, and the session ends for both.

- **Mount `authSessionRenew`.** The browser client does the rest. After a `me()` it asks when the person presses a key or a button on the page, and the answer says when to ask next. A page nobody touches asks for nothing.
- **The old cookie works until the new one was used, and one minute longer.** An answer that got lost signs nobody out: a minute later the page gets another one.
- **An old cookie that comes back after that ends the session,** however often the cookie changed since. So does one that was given and never used. Both holders get 401 `auth_session_expired` with the reason `old_cookie`. The security log has a `session_revoked` with the detail `old_cookie`.
- **A held request ends with the cookie it came with,** a minute after the new one is used, with the cause `ErrHoldEnded` and no refusal. The page connects again with its new cookie. A copy cannot: its next connection ends the session.
- **What the person proved stays.** A recent sign-in stays recent, a single sign-on under way finishes, and the session keeps its ID. API keys are not touched.

Say on your sign-in page: "Your sign-in was used from two places, so it has ended. That also happens once when you add this app to the Dock of a Mac. If it was neither, change your password." These end a session without a thief:

- Safari on a Mac copies the cookies of a site into the web app somebody adds to the Dock.
- A browser profile was copied, or set back to an older state.
- The browser or the computer crashed within half a minute after a change, before the browser had written the new cookie to its disk.

A page of yours that uses no browser client calls `POST {Prefix}/session/renew` itself when somebody does something and `next_ms` of the last answer has passed. It gives a question up after 30 seconds and asks in one tab at a time. After an answer with `renewed` it calls once more: that request brings the new cookie, and the old one ends a minute later. A page that never asks keeps its cookie for as long as the session lives.

`account` stores the timeout in force when it creates a session as that session's own `IdleCap`, lowered by `Rules.SessionCaps`, so a timeout raised later reaches only the sessions created after it. Under an `account.Service`, a changed timeout applies in one store write that records it as the applied session policy (`account.SessionPolicyStore`): a lowered timeout lowers the `IdleCap` of every live session it covers and ends the sessions it expires in that write, and a raised one writes only the record. The first verification, sign-in or sweep that reads the change runs that write, and `account.New` runs it at start, so a restart or a release that changes a static timeout applies the same write. Until it commits every verification and `Authenticator.Timeouts` keep the applied timeouts. A failed write leaves the change waiting, with a warning at most once a minute, and the next verification tries again. `TimeoutSource` is read at every verification and must not block. An `Authenticator` with no `account.Service` applies a changed value at once.

The `Authenticator` writes no response itself. `access/gate` answers a request it refuses through your `ErrorWriter`, as [Guarding your own routes](gate.md) describes, and `access.ErrorFor` maps an `Authenticate` error to the same answer for a route you guard yourself.

`Authenticator.Challenge` writes the [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) `WWW-Authenticate` header for a refusal, an `access.Error`, from its code and reason, where `R` is `Realm` and `S` the right the route asks for. A refused API key (`auth_key_invalid`) gets `Bearer realm="R", error="invalid_token"`, a key or a person without the route's right (`auth_right_required`) gets `Bearer realm="R", error="insufficient_scope", scope="S"`, a request carrying more than one credential (`auth_mixed_credentials`) gets `Bearer realm="R", error="invalid_request"`, every other 401, and `auth_key_required` (a route that needs an API key the request does not carry), gets `Bearer realm="R"`, and every other code gets none. An expired session cookie is not a refused Bearer token, so it never tells a client to discard its token. A failed sign-in is a 403 and gets none: the request itself lacked nothing. accesshttp and `access/gate` call it before your `ErrorWriter`, so every 401 they answer carries a challenge, as [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2) requires.

The `Verifier` runs after the session cookie and before the API-key verifier, which refuses every Bearer value it cannot find. A request carrying the session cookie and a Bearer credential, yours included, or two `Authorization` lines, reaches no verifier: `Authenticate` refuses it with `access.ErrMixedCredentials` ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)). A verifier for another Bearer credential answers `ok` false and a nil error for every value that is not its own. Its principal may carry a user your app made up with no stored row. That user must be non-nil and enabled, the `Method` must be non-empty, and the `Authenticator` never looks the user up in the store.

`ClientAddr` returns an `access.ClientAddr`. `Peer` is the connection's remote address, `Forwarded` is the client a proxy you trust sent, `Direct` says the peer is the client, and `Secure` says whether the request crossed no network in clear. Set `Direct` only when the request carries no forwarding header (`Forwarded`, `X-Forwarded-For`, `X-Real-IP` or `X-Forwarded-Proto`) and the peer is not a proxy you trust. Set `Forwarded` only to the client address such a proxy sent. The zero value is no known client, neither direct nor secure.

`IP()` is the client's address: `Forwarded` when it is valid, and `Peer` otherwise. The rate limiter, each session's last IP and a principal's IP read it. Whether a client counts as local is `account.Locality`'s rule, which reads `Direct`, `Forwarded` and `Peer` ([Local clients](#local-clients)).

`Secure` is true when the client's own connection used TLS, ending at your server or at a proxy you trust. Each principal carries it as `Principal.Secure`. A resolver that leaves it false reads every request as plain HTTP.

`Authenticator.ResolveClient(r)` asks your resolver once and returns `r` carrying the answer, with the answer. Every reader of that request, or of one derived from its context, gets the same answer: `Authenticator.ClientAddr`, `Authenticate` and each verifier, the rate limiter, each session's last IP and the audit events. The gate and each `accesshttp` route call it on entry, so your resolver runs once per request there, and a resolver over a trusted-proxy list you reload at runtime cannot answer two ways for one request. Middleware of yours that reads the client address calls `ResolveClient` first and passes on the request it returns. On a request `ResolveClient` did not return, each `ClientAddr` and `Authenticate` call asks your resolver again.

An app that opens its ports with `OpenPorts` of [`httpserver`](https://github.com/cplieger/go/tree/main/httpserver) asks `ports.Visitor(r)`, which says all of this as the port judged the request when it arrived:

```go
access.Config{
	ClientAddr: func(r *http.Request) access.ClientAddr { return access.ClientAddr(ports.Visitor(r)) },
}
```

- **A proxy you trust has to write two headers itself, on every request:** `X-Forwarded-Proto` in place of what the client sent, and the address it saw at the end of `X-Forwarded-For`. nginx does neither until you tell it to, and then a stranger chooses the address your limits count on. A proxy that takes plain HTTP, reaches you over TLS and writes no header at all would pass for secure.
- **A trusted peer that writes no header of a proxy calls for itself,** such as another container beside the proxy. Its own connection says whether it is secure, and it is never `Direct`.
- **What a stranger writes is not believed,** and takes `Direct` away from them.

A resolver of your own keeps to the same three. Test it with whole requests: a trusted peer with no `X-Forwarded-For`, or with one that names other proxies alone, must answer `Direct` false with no `Forwarded`, and one that sends no proxy header at all must keep the `Secure` of its own connection.

Your proxy must pass the browser's Host unchanged, its port included: access builds the request's page origin from it, the origin a passkey is offered at and a passkey ceremony binds to ([Passkeys](webauthn.md#the-origin-a-ceremony-expects)).

For a proxy you trust, `Secure` is the scheme the client used to reach that proxy, never the proxy's own hop to you: a proxy that takes plain HTTP from the client and reaches you over TLS still forwards a plain request. `ForwardedHTTPS` is true only when a trusted peer sent exactly one `X-Forwarded-Proto` field holding the one token `https`, in any case. A missing field, a list such as `https, http`, a repeated field and an untrusted peer all read as plain, so the check fails closed, and `Forwarded: proto=` is not read. A proxy you trust must set `X-Forwarded-Proto` itself, replacing the client's value rather than appending to it. Caddy does. A peer you do not trust, and a direct client, are secure only when TLS ended at your server, `r.TLS`.

An app that serves a loopback origin by configuration, such as `http://localhost`, may also set `Secure` for a loopback request, because a browser treats that origin as secure. Set it only when `Direct` is true, the peer is a loopback address, and the hostname of `r.Host` is exactly `localhost`, an IPv4 literal in 127.0.0.0/8 or `[::1]`, since the browser decides by the origin it was given. These are the hosts the W3C Secure Contexts specification treats as potentially trustworthy, and the browser client `@cplieger/access` sends a credential over plain `http:` to these alone. `localhost.`, a name under `localhost` and an IPv4-mapped IPv6 literal such as `[::ffff:7f00:1]` are not among them. Requiring the `Host` refuses a relay on the same host that delivers LAN traffic over loopback with a LAN `Host`, such as socat, `ssh -R` or a tunnel daemon. The library does not make this call itself, because it cannot see a forwarder on the same host.

Without `ClientAddr`, no peer is treated as a proxy. `Peer` is the connection's address, with an IPv4-mapped IPv6 address unmapped. `Direct` is false when the request carries `Forwarded`, `X-Forwarded-For`, `X-Real-IP` or `X-Forwarded-Proto`, which the default ignores, and true otherwise. `Forwarded` is never set. `Secure` is true only for a request that reached your server over TLS.

When a request is not `Secure` but the first token of its `X-Forwarded-Proto` is `https`, `Authenticate` logs a warning with the request's `peer`: that peer is most likely a TLS proxy missing from your resolver's trusted set. The warning logs at most once a minute, and the next one carries `suppressed`, the count held back, when there were any. The header decides nothing.

`Bypass` logs one info line when `New` installs it. It logs a warning on each request that finds the hook on after a request that found it off, the first request included. The synthetic user's ID is 0, which no stored user has. `Recheck` asks the hook again for a bypass principal, so a held request it admitted ends within one `HoldRecheck` of the hook reporting false. Keep it off in production.

## Session cookie

`CookieConfig` holds the cookie's attributes. Declare the configuration your deployment needs instead of relying on a default, so it is visible where you call `New`.

| Field | What it sets | Default |
| --- | --- | --- |
| `Name` | The base cookie name, without the `__Host-` prefix | `auth_session` |
| `SameSite` | The cookie's SameSite attribute: Lax, or Strict while single sign-on is not wired | `http.SameSiteLaxMode` |

Every cookie is `__Host-<Name>` with Secure and HttpOnly, with `Path=/` and no `Domain`, as the `__Host-` prefix requires ([RFC 6265bis §4.1.3.2](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-4.1.3.2)), whatever the request's transport. A browser never sends it over plain HTTP, and a cookie set over plain HTTP cannot shadow it. [Cookies](migration-v7.md#cookies) lists the fields an earlier release had and what replaces each.

Give the cookie a name of your app's own. Browsers do not keep cookies apart by port ([RFC 6265 §8.5](https://www.rfc-editor.org/rfc/rfc6265#section-8.5)), so two apps on one host, such as `https://192.168.1.10:8080` and `https://192.168.1.10:8081`, receive each other's cookies, and under one name they overwrite each other's session. `New` logs one warning while the name is `auth_session`, set or left empty. Separate hostnames, one per app behind your proxy, keep the cookies apart for good.

While `account.Rules.OIDC` is set, `account.New`, `Service.CheckRules` and every operation refuse a `SameSite=Strict` session cookie: the single sign-on provider's return is a cross-site navigation, which carries no Strict cookie, so a link or step-up callback would never see the session that began it ([The session a link or step-up finishes on](oidc-checks.md#the-session-a-link-or-step-up-finishes-on)). Keep Lax, the default, with single sign-on.

```go
cfg := access.CookieConfig{
	Name:     "my_session",
	SameSite: http.SameSiteLaxMode,
}
authenticator, err := access.New(account.AuthStore(myStore), access.Config{Cookie: cfg})
if err != nil {
	log.Fatalf("access: %v", err) // CookieConfig.Validate refused cfg
}
```

`Authenticate` refuses every plain request, but for [an API key at home](plain-http.md#an-api-key-at-home) where `Config.PlainKeys` lets one in, with `access.ErrHTTPSRequired`, which `ErrorFor` answers with 403 `auth_https_required`. It does so before the bypass and before any verifier, so a plain request reads no session, writes no activity and revokes nothing ([HTTPS only](plain-http.md)). Behind a TLS proxy your resolver does not trust, every request reads plain and is refused, and the warning in [Authenticator configuration](#authenticator-configuration) names the proxy's address.

The cookie methods are `CookieName()`, `SetCookie(w, value, maxAge)`, `ReadCookie(r)` and `ClearCookie(w)`. `SetCookie` always sets HttpOnly and Secure and sends `Cache-Control: no-store`; a clear sends `Max-Age=0`. `ReadCookie` reads the cookie only when the request carries exactly one of that name. With single sign-on wired, an app that sets or clears the session cookie through these methods itself calls `account.Service.EndPendingOIDC(w)` on the same response; `accesshttp`'s routes do this for you ([The browser session a pending link belongs to](oidc-checks.md#the-browser-session-a-pending-link-belongs-to)).

`Validate` refuses a `Name` that `http.Cookie.Valid` refuses or that is longer than 64 bytes, and a `SameSite` other than unset (which means Lax), Lax or Strict. It refuses a `Name` that starts with `__Secure-`, `__Host-` or `__Http-` in any letter case, because the prefix is added for you. Browsers also drop a cookie whose name and value together pass 4096 bytes; `Validate` never sees the value, so keep the name short.

access sets the session cookie and five companion cookies derived from it: `__Host-<Name>_device` for the [known browser](#known-browsers), `__Host-<Name>_oidc` and `__Host-<Name>_oidc_pending` for a single sign-on flow and its pending identity, `__Host-<Name>_oidc_hint` for what the provider wants otherwise at a browser's next sign-in ([Asking whether somebody is still there](oidc-checks.md#asking-whether-somebody-is-still-there)), and `__Host-<Name>_setup` for the authenticator app a browser is setting up ([Enrolling from a session](totp.md#enrolling-from-a-session)). `Names()` returns all six exact names, the session cookie's first. A listener that must see none of them, such as a plain listener beside the app's HTTPS port, takes the cookie names it refuses from `Names()`, so a companion added in a later release is refused there with no change of yours.

`Derive(suffix, sameSite)` returns the configuration of the companion cookie named `<Name>_<suffix>`. The suffix must be one of the companions access sets, `device`, `oidc`, `oidc_pending`, `oidc_hint` or `setup`, and `sameSite` must be unset (Lax), Lax or Strict. Any other value panics.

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
	log.Fatal(err) // a parameter is out of bounds, or the budget cannot hold two derivations
}
hash, err := hasher.Hash(ctx, "my-secure-password")
ok, needsRehash, err := hasher.Verify(ctx, "my-secure-password", hash)
```

A budget bounds the derivations charged to it, never a process: each `NewHasher` with a nil `Budget` makes its own, so two hashers in one process share a budget only when you pass both the same `HashBudget`. What it bounds is Argon2's block memory, `HashCost` per derivation, which leaves out the derived key, the goroutine stacks and Go's allocator overhead. Apps that share a host each hold their own, so the sum of every budget on the host bounds its concurrent Argon2 block memory: size each app's budget so that the sum fits the host's memory beside everything else it runs, or so that each fits its container's memory limit, and leave headroom for the rest of each process.

When the budget has no room, `Hash`, `Verify` and `Reserve` wait for it. They return `ErrHashBusy` once the budget wait ends, 2 s by default, or once the context ends. Every verification holds one share, the largest `HashCost` of `Params` and the `Previous` sets, whatever hash is stored, so a full budget answers every account and an unknown username alike. Once `Verify` holds its share, it runs to completion even if the context ends.

`ReserveAnonymous` takes a share for a compare no proof backs, and `HashAnonymous` hashes for work no proof backs, taking `HashCost(Params)` as `Hash` does; neither waits. Anonymous work never holds the bytes of the largest share a hasher on the budget verifies with, and both answer `ErrHashBusy` at once when the rest is taken, by anonymous or other work, or while another derivation waits for room. `account` hashes in the anonymous share for a password sign-in from a new browser, a public registration, a setup without a setup token and a recovery code drawn for either's pending enrolment. A sign-in from a known browser within its `Known` window, a step-up, an invite acceptance and every other check keep the rest. So a spray over many names, which is anonymous work, makes new browsers busy and never takes the reserve a known one within its `Known` window verifies in: each new browser answers 503 `auth_busy`, for every name alike. Protected work still waits for the budget behind other protected work, so under a mix of both such a browser can wait, and answer `auth_busy` once its wait ends, like any other verification. A new browser's sign-in takes its permit after the IP check and before it reads the typed name, and holds it through its verification. One name has one such permit at a time, whether anybody has that name or not. While a new browser's try on it runs, one more waits for it, up to a second and without a permit, and every further one answers `auth_busy` at once. So a flood on one name takes one of the three permits that the default budget has for new browsers, and leaves the others to every other name. A budget of two verifications has only one. A known browser past its full `Known` window goes on as a new one, so through the anonymous share too.

Every verification derives at `Params`, then at each set in `HasherConfig.Previous`, in order, whatever hash is stored: the stored hash's salt and key fill the slot of its own set, and zero bytes every other. The zero `Hash`, a malformed or out-of-bounds hash, an unknown username and an attempt `account` refuses without checking the password, a locked method or a full account window, so cost the same work as a wrong password, whichever set an account's hash was made with. The derivations run one after another, so a verification holds the largest share for as long as they all take, and `Hash` holds `HashCost(Params)`.

A stored hash of a set the hasher does not run never verifies: `Verify` returns `ErrHashInvalid`, and `account` answers the sign-in, admin link or recovery code as a wrong secret and logs an ERROR naming `HasherConfig.Previous`. When you change `Params`, list the old set in `Previous`, at most two sets, until no stored hash was made with it: a password is rehashed at `Params` at its user's next sign-in, a recovery code goes when it is used or its user makes a new one, and a temporary password when it is used, expires or is replaced. Each set you list adds one derivation at that set's own cost, and its time, to every verification, so every sign-in takes the time of `Params` plus that of each listed set. A verification still holds only the largest share, because the budget bounds the memory held at once and the derivations never overlap. So the budget caps how many verifications run at once, not how long each takes.

`Argon2Params.Validate`, and so `NewHasher`, refuses parameters outside these bounds:

- memory of at most 4 GiB;
- memory of at least [OWASP's Argon2id minimum](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id) for the iterations: 47104 KiB at 1 iteration, 19456 KiB at 2, 12288 KiB at 3, 9216 KiB at 4, and 7168 KiB at 5 or more;
- iterations from 1 to 100, and parallelism from 1 to 16;
- a salt and a key of 16 to 64 bytes each.

A stored hash outside the same bounds, or not in canonical PHC form, never matches. `NewHasher` also refuses a `Previous` set outside them, more than two sets, a set listed twice or equal to `Params`, a negative wait, and a budget smaller than two verifications' shares of the largest hasher on it with `ErrHashBudgetTooSmall`: one share for work a proof backs, one for any other. Passwords are NFC-normalised before hashing and verifying.

`needsRehash` reports a hash of a `Previous` set, and `NeedsRehash` any hash not made with `Params`, so you can rehash the password at the user's next sign-in. `account` rehashes on a successful password sign-in.

## Rate limiter

`ratelimit.DefaultConfig()` returns the rates and bounds below. Each rate is a limit per sliding window, per key: the limiter bounds the failed attempts, the anonymous-route requests and the breach lookups each key makes in a window. Its windows live in memory, so a restart clears them.

| Field | Default | Bounds |
| --- | --- | --- |
| `IP` | 10 per 15m | failed attempts per IP key, but for those that count on a known browser |
| `Account` | 20 per 1h | failures from browsers the account does not know, per account; the second steps of its sign-ins count apart from the passwords |
| `Known` | 10 per 1m | password sign-ins from one known browser, successes included; past it a sign-in counts as a new browser's to its last step |
| `Request` | 60 per 1m | requests on an anonymous passkey begin route, `authLoginPasskeyFinish` (so a passkey sign-in takes two), `authRegisterPassword`, `authPasswordForgot`, a pending sign-in's step that charges it (`authLoginSecondPasskeyBegin`, `authLoginSetPasskeyBegin`, `authPendingPasskeyBegin`, `authPendingTOTPBegin`, `authPendingTOTPFinish`) or an anonymous OIDC route (`authOIDCStartSignIn`, `authOIDCStartConfirm`, `authOIDCStartRecover`, `authInviteAcceptOIDC`, `authOIDCCallback`, `authOIDCPending`, `authOIDCCreatePending`, `authOIDCLinkByAdmin`), and the breach lookups of `authSetupPassword`, per IP key |
| `Lookup` | 20 per 1h | breach lookups of `authPasswordSet`, `authLoginSetPassword` and `authInviteAcceptPassword` per account, keyed on the user ID a session or sign-in ticket proved, or the name an invite reserves; none is refunded |
| `IPv6Prefix` | 64 | the IPv6 prefix one IP key covers, 48 to 128 |
| `MaxEntries` | 10000 | the keys, and so the memory, each dimension tracks |
| `Prune` | 5m | how often windows with no live entry are dropped, and the eviction warning's interval |
| `Logger` | `slog.Default()` | where the eviction and unknown-address warnings go |

`New` refuses a limit or window at or below zero, an `IPv6Prefix` outside 48 to 128, and a `MaxEntries` or `Prune` at or below zero. The error is a `*ConfigError` naming the field, and it matches `ErrConfigInvalid`.

`IPKey` keys an IPv4 address by all 32 bits and an IPv6 address by its first `IPv6Prefix` bits. A 4in6 address keys as its IPv4 address, and the zero address is one shared "unknown" key. A resolver that answers no client address puts every such client in that key, which reads as random lockouts, so every attempt or request on it logs a warning through `Logger`, at most once a minute, the next carrying `suppressed`, the count held back. Make your resolver answer each client's address, trusting the proxy that forwards it. `UserKey` keys a known user by its ID, which never changes, so a rename keeps the user's failures and a new user given a freed name does not inherit them. `NameKey` keys a typed name no user holds by its `access.NormalizeUsername` form, so `admin`, `ADMIN` and `ａｄｍｉｎ` are one name. A username that `NormalizeUsername` refuses keys by its first 256 bytes, apart from every accepted name. Every stored account key is a fixed-size digest, so the limiter's retained state does not grow with username length. `CheckIP` refuses an IP whose failure window is full and reserves nothing: `account` calls it before it reads the store for a typed name.

`Attempt` checks and reserves a slot in every window that applies, under one lock, so concurrent attempts never pass a limit. An attempt from a browser the account knows, which names it in `Attempt.Browser`, counts in neither window, and a full one does not refuse it: `account` counts its tries on that browser, in your store ([Known browsers](#known-browsers)). So wrong passwords from a shared address, at home or behind a proxy that does not forward theirs, do not keep the known browsers there from signing in with a password. The `Request` window still counts everybody at the address together, a passkey as the second step included. For any other attempt the IP window applies unless `Attempt.OmitIP` is set, which `account` sets for a password step-up and for the current-password check of `SetPassword` and `RemovePassword`, and the account's window applies. A full window refuses with `*RefusedError`, which matches `ErrRefused` and names the `Dimension` that waits longest and the exact `RetryAfter`. An attempt with `Attempt.MaskAccountLimit`, which `PasswordLogin` sets, needs an account and the IP window: when the account's window is full it is admitted masked instead (`Reservation.Masked`), charging the IP window alone, so a refusal never carries that window's wait. A masked reservation verified nothing, so `Succeed` settles it as `Fail`. The default `Account` rate, 20 per hour, sits below the lock at 100 consecutive failures (`account.FailureCap`), so within one retained window new browsers add at most 20 an hour to the failure count: past 20 in an hour, a password sign-in is masked and adds nothing to it. The window lives in the limiter's memory, so a restart, or the account's key evicted past `MaxEntries`, starts it over while the stored count stays. A rate at or above 100 lets one window reach the lock. The same rate bounds a sign-in's later step from a new browser too, in a window of its own that only somebody who has passed the first step can fill (`StepKey`). The `Account` window also bounds, from a new browser, a step-up or another signed-in code check, and the current-password check of `SetPassword` and `RemovePassword`, and the OIDC admin link per identity.

A password sign-in that the account's window refuses does not answer that refusal. Its status and `Retry-After` would tell an anonymous caller that others failed on the name, and when. `PasswordLogin` answers it as a wrong password instead: `ErrInvalidCredentials` (403 `auth_invalid_credentials`), after the same store calls and the same derivations ([Password hasher](#password-hasher)), even for the right password. The attempt takes its IP slot as a failed attempt does and adds nothing to the failure count. A full IP window and a spent allowance still answer `*RefusedError` (429 `rate_limited`). The audit event is `login.failure` with `Reason` `account_limited`.

The reservation counts as a failure until it is settled, so an abandoned one still counts:

- `Succeed` is for the step that completes a sign-in. It removes its own entries and, for a new browser, forgives the settled failures in the account's window, and after a second step those of its passwords too. Attempts on that window still being checked stay counted, and other accounts' failures in the IP window stay.
- `Fail` settles it as the failure it already counts.
- `FailUncounted` is `Fail` that keeps no place in the account's window, for a try the account did not look at.
- `Cancel` removes it without crediting a success, so the attempt neither counts nor forgives and earlier failures stay. It is for a refusal before the password was checked, and for a correct password that signed nobody in: a pending sign-in, a temporary password's replacement, or a refusal after it. A sign-in the SSO mode refuses settles with `Fail`, as a wrong password.

Only the first of them acts.

`Request` counts one request against the IP key's request window on each of these routes:

- an anonymous passkey begin route, and `authLoginPasskeyFinish`;
- `authRegisterPassword`;
- a pending sign-in's step that charges it: `authLoginSecondPasskeyBegin`, `authLoginSetPasskeyBegin`, `authPendingPasskeyBegin`, `authPendingTOTPBegin` and `authPendingTOTPFinish`;
- an anonymous OIDC route: `authOIDCStartSignIn`, `authOIDCStartConfirm`, `authOIDCStartRecover`, `authInviteAcceptOIDC`, `authOIDCCallback`, `authOIDCPending`, `authOIDCCreatePending` and `authOIDCLinkByAdmin`.

On `RegisterPassword` and `RegisterPasskeyBegin` it counts every call after the transport check and before any other check, a refused one included. One address then makes at most that many registrations a window, whether each succeeds or fails, and so at most that many breach lookups, store reads and hashes. `RegisterPassword`'s IP attempt still counts its failures. `RegisterPasskeyFinish` charges nothing, since it completes only the one ceremony a charged begin stored.

Each outbound breach lookup (`Rules.Breach` other than `BreachOff`) is charged once, before the call, to the window of the caller that triggered it, and a refused charge makes no call. `SetupWithPassword` charges the IP key's `Request` window after its IP attempt, and `RegisterPassword`'s begin charge already counts its lookup. `Lookup` bounds an account that a session, a sign-in ticket or an invite proved, whatever address each request comes from: `AcceptInvitePassword` charges the name the invite reserves after its IP attempt, `SetCredentialPassword` the ticket's user after the temporary-password check and the password rules, and `SetPassword` the session's user after the password rules and, for a user holding a password, only once the current one verified, so a session without it can neither reach the breach service nor fill the window its holder's own change needs. A lookup stays counted whatever it answers, a breached password and a failed call included.

### A second factor that is off

While `Rules.RequireSecondFactor` is off, a password is enough for whoever set up no second factor, so the app belongs into the home network ([security standard](app-security-standard.md), rule 1.4). `Service.SecondFactorOff(ctx)` says since when it is off, when somebody first and last used the app from the internet, with never 30 days between two uses, and who the last was. A sign-in counts, and so does a use of a session whenever its last activity is written. An API key has no second factor, so its use does not count. `accesswire.Conditions` turns that into two conditions for the status every admin sees:

| Condition | Level | When |
| --- | --- | --- |
| `second_factor_off` | warning | as long as the rule is off |
| `second_factor_off_outside` | problem | from the first use from outside until 30 days after the last, with its `last_at` and, while the account exists, its `person` |

Both end once the second factor is on. That is when the rule has been applied: an owner without a password and an authenticator app or a recovery code holds it back until then. The problem also ends by itself when nobody has used the app from outside for 30 days. The next use from outside starts it anew. An address from outside is one that is neither private, shared (100.64.0.0/10, which a VPN such as Tailscale or NetBird uses), link-local nor loopback. A device at home whose public IPv6 address reaches the app counts as outside too. A visitor who comes through a proxy that you did not name as trusted has the proxy's address, so name it.

### Known browsers

A completed sign-in or step-up makes the browser it came from one the account knows. So does a new password or passkey in place of a temporary password or by a link in a mail, which signs nobody in: the sign-in that follows would else be held back by whoever tries passwords on the name. `account` keeps it as an `access.Browser` in your store ([rule 31](storage.md#the-contract-rules)) and answers a random token in `DeviceCookie`, whose hash the row holds. Set it as a cookie for 180 days and pass the browser's cookie back in `Client.Device`; `accesshttp` does both. Each completed sign-in there gives the browser another token, so a copy of its cookie ends with the next one. The cookie holds a token for each person who signed in there, the last four, so a computer that people share knows each of them. This follows OWASP's [device cookies](https://owasp.org/www-community/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies), with the list in the store: a stranger's guesses at a name lock that name's methods for new browsers alone.

- **Its tries are its own.** A wrong password, TOTP code or recovery code on a known browser counts on its row, before the secret is compared, and nowhere else. After ten in a row (`access.BrowserFailures`) the account knows it no more: the next try counts as a new browser's, and the sweep deletes the row with a `browser_forgotten` entry. Nobody is signed out by that. A completed sign-in sets the count back to none; a right password that only opens a second step takes back its own try.
- **It ends** 180 days after the last completed sign-in or new password there (`access.BrowserLifetime`), when its person or an admin forgets it, or to make room when a person has 50 and another one comes: first the longest unused with a single sign-in, as a private window leaves each time, then the longest unused. No backup brings one back.
- **The person sees them,** and the [security log](security-log.md#what-an-entry-holds) says of each sign-in which of them it was, or that it was a new one. `Browsers` lists them, `ForgetBrowser` ends one and the sessions on it, and `ForgetOtherBrowsers` ends every session and browser but the one asking (`authBrowsers`, `authBrowserForget`, `authBrowsersForgetOthers`). `SessionView.browser_id` names the browser a session is on, so a page can show one list of both. A session whose browser is not in the list is on one the account knows no more: show it with a button that ends it.
- **An admin helps after a theft.** `UserBrowsers` lists somebody's browsers for whoever lists people, and `ForgetUserBrowsers` ends the sign-ins on one of them or on all, from a recent sign-in (`authAdminUserBrowsers`, `authAdminUserBrowsersForget`). Of an owner and of somebody who manages people only an owner does it. A browser that the account knows no more stands first in that list while somebody is signed in on it. The person's password, passkeys, authenticator app and API keys stay. A sign-in that waits for its second step ends, and so do the temporary passwords the person gave to others, since a thief may have given one. Somebody who came through a login service can come back with one click as long as they are signed in there, so say that on the page. Your `Policy` decides it as `OpForgetBrowsers`.
- **It is no factor.** It decides where failures count, and whether a first second factor may be bound there ([Requiring a second factor](totp.md#requiring-a-second-factor)).

`PasswordLogin` first looks at the address. When its window of failed attempts is full (`CheckIP`), a request without a device cookie is refused, and nothing has been read. Then it looks the request's cookie up by its hash, and reads that browser's user by ID. When the user holds the typed name and is enabled, and `Limiter.Known` has room in the window of that browser, the attempt is keyed on the user from this browser, whatever the window of its address says, and the typed name is not looked up before the attempt is admitted. Every other request goes on as a new browser's, its cookie set aside, unless its address was full. A token of another account costs one read of its own account and tells nothing about the typed name; a value that has not the form of such a cookie costs no read. A stolen cookie fills only the window of the browser it was taken from, and after ten failed tries it is no known browser's any more. For a new browser a full anonymous hash share, or two other new browsers that try the same name, answer `auth_busy` ([Password hasher](#password-hasher)), and nothing is read. With its permit, one user read, found or not, keys the attempt.

A sign-in keeps one answer to this, its first step's. `Reservation.Binding()` is that answer, and it holds no secret. Keep it for the whole sign-in and pass it as every later step's `Attempt.Binding`: a later step then counts as the known browser's only when the request still comes from that browser, also with the next cookie another tab got for it, and a sign-in that began on a new browser stays a new one's. The zero `Binding` is a first step or a step-up.

### The wait on a name under attack

From the tenth wrong password in a row by browsers the account does not know, each one doubles the time in which no further one is looked at: 30 seconds, a minute, two, and so on up to 12 hours. Whoever never stops gets about two tries a day, and the lock after 100 failures (`account.FailureCap`) comes after more than five weeks. Without the wait it would come after five hours.

- **During the wait** a sign-in from such a browser answers as a wrong password, a right one too, after the same work. It makes the wait no longer and takes nothing of the `Account` window. Its address counts it as failed, and so do the counts for [the task](#a-task-after-three-wrong-passwords). The audit event has the `Reason` `account_waiting`.
- **It never meets** a [known browser](#known-browsers), a passkey, single sign-on, an API key or a link by mail. A temporary password from an admin works too, also when the account's `Account` window is full, and it is behind one guess at most. Tries on it are not counted meanwhile, since nobody guesses 64 random bits. Whoever floods a name with tries that have the form of one can make it answer `auth_busy`: try again then. The limit of failures per address stays for all of them.
- **It ends** with the next right password on a new browser, with a new password, or with a temporary one. A right password on a known browser does not end it: each of the person's own sign-ins would give the attacker ten tries more.
- **A name that nobody has** waits in the same way, until the next sweep of the failure records.
- **Its person hears of it once,** with the next sweep of the failure records or the one after it (`account.Config.CleanupInterval`): by mail where the app sends any ([A note after a change](mail.md#a-note-after-a-change)), and by `password_attacked` of `Config.OnEvent` for an app with another way to tell them.
- **An admin sees it** in the list of people (`password_tries` with `count` and `wait_until`), and its person in what happened on their account (`failed_tries` of `authActivity`, with the time of the last one). Under a refused sign-in your page can say to everybody: "Sure of your password? Try later, or ask your admin." In an app for one person (`single_user` in `authState`) nobody is there to ask: "Try later, or make a temporary password on the server."

The count stands in your store, so a restart ends no wait of a person. When the clock stands before the last failure, since it was set back, nobody waits.

### A task after three wrong passwords

With `account.Config.Puzzle` a browser that no account knows works for a few seconds before each further password try, once a few were wrong. People hardly meet it. A program that tries many passwords pays for each one. Set it when your sign-in page solves the task, as the one of `@cplieger/ui` does. Without one, three wrong tries on a name, by anybody, keep its person from signing in with a password on a new browser for an hour, and thirty in the app keep everybody from it for ten minutes.

| Wrong tries of new browsers that are free | For how long each counts |
| --- | --- |
| 3 on one typed name, whether somebody has it or not | an hour |
| 3 from one address, wrong codes included | 15 minutes, the window of `IP` |
| 30 in the whole app | 10 minutes |

Past one of them `authLoginPassword` answers 403 `auth_task_required`. The try is not counted and the password not compared. It takes nothing of the limits that others at the same address need, and nothing is looked up for the typed name, unless somebody else used the last free try in the same moment. An address whose `IP` window is full still answers 429. The page then does three things:

1. It gets a task from `authLoginTask`. `authState` says with `login_task` when this address or the whole app needs one already, so that the page can work while the person types.
2. It solves the task in a worker, so your page's policy must allow one from your own address (`worker-src 'self'`).
3. It sends the same sign-in again with `solved_task`. In the browser client that is `loginPassword(login, { solve })`, which asks for one task and tries again once.

- **It never meets** a [known browser](#known-browsers), a passkey, single sign-on, an API key or a link by mail. A script signs in with an API key.
- **A right password clears none of these counts.** Whoever watches a name would learn from it that somebody has the name.
- **A task counts once,** right or wrong, within five minutes, and not after a restart. It names nobody. An address gets 60 a minute, an IPv6 /48 gets 600, in windows that nothing else uses. The app makes 2,000 a second, after which `authLoginTask` answers `auth_busy`.
- **The work** is on average 6,144 derivations of PBKDF2 with 1,000 rounds of SHA-256, about half a second on a desktop and some seconds on an old phone. A program written for this task on a graphics card is much faster. So it makes guessing dearer and does not stop it: the limits above and the lock after 100 failures do that.

In your tests `accesstest.SolveTask` solves one, and `web/testdata/puzzle/example.json` holds one with its answer for a solver of your own.

Each dimension keeps at most `MaxEntries` keys, which bounds the limiter's memory. Keys are ordered by when each was last used. An admitted attempt or request counts one entry under every key it checks, and marks each as used. A refused one counts nothing, starts tracking no new key and evicts none. It only marks as used the keys it checks that the limiter already tracks. A key's limit is exact while it is among its dimension's `MaxEntries` most recently used keys. A new key past that is never refused for capacity. It evicts the least recently used key whatever its count, and that key starts over. A key that keeps trying is evicted last: it is forgotten only when a new key arrives after `MaxEntries - 1` other keys have been used since its last attempt.

Past those keys, the limiter bounds no spray of new keys. What bounds one depends on the route:

- Password attempts on an account (`PasswordLogin`, `StepUpPassword`, and the current-password check of `SetPassword` and `RemovePassword`). The durable failure cap, `account.FailureCap`, locks the password of a name for new browsers after 100 consecutive failures, so a spray gets at most 100 consecutive guesses at each account. The lock ends only when a new password is bound: `SetPassword` from a known browser, or a temporary password from your admin socket. A sign-in on a known browser does not give back the guesses spent on new ones. Every password hash draws on the `access.HashBudget`, which bounds how many hashes run at once; a sign-in from a new browser, or from a known one once its `Known` window is full, draws on its anonymous share, which cannot take the bytes a known browser within that window verifies with.
- Attempts with no account (`SetupWithPassword` and `AcceptInvitePassword`). Nothing beyond the IP limit bounds their rate, and nothing beyond the `Request` limit a setup's breach lookups. Those that hash a password draw on the `access.HashBudget`, a setup without a setup token on its anonymous share.
- Registration (`RegisterPassword` and `RegisterPasskeyBegin`). Nothing beyond the `Request` limit bounds their rate, so a bound across many addresses (a CAPTCHA, a proof of work) is the app's, in front of the routes. `RegisterPassword` draws on the `access.HashBudget`'s anonymous share, so a registration flood makes registrations and new browsers' sign-ins busy, never a known browser within its `Known` window or an invite acceptance.
- Passkey sign-in and registration begins (`PasskeyLoginBegin` and `RegisterPasskeyBegin`), and a sign-in's finish (`PasskeyLoginFinish`). Nothing beyond the `Request` limit bounds their rate. A sign-in begin keeps nothing, since its ceremony is sealed into its ID, and a registration's ceremony is an in-memory entry ([In-flight entries](#in-flight-entries)), whose bound limits memory, not the request rate.
- The OIDC sign-in, recovery, invite and confirm starts, the callback, and the pending-link read and create (`authOIDCPending`, `authOIDCCreatePending`). `OIDCStart`, `OIDCStartRecover`, `AcceptInviteOIDCBegin`, `OIDCStartConfirm` and `OIDCFinish` charge the IP request limit before the provider's begin or finish runs, and `PendingOIDC` and `CreatePendingOIDC` before they read the pending-link cookie, and nothing beyond that limit bounds their rate. A callback without a flow cookie that a start sealed fails when the cookie is opened, before any call to the identity provider. The admin link (`LinkPendingOIDCByAdmin`, `authOIDCLinkByAdmin`) is charged the same way, then counts an attempt under the IP and the pending identity, never the account, and its one hash draws on the `access.HashBudget`.

Once per `Prune` interval, each dimension that evicted keys at their limit logs one warning with their count, after the limiter's locks are released. The prune goroutine stops when the context given to `New` ends, after logging the warnings its last interval had not yet logged. `Shutdown` stops it and blocks until it has exited, or until the context given to `Shutdown` ends.

## OIDC provider

`oidc.NewProvider(ctx, cfg)` takes an `oidc.Config`, runs discovery and fetches the provider's key set. It refuses a discovery document whose authorization, token or JWKS endpoint is not an absolute `https` URL. Plain `http` is accepted only on a loopback host while the issuer is itself a loopback `http` URL.

| Field | What it sets | Default |
| --- | --- | --- |
| `IssuerURL` | The identity provider's issuer | required |
| `ClientID`, `ClientSecret` | The client registration; the secret is a `masked.Secret` | required |
| `RedirectURL` | The callback URL registered with the provider | required |
| `Name` | The provider's display name, which the sign-in screens show. It must pass `access.NormalizeDisplayName` at 64 code points, and the provider keeps the mapped form | required |
| `Scopes` | The requested scopes, which must include `openid` | `openid`, `profile` and `email`, and each scope the provider lists under the name of a claim your `Rules` read, such as `groups` |
| `HTTPClient` | The client for discovery, JWKS and token calls. The provider uses a copy, wraps its transport to refuse a body over 1 MiB, and refuses a negative timeout. No call follows a redirect, and `CheckRedirect` is never asked | a client with a 10 s timeout |
| `FlowSealer` | The `*sealed.Sealer` for the flow cookie ([What access seals](primitives.md#what-access-seals)) | a new ephemeral sealer per provider |
| `LastingKeys` | The `*sealed.Sealer` for the keys with which the app asks the provider [whether somebody is still there](identity.md#is-somebody-still-there). Its key has to outlive a restart, so take the one of `Config.TOTP` | nobody is asked about, and a sign-in through the provider ends after 7 days |
| `Now` | The clock for the flow cookie, the ID token's time claims and the key set's refresh timing | `time.Now` |
| `Logger` | The `*slog.Logger` for the key set's warnings. A failed fetch logs its error's Go type as `error_type`, never its text | `slog.Default()` at each call |

An ephemeral `FlowSealer` means a flow begun under one provider cannot finish under a rebuilt one. An app that rebuilds its provider when its settings change passes one sealer that outlives them. The flow cookie lives 10 minutes, the return path is at most 512 bytes, and every flow but a sign-in takes an `auth_time` no earlier than the second the flow began, so the provider's clock must not run behind the app's. [What access checks at a login service](oidc-checks.md) has the rules of the flow.

## Account service

`account.New(ctx, cfg)` takes an `account.Config`. It refuses a nil `Store`, `Policy`, `Authenticator`, `Hasher`, `Limiter` or `Rules`, a half-set `TOTP`, a `PendingSealer` with no key or with a `WithLongestTTL` under ten minutes, a `Rights` entry that breaks the rules of [Rights](#rights), a `FirstOwner` whose `OwnerCodes()` holds a code that is not of `a-z`, `0-9` and `_`, or holds one twice, a negative `CleanupInterval`, `MaxPending`, `LogMaxAge`, `LogMaxChanges` or `LogMaxSessions`, and a `Rules()` value that the service's rules check refuses ([Rules](#rules)). `New` refuses a store that is set up and has no enabled owner ([Owners](#owners)), before it writes anything. Before it returns, it trims the [security log](security-log.md) to its caps and `LogMaxAge` and sweeps the failure records, and it returns a store error from the trim or the sweep.

| Field | What it sets | Default |
| --- | --- | --- |
| `Store` | Your `account.Store` ([Implementing the store](storage.md)) | required |
| `Policy` | Who may act on whom: `RightsPolicy{}`, `SingleOwnerPolicy{}` or your own | required |
| `Authenticator` | The `*access.Authenticator` whose cookie and timeouts `account` reads; it keeps no copy. `New` installs the second-factor rule into it, so it serves one `Service` | required |
| `Hasher` | The `*access.Hasher` for every password | required |
| `Limiter` | The `*ratelimit.Limiter` every attempt goes through | required |
| `Rules` | A function returning the app's `Rules`, read once per operation, again when a single sign-on write commits, and at every session verification; it must not block | required |
| `TOTP` | `TOTPConfig{Sealer, Issuer}`: the sealer that keeps each TOTP secret at rest, and the app's name in an authenticator. `New` refuses a half-set value, a sealer with no key, and an issuer holding a colon | zero: TOTP off |
| `PendingSealer` | The `*sealed.Sealer` for the pending-link cookie, which a single sign-on callback sets for an identity no account is linked to and for a link that waits for the person's yes. `New` refuses a sealer with no key | nil: an ephemeral sealer, so a restart drops a pending link |
| `OnEvent` | Receives every event after its commit, in the committing goroutine, with the `Seq` of its security-log entry, or 0 for `EventSessionsExpired`, which the log does not hold. It must not block. It is called at most once per event: a crash after the commit loses the call, never the log entry. The change ends the [held requests](primitives.md#held-requests) it affects before the first call | nil: none |
| `Breach` | The HTTP client for the breached-password check | nil: required only when `Rules.Breach` is not `BreachOff` |
| `Rights` | What people and API keys may do in your app ([Rights](#rights)) | none: no row of a gate may name a right |
| `CleanupInterval` | How often expired sessions, tokens, pending ceremonies, stale failure records and security-log entries past `LogMaxAge` are swept and locks reported. A pass that a panic from your store ends logs one ERROR with the panic's type (`panic_type`) and its stack (`stack`), and the next interval runs every part again | 5m |
| `MaxPending` | The most entries in each of two in-memory tables, passkey registration ceremonies and a user's own passkey ceremonies ([In-flight entries](#in-flight-entries)) | 10000 |
| `LogMaxAge` | How long a security-log entry is kept; the sweep removes older ones | `account.DefaultLogMaxAge`, 365 days |
| `LogMaxChanges` | The most entries of the security log's change class; each append removes the oldest beyond it | `account.DefaultLogMaxChanges`, 10000 |
| `LogMaxSessions` | The most entries of the security log's session class, with the same rule | `account.DefaultLogMaxSessions`, 10000 |
| `FirstOwner` | A hook that runs inside the write creating the first owner ([First setup's hook](#first-setups-hook)) | nil: none |
| `Logger` | The `*slog.Logger`. A line about a failed store call carries the error's Go type as `error_type` and never its text, which a driver fills with connection strings and record data; a recovered panic, from your store or `OnEvent`, carries `panic_type` and `stack`, never the panic's value or a frame's arguments | `slog.Default()` at each call |
| `Now` | The clock | `time.Now` |

Each sign-in method beside the password is optional: wire TOTP with `Config.TOTP`, passkeys with `Rules.Passkeys` and OIDC with `Rules.OIDC`, or leave the field unset. `New` refuses two settings an unwired method cannot meet: `Rules.RequireSecondFactor` with neither TOTP nor passkeys wired, and a stored SSO mode other than `SSOAlongside` with `Rules.OIDC` unset. [Second factors and temporary passwords](totp.md) and [Identity and single sign-on](identity.md) explain the methods and the recovery paths.

### Pending sign-ins

A stored TOTP counts while `Rules.DisableTOTP` is off, also where `Config.TOTP` is empty or its key `Away`. Then no code passes, and nobody can set up another ([When the key file is gone](totp.md#when-the-key-file-is-gone)); a usable passkey is one registered under the published relying party's ID while `Rules.MethodUsable` allows passkeys.

After a correct password, `PasswordLogin` answers either a session or an `account.Pending`: a ticket, the next step and the methods that step accepts. It answers `Pending` when the user holds a usable TOTP, or, under `RequireSecondFactor`, when the user holds a usable passkey (`NextSecondFactor`) or neither (`NextEnrol`). Passkey and OIDC sign-ins never pend.

The ticket lives ten minutes in memory, rides the response body only, and finishes only on the transport that minted it, so a restart drops it and the person signs in again.

Its methods are the offer made when it was minted, and no later step accepts a method the offer left out. Step 1's page decides the offer. A later step that decides methods again decides them at step 1's page under the current state, so the page a later step comes from does not change that decision. A passkey begin from a page the relying party refuses is still refused there.

A new password sign-in of the same user replaces its earlier ticket. `SetPassword`, `RemovePassword`, `ResetSecondFactor`, `SetTemporaryPassword`, disabling, deleting, `AdminUnlinkOIDC` and `AdminRelinkOIDC` drop it from memory, as do an OIDC link, `ApplySSO` and `SetOwner` removing an owner whenever they leave the user's local methods dormant.

A dropped ticket answers as an unknown one at its next step. A step already past its read when the drop runs does not rely on it: the write that decides a finish checks again what the ticket stands for.

- An existing user's ticket: the user is still stored, enabled and local, with the password step 1 verified. A temporary password's ticket also needs its recovery not ended.
- A ticket a password minted to enrol: a new sign-in would still not ask for a second factor, and the account's `RecoveryGeneration` is still step 1's. A recovery code's ticket needs neither.
- A second step: the factor it proves is still stored.
- A draft: the admission that let it start, checked again where the account is created.

A begin reads an existing user's ticket's user from the store in the same way, and a step that replaces its ticket publishes the replacement only while the ticket is still in memory. To stop a person signing in, disable the account. Every step reads the rules as they stand, and each passkey begin and finish asks `Rules.MethodUsable` again for the account it signs in or creates.

The steps of one ticket run one at a time. A step sent while another step of the same ticket runs waits for it, then meets the ticket as that step left it.

Each step's answer decides what is left of its ticket, of the ticket's passkey ceremony and of the TOTP secret `PendingTOTPBegin` drew for it. A ticket that ends takes its ceremony and its secret with it, and a step that names an ended ticket answers as for an unknown one. Kept means the step left it as it was, so a retry can use it if it was live.

| Step | Condition and answer | Ticket after | Passkey ceremony after | TOTP enrolment after |
| --- | --- | --- | --- | --- |
| Every step | A plain request (`access.ErrHTTPSRequired`), or a request that ends while another step of the ticket runs (the context's error) | kept | kept | kept |
| Every step that names its ticket | No live ticket, a ticket at another step, or a method the ticket does not list: `access.ErrTokenInvalid`. TOTP off: `ErrTOTPDisabled` for `SignInWithCode` and the TOTP enrolment. | kept | kept | kept |
| The three passkey finishes | The ceremony is unknown, spent, expired, ended with its ticket, begun for another step, or replaced by a new begin while the finish waited: `access.ErrCeremonyInvalid`, with the body unread | kept | kept | kept |
| The three passkey finishes | Passkeys are no longer allowed: `ErrPasskeysUnavailable`. An unwired relying party refuses before the finish's write. When `Rules.MethodUsable` refuses passkeys for the account that write reads or would create, the write rolls back, creating and writing nothing. A verified second-factor assertion has already updated its passkey record in a separate write. A relying party ID changed since the begin answers `access.ErrCeremonyInvalid`. An origin the relying party no longer accepts fails the response, as a refused assertion or registration | kept | spent | kept |
| The four begins | At a passkey begin, passkeys not allowed: the relying party is unwired, or `Rules.MethodUsable` refuses passkeys for the ticket's user or draft (`ErrPasskeysUnavailable`); the IP request limit (`rate_limited`), a store error, a page origin the relying party refuses, or for `SecondFactorPasskeyBegin` no passkey under the current relying party ID (`access.ErrTokenInvalid`) | kept | kept | kept |
| The four begins | The ticket's user no longer signs in as step 1 verified: deleted, disabled, another password, local methods dormant, or a temporary password's recovery ended (`access.ErrTokenInvalid`). A draft skips this check | ended | ended | ended |
| The four begins | Success | kept | replaced by a passkey begin, kept by `PendingTOTPBegin` | replaced by `PendingTOTPBegin`, kept by a passkey begin |
| `SignInWithCode`, `SecondFactorPasskeyFinish`, `SignInWithRecoveryCode` | The user changed as for the begins by the time the step's write checks it, the TOTP or recovery code the step checks was removed since step 1, or the TOTP was replaced while the step ran: `access.ErrTokenInvalid` | ended | ended | none |
| `SignInWithCode`, `SecondFactorPasskeyFinish`, `SignInWithRecoveryCode` | A malformed, wrong, reused or locked code, a stored TOTP no sealer key opens (`ErrSecondFactorUnavailable`), a refused assertion, `rate_limited`, a hash or store error, or a recovery code that matches while no method is left to enrol (`ErrNoUsableMethod`) | kept | kept, spent by `SecondFactorPasskeyFinish` | none |
| `SignInWithCode`, `SecondFactorPasskeyFinish`, `SignInWithRecoveryCode` | The ticket's first wrong or reused code (`*account.CodeError`), or refused assertion, journals `second_factor_failed`; a malformed or locked code journals nothing. When that entry fails to write, the step answers the store's error and the next refusal journals it | kept | kept, spent by `SecondFactorPasskeyFinish` | none |
| `SignInWithCode`, `SecondFactorPasskeyFinish` | Success | ended, as is any newer ticket of the user | ended | none |
| `SignInWithRecoveryCode` | The code matches and a method is left to enrol: a recovered `NextEnrol` ticket | replaced | ended | none |
| `SignInWithRecoveryCode`, `SetCredentialPassword` under `RequireSecondFactor` | The ticket ended while the step ran, so no replacement takes its place: `access.ErrTokenInvalid` | ended, a newer ticket kept | ended | none |
| `PendingTOTPFinish` | No `PendingTOTPBegin` drew a secret: `access.ErrTokenInvalid` | kept | kept | none |
| `PendingTOTPFinish` | The IP request limit (`rate_limited`), or a malformed or wrong code | kept | kept | kept |
| `PendingTOTPFinish`, `PendingPasskeyFinish` | The account the ticket signs in or creates can no longer be. The user changed as for the begins, a setup token or invite is no longer live, or an account took the invite's name: `access.ErrTokenInvalid`. For a ticket a password minted to enrol, a new sign-in would now ask for a second factor (a TOTP, a passkey or a saved recovery code), decided at step 1's page, or the account's `RecoveryGeneration` rose since step 1: also `access.ErrTokenInvalid`. So is a TOTP bound since, at `PendingTOTPFinish`. A setup completed since answers `ErrSetupComplete`, a registration's name taken `ErrUsernameTaken`, and registration turned off `ErrRegistrationClosed` | ended | ended | ended |
| `PendingTOTPFinish`, `PendingPasskeyFinish` | A setup begun with no token finished from a client `SetupTokenRequired` asks one of (`ErrSetupTokenRequired`), a full waiting room (`ErrRegistrationFull`), a first-owner hook's refusal (`*account.OwnerError`), `rate_limited`, a refused registration or a passkey already registered (`ErrDuplicateCredential`), or a hash, store or policy refusal | kept | kept, spent by `PendingPasskeyFinish` | kept |
| `PendingTOTPFinish`, `PendingPasskeyFinish` | Success: signed in, waiting for approval, or the credential written | ended, as is any newer ticket of the user | ended | ended |
| `SetCredentialPassword`, `SetCredentialPasskeyFinish` | The user changed as for the begins: `access.ErrTokenInvalid` | ended | ended | none |
| `SetCredentialPassword`, `SetCredentialPasskeyFinish` | `SetCredentialPassword`'s empty enrolment offer under `RequireSecondFactor` (`ErrNoUsableMethod`), a password the rules refuse or the temporary password itself (`*access.PasswordError`), `rate_limited`, a refused registration or a passkey already registered, or a hash or store error | kept | kept, spent by `SetCredentialPasskeyFinish` | none |
| `SetCredentialPassword` under `RequireSecondFactor` | Success: a `NextEnrol` ticket holding the chosen password | replaced | ended | none |
| `SetCredentialPassword`, `SetCredentialPasskeyFinish` | The credential written (`CredentialSet`) | ended, as is any newer ticket of the user | ended | none |

A correct password resets the password's failure count of new browsers, or takes back its own try on a known one, whatever step 1 answers next, and `Cancel`s the limiter's reservation until the step that completes the sign-in. Under `RequireSecondFactor`, a user with no second factor reaches `NextEnrol` only from a known browser they completed a sign-in on since the account's `RecoveryGeneration` last rose ([Requiring a second factor](totp.md#requiring-a-second-factor)); from any other one step 1 answers `ErrEnrolNeedsKnownDevice`, which matches `ErrSecondFactorRequired`. A step the app's rules leave no method for answers `ErrNoUsableMethod`. A plain request is refused with `access.ErrHTTPSRequired` before any step reads anything ([HTTPS only](plain-http.md)).

A live temporary password at step 1 is spent and answers `Pending` `NextSecondFactor` for a user who kept a second factor, whose code, passkey or recovery code then answers `Pending` `NextSetCredential` in its place, and `NextSetCredential` at once for anybody else. That step's methods are `password`, and `passkey` while passkeys are allowed and the user is no owner. It has none while `RequireSecondFactor` leaves nothing to enrol. `SetCredentialPassword` (`authLoginSetPassword`) checks the chosen password, NFC-normalised as it is hashed, as every password write does, refuses the temporary password itself in any spelling that normalises to it with `is_temporary_password`, and writes it; under `RequireSecondFactor` with no kept second factor passed, and after a recovery code under either setting, it writes nothing and answers a `NextEnrol` ticket holding it, which the enrolment finish writes with the factor and a recovery code. `SetCredentialPasskeyBegin` and `SetCredentialPasskeyFinish` (`authLoginSetPasskeyBegin` and `authLoginSetPasskeyFinish`) register a passkey under either setting. Whichever step writes the replacement answers `account.CredentialSet` (the `LoginResult` and `EnrolmentResult` arm, `credential_set` on the wire, with the recovery code an enrolment issued) and creates no session, so the person signs in with the new credential next ([Using it](totp.md#using-it)).

`OpenLink` (`authLoginLink`) opens the same steps for [a link by mail](mail.md#a-link-for-a-new-password), with `Pending.ByLink` set. It spends nothing: the old password works and the link stays good until the step that writes the new credential, whose write also ends the known browsers. API keys and invites stay. Opening the link again ends the steps from before.

A temporary password's ticket carries the user's `RecoveryGeneration` as step 1 read it and finishes only while the stored value still matches. A new issue, `SetPassword`, a change of the owner flag or the enabled state, one that gives or takes `users`, by an admin or by single sign-on, `ResetSecondFactor` and the ticket's own finish raise it in their transaction, so a request that read the ticket before any of them, one hashing a chosen password included, answers `access.ErrTokenInvalid` and writes nothing.

Under `RequireSecondFactor`, `SetupWithPassword`, `AcceptInvitePassword` and `RegisterPassword` create nothing at first: they answer `Pending` `NextEnrol` with the new account held in the ticket (a draft, ten minutes, bounded as [In-flight entries](#in-flight-entries) says), and `PendingTOTPFinish` or `PendingPasskeyFinish` creates it, with its password, the factor and a recovery code, in one Update. Only that Update spends the setup token or the invite, so an abandoned draft leaves either usable, and it re-checks the draft's admission: a setup completed since answers `ErrSetupComplete`, a setup begun with no token whose finish `SetupTokenRequired` now asks one of `ErrSetupTokenRequired`, a spent invite, or one whose name an account took, `access.ErrTokenInvalid`, a registration turned off or full `ErrRegistrationClosed` or `ErrRegistrationFull`, a registration's taken name `ErrUsernameTaken`. Setup's account is an owner on this path too. Over plain HTTP a draft is refused before anything is created. Passkey registration meets the rule by its passkey and never pends.

### In-flight entries

Begun ceremonies, pending sign-ins, enrolments and drafts live in memory, never in the store, so a restart drops them. A passkey sign-in's ceremony is sealed into its ID under a key only the process holds, so a restart voids it too, and the table keeps only its use. Each table has a lifetime and a bound:

| Entries | Begun by | Lifetime | Bound | When full |
| --- | --- | --- | --- | --- |
| Passkey registration ceremonies (`RegisterPasskeyBegin`) | anyone | 5 minutes | `MaxPending` | refuses a newcomer |
| Used passkey sign-in ceremonies (`PasskeyLoginFinish`) | a verified assertion | 10 minutes from the start of the key that sealed the ceremony, which is never before the ceremony expires | 100 for one user | refuses that user's next use |
| Registration drafts | anyone | 10 minutes | 1,000 | refuses a newcomer |
| Passkey add, step-up and invite ceremonies (`PasskeyRegisterBegin`, `StepUpPasskeyBegin`, `AcceptInvitePasskeyBegin`) | a user, one of each kind per user, or an invite, one each | 5 minutes | `MaxPending` | refuses a newcomer |
| Pending sign-ins of existing users | a user, one per user | 10 minutes | 10,000 | refuses a newcomer |
| TOTP enrolments from a session (`BeginTOTP`) | a user, one per user | 10 minutes | 10,000 | refuses a newcomer |
| Secrets a browser was shown (`BeginTOTP`, `PendingTOTPBegin`) | an account, an invitation or an address in the first setup, one each | 10 minutes from the first begin | 10,000 | the begin works and is not remembered |
| Setup and invite drafts | one per setup or invite token, or one for a setup that asks for none | 10 minutes | 1,000 | refuses a newcomer |
| A pending sign-in's passkey ceremony (`SecondFactorPasskeyBegin`, `PendingPasskeyBegin`, `SetCredentialPasskeyBegin`) | the ticket, one per ticket | 5 minutes, ending with its ticket | the ticket tables | never full |

A full table, but the one of shown secrets, refuses a newcomer with a `*ratelimit.RefusedError` (`rate_limited`, 429), whose `RetryAfter` is the time until the table's earliest entry expires. It never evicts anyone's entry, so no one's begins void another's work. The IP `Request` limit bounds how fast one address fills a table anyone can fill, and a bound across many addresses is the app's, in front of the routes. A table whose entries belong to a user or a token holds one entry per owner, and a new begin replaces the owner's earlier entry.

A step that spends something single-use and then needs a place holds that place first: step 1 with a temporary password holds its ticket's place, and `PasskeyRegisterBegin` holds its ceremony's place and checks the origin before it reads the proof. So a refusal spends nothing: the temporary password stays live, and the same code or step-up ceremony proves again once a place frees. A step that replaces its own ticket (the recovery code's step, and `SetCredentialPassword` under `RequireSecondFactor`) takes that ticket's place, so a full table never refuses it.

Before an app saves `RequireSecondFactor` on, it calls `Service.CheckSecondFactorReady(ctx, tx, p)` inside that write, which answers `ErrEnableWithoutSecondFactor` (matching `ErrSecondFactorRequired`) unless `p` is a full session, or an API key with `sign_in`, on a secure request whose user holds a usable TOTP or a usable passkey; a dormant record counts for nothing. A session without a recent full sign-in, one stepped up by a code alone included, gets `access.ErrRecentAuthRequired` with the reason `full_sign_in` first.

`Service.SecurityLog` returns `account.DefaultLogPage` (50) entries when `LogFilter.Limit` is zero, and at most `account.MaxLogPage` (500). [The security log](security-log.md) explains the classes, the caps and reading the log.

The relying party and the provider come with the rules, so an operation never runs on two sides of a save. A single sign-on write reads them again when it commits, and refuses a provider other than the one its operation began on. An app that swaps its relying party or provider at run time answers the new one in `Config.Rules`. A passkey ceremony finishes under a relying party rebuilt from the same `RPConfig`. It fails under one with another RP ID, as `access.ErrCeremonyInvalid` whatever the response hashed, and under one that no longer accepts the origin it began at. A single sign-on flow finishes under a provider rebuilt with the same issuer, client ID, redirect URL and `FlowSealer`, under a rotated client secret too, and fails closed under one that differs in any of the four.

`RightsPolicy` asks for `users` to manage people, and for `api_keys` to make or rotate a key of one's own, to change what it may do and to resume a paused one. A person lists, renames, pauses and revokes their own keys from their session without a right, and an API key does so only with `api_keys`. An out-of-band actor may rotate the key of any enabled user. `SingleOwnerPolicy` keeps one user, the owner, and refuses every change to the user set; the owner and an out-of-band actor may rotate the owner's keys.

### One person or several

A Policy declares through `SingleUser()` whether it admits one account. `account.New` reads the answer once and keeps it, so a Policy must give the same answer for its whole life. Under a single-user Policy, account itself refuses every user creation but first setup, every invite, every invite acceptance and every enable of a disabled account (`single_owner`), whatever `Authorize` would answer, and `Service.Owner` returns the one account.

An app of one person has no routes about other people: none for the list of users and what is done to one of them, for invitations and accepting one, for sign-ups, for creating an account from single sign-on, and for other people's API keys and tokens. Its description of the API does not name them either. `Service.OnePerson()` says which kind of app it is, and `single_user` of `authMe` tells the page.

Its security log is there for its person, and for an API key with `api_keys`. Among several people the log asks for `users`, which nobody has in an app of one.

### First setup's hook

`account.FirstOwner` has two methods: `Save(ctx, tx, first)` and `OwnerCodes()`. `Save` runs inside the write that creates the first owner, as its last step, so what it writes through `tx` is there with the owner or not at all. Use it for what belongs to the first setup, such as your app's address. `first` is an `account.FirstSetup`: the `Owner` as stored, the `Client` of the request with its `Host` and `Origin`, and the request's `setup_choice` bytes as `Choice` (nil when it has none). Under `Rules.RequireSecondFactor` setup answers a draft as usual, and `Save` runs at the enrolment finish that creates the account, with that request's client and the choice the setup request carried.

A store may run a write again, so change nothing outside `tx` in `Save`. An error undoes the whole setup: no owner exists, the setup token stays live, and setup answers an `*account.OwnerError` that wraps your error.

A refusal names its code with an `*access.Error` on its chain whose `Code` `OwnerCodes()` lists. accesshttp answers it with that code, as for an `Admit` refusal ([HTTP handlers](#http-handlers)), on the setup route and the two pending enrolment finishes, whose `Descriptor.Codes` list `OwnerCodes()` and `internal_error`; any other `OwnerError` answers 500 `internal_error`, logged at ERROR. A hook's refusal is never audited, and [Pending sign-ins](#pending-sign-ins) says what it leaves of a draft. A hook that refuses nothing lists no code. The setup route reads `setup_choice` only with a hook that lists one (`invalid_body` with an `unknown` field at `setup_choice` otherwise), as a JSON object of at most 1 KiB, never logged.

### Changing an account

`Service.UpdateUser(ctx, p, id, change)` sets any of `UserChange`'s `Rights`, `Enabled` and `Username` for a session or a key with the right `users`, asking the Policy `OpSetRights`, `OpSetEnabled` and `OpRename` for the fields it sets, in that order. A new username meets the rule every creation path applies (`*UsernameError`, 400 `auth_username_invalid`) and must be free (`ErrUsernameTaken`, 409 `auth_username_taken`), with nothing written on either refusal. The account keeps its passkeys, which bind to its WebAuthn user handle, its sessions and its keys; its old name then signs in no one, and the rename journals `user_renamed`. `Rights` is the whole new list. Giving `users`, or changing somebody who has it, takes an owner's session. `SingleOwnerPolicy` refuses a rename. `accesshttp` serves it as `authAdminUserUpdate` (`POST {Prefix}/users/{id}/update`) with `username` in `UserUpdateRequest`.

### What a new password leaves alone

A new password ends the person's other sign-ins, and a temporary password they gave to somebody else. By a link in a mail and after a lost phone the browsers the account knows are forgotten too. Their API keys go on working, a stream that a program holds open with one included, and the invitations they gave stay open, whoever sets the password and by whatever way: on the account page, by a link in a mail, in place of a temporary password, or after a lost phone. Replacing an API key is a task of its own, with programs to change.

Your account page may show the API keys beside the password, but no tick and no step ties the two together. Somebody who fears that another person knew the old password looks through that list. It says when each API key was made and last used, and `authKeyRevoke` takes one away. Whoever may invite people looks through the open invitations as well.

What ends API keys is the end of their time, somebody who takes them away, and an account that is switched off or deleted. They rest while the login service lets their person in no more and nothing else does, and work again once the person has signed in ([Is somebody still there](identity.md#is-somebody-still-there)).

### Owners

An owner is an enabled admin that carries `access.User.Owner`, the break-glass account ([Identity and single sign-on](identity.md#owners) gives the practice). Setup creates its account as an owner. Every change keeps the last enabled one, so a store that is set up always has an owner. `account.New` refuses a store that is set up and has none with `account.ErrNoOwner`, whose text names the repair: restore a backup, or repair the store while the app is stopped. `Service.BreakGlass` reports an owner that lacks the break-glass path ([Break-glass sign-in](identity.md#break-glass-sign-in)).

Under a single-user Policy the store must hold exactly one enabled account, which is its only owner. `New` refuses any other store with the same error, naming what it found.

`Service.SetOwner(ctx, actor, id, owner)` adds or removes an owner, for an owner's session within `Rules.RecentAuth` or an out-of-band actor, under `OpSetOwner`. An owner needs an enabled account holding the break-glass path, a passkey not counting (`owner_needs_break_glass`), and `UpdateUser` refuses to enable an owner that lacks it with the same reason. For every Policy, account refuses a principal that is no owner acting on an owner (`owner_target`), a change of an owner's rights (`owner_rights`), and a change that leaves no enabled owner (`last_owner`).

`Service.Owner(ctx)` returns a single-user app's owner for its admin socket: `ErrNotSetUp` before setup, and an error naming the repair when the store was changed under the running app. Under a multi-user Policy it answers `ErrNotSingleUser`.

`Service.AdmitSetup(ctx, c, token)` admits a call of your own that belongs to the first setup, such as bringing a backup in. It answers nil while nobody has set the app up and `token` is the live setup token, and asks for the token whatever `Rules.SetupTokenRequired` says. In an httpwire table give the row [`accesswire.SetupAccess()`](accesswire.md#a-call-of-the-first-setup).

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
- `Service.ApplySSO(ctx, actor, mode)` changes it, for an owner's secure session whose last full sign-in is within `Rules.RecentAuth` (`RequireRecentFullAuth`), for an API key with `sign_in` or for an out-of-band actor. In one transaction it reads the rules again, so that a save which takes the provider away cannot pass it, writes the mode, ends each non-owner session the mode now forbids, deletes the dormant temporary password of each account it brings back, and journals `sso_mode_changed`. A refusal writes nothing.
- `Service.SSOReadiness(ctx, actor, mode)` is an admin read of the counts the settings screen shows: the accounts left unable to sign in, the accounts whose local methods turn dormant or come back, and the temporary passwords withdrawn. It admits what `Service.Users` admits, a session or an API key with the right `users`, whose authority it re-reads, where the `Policy` allows `OpListUsers`, with no owner check and no recent sign-in, and it needs HTTPS. A refusal for a state the owner fixes elsewhere is `Readiness.Refusal`: `ErrOIDCUnavailable` for any mode but `SSOAlongside` while the provider is off, `single_owner` for any mode but `SSOAlongside` under a single-user Policy, `registration_enabled` for `SSOOnly` while `Rules.Registration` is on, and `owner_needs_break_glass` for `SSOOnly` while no owner holds the break-glass path. For an owner's session, and for a key with `sign_in`, the refusal is that owner's own `ApplySSO` answer, so `owner_needs_break_glass` names its own account; every other reader sees the out-of-band answer.
- `Service.CheckRules(ctx, tx, rules)` answers the `Rules` check every operation makes. Call it inside the `Update` that writes the rules, passing its `Tx`: every stored fact it reads (the owners' break-glass paths, the stored SSO mode) is read there, so a factor removal that commits first refuses the save in the save's own write. For a reload from outside the store, pass the `Store`.
- `Service.MethodReadiness(ctx)` answers, for password, TOTP, passkeys and single sign-on in that order, `ReadyStateReady` or `ReadyStateUnavailable` with its cause: `CauseUnwired` (the method's `Config` field is unset), `CauseOff` (`DisableTOTP`) or `CauseUnresolved` (the key of the authenticator apps is `Away`, or passkeys or single sign-on wired but resolving nothing now). It reads the rules and engines as every operation does, so a method it calls ready is one sign-in offers. `Since` is when this `Service` first saw the method in its current state, counted from `account.New`, so a restart starts it again. Read it for a settings or sign-in screen instead of recombining the rules.
- `Service.RelyingParty(ctx)` answers the passkey relying party operations run under now, its `ID` and the COSE `Algorithms` a registration offers in its order, with `ok` false while passkeys are not ready; it answers `ErrServiceClosed` and `ErrRulesInvalid` as `MethodReadiness` does. `accesshttp`'s passkey-endpoints document reads it.

`account.New` refuses to start on a stored mode other than `SSOAlongside` under a single-user Policy, or with `Rules.OIDC` unset, naming the repair: wire the provider and apply `SSOAlongside`, or set the stored mode to `SSOAlongside` with the app stopped. An app that removes its provider calls `ApplySSO(ctx, actor, account.SSOAlongside)` first, and `CheckRules` refuses the save otherwise. An `oidc.Method(nil)`, such as for a provider whose issuer is down at start, starts, and the stored mode stays in force; `ApplySSO` then refuses every mode but `SSOAlongside` with `ErrOIDCUnavailable`, which `SSOReadiness` reports as its `Refusal`, so an owner can let everybody sign in locally again while the provider is down.

### Rules

`account.Rules` is your policy as data, with the relying party of your passkeys and the provider of single sign-on. `Config.Rules` answers it, all of one moment, or an error when your settings cannot be read. An error refuses every operation with `access.ErrAuthBackend` (503 `accounts_unavailable`), and `account.New` too: no rule is taken as unset because it could not be read. Sessions stay, under the timeouts and the second-factor rule that were applied last. `Config.Rules` is read once per operation, once more where a session is made, and by `account.New`, so a reloaded value applies from the next operation on. A single sign-on write (a sign-in that provisions or signs in, an invite acceptance, a link, a step-up, the pending screen's create and links), a change of the SSO mode or of the session policy, a new owner, and the removal of a way to sign in or of a second factor read it once more inside the transaction that writes, and get that transaction as `tx`: an app that keeps its settings in the accounts' own store reads them through it, so such a write and a save of the settings never pass each other. A single sign-on write decides admission, provisioning, the rights it gives and the proof's freshness on that value; a value your source publishes between that read and the commit applies from the next operation. The zero value of every field is its default.

`Rules.Validate` checks the value alone: every bounded field, `KeyPrefix`, `OIDCAdmission`, `Provisioning`, `Registration`, and `HTTPSOrigin`'s and `Origins`' form. It cannot see your wiring. `account.New`, every operation and `Service.CheckRules` add the checks that need it: a breach mode needs `Config.Breach`, `RequireSecondFactor` needs `Config.TOTP` or `Rules.Passkeys`, `OIDC` needs a session cookie that is not `SameSite=Strict`, and a single-user Policy refuses `Provisioning.Enabled` and either registration mode. `CheckRules` alone also refuses a right in the rules that `Config.Rights` does not list. A running app ignores one, and `New` logs it as a WARN, so an update that takes a right away does not stop a start. Sign-ups read as off while no right is left for them. `CheckRules` first refuses rules under which no owner could hold the [break-glass path](identity.md#break-glass-sign-in), whatever the owners hold now: `RequireSecondFactor` with authenticator apps off (`DisableTOTP`) or unwired (`Config.TOTP`). The error names `DisableTOTP` or `RequireSecondFactor`, whichever the save turns on. `New` starts under such rules, unless a check above refuses them, and logs one ERROR that names the field. `CheckRules` also refuses a registration mode while the stored SSO mode is `SSOOnly`, and a save without `OIDC` while the stored SSO mode is another than `SSOAlongside`. Call `CheckRules` before you publish a settings write or a reload.

| Field | What it sets | Default |
| --- | --- | --- |
| `SetupTokenRequired` | Whether a first-user setup from a client needs a setup token. Pass `account.Locality`'s `TokenRequired`, which asks none of a local client ([Local clients](#local-clients)). Accounts that come from a backup or were reset on the server ask everybody, whatever this says. A setup that finishes in a later request (password setup under `RequireSecondFactor`) asks it again at the finish: one begun with no token, whose finish it now asks a token of, answers `ErrSetupTokenRequired` and creates nothing; [Pending sign-ins](#pending-sign-ins) says what is left of the draft | nil: always |
| `Passkeys` | `webauthn.Method(rp)`, the relying party of your passkeys; a nil `rp` is passkeys that are off now | zero: no passkeys |
| `OIDC` | `oidc.Method(provider)`, the provider of single sign-on; a nil `provider` is one that is off now | zero: no single sign-on |
| `MethodUsable` | Whether a held method can sign the user in now under your own rules, ANDed into the last-method guard and `Service.UsableMethods`, and asked about passkeys wherever one is offered, begun or stored: on the Account screen, at a pending sign-in's offer and at each of its passkey begins and finishes ([Your own rules inside the transaction](storage.md#your-own-rules-inside-the-transaction), [Pending sign-ins](#pending-sign-ins)) | nil: every held method is usable |
| `SessionCaps` | Per-session limits for a new session, given the sign-in method it is created with. They are read once, and once more for `access.MethodOIDC` when a link or a step-up at the provider moves the session onto single sign-on. A positive idle value lowers the timeout in force for the session's life, and a positive absolute one ends the session that long after its sign-in, however much it is used | nil: the timeouts in force and no fixed end |
| `KeyPrefix` | The prefix of every minted key's plaintext | empty |
| `ForbiddenWords` | Words refused in a password, beside the username | none |
| `OIDCAdmission` | A claim (`Claim`, `AllowedValues`) every OIDC sign-in, link, invite acceptance and step-up must hold, owners' included; a string or an array of strings, anything else not admitted. `Validate` refuses a `Claim` without `AllowedValues`, and `AllowedValues` without a `Claim` | zero: every identity |
| `Provisioning` | Account creation at an admitted identity's first OIDC sign-in (`Enabled`, `Rights`), what a claim of the provider adds (`RightsClaim`, `RightsByValue`) and `SyncRights`, which gives a linked user who is no owner those rights again at each OIDC sign-in, admin link's sign-in and step-up ([Provisioning and rights from the provider](identity.md#provisioning-and-rights-from-the-provider)). `Validate` refuses `RightsByValue` or `SyncRights` without `RightsClaim`, and `SyncRights` with `users` in `Rights`. `New` and `CheckRules` refuse `Enabled` without `Rights`. A single-user Policy refuses `Enabled` | off |
| `RecentAuth` | How recent a sign-in or step-up must be for a sensitive operation, and a full sign-in for one that needs it (`RequireRecentFullAuth`), a passkey's counted from its challenge's issuance; below 1m is invalid | 10m |
| `KeyRotationOverlap` | How long `RotateAPIKey` lets a key's superseded secret keep working while the new one is unused; below 1m or above 24h is invalid | 1h |
| `Breach` | The breached-password check: `BreachOff`, `BreachFailOpen` or `BreachFailClosed` | `BreachOff` |
| `Registration` | Who may create their own account: `RegistrationOff`, `RegistrationOpen` (an enabled regular account) or `RegistrationApproval` (a regular account that waits, disabled, until an admin enables it), through `RegisterPassword` and `RegisterPasskeyBegin`/`Finish`, over HTTPS only. Registration opens once owner setup is done: while the store holds no user, both registrations and their finishes answer `ErrRegistrationClosed` and `Service.State` reports registration off, so the first account is always setup's owner. Under `RequireSecondFactor` a password registration creates nothing until the second factor is bound. A single-user Policy refuses either mode at every operation as a `*RulesError` for `Registration`, `CheckRules` refuses either mode while the stored SSO mode is `SSOOnly`, and the registration operations refuse it there at use with `ErrSSOOnly` | `RegistrationOff` |
| `RegistrationRights` | The rights of an account a sign-up creates: at least one while `Registration` is on, and never `users`, `api_keys` or a right for API keys alone | none |
| `MaxWaitingRegistrations` | The most accounts waiting for approval; at it, a registration under `RegistrationApproval` answers `ErrRegistrationFull`, which `accesshttp` answers 403 `auth_registration_closed` with reason `full`. The sweep deletes an account that has waited 30 days, freeing its name; negative is invalid | 50 |
| `MaxSessionsPerUser` | The most sessions per user; a new one past it ends the user's least recently active | 50 |
| `OwnerPasswordsOnly` | Leaves passwords to the owners; everybody else signs in with a passkey or single sign-on ([Passwords for the owners alone](identity.md#passwords-for-the-owners-alone)) | false: a password for everybody |
| `DisableTOTP` | Turns TOTP enrolment and the code step off. A stored TOTP record is kept, counts as absent, and works again once this is off | false: TOTP offered where `Config.TOTP` wires it |
| `RequireSecondFactor` | Every password sign-in proves a second factor, or binds one first ([Pending sign-ins](#pending-sign-ins)); a passkey sign-in and an OIDC one meet it already ([The provider's second factor](identity.md#the-providers-second-factor)). Turning it on ends every session whose sign-in proved no second factor in the store write that applies it, and while it is applied no such session authenticates or is created ([Requiring a second factor](totp.md#requiring-a-second-factor)). It needs `Config.TOTP` or `Rules.Passkeys` set: `New` and every operation refuse it with neither factor wired. `CheckRules` refuses it whenever authenticator apps are unwired or off, since an owner needs one at the break-glass address. Each refusal is a `*RulesError` for `RequireSecondFactor` whose reason names what is missing | false |
| `HTTPSOrigin` | The app's HTTPS address, `https://host` or `https://host:port`, where a plain sign-in screen sends its visitor. `Service.State` answers a plain request with it as `https_origin` ([HTTPS only](plain-http.md#what-the-screens-learn)), and a temporary-password issue answers it beside the secret. With `Origins`, it is what `Service.Origins` answers, the origins an unsafe request may name in its `Origin` header when it sends no `Sec-Fetch-Site`; it grants nothing else. `Validate` checks its form only, never that the address answers: it refuses any other scheme, user info, a host that is not a hostname or an IP address in its browser form, an invalid port, the default port `:443`, an uppercase host, a path (`/` included), a query and a fragment | empty: none |
| `Origins` | Your app's other public addresses, such as the URL your reverse proxy serves, each an origin in `HTTPSOrigin`'s form, which `Validate` checks the same way and names by its index when it refuses one | none |

`Service.Origins()` answers `HTTPSOrigin` and every `Origins` entry as `urlform.Origin` values, read from `Config.Rules` at each call, and none while the rules are invalid. Every unsafe auth route reads it for its cross-origin check ([HTTP handlers](#http-handlers)); give it to `gate.Config.Origins` so your own rows admit the same origins ([Guarding your own routes](gate.md#the-classes)).

An app may refuse a sign-in method in its own gate before `account` sees the attempt. `Rules` has no sign-in hook for that, and `MethodUsable` keeps the last-method guard from counting a method the app refuses.

### Saving rules from a settings page

The address, the times, the second factor and the login service are an owner's, and an API key's on which an owner ticked `sign_in` ([security standard](app-security-standard.md), rule 4.2). Put `access.RightSignIn` and a recent full sign-in on the row that saves them, as `accesswire.SignInAccess()` does, and make three calls around the save:

1. **`Service.RulesImpact(ctx, tx, next)` counts what the save takes from people,** for the page to show before it: `Passkeys` that enabled people lose because the address is another then, and `LockedOut`, the enabled people who can sign in now and could not afterwards. It refuses nothing. Whom the provider will still admit under another `OIDCAdmission` it cannot count, since only the provider knows a person's groups.
2. **`Service.RequireRightIn(ctx, tx, p, access.RightSignIn)` inside your write asks again who saves.** The write may have waited while the owner was signed out or stopped being one, or while the key was revoked or got a new secret. It refuses with `access.ErrRecentAuthRequired`, reason `full_sign_in`, when the session is gone or its sign-in too old, and with a `*RightError`. Both answer 403, so a page opens its dialog to sign in again. An API key is asked for no sign-in.
3. **`Service.CheckRules(ctx, tx, next)` inside the same write** refuses rules under which nobody could help the app any more.

### Rights

`Config.Rights` is the list of what a person or an API key may do in your app, in the order your form shows it. Each `account.Right` has a `Name`, which is stored with every user and key that has it and so never changes, a `Label`, one sentence in `Allows`, and `Warning` for a right that is as good as the whole machine. `GET {Prefix}/rights` (`authRights`) answers the list, so a form and an agent read the same words.

```go
Rights: []account.Right{
	{Name: access.RightView, Allows: "See the library and its subtitles."},
	{Name: "download", Label: "Find and download subtitles", Allows: "Search for a subtitle and save it."},
	{Name: "delete", Label: "Delete subtitles", Allows: "Delete a subtitle file for good."},
	{Name: access.RightUsers},
	{Name: access.RightAPIKeys},
},
```

access names eight rights that mean the same in every app and brings their labels, so leave `Label` empty for them: `view`, `settings`, `connections` (addresses and keys of other services), `commands` (run programs on the machine, always with a warning), `users`, `api_keys`, and [two for API keys alone](#rights-for-api-keys-alone), `sign_in` and `backups`. List those your app has a use for. `account.New` refuses a name that is not a lowercase letter followed by at most 31 lowercase letters, digits or underscores, a name listed twice, and a right of your own without a label or a sentence.

- An owner has every right. Everybody else has what was ticked for them, and with `users` the backups too. A key has what was ticked on it and nothing more. A new account, an invite and a key need at least one right (`no_rights`), unless your list has none for people, and a right your list does not name is refused with `auth_unknown_right`.
- A key does something only while its user has the right too, read again at every request.
- Nobody gives a right they do not have (`right_not_held`). Only an owner's session gives or takes `users`, and only an owner's session changes somebody who has it. In these pages an admin is a user with `users`.
- A right you take out of the list counts for nobody from the next start on. It stays stored with a person until their rights are next changed, by hand or by `SyncRights`. A right you add is given to nobody but owners.
- The first owner is stored with every right of your list, so whoever gives the owner flag away stays an admin. Giving or taking the flag ends the person's sessions when it gives them `users` or takes it.
- **`access.RightOwner` (`owner`) is what only an owner has,** in a session of their own. Nobody is given it: it stands in no list (`account.New` refuses one that names it), no form shows it, and no API key has it, an owner's included. Ask for it on a `Session` row for what no program may ever do for an owner. For the settings of the sign-in ask for `sign_in`.
- `Principal.May(right)` is the one question to ask, in a handler too. `gate` asks it for a row with a `Right`. A refusal is `auth_right_required`, and it names the right that is missing.

Give a right of its own to what is gone for good, and to what costs money or shows private things. Keep the rest together: a list of five to ten lines is one a person reads.

### Rights for API keys alone

Some changes an app leaves to certain people: an owner, or whoever manages users. Their API key makes such a change too, once they have ticked it there. So a program can set the whole app up.

| Right | What it allows | Who has it in their own session |
| --- | --- | --- |
| `access.RightSignIn` (`sign_in`) | change the login service, the mail server, the app's address, the trusted proxies and the second factor, and send a stored password to a new address | an owner |
| `access.RightBackups` (`backups`) | bring a backup back, delete backups, and keep fewer or none | an owner, and whoever has `users` |

- **List both in `Config.Rights`,** so that the form for an API key offers them. In an app that leaves one out no key has it, and the people above go on as before.
- **`keys_only` marks them in `authRights`.** A form for people leaves them out, and access refuses them there with `auth_unknown_right`. `authMe` names them among a person's rights when that person may tick them.
- **Ask for the right in the row,** with both schemes and a recent full sign-in, which asks people alone. `accesswire.SignInAccess()` and `accesswire.BackupsAccess()` are such an `Access`. In a gate of your own it is an `Either` row with the `Right`, and your handler calls `RequireRecentFullAuth` for a session.
- **A write that waited asks again.** Call `Service.RequireRightIn(ctx, tx, p, right)` inside the write that changes one of these things, as [a save of the rules](#saving-rules-from-a-settings-page) does: the key may have been revoked since the row let it in. Before a restore or a deletion outside your database, call it in a write of its own, beside the line for the [security log](security-log.md#app-entries).
- **A key with `sign_in` is as good as its owner.** Whoever has it can enter a mail server of their own and ask for a new password. The sentence in the form says so, and that is the whole warning: what a key may do is for its person to decide.
- **Both work over HTTPS alone** ([An API key at home](plain-http.md#an-api-key-at-home)), and only with the key's current secret: a secret that was replaced is refused at once, without the overlap. A request that goes around the sign-in by `Config.Bypass` has neither.

### What a key can ask about itself

A program asks `GET {Prefix}/apikeys/self` (`authKeySelf`, `Service.KeySelf`) what its API key may do and when it ends, so it can say so before a call fails. Any API key may ask, whatever it may do, and it reads its own entry only: the same `KeyView` the lists show, never a secret. `rights` names each of its rights, with `counts` false while its user does not have that right. `expires_at` says when it ends. `previous_until` is there only for a program that still uses the old secret after a rotation: that secret works until then at the longest, and no more once the new one is used. A signed-in person gets 403 `auth_key_required`, and lists their keys with `authKeys`. A paused, expired or revoked key gets 401 `auth_key_invalid`, as everywhere. The browser client has no method for this route, since a page signs in with a session.

### Keys that manage people or keys

A key does only what is ticked on it, and only while its user may do it too. In your form tick `view` at first, give it one button for all of them, and let the person choose when the key ends, or never. `users` and `api_keys` on a key let a program manage people or keys:

- A key with `users` creates, changes and deletes accounts, invites people, withdraws the invites it or a key below it issued, and unlinks their single sign-on identity, each act that adds a way in only with the key's current secret. It recovers no one: `SetTemporaryPassword`, `ResetSecondFactor` and `AdminRelinkOIDC` run only on the admin channel ([The admin's reset](totp.md#the-admins-reset)). It never reaches an owner or somebody who has `users`, it gives nobody `users`, and it gives only rights it has itself. A person's own changes need that person's session, never a key: `SetPassword`, `RemovePassword`, `BeginTOTP` and `FinishTOTP`, `RemoveTOTP`, `RegenerateRecoveryCode`, `PasskeyRegisterBegin` and its finish, `RenamePasskey`, `RemovePasskey`, `RevokeSession`, `RevokeOtherSessions`, `OIDCStartLink` and `UnlinkOIDC`.
- A key with `api_keys` mints, lists, renames and revokes keys of its own user only, itself included, each under the `Policy`'s `OpCreateOwnKey`. Each key it mints has at most its rights and expires no later than it does. No key rotates a key: rotation needs a session under a recent full sign-in, since a stolen key that could rotate itself would keep the attacker in and lock the key's user out.
- The invite links a key issues expire no later than the key and are re-checked against it when used.
- An admin withdraws an unspent invite with `Service.RevokeInvite` (`authAdminInviteRevoke`, `DELETE {Prefix}/invites/{id}`), by the `id` the token list (`authAdminTokens`) answers. A key withdraws only an invite it or a key below it issued. A withdrawn, spent or expired invite, and one the caller cannot reach, answers `ErrNotFound` (`not_found`), and the withdrawal journals `invite_revoked`. Disabling or deleting an admin, taking `users` from one, removing an owner flag, or taking the account back from somebody else, withdraws every open invite that person gave, and nobody else's ([Offboarding and deletion](identity.md#offboarding-and-deletion)).
- A person changes what a key may do with `Service.SetAPIKeyRights` (`authKeyRights`), without a new secret, and only up to their own rights and those of the key that made it. A key below it loses what it loses and gains nothing.
- `Service.PauseAPIKey` (`authKeyPause`) switches a key off with every key below it, and `Service.ResumeAPIKey` (`authKeyResume`) switches them on again. Requests with a paused key get 401 `auth_key_invalid`, as with a revoked one, and the audit event says `key_paused`. A key below that was paused by itself stays off until it is resumed by itself (`paused`), and one that is off for a key above it says so (`paused_above`). An invite link the key gave works again with it. An app that keeps something under a key reads `account.KeyStatePaused` from `Service.KeyLive` and waits: nothing is to be deleted.
- Both ask for a person. Changing the rights and resuming need a recent full sign-in, and pausing does not, so that it is quick.
- Before you delete a user, read their keys with `authAdminKeys` and ask whether the programs behind them may stop. Deleting the user revokes them.
- A key's expiry needs no cleanup: its descendant keys and every link they issued expire no later than it does, and every use refuses an expired key or link.
- Revoking a key revokes every key minted below it and deletes their unused invite links, in one transaction.
- The accounts the key or any key below it created or invited stay, with their credentials. Each keeps the way it came in `User.MadeBy`, with every key of that lineage, a revoked one included. After a leaked key, delete it together with the accounts below it ([Who made or invited whom](identity.md#who-made-or-invited-whom)). What it switched on or off stands in the security log, by `actor_key`.
- A key's lineage holds at most `account.MaxKeyLineage` IDs, 8: a root key and seven generations of keys minted by keys. Minting below a full lineage is refused with the reason `lineage_too_deep`.

Every key-authorized write re-reads the key and its user inside its own transaction, so a key revoked or expired, or its user disabled, deleted or demoted, authorises nothing that commits after the change. A write an admin makes from a session re-reads the session and its user the same way. Such writes are an invite, a change of a user or of an owner, and a change of the single sign-on mode. A request an admin sent before being disabled, demoted or deleted writes nothing after it. A change of the single sign-on mode is open to a key with `sign_in` too. A key without `users`, `api_keys` and `sign_in` does none of this.

### Local clients

`account.Locality` decides whether a client is local, one that a decision may trust more. Its `TokenRequired`, passed as `Rules.SetupTokenRequired`, lets a local client set up the first user with no setup token, and your app calls `Local(c.ClientAddr)` for any other such decision, since `account.Client` embeds the `access.ClientAddr`.

```go
check := httpserver.NewForwarderCheck()
locality := account.Locality{Forwarder: check.IsForwarder, Copy: copyFound}
rules.SetupTokenRequired = locality.TokenRequired
```

`Local` is true only when all of these hold:

- `Direct` is true and `Forwarded` is not set, so the client reached your app directly. A request that carried a forwarding header, or that a proxy forwarded, is never local.
- `Forwarder` is set.
- `Peer` is a valid loopback or private address: 127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7, Go's `IsLoopback` and `IsPrivate`. An IPv4-mapped peer is judged as IPv4. Carrier-grade NAT (100.64.0.0/10), which providers share between customers, and link-local addresses (169.254.0.0/16, fe80::/10) are not local.
- `Forwarder` answers false for the peer, which it receives unmapped and with no zone.

`TokenRequired` asks for a token unless `Local` holds and the request's `Host`, with its port removed, lower-cased and one trailing dot dropped, is an IP literal with no zone or `localhost`, and `Copy` answers false. The `Host` rule refuses DNS rebinding, where a page rebinds its own name to your server and sends that name from a local peer.

`Copy` is what your app knows of itself: that it holds nothing a person made and has found a copy of an older one, which holds people and their data. What your app writes at its start, such as first settings, does not count. It is asked last, only of a client the rule would let in, and each time. Answer true when you cannot tell, as after a failed read. Leave it nil when your app looks for no copy.

`State`'s `Restored`, `restored` on the wire, says that the accounts came from a backup and nobody has set the app up since. Show it: "The backup is back. Set up your sign-in again, with the address you had." Whoever takes that address gets what belongs to it.

**Let the nightly backups go on meanwhile.** An app that begins them only once somebody has set it up waits while `SetupRequired` is true and `Restored` is not. With `SetupRequired` alone they stand still after a restore, and nobody notices for weeks. Remove no old backup while `Restored` is true, since nobody can sign in yet to stop it.

`State`'s `SetupTokenRequired`, `setup_token_required` on the wire, says whether the client that asks will need the token, so the page shows the field only then. The answer can change, as when a copy is found: on `auth_setup_token_required`, read the state again, show the field and the command, and begin the setup anew with the token.

**A reset on the server.** A command of yours that resets the accounts runs while the app is stopped. It makes a new, empty store beside the old one, calls `Service.AccountsReset(ctx, account.OutOfBand("cli"), 0)` on it, shuts the service down and closes the store, puts it in the old one's place, and then prints the token that answered. In that order a command that breaks off leaves no empty store that looks like a fresh app's. The security log then begins with `accounts_reset`, so setup needs a token of every client, at home too. An update of yours that empties the accounts calls it as well, with `account.OutOfBand("update")`, before your app listens, and drops the token: what was behind a password yesterday is still there, so the owner prints one of their own. A log that has lost its first entry to its age counts as one.

The rule reads the socket peer and never a forwarded address. A forwarded address is only the peer your proxy saw: a forwarder in front of the proxy, or a proxy misconfigured to forward a private address, would make a remote client local. The peer depends only on the connection, and `Forwarder` refuses the forwarders your app's network namespace can see: a container bridge's gateway, the host's own addresses through a port proxy, a Swarm ingress. `Forwarder` is yours, since only your app can read its routes and interfaces. With `github.com/cplieger/go/httpserver` v1.5.0-dev.2 or later, pass the `IsForwarder` method of `httpserver.NewForwarderCheck(...)`, which answers true, so not local, on a failed read of the host's network, an invalid address or a nil check. An app with no forwarder at all passes `func(netip.Addr) bool { return false }`. An app that runs other people's programs beside itself, such as agents or jobs, answers true for loopback and for the networks they run in as well. A nil `Forwarder`, as in the zero `Locality`, makes no client local.

Some peers look local and are not, and no address rule can tell them apart:

- a relay on loopback, such as `ssh -R`, socat, frp, rathole or a TCP tunnel daemon, delivers a remote client as 127.0.0.1;
- a NAT outside your app's namespace, such as a router's port forward that rewrites the source or a Kubernetes node's SNAT under `externalTrafficPolicy: Cluster`, delivers one as a private address your container never sees as a gateway;
- an overlay network over IPv6 delivers its peers as unique-local addresses inside fc00::/7, such as Tailscale's fd7a:115c:a1e0::/48, so a tailnet peer is local over IPv6, though not over IPv4, whose 100.64.0.0/10 is excluded;
- a reverse proxy that sends no forwarding header and puts your app's own address into `Host`, as nginx does with a bare `proxy_pass https://192.168.1.9:8443`, delivers everybody as the proxy's private address at an IP literal.

The library adds no vendor prefixes, since no list could be complete. A peer behind one of these paths is local, so it may set up a fresh instance with no token, and use whatever else your app opens to a local client. Complete setup before you expose an instance through such a relay, NAT, overlay or proxy: a set-up instance asks no setup question. Your app may also give its operator a setting that passes a nil `Forwarder`, which makes no client local; that choice is your app's, since the library cannot see these paths. A client that comes through a proxy that sends a forwarding header, or keeps the `Host` the browser sent, is not local, so its admin pastes the setup token that your command prints, once.

## HTTP handlers

`accesshttp.New(cfg)` takes an `accesshttp.Config` and refuses a nil `Account` or `Errors`, an `Admit` without `AdmitCodes` or `AdmitCodes` without `Admit`, an `AdmitCodes` entry that is not a code of `a-z`, `0-9` and `_`, is listed twice, or is one access answers at its own stages around the hook (`auth_mixed_credentials`, `bad_body`, `invalid_body`, `bad_query`, `body_too_large`, `unsupported_media_type`, `not_found`, `method_not_allowed`, `rate_limited`, `accounts_unavailable`, `internal_error`, `auth_https_required`, `auth_cross_origin`) or `bad_request`, which the shared decoder answers inside a handler, an `account.Config.FirstOwner` code that is one of those, one `AdmitCodes` lists, or one the setup route or a pending enrolment finish answers itself, an `AdmitCaller` and `AdmitCallerCodes` under the same rules as `Admit`'s but that `rate_limited` is allowed, a `Pages` path that is not a local absolute path, and a `Prefix` or `OIDCPrefix` that is not a path to mount the routes under. Each prefix is `/` followed by one or more segments, such as `/api/auth`. A segment is not empty, not `.` or `..`, and holds only RFC 3986 path characters other than `%`, so an empty prefix, `/`, a trailing slash, `//`, a space, a brace and a percent-encoded byte are refused.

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
| `AdmitCaller` | `func(r *http.Request, route string, p access.Principal) error`, run on every route that admits a caller, and on `authLogout` for the session it ends, with that principal, before the path value, query or body is read, described below | nil: none |
| `AdmitCallerCodes` | Every code `AdmitCaller` answers, required with it; each joins the `Codes` of every route it runs on | nil |
| `Answering` | `func(r *http.Request, u *access.User, changed bool)`, told whose account the answer speaks for before its first byte, described below | nil: none |
| `Pages` | Your own account pages the two `.well-known` routes name: `ChangePassword`, `PasskeyEnroll` and `PasskeyManage`, each a local absolute path such as `/account/password` (`/` first, not `//`, RFC 3986 path characters other than `%`, so no scheme, host, query or fragment), described below | empty: each route or member left out |
| `Logger` | The `*slog.Logger`. A contract break logs at ERROR with the route, the code and the error's Go type as `error_type`, never its text; an `Authenticate` error logs as on a gate row ([The classes](gate.md#the-classes)) | `slog.Default()` at each call |

`Audit` is called synchronously, before your `ErrorWriter` runs, once for every refusal made once a credential was read, on every route. A refusal made before any credential is read sends none, and your request log records it with its status and code: a cross-origin request (`auth_cross_origin`), a method the route does not serve (`method_not_allowed`), a plain request (`auth_https_required`), a request with no credential on a route that needs one (`auth_required`), and on a public route a malformed request (`unsupported_media_type`, `bad_body` or `invalid_body` for its body, `not_found` for its path value, `bad_query` for its query, `body_too_large`), whose credential is in the part that could not be read. A 503 `accounts_unavailable` sends none either, nor does a refusal by `Admit`, which comes before any credential is read. A refusal by `AdmitCaller` sends one, since the caller is known by then. A sign-in whose failure count the store did not write is no failed attempt and spends nothing from the rate limits but what was charged before its count: a password sign-in's `Known` try, taken when its cookie named a known browser, and the request charge of a step that takes one ([Rate limiter](#rate-limiter)). One whose count the store may hold stays counted and keeps its rate-limit and allowance charges: its `Update` failed only after the callback's final run returned nil, which a store may report once it has published the writes ([storage rule 10](storage.md#the-contract-rules)). So does one whose store write fails after the secret was compared, so a 503 that only a right secret reaches is still limited. The event's `Kind` is `<name>.failure`, or `<name>.rate_limited` for a limiter refusal, except a password sign-in the account's window refused, which answers as a wrong password and sends `login.failure` with `Reason` `account_limited` ([Rate limiter](#rate-limiter)); a sign-in or step-up that succeeds sends `<name>.success`, a sign-in step that leaves the sign-in pending `<name>.pending`, a temporary password's replacement, which signs nobody in, `<name>.credential_set`, and an account that waits for approval `<name>.waiting`. The routes of one flow share a name: `setup`, `login`, `stepup`, `register`, `invite.accept`, `password.set`, `password.remove`, `oidc.start`, `oidc.invite`, `oidc.callback`, `oidc.create` and `oidc.admin_link`. Every other route uses its own, such as `authKeyCreate.failure`. `accesshttp.AuditKinds()` lists every kind a route can send, each once, in route order, and `AuditFailure`, `AuditRateLimited`, `AuditSuccess`, `AuditPending`, `AuditCredentialSet` and `AuditWaiting` are the suffixes; the client exports the same list as `AUDIT_KINDS`. A refusal's `Reason` is its internal failure reason where one exists, such as `method_locked` or `account_limited`, else the answer's `Reason`, else its code without the `auth_` prefix; a credential `Authenticate` refused carries the reason a gate row's `gate.failure` event carries, `credential_invalid` for one your custom verifier refused ([The audit](gate.md#the-audit)). **A name reaches an event only when it is an account's.** A refused sign-in whose typed name is an account's carries its `Username` and `UserID`. Any other typed name can be a password somebody typed into the wrong field, so the event carries `UnknownName: true` and nothing made from the name. So does a request that access refuses before it looks, such as past a limit of the address, and a setup, a registration or a new account from single sign-on, whose account does not exist yet. A name that has not even the form of one is not marked. A refusal of a signed-in request names its principal: the `Method`, the `UserID`, the `KeyID` of a key and the `SessionID` of a session. A refused API key, an expired or retired one included, leaves no principal, and its event names the `Method` and, once the store found the key, its `KeyID`. These events are request-level and none is written to the security log.

`Handler.Routes()` returns every route as a `Descriptor` and an `http.Handler`. accesshttp registers nothing itself: mount the routes on your own mux, behind your own gate. You may mount any subset, and only a link depends on others being mounted: `authOIDCStartLink` needs `authOIDCPending` and `authOIDCLinkPending`, without which it is never completed. `Handler.Select(names...)` returns only the routes named, a closed surface that a route a later version adds never joins; `Handler.Without(names...)` returns every route but those named, so a route a later version adds is mounted. An app that must not serve a route it has not reviewed uses `Select`. Both refuse an unknown or repeated name with an error naming each one, so handle it before you listen. Beside a sign-in, an unmounted pending-link pair leaves only an unread 10-minute cookie. Each handler but `authState`'s refuses a plain request before anything else ([HTTPS only](plain-http.md)), and each applies its own class guard, then asks `AdmitCaller`, then records an admitted key's use (`Authenticator.RecordUse`), its own body cap on a route that reads a body, and, on an unsafe (non-GET) method, its own cross-origin check, which `gate` runs too ([Guarding your own routes](gate.md#the-classes)): it passes `Sec-Fetch-Site: same-origin`, or with no `Sec-Fetch-Site` one `Origin` equal to an origin `Service.Origins` answers, and on a route that authenticates a request with neither header and an `Authorization: Bearer` credential, and refuses any other request with 403 `auth_cross_origin` before its credential is read. A sign-in, setup or other public route takes no Bearer exception, so a client outside a browser sends `Sec-Fetch-Site: same-origin` there. The single sign-on callback is a GET and the one cross-site request accepted. Your gate adds to them and never replaces them. Each route serves its `Descriptor.Method` alone and answers any other 405 `method_not_allowed` with `Allow`: a read is a GET, which also answers HEAD with no body, but the callback, whose GET spends its flow; any other change is a POST, its last path segment naming the act, such as `POST {Prefix}/passkeys/{id}/rename`, and only a removal that carries no body is a DELETE. Mount the routes by path, `for path, h := range accesshttp.ByPath(routes) { mux.Handle(path, h) }` as the README does, so access answers every method itself: `/users`, `/apikeys` and `/oidc/link` each carry two routes, and a wrong method gets the path's 405 with every method it serves in `Allow`, after the plain refusal and before the cross-origin check. A router that matches the method in its pattern answers a wrong method with its own 405 instead. A create, `authKeyCreate`, `authAdminUserCreate` or `authAdminInvite`, answers 201 with a `Location` naming the item it made, the path its other routes take, such as `{Prefix}/apikeys/42`. A route whose `Descriptor.FullSignIn` is set, `authKeyCreate`, `authKeyRotate` and `authAdminSSOApply`, answers a session without a full sign-in within `Rules.RecentAuth` 403 `auth_recent_auth_required` with reason `full_sign_in` at its guard (`Service.RequireRecentFullAuth`), so a client asks for a password, passkey or single sign-on step-up and never a code; a key on `authKeyCreate` keeps its class's scope check.

A JSON body is one `application/json` object of the route's request type; another `Content-Type` is refused 415 `unsupported_media_type`, reason `content_type`, and a body past the route's cap 413 `body_too_large`. The body is then read in two stages. A body that is not one JSON value every reader sees alike answers 400 `bad_body`: an unreadable one with reason `body`, anything after the first value with `trailing_data`, and a body that is not one JSON value, that repeats a member name at any depth, or that holds invalid UTF-8 or a lone `\ud800`-style surrogate escape with `malformed_json`, with a `malformed` field at the member where the fault is: [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259#section-4) leaves a repeated name and an unpaired surrogate to each reader, so two readers of one body could see different values. A Unicode noncharacter such as U+FFFF decodes, as [Unicode Corrigendum #9](https://www.unicode.org/versions/corrigendum9.html) allows; a username or display name refuses it with that field's own refusal. A value the request type refuses answers 400 `invalid_body` with a field for every failing member: `unknown` for a member the type lacks (reason `unknown_field`; names match exactly, case included), `required` for a missing required member, an empty password, token, ticket or attempt the request always needs, or a missing member of the one second-factor proof arm a body sets, `union` at the first member of a second arm set beside it, `malformed` for a mistyped value or a `null`, at a member or an array element, which no member takes, or for a `setup_choice` or a proof's `assertion` that is not a JSON object, and `range` for a `setup_choice` over 1 KiB, all in one answer. A JSON value that is not an object, `null`, an array, a number, a string, `true` or `false`, answers `invalid_body` with reason `body` and no field. A passkey finish's body is the authenticator's response. Its `Content-Type`, its size, `access.MaxPasskeyResponseBytes`, the first stage and an object at its root are checked here, before the ceremony is taken, so a `bad_body`, or an `invalid_body` with reason `body` for a root that is not an object, leaves the ceremony usable. A second-factor proof refused `invalid_body` leaves its ceremony usable too. Its members are the ceremony's to read: a response the ceremony cannot use is its refusal, `auth_assertion_failed` for a sign-in, step-up or proof and `auth_registration_failed` for a registration ([Passkeys](webauthn.md#errors-you-can-branch-on)).

A path value outside its grammar, such as a key ID that is not a canonical positive decimal, answers 404 `not_found`, as an unknown one does. A query key that is malformed or refused answers 400 `bad_query` with a `malformed` field at the key, a repeated one with a `duplicate` field, a key the route does not take an `unknown` field at the key (the callback aside, which ignores any key it does not read, as [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749#section-3.1) asks), and a token in the query of a route that takes it in its body answers `bad_query` with reason `token_in_query` and an `unknown` field at `token`.

`Admit` refuses a request with an `*access.Error` on its error's chain whose `Code` `AdmitCodes` lists, and admits it with nil. A code of access's own table answers with that table's status and detail, such as 403 for `auth_registration_closed`; any other code answers the `*access.Error`'s own `Status`, which is 400 to 599, `Detail`, `Reason` and `RetryAfter`. Any other error, an undeclared code, or another status answers 500 `internal_error` and is logged at ERROR with the route and `error_type`. An `Admit` or `FirstOwner` refusal reaches your `ErrorWriter` and your request log, never `Audit`. Its `Err` holds the hook's error for `errors.Is` and `errors.As`, behind fixed text, since a hook's error may quote the request; a `FirstOwner` refusal's `Err` and `*account.OwnerError`'s text are fixed the same way. Every route's `Codes` then lists the declared codes and `internal_error`.

```go
cfg.Admit = func(r *http.Request, route string) error {
	if signUpsPaused() && route == "authRegisterPassword" {
		return &access.Error{Code: access.CodeRegistrationClosed}
	}
	return nil
}
cfg.AdmitCodes = []errcode.Code{access.CodeRegistrationClosed}
```

`AdmitCaller` is the same step after the guard. It gets the principal access admitted, so it can compare the account a page was made for with the session's, and spend an API key's budget once for all of your app's calls. A key it refuses is not recorded as used. It answers as `Admit` does and may also answer `rate_limited` with a `RetryAfter`. `Audit` receives each of its refusals as the route's `failure`, with the error's `Reason`, or its code where it has none.

One public route asks it: `authLogout`, for the session it is about to end, so that a page one person left open never signs out the next. No other public route does. A sign-in, a first setup and an accepted invite prove who is there by themselves, end the session the browser had before, and name the new person to `Answering`. The single sign-on callback is a navigation, which carries no header of a page, and finishes a link or a step-up only on the session that began it.

`Answering` is for a header that tells a page whose account an answer speaks for. With `changed` false, `u` is the person of the session the request carries, also where access refuses that session, such as for a sign-in that is no longer recent. With `changed` true, `u` is the person a sign-in signed in, whatever session the request carried, or nil after a sign-out, or once a person ends the session they are using. When it is called twice on one request, the later call counts. An API key's request names nobody.

### The `.well-known` routes

Two routes sit at fixed paths at your app's root, outside both prefixes, for password and credential managers ([RFC 8615](https://www.rfc-editor.org/rfc/rfc8615)); their `Descriptor.WellKnown` is set. Route `/.well-known/` on your mux to them as you route `OIDCPrefix`. Each is public, reads no credential, answers GET and HEAD as every GET route does, refuses a plain request with `auth_https_required` as every route does, sends `Content-Security-Policy: default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` and `X-Content-Type-Options: nosniff` itself, and sends no `Audit` event. Anything it cannot serve answers 404 `not_found`.

- `authWellKnownChangePassword`, `GET /.well-known/change-password`, redirects 302 to `Pages.ChangePassword` as a path, never built from `Host`, while that page is set ([W3C, A Well-Known URL for Changing Passwords](https://w3c.github.io/webappsec-change-password-url/)). It never serves the page itself.
- `authWellKnownPasskeyEndpoints`, `GET /.well-known/passkey-endpoints`, answers 200 `application/json` while passkeys are ready, the request's host is the relying party ID on the default port, and the relying party accepts that page origin, `https://<relying party ID>`, so the document names pages where a passkey works, and never redirects ([W3C, A Well-Known URL for Relying Party Passkey Endpoints](https://w3c.github.io/webappsec-passkey-endpoints/)). `enroll` and `manage` are `https://<relying party ID>` followed by `Pages.PasskeyEnroll` and `Pages.PasskeyManage`, each present only when set, and `capabilities.pubKeyCredParams` lists the algorithms a registration offers in its order, read from the same source as the creation options (`Service.RelyingParty`). A document with nothing to say answers 404.

accesshttp and `access/gate` write no error body themselves. Every refusal reaches your `access.ErrorWriter` as an `access.Error`, with `Cache-Control`, the `WWW-Authenticate` challenge `Authenticator.Challenge` sets for its code, and, when `RetryAfter` is set, `Retry-After` already on the response. Render it in your own envelope:

- `Status` is the HTTP status, and `Code` is the stable code a client branches on.
- `Reason` is a stable sub-reason a client may branch on, such as `label_too_long`.
- `Detail` is safe to show and never holds a secret or a raw cause.
- `Fields` are the refused members of a `bad_body`, `invalid_body` or `bad_query` refusal, as an [`errcode.FieldErrors`](https://pkg.go.dev/github.com/cplieger/go/core/errcode#FieldErrors). Write them as `"fields": access.FieldViews(e.Fields)` when it is not empty: each item is `{"path", "code", "message", "range"?: {"min"?, "max"?, "of"}}`, at most `access.MaxFields` (100) of them. `code` is one of errcode's eight field codes or an access code, and `message`, from `access.FieldMessage`, is safe to show. A refusal of the request as a whole carries none, and a client's member name outside errcode's path grammar is left out while its code and reason still answer.
- `Err` is the cause, for your code to branch on with `errors.Is` and `errors.As` inside the process. Never send it, and never log its text: a store driver's or an HTTP client's error can hold a connection string, a URL or record data. Log the `Code`, the `Reason` and the error's Go type instead, as access's own log lines do (`error_type`).

```go
func writeError(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Code   errcode.Code       `json:"code"`
		Detail string             `json:"detail"`
		Reason string             `json:"reason,omitempty"`
		Fields []access.FieldView `json:"fields,omitempty"`
	}{e.Code, e.Detail, e.Reason, access.FieldViews(e.Fields)})
}
```

The browser client `@cplieger/access` reads `code` and `reason` at the top level of this body, and `fields` beside them. An `ErrorWriter` that nests them, such as `{"error": {"code", "reason"}}`, gives the client's `createAuthClient` a `refusal` function that reads them from the parsed body.

The client sets `redirect: "error"` on every call and sends a credential call only to an `https:` URL, or a loopback origin the browser treats as secure (see [Authenticator configuration](#authenticator-configuration)), on the page's own origin. Middleware in front of the routes answers a route's request, never a redirect: the client reads any redirect as the refusal `redirect`.

A domain refusal that concerns one member names it in a field too: a too-long label `range` with `{"max": 128, "of": "characters"}`, a disallowed character `pattern`, a malformed code `pattern` at `code` or `current_code`, an invite's `hours` or a key's `expires_in_days` outside its bounds `range`, an overlong single sign-on `redirect` `range` in bytes, a missing `current_password` `required`, an unknown single sign-on `mode` `enum`, and on the security log a `limit` outside 0 to 500 `range` and an unknown kind `enum` at `kinds`.

`access.Codes()` returns every code the library answers, and each route's `Descriptor.Codes` lists the subset that route can answer, in the same order, then the codes of `AdmitCodes` access does not have, in their order, then those of `AdmitCallerCodes` on the routes it runs on, and on the routes that may create the first owner those of `FirstOwner.OwnerCodes()`. `Descriptor.Answers` gives each of those codes with the `Reason` values the route fixes for it, `""` being the answer with none, and `Open` where the code also carries one the route cannot fix: the identity provider's error code on `auth_oidc_failed`, a `Policy`'s reason on `auth_forbidden` and an `Admit`, `AdmitCaller` or `FirstOwner` hook's on each code it declares. `accesshttp.Reasons()` returns every fixed `Reason`, each once. One family stays open and is not listed: `provider_error:` followed by the identity provider's error code on `auth_oidc_failed`. A refused member is named in `fields`, never in `Reason`. A client that labels each code and reason can check its table against both lists.

A `Descriptor` carries what a generator needs to write an API reference or a client without reading accesshttp's code:

- `SetsSession` is set where a success may set or clear the session cookie.
- `Class` and `Right` are who the route admits, and `PersonOnly` is set where only a signed-in person's session is admitted, never a key (classes `session` and `recent_auth`).
- `Params` gives each `{name}` wildcard of `Path` with its type: `integer`, a canonical positive decimal, `session_id`, a session's 32 lowercase hex characters, or `invite_id`, an invite's 32 lowercase hex characters. Any other value answers 404 `not_found`.
- `Request`, `Query` and `Response` are the body, query and answer types. A passkey finish's `Request` is `RegistrationResponseJSON` or `AuthenticationResponseJSON`, the browser's `PublicKeyCredential.toJSON()` ([WebAuthn Level 3 §5.1.8 and §5.1.9](https://www.w3.org/TR/webauthn-3/#dictdef-registrationresponsejson)) as plain structs of access's own: the ceremony still reads the body as it came.
- `Status` is what a success answers: 200, 201 with a `Location` naming the item made, 204 with no body, or 302 to its `Location`. `ResponseHeaders` names the headers a success carries for the client to read: `Location` on a 201 or a 302.
- `RequestHeaders` names the headers the route requires beyond its credential and `Content-Type`: `accesshttp.CeremonyHeader` (`X-Auth-Ceremony`) on each passkey finish, carrying the `ceremony` its begin route answered. A finish without it is refused with `auth_ceremony_invalid`.
- `Markers` gives each query key a redirect route adds to its target with every value it takes: the single sign-on callback's `oidc` (`confirmed`, `link`, `not_linked`, `stepped_up`) and `auth_error` (one of the callback's codes).
- `PlainHTTP` is set on the one route everybody is served over plain HTTP, `authState`, which takes, presents and issues no credential. `authKeySelf` serves an API key there where `access.Config.PlainKeys` lets one in.
- `Resend` is what sending a write route's request a second time does, as a client that lost the first answer would; a GET route states none. `replaces_secret`: a new secret, ticket or ceremony replaces the last, and only the newest is live (`authKeyRotate`, `authTOTPBegin`, every single sign-on start). `creates_revocable`: another item the user sees and can revoke (`authLoginPassword`'s session, `authAdminInvite`'s invite). `single_use`: the resend is refused and stores no session cookie (`authLoginCode` answers `auth_token_invalid`; `authPasswordSet` refuses the old current password, counted as a wrong one, and a change to the current password itself with `unchanged`, before any count or write; `authRecoveryCodeRegenerate` refuses its spent proof, so a new code needs a new proof). `rotates_session`: the session may be rotated again (`authStepUpPassword`; `authSessionRenew` does nothing for a minute after a change). `converging`: the resend reaches the same state or is refused (`authSessionRevoke` answers `not_found`, and `authKeyCreate` with the same label `auth_key_label_taken`). A route that rotates the caller's session, such as `authKeyCreate`, answers the rotated cookie, so a resend from a browser carries it.

The repository's `web/testdata/wire/routes.json` is these descriptors under the `{prefix}` and `{oidcPrefix}` placeholders, one row per route, with `codes` as `[{code, reasons, open}]` and `status`, `request_headers` and `response_headers` as on the `Descriptor`.
