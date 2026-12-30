# access

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access.svg)](https://pkg.go.dev/github.com/cplieger/access) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access)](https://github.com/cplieger/access/blob/main/go.mod) [![Mutation](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/access/badges/mutation.json)](https://github.com/cplieger/access/issues?q=label%3Agremlins-tracker)

There is no stable release yet. The API can change between `-dev` releases.

access gives your Go web service its sign-in: Argon2id passwords, passkeys, authenticator-app codes, OIDC sign-in, sessions, API keys and invites, served as JSON routes you mount on your own mux, with a typed browser client. You write the storage and the pages.

It supports Linux only. It reads no environment variables, and every setting lives on the value you construct. It is licensed under Apache-2.0. It has six direct dependencies at run time: `github.com/cplieger/go/core`, `github.com/cplieger/go/ownersock`, `golang.org/x/crypto`, `golang.org/x/oauth2`, `golang.org/x/sync` and `golang.org/x/text`.

## Why use it

access is built for a Go service that owns its login pages and its database.

- Every sign-in path, password, passkey, OIDC, invite, self-registration and first-user setup, runs through one admission path, which checks the rate limits before any password is hashed.
- Passwords hash with Argon2id at OWASP's parameters. When every `Hasher` is given the same `HashBudget`, that bound is process-wide. With no `HashBudget`, each `Hasher` has its own budget of four derivations. An unknown username costs the same work as a wrong password.
- Repeated wrong passwords lock the method durably: after 100 consecutive failures for one account and method, no browser the account does not know can use that method there, until it is bound again as a new password, authenticator app or recovery code. A browser somebody signed in on before is known and has its own count, so a stranger's guesses do not lock the account's holder out. Ten failures in a row on one make it a new browser again. The person sees these browsers in a list and can forget each.
- Your store keeps only the SHA-256 hash of each 256-bit random session token. The session cookie holds only the token, and the cookies that carry state are sealed with AES-256-GCM.
- A password sign-in from a user with an authenticator app asks for its code or a passkey before any session exists, and under `RequireSecondFactor` every password sign-in proves or binds a second factor. A recovery code or an admin's single-use temporary password lets a person back in.
- Passkey ceremonies accept only your exact origin by default.
- OIDC sign-in sends a PKCE S256 challenge, checks the ID token's nonce and keeps the flow in a sealed cookie, with nothing stored on the server.
- Each app names what people and API keys may do in it, in a short list of its own. A person or a key starts with none of these rights, a key never does more than its user, and each act of a key is attributed to its whole lineage. A key rotates to a new secret in place, and its old secret keeps working through a short overlap.
- Every credential is an `access.Secret` or an `access.Hash`, which print as redacted wherever they are logged.
- Sign-ins and credential, key, role and account changes append a security-log entry in the same transaction that makes the change, so the change and its record commit together, and the next failure-record sweep records each lock. The [security log](docs/security-log.md) lists what it leaves out, such as a passkey or key rename and failed attempts.

Consider [Authboss](https://github.com/aarondl/authboss) if you want ready-made registration and recovery flows with HTML views. Consider [Ory Kratos](https://github.com/ory/kratos) if you want identity as a separate server.

## Packages

| Package | What it does |
| --- | --- |
| `access` | The building blocks: the `Authenticator` that verifies a request, the refusal codes, the password hasher, session and API-key tokens, cookies, `Secret`, `Hash` and `Sealer` |
| `access/gate` | Guards your own routes: one table of routes, each with the class of caller it admits, answered through your error writer. It needs nothing of passkeys or OIDC |
| `account` | Sign-in, sessions, passkeys, OIDC, keys, invites, the user set and the [security log](docs/security-log.md), run over your `account.Store` |
| `accesshttp` | Every `account` operation as a JSON route with a descriptor, for your own mux |
| `ratelimit` | Limits on failed attempts, per IP address and per account |
| `totp` | Authenticator-app codes, RFC 6238 |
| `webauthn` | The passkey relying party, wired into `account` with `Method` |
| `oidc` | The OpenID Connect provider for sign-in, link, step-up and invite acceptance, wired into `account` with `Method` |
| `accessadmin` | The commands on your server for the day when nobody can sign in ([Commands on the server](docs/server-commands.md)) |
| `mailsend` | The mails that signing in needs, handed to your mail server ([Mail](docs/mail.md)) |
| `accesstest` | An in-memory store, the store contract suite, a test identity provider and a software passkey |
| [`access/accessdb`](accessdb/README.md) | Its own Go module: the accounts in an SQLite file, beside your app's own tables |
| [`access/accesswire`](accesswire/README.md) | Its own Go module: the guard of an httpwire API table over the gate, with a test kit |
| [`@cplieger/access`](web/README.md) | The browser client for `accesshttp`'s routes |

## Install

```sh
go get github.com/cplieger/access@latest
```

For the browser client:

```sh
npm install @cplieger/access@dev @cplieger/httpwire@dev
```

## Usage

This service mounts every route under `/api/auth` and guards one route of its own. It uses the in-memory test store; yours is your implementation of `account.Store`.

```go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
)

func main() {
	ctx := context.Background()
	store := accesstest.NewMemStore() // use your database-backed account.Store here

	authn, err := access.New(account.AuthStore(store), access.Config{
		Cookie: access.CookieConfig{Name: "myapp_session"}, // a name of your app's own
	})
	if err != nil {
		log.Fatal(err)
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		log.Fatal(err)
	}
	limiter, err := ratelimit.New(ctx, ratelimit.DefaultConfig())
	if err != nil {
		log.Fatal(err)
	}

	svc, err := account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		Rules:         func(context.Context, account.Tx) (account.Rules, error) { return account.Rules{}, nil },
		FailureKey:    loadKey("failure.key"),
	})
	if err != nil {
		log.Fatal(err)
	}

	routes, err := accesshttp.New(accesshttp.Config{
		Account:    svc,
		Errors:     writeError,
		Prefix:     "/api/auth",
		OIDCPrefix: "/api/auth/oidc",
		SignInPath: "/login",
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	for path, h := range accesshttp.ByPath(routes.Routes()) {
		mux.Handle(path, h) // by path: access answers a wrong method itself
	}
	app, err := gate.New(gate.Config{Authenticator: authn, Errors: writeError, Origins: svc.Origins},
		[]gate.Route{{Name: "me", Method: http.MethodGet, Path: "/api/me", Class: gate.Session}},
		map[string]http.Handler{"me": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, _ := gate.Principal(r.Context()) // the session the gate admitted
			_ = json.NewEncoder(w).Encode(map[string]string{"user": p.User.Username})
		})})
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/api/", app)
	log.Fatal(http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", mux))
}

// writeError renders every refusal in the app's own JSON envelope.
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

// loadKey reads a 32-byte key the app generated once with access.GenerateSealerKey.
func loadKey(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return b
}
```

The service ends TLS itself, so the default resolver reads each request as secure. Behind a TLS proxy, set `Config.ClientAddr` instead ([Authenticator configuration](docs/configuration.md#authenticator-configuration)): a request your resolver reads as plain HTTP is refused, and [HTTPS only](docs/plain-http.md) explains what such a request still gets.

The gate serves `/api/me` to a signed-in session only, and answers every other request under `/api/` itself. The handler reads the request's `Principal`, which names the user, the method that authenticated it, and the session or key behind it. The `Authenticator` reads the session cookie first, then a verifier you add as `Config.Verifier`, then an `Authorization: Bearer` API key. [Guarding your own routes](docs/gate.md) explains the route classes, the codes and how to mount the gate.

The service wires no passkeys and no OIDC, so its binary links neither the `webauthn` nor the `oidc` package, and a route that would run a passkey ceremony or an OIDC flow answers `auth_passkeys_unavailable` or `auth_oidc_unavailable`. Set `Rules.Passkeys` to `webauthn.Method(rp)`, or `Rules.OIDC` to `oidc.Method(provider)`, to add one ([Account service](docs/configuration.md#account-service)).

Neither `accesshttp` nor the gate writes an error body itself: every refusal reaches your `ErrorWriter` as an `access.Error` with a stable `Code` and `Reason`, so the envelope is yours. You may mount any subset of the auth routes. [Configuration](docs/configuration.md#http-handlers) explains both.

## API

- `access`: `New` builds the `Authenticator` that returns a `Principal`, with the refusal types `Error`, `Code` and `ErrorWriter`, the `Hasher`, the token generators, `Secret`, `Hash` and `Sealer`.
- `access/gate`: `New` builds a `Gate` from a `Config` and a table of `Route` values, `Principal` reads the admitted caller, and `Codes` and `MountCodes` list the codes a route can answer.
- `account`: `New` builds the `Service` that runs every operation over your `Store`, and `Actor` names who performs each operation.
- `accesshttp`: `New` builds the `Handler` whose `Route` values carry each operation, and the request and view types are its wire format.
- `ratelimit` and `totp`: the `Limiter`, and `Match` with the secret and URI helpers.
- `webauthn` and `oidc`: `New` and `NewProvider` build the `RelyingParty` and the `Provider`, and `Method` wires each into `account.Config`.
- `accesstest`: `MemStore`, the `IdP` fake and `StoreContract`.

The full reference is on [pkg.go.dev](https://pkg.go.dev/github.com/cplieger/access).

## The limits on guessing

- The rate limiter counts failed attempts per IP address and per account. Its limits are exact for the `MaxEntries` keys each dimension used most recently, 10,000 by default. Past that, `MaxEntries` bounds its memory, not a spray of new keys, and the [rate limiter](docs/configuration.md#rate-limiter) section names what bounds each route.
- The durable failure cap bounds what such a spray gets: at most 100 consecutive password guesses at each account, counted in your store before the password is checked, so a restart does not reset it.
- These are the library's own bounds. It makes no claim of conformance to a password-guessing standard.

## Security

access hardens the building blocks, and the security of your service depends on how you wire them.

- Each password hash has its own random salt. Password hashes, API keys and tokens are compared in constant time.
- The default cookie carries the `__Host-` prefix with the Secure, HttpOnly and SameSite=Lax attributes, `Path=/` and no `Domain`, on every request.
- API keys are read from the `Authorization: Bearer` header only, never from a URL query parameter.
- Every unsafe-method route checks that the request came from your app's own origin itself, whatever your own middleware does: `Sec-Fetch-Site: same-origin`, or an `Origin` that exactly matches one of your configured origins.
- `Config.Bypass` grants a synthetic admin user, whose ID is 0 and names no stored user, to every request while its callback returns true. `account` refuses every write made under it. Keep it off in production.
- When hosts you do not control share your relying-party domain, keep the default exact origin. [Passkeys](docs/webauthn.md#the-origin-policy) explains `AllowSubdomains` and `Origins`.
- Three rules stay with you. Guard every route of your own with `access/gate`, set `ClientAddr.Secure` from where TLS ends ([Authenticator configuration](docs/configuration.md#authenticator-configuration)), and keep the store contract. [Implementing the store](docs/storage.md) states the contract, and `accesstest.StoreContract` checks it.
- Fuzz targets cover password hashes and checks, cookie settings, API keys, opaque tokens, sealed values, display names, redirect paths, the JSON body decoder, OIDC claims, ID tokens, discovery documents and key sets, the rate limiter, TOTP codes and URIs, temporary-password and recovery-code input, and WebAuthn origins, stored credentials, and registration and sign-in responses.
- A model-based property test runs random sequences of account operations and checks the owner, temporary-password, session and key rules after each. Tests run setup, password, temporary-password, TOTP, recovery-code, API-key and single sign-on flows, tampered tokens and cookies and a token endpoint that repeats its request in its error included, and check that no log record, error, event or stored security-log entry holds a secret they used, in clear or escaped, hex or base64.
- The cryptography has had no independent third-party audit.

Report a vulnerability privately through the [security policy](https://github.com/cplieger/.github/blob/main/SECURITY.md), not in a public issue.

## Unsupported by design

These are left out on purpose. [Non-goals](docs/non-goals.md) gives the reason for each and what to use instead.

- Several processes over one store. Every read-check-write decision runs inside one store transaction, but the rate limiter's windows, the pending passkey ceremonies and the pending sign-ins and enrolments live in the process, so run one process per store.
- Page rendering. The browser client renders nothing.
- A CSRF token, because every unsafe route refuses a request that does not prove it came from your app's own origin, without needing one.
- The provider's tokens for your app's own calls, a registry of several providers and back-channel logout.
- WebAuthn metadata-service verification, attestation conveyance and filtering authenticators by AAGUID.
- Roles, groups of rights and rights on single objects. A user and a key have a flat list of rights your app names, and `Principal.May` answers for one of them.
- Encrypting or signing the session cookie, because it holds only a random token.
- A code by SMS or email as a second factor, and a sign-in by an emailed link. A link by mail gives a new password, after the second factor, and never a session ([Mail](docs/mail.md)).

## Documentation

- [Security standard for apps built on access](docs/app-security-standard.md) sets the rules every app built on access follows, with the standard each rests on and the API that implements it, and ends with a reviewer checklist.
- [Guarding your own routes](docs/gate.md) explains the gate's route classes, matching, codes, challenge and audit events.
- [Guarding an httpwire table](docs/accesswire.md) explains how `access/accesswire` decides each row and what its test kit holds.
- [The settings of the sign-in](docs/signin-settings.md) adds a page to your app for its address and for how long somebody stays signed in.
- [Configuration](docs/configuration.md) lists every setting and default, the session cookie, the rate limiter's limits, the key permissions and the HTTP handlers' error contract.
- [HTTPS only](docs/plain-http.md) says what a request without TLS still gets, how an admin keeps a way in while the proxy is down, and what a sign-in screen learns.
- [Passwords, sessions and tokens](docs/primitives.md) covers each building block in detail, and how a long wait, a stream or a WebSocket is held and ends with its credential ([held requests](docs/primitives.md#held-requests)).
- [Implementing the store](docs/storage.md) explains the transaction boundary, the store contract and what each write costs.
- [The security log](docs/security-log.md) lists what is logged, how long it is kept, and who can read it.
- [The lines in your app's log](docs/log-lines.md) names every line, with an alert rule for somebody who tries passwords.
- [Passkeys](docs/webauthn.md) explains how ceremonies check origins and what registration requires.
- [OIDC sign-in](docs/oidc.md) explains the sealed flow cookie, the link, step-up and invite checks and the limits on outbound calls.
- [Second factors and temporary passwords](docs/totp.md) covers authenticator apps, the recovery code and an admin's ways to let a person back in.
- [Mail](docs/mail.md) lets people get a new password by a link, and says what goes out and to whom.
- [Commands on the server](docs/server-commands.md) let whoever runs the server give somebody a way back in, and say what to do when a disk was set back.
- [Identity and single sign-on](docs/identity.md) explains owners, the SSO mode, linking and offboarding.
- [Upgrading between dev releases](docs/migrating.md) gives the steps for each dev release that changes the API, newest first.
- [Migrating from auth v6](docs/migration-v7.md) lists every change and its replacement.
- [Non-goals](docs/non-goals.md) gives the reason for each feature left out.

## Contributing

Issues and pull requests are welcome. The [shared contributing rules](https://github.com/cplieger/.github/blob/main/CONTRIBUTING.md) apply.

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

Apache-2.0. See [LICENSE](LICENSE). Third-party attributions are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
