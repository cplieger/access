# access

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access.svg)](https://pkg.go.dev/github.com/cplieger/access) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access)](https://github.com/cplieger/access/blob/main/go.mod) [![Mutation](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/access/badges/mutation.json)](https://github.com/cplieger/access/issues?q=label%3Agremlins-tracker)

There is no stable release yet. The API can change between `-dev` releases.

access gives your Go web app its sign-in: passwords, passkeys, authenticator apps, single sign-on, sessions, invitations and API keys.

It runs inside your app, with no second server. You mount its JSON routes on your own mux and build your pages with its typed browser client. The accounts live in an SQLite file that [`access/accessdb`](accessdb/README.md) keeps, or in a store you write. It supports Linux only, depends on two modules of [cplieger/go](https://github.com/cplieger/go) and four of `golang.org/x`, and is licensed under Apache-2.0.

## Why use it

access is built for a self-hosted app on one server, which a family, a club or a small team signs in to.

- After 100 wrong passwords in a row an account's password is locked for browsers it does not know. Its owner still gets in from a known one.
- A stolen store lets nobody in by itself. It holds hashes of passwords, session tokens and API keys, and sealed authenticator secrets.
- A sign-in, or a change to an account, is saved together with its entry in the security log.
- People join by an invitation, or sign themselves up if you allow it. Who forgot their password gets a link by mail.
- Your app names its own rights, such as `read` or `settings`. A key never does more than its person.

Consider [Authboss](https://github.com/aarondl/authboss) if you want the HTML pages too, and [Ory Kratos](https://github.com/ory/kratos) if you want identity as a server of its own.

## Install

```sh
go get github.com/cplieger/access@latest
```

For the browser client:

```sh
npm install @cplieger/access@dev @cplieger/httpwire@dev
```

## Usage

This app has the sign-in and one route of its own, which answers a signed-in person alone. Save it as `main.go` in a module of your own, which `go mod init example.com/notes` makes in an empty folder.

```go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
)

func main() {
	ctx := context.Background()
	store := accesstest.NewMemStore() // for a first look; accessdb keeps the accounts on disk

	authn := must(access.New(account.AuthStore(store), access.Config{
		Cookie: access.CookieConfig{Name: "notes_session"}, // a name of your app's own
	}))
	svc := must(account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        must(access.NewHasher(access.HasherConfig{})),
		Limiter:       must(ratelimit.New(ctx, ratelimit.DefaultConfig())),
		Rules:         func(context.Context, account.Tx) (account.Rules, error) { return account.Rules{}, nil },
	}))
	auth := must(accesshttp.New(accesshttp.Config{
		Account: svc, Errors: refuse,
		Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", SignInPath: "/login",
	}))

	mux := http.NewServeMux()
	for path, h := range accesshttp.ByPath(auth.Routes()) {
		mux.Handle(path, h)
	}
	mux.Handle("/api/", must(gate.New(
		gate.Config{Authenticator: authn, Errors: refuse, Origins: svc.Origins},
		[]gate.Route{{Name: "me", Method: http.MethodGet, Path: "/api/me", Class: gate.Session}},
		map[string]http.Handler{"me": http.HandlerFunc(me)},
	)))

	code := must(svc.IssueSetupToken(ctx, account.OutOfBand("first start"), 0))
	fmt.Println("Setup token:", code.Reveal()) // here alone: your app prints it by a command on the server
	log.Fatal(http.ListenAndServeTLS("localhost:8443", "cert.pem", "key.pem", mux))
}

// me runs for a signed-in person alone: the gate has refused everybody else.
func me(w http.ResponseWriter, r *http.Request) {
	p, _ := gate.Principal(r.Context())
	_ = json.NewEncoder(w).Encode(map[string]string{"user": p.User.Username})
}

// refuse writes every refusal, in your app's own form.
func refuse(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code": e.Code, "detail": e.Detail, "reason": e.Reason, "fields": access.FieldViews(e.Fields),
	})
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
```

Make a certificate for `localhost` and start the app. It prints a setup token:

```sh
go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" --host localhost
go run .
```

In a second terminal, be the first person with that token, and ask who you are:

```sh
curl --cacert cert.pem -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/setup/password \
  --json '{"token":"THE TOKEN","username":"alice@example.com","password":"seven green kettles sing"}'
curl --cacert cert.pem -b cookies https://localhost:8443/api/me
```

The last answer is `{"user":"alice@example.com"}`. Without the cookie it is `auth_required`.

What most apps add next:

- Accounts that stay, API keys, authenticator apps and commands on the server: [A whole small app](docs/first-app.md) has them in one program to copy. In the example above the people end with the app, so each start is a first one.
- Pages: the [browser client](web/README.md) has a call for each route, and for passkeys.
- Passkeys, single sign-on and a required second factor: set them in the `account.Rules` you return ([Account service](docs/configuration.md#account-service)).
- A reverse proxy in front: set `access.Config.ClientAddr`, so that access knows who asks and whether they came by HTTPS ([Authenticator configuration](docs/configuration.md#authenticator-configuration)).

## API

- `access` reads who a request comes from, and has the password hasher, the tokens, the cookies and the refusal codes.
- `access/account` runs every operation on people, sign-ins, keys and invitations over your store, and keeps the security log.
- `access/accesshttp` serves these operations as JSON routes, of which you mount what you need.
- `access/gate` guards your own routes by one table that says who may call each.
- `access/webauthn`, `access/oidc` and `access/totp` are passkeys, single sign-on and authenticator apps, and `access/ratelimit` is the limits on failed tries.
- `access/accessadmin` has the commands on your server for the day nobody can sign in, and `access/mailsend` hands mails to your mail server.
- `access/accesstest` has an in-memory store, a software passkey, a test login service, and tests for a store you write.
- [`access/accessdb`](accessdb/README.md) and [`access/accesswire`](accesswire/README.md) are Go modules of their own: accounts in SQLite, and the guard for an API on [httpwire](https://github.com/cplieger/go/tree/dev/httpwire).
- [`@cplieger/access`](web/README.md) is the browser client.

The full reference is on [pkg.go.dev](https://pkg.go.dev/github.com/cplieger/access).

## Security

access hardens the parts, and your app decides whether they hold together. Four things are yours:

- Guard every route of your own with `access/gate`. Without a guard, a route answers anybody.
- Behind a proxy, let `ClientAddr` report a request as secure only where TLS really ended ([Authenticator configuration](docs/configuration.md#authenticator-configuration)).
- Keep the promises of the store if you write one. `accesstest.StoreContract` tests them ([Implementing the store](docs/storage.md)).
- Leave `access.Config.Bypass` unset in production. While its callback returns true, every HTTPS request counts as an owner's.

People sign in over HTTPS alone. An API key may come over HTTP from the home network if your app allows it ([HTTPS only](docs/plain-http.md)). A change that rides on a session is refused when another site's page sends it.

Run one process per store, because the limits on guessing and half-finished sign-ins live in memory.

Nobody from outside has audited the cryptography. [The security model](docs/security-model.md) says what protects what, what the limits on guessing are, and how it is tested. Report a vulnerability privately through the [security policy](https://github.com/cplieger/.github/blob/main/SECURITY.md), not in a public issue.

## Unsupported by design

[Non-goals](docs/non-goals.md) gives the reason for each and what to use instead.

- Pages: the browser client draws nothing.
- Several processes over one store.
- Roles, groups of rights, and rights on single objects.
- A code by SMS or mail as a second factor, and a sign-in by a mailed link.
- Several single sign-on providers at once, and their tokens for your app's own calls.
- Rules about which makes of authenticator may be used.

## Documentation

To build with it:

- [A whole small app](docs/first-app.md)
- [Configuration](docs/configuration.md)
- [Guarding your own routes](docs/gate.md)
- [Guarding an httpwire table](docs/accesswire.md)
- [The settings of the sign-in](docs/signin-settings.md)
- [Implementing the store](docs/storage.md)
- [Upgrading between dev releases](docs/migrating.md)
- [Migrating from auth v6](docs/migration-v7.md)

How each part works:

- [Passwords, sessions and tokens](docs/primitives.md)
- [Passkeys](docs/webauthn.md)
- [Sign-in through a login service](docs/oidc.md), and [what access checks there](docs/oidc-checks.md)
- [Second factors and temporary passwords](docs/totp.md)
- [Identity and single sign-on](docs/identity.md)
- [Mail](docs/mail.md)
- [HTTPS only](docs/plain-http.md)

To run and judge it:

- [Commands on the server](docs/server-commands.md)
- [The security log](docs/security-log.md)
- [The lines in your app's log](docs/log-lines.md)
- [The security model](docs/security-model.md)
- [Security standard for apps built on access](docs/app-security-standard.md)
- [Security standard for our own apps](docs/our-apps-standard.md), advice for everybody else
- [Non-goals](docs/non-goals.md)

## Contributing

Issues and pull requests are welcome. The [shared contributing rules](https://github.com/cplieger/.github/blob/main/CONTRIBUTING.md) apply.

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

Apache-2.0. See [LICENSE](LICENSE). Third-party attributions are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
