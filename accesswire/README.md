# access/accesswire

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access/accesswire.svg)](https://pkg.go.dev/github.com/cplieger/access/accesswire) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access?filename=accesswire%2Fgo.mod)](https://github.com/cplieger/access/blob/dev/accesswire/go.mod)

There is no stable release yet. The API can change between `-dev` releases.

access/accesswire guards a Go app's [httpwire](https://github.com/cplieger/go/tree/dev/httpwire) API table with access. A `Public` row runs anonymously and reads no credential. Every other row admits the sessions and API keys that access's gate admits for it, and refuses any other principal, a custom verifier's or access's development bypass. A write's origin is checked by httpserver's gate, which checks each write carrying a cookie its credential names list, the session cookie among them, and every write when they set `EveryWrite`. So an API key write gets no origin check unless they set it ([Cross-origin writes](https://github.com/cplieger/access/blob/dev/docs/accesswire.md#cross-origin-writes)).

It is its own Go module inside the access repository, so an app that uses access without httpwire does not download httpwire. It depends on [access](https://github.com/cplieger/access), httpwire and [errcode](https://github.com/cplieger/go/tree/dev/core/errcode), and on their own dependencies as `go.mod` lists them. Its package `signin` also uses `access/accessdb`, [sqlitestore](https://github.com/cplieger/go/tree/dev/sqlitestore) and [storewire](https://github.com/cplieger/go/tree/dev/storewire), which only an app that imports it compiles. It is licensed under Apache-2.0.

## Why use it

access/accesswire is built for an app that declares its API in httpwire and keeps its accounts in access.

- Every row but a `Public` one is decided by access's gate, with the class table and refusal codes of `access/gate`.
- The guard lists the codes each row can answer, and `Specs` gives each one's catalog entry from access's own code table.
- Each admitted request names its principal: `session:<id>` or `key:<id>`.
- A person-only action asks for a recent sign-in, and four actions ask for a recent full sign-in.
- The guard records the refusals of `Admit` and `Person`, and each 403 after admission that httpwire hands its `Refused`, through `Config.Audit` the way access's gate records its own.
- `signin` is a settings page for the app's address and for how long somebody stays signed in ([The settings of the sign-in](https://github.com/cplieger/access/blob/dev/docs/signin-settings.md)).
- `accesswiretest` gives an app's tests a guard over fixture accounts and the code each credential gets on each row.

Consider `access/gate` alone if your app routes its API without httpwire.

## Install

```sh
go get github.com/cplieger/access/accesswire@latest
```

## Usage

`accounts` is your `account.Service`, whose list of rights has every name your rows ask for in their `Scope`, and `areas`, `endpoints`, `bindings`, `openapiJSON` and `keyRate` are your table's area descriptions, rows, handlers, document and key-rate limiter.

```go
guard, err := accesswire.New(accesswire.Config{Accounts: accounts})
if err != nil {
	return err
}
catalog, err := httpwire.NewCatalog(accesswire.Specs())
if err != nil {
	return err
}
table := &httpwire.Table{Prefix: "/api", Catalog: catalog, Schemes: guard.Schemes(), Areas: areas, Endpoints: endpoints}
api, err := httpwire.New(table, bindings,
	httpwire.WithGuard(guard), httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

`ExampleNew` in `example_test.go` runs this over a test account service, and `go test` keeps it true. Pass your own catalog entries to `httpwire.NewCatalog` after `accesswire.Specs()`. Serve `api` behind httpserver's `HTTPSGate`, whose `GateConfig.CredentialNames` is built from `table.CredentialNames()` merged with your own names.

In a test, `rights` is your app's list, `accesswiretest.Guard(t, rights)` is a guard over fixture accounts, `accesswiretest.Credentials(t, rights)` presents each of them, and `accesswiretest.Expect` is the code the guard answers each one on a row. httpwire's access matrix serves every row of your table as each credential and holds each answer to `Expect`:

```go
httpwiretest.AccessMatrix(t, table, accesswiretest.Guard(t, rights), accesswiretest.Credentials(t, rights), accesswiretest.Expect,
	httpwire.WithSchema(openapiJSON), httpwire.WithKeyRate(keyRate),
	httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) }))
```

## API

- `New` builds a `Guard` from a `Config`. A `Guard` is an `httpwire.Guard`, `ShapeGuard`, `PersonGuard` and `RefusalAuditor`, `MayRead` and `PersonOf` say what a page that stays open may hear of, and `Schemes` answers the table schemes `SchemeSession` and `SchemeKey`.
- `SetupAccess` and `SetupScheme` make a row that runs in the first setup, for the setup code alone.
- `Guard.Routes` answers access's own routes as an adapter of your table, and `RouteSpecs` the catalog entries of their codes ([access's own routes](../docs/accesswire.md#accesss-own-routes)).
- `Specs` is the catalog entry of every code a `Guard` answers, and `Principal` reads the access principal of an admitted request.
- `accesswiretest` holds `Guard`, `Credentials` and `Expect`.

The full reference is on [pkg.go.dev](https://pkg.go.dev/github.com/cplieger/access/accesswire).

## Documentation

- [Guarding an httpwire table](https://github.com/cplieger/access/blob/dev/docs/accesswire.md) explains how each row is decided, what each principal reports, and the test kit's accounts.

## Contributing

Issues and pull requests are welcome. The [shared contributing rules](https://github.com/cplieger/.github/blob/main/CONTRIBUTING.md) apply.

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

Apache-2.0. See [LICENSE](LICENSE).
