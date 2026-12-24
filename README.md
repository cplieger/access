# access

[![Go Reference](https://pkg.go.dev/badge/github.com/cplieger/access.svg)](https://pkg.go.dev/github.com/cplieger/access) [![Go version](https://img.shields.io/github/go-mod/go-version/cplieger/access)](https://github.com/cplieger/access/blob/main/go.mod) [![Mutation](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/access/badges/mutation.json)](https://github.com/cplieger/access/issues?q=label%3Agremlins-tracker)

access is the sign-in of a self-hosted Go app: people and API keys, one list of permissions for both, passwords, authenticator apps, passkeys, a login service of your own such as Authentik, and the ways back in. It keeps the accounts in a file of its own and brings its calls to your app's API. A person can use all of it from a page, an agent from a key, and the server's owner from the command line.

**Early test version.** Names, behaviour and the stored file still change. No person outside the project has examined it yet: put nothing real behind it.

**Start with [door](door/README.md),** the package an app uses. Its page covers setting it up, the first start without a page, who may do what, and what to do after a lost phone, a lost password, a restore or a lost key file.

## Packages

| Package | What it does |
| --- | --- |
| [`door`](door/README.md) | The sign-in of an app, whole: accounts, permissions, keys, sessions, settings, the log |
| `rights` | Who may do what, and who may give it to whom. It stores nothing |
| `onetime` | One-time codes that are typed into the password field |
| `puzzle` | A little work for unknown browsers before a password is looked at |
| `access` | Password hashing (Argon2id), random secrets, cookies, names, origins |
| `totp` | Codes of authenticator apps (RFC 6238) |
| `webauthn` | Passkeys, as the relying party ([what is checked](docs/webauthn.md)) |
| `oidc` | Signing in with a login service, OpenID Connect ([what is checked](docs/oidc.md)) |
| `accesstest` | A login service and a passkey device made of software, for tests |

An app needs only `door`. The others are its parts; use them alone when you build a sign-in of your own.

## What it holds to

- Nothing is allowed unless somebody gave it, and nobody gives what they do not hold.
- Everything is decided inside the save that changes it, on what is stored at that moment.
- A secret is stored as a hash, or sealed with a key that lies outside the file. Copies are the exception, so that a new machine needs no old key.
- An answer never says whether an account exists or pauses.
- What somebody can do from a page they can do by a call; only a person's own password, second factor and passkeys are for people alone.

It runs on Linux, reads no environment variables and sends nothing anywhere, except to the login service you name. [Non-goals](docs/non-goals.md) says what is left out on purpose. [Security rules for apps](docs/app-security-standard.md) is one page for whoever builds an app on it.

## Contributing

Issues and pull requests are welcome. The [shared contributing rules](https://github.com/cplieger/.github/blob/main/CONTRIBUTING.md) apply.

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

Apache-2.0. See [LICENSE](LICENSE). Third-party attributions are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
