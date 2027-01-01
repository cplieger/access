# The security model

This page says what access protects and how, which limits are exact, and how it is tested. It is for a developer who decides whether to trust it, and for a reviewer of an app built on it. What your app has to do is in the [security standard for apps](app-security-standard.md).

## What a stolen store gives away

- **Passwords** are hashed with Argon2id at OWASP's parameters, each with a salt of its own ([Password hasher](configuration.md#password-hasher)).
- **Session tokens** are 256 random bits. The cookie holds the token alone, and the store its SHA-256 hash.
- **API keys and mailed links** are stored as hashes too.
- **Secrets of authenticator apps** are sealed with AES-256-GCM under your app's key file, which lies apart from the store. So is what a login service gives for asking about a person later. The cookies that carry state are sealed in the same way ([What access seals](primitives.md#what-access-seals)).
- **In a log** a credential prints as redacted, because it is a `masked.Secret` or an `access.Hash` from the moment it is read.

## Guessing

- The limiter counts failed tries for each IP address and for each account, and a request over a limit is refused before its password is hashed. Its counts are exact for the `MaxEntries` addresses and accounts used last, 10,000 of each by default. Past that, `MaxEntries` bounds its memory and not a spray from new addresses ([Rate limiter](configuration.md#rate-limiter)).
- What bounds such a spray is the cap in your store. After 100 wrong tries in a row at one account and method, no browser the account does not know can use that method there, until the person sets it anew. The count is written before the password is checked, and a restart does not reset it.
- A browser somebody has signed in on is known and has a count of its own, so a stranger's guesses do not lock the person out there. Ten wrong tries in a row make it a new browser again. Each person sees their browsers in a list and can forget each.
- An unknown name costs the same hashing as a wrong password, so the time of an answer does not tell who has an account.
- Hashing draws on a `HashBudget`, which bounds the memory that Argon2 holds at once. Give every `Hasher` of your app the same one. Without it each has its own, room for four passwords at a time.

These are the library's own limits. It claims no conformance to a standard on password guessing.

## Signing in

- A password of somebody with an authenticator app signs nobody in by itself. A code or a passkey is asked before a session exists. Under `RequireSecondFactor` everybody who signs in with a password proves a second factor or sets one up.
- Whoever has lost a factor gets back in with a recovery code, or with a temporary password from an admin that works once.
- A passkey is accepted from your app's exact origin. If hosts you do not control share your domain, keep that default ([The origin policy](webauthn.md#the-origin-policy)).
- Single sign-on sends a PKCE S256 challenge and checks the nonce of the ID token. What it has to remember meanwhile is in a sealed cookie, so the server stores nothing for a sign-in that nobody finishes.

## Requests

- The session cookie has the `__Host-` prefix and the attributes Secure, HttpOnly, SameSite=Lax and `Path=/`, and no `Domain`.
- Every route of access that changes something proves that the request came from your app's own pages: `Sec-Fetch-Site: same-origin`, or an `Origin` equal to one of yours. Your own middleware cannot switch that off.
- An API key is read from `Authorization: Bearer` alone, never from an address.
- Keys, tokens and hashes are compared in constant time.
- `Config.Bypass` stands for an admin with the ID 0, who is nobody in the store. `account` refuses every change made under it.

## Rights and keys

- A person or a key has a flat list of rights that your app names. A key never does more than its person, and what it does is recorded with the whole line of keys that made it.
- A key can get a new secret and stay the same key. The old secret works for a short time beside the new one, so a program can change over.

## The record

Sign-ins and changes of credentials, keys, rights and accounts write an entry into the security log in the same transaction. A lock gets its entry from the next sweep. [The security log](security-log.md) says what it leaves out, such as a failed try or a new name for a key.

## How it is tested

- **Against the specifications.** The code for passkeys, single sign-on and authenticator codes is access's own. Its tests cite the section they check and run the vectors that the specifications publish.
- **With random input.** Fuzz tests feed it passwords and their hashes, cookies, API keys, one-time tokens, display names, redirect addresses, JSON bodies, ID tokens, discovery documents and key sets, authenticator codes, temporary passwords and recovery codes, and what a passkey answers.
- **With random order.** A model-based test runs random sequences of operations and checks after each that the rules on owners, temporary passwords, sessions and keys hold.
- **For leaks.** Tests go through setup, passwords, temporary passwords, authenticator apps, recovery codes, API keys and single sign-on, with changed tokens and cookies among them. They check that no log line, error, event or log entry holds a secret that was used, in clear, escaped, as hex or as base64.
- **Stores.** `accesstest.StoreContract` runs the same tests against the SQLite store and against one you write.

Nobody from outside has audited the cryptography.
