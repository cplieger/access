# The security model

This page says what access protects and how, what the limits on guessing are, and how it is tested. It is for a developer who decides whether to trust it, and for a reviewer of an app built on it. What your app has to do is in the [security standard for apps](app-security-standard.md).

## What a stolen store gives away

Treat a copy of the store as private. It tells who your people are: mail addresses, names, rights, IP addresses, browsers and the security log. It holds nothing that signs somebody in as it stands:

- **Passwords** are hashed with Argon2id, each with a salt of its own. The parameters are OWASP's unless you set others ([Password hasher](configuration.md#password-hasher)).
- **Session tokens** are 256 random bits. The store has their SHA-256 hash, and that of the value a cookie is given when it is renewed.
- **API keys and mailed links** are stored as hashes. Of a key the store also has the first and the last letters, so that a list can show which one it is.
- **Secrets of authenticator apps** are sealed with AES-256-GCM under your app's key file, which lies apart from the store. So is what a login service gives for asking about a person later.
- **Cookies that carry state** are sealed too, under a key of the running app unless you give one ([What access seals](primitives.md#what-access-seals)).

In a log, a `masked.Secret` and an `access.Hash` print as redacted, and `account` takes and returns credentials as these. The JSON types of `accesshttp` and what `ReadCookie` returns are plain text, so never log those.

## Guessing

- **The limiter** counts failed tries for each IP address and for each account. An address over its limit is refused before a password is hashed. An account over its limit answers like a wrong password, so that nobody learns that others have tried. Its counts are exact for the `MaxEntries` addresses and accounts used last, 10,000 of each by default. Past that it bounds its own memory, not a spray from new addresses ([Rate limiter](configuration.md#rate-limiter)).
- **The cap in your store** bounds such a spray. After 100 wrong tries in a row at one account and method, no browser the account does not know can use that method there, until the person sets it anew. A try is counted before the password is checked, and a restart does not reset the count.
- **A browser somebody has signed in on** is known and has a count of its own, so a stranger's guesses do not lock the person out there. Ten wrong tries in a row make it a new browser again. Each person sees their browsers in a list and can forget each.
- **A name nobody has** costs the same hashing as a wrong password.
- **Hashing** draws on a `HashBudget`, which bounds the memory that Argon2 holds at once. Give every `Hasher` of your app the same one. Without it each has its own, with room for four passwords at a time.

These are the library's own limits. It claims no conformance to a standard on password guessing.

## Signing in

- A password of somebody with an authenticator app signs nobody in by itself. A code or a passkey is asked before a session exists. Under `RequireSecondFactor` everybody who signs in with a password proves a second factor or sets one up.
- Whoever forgot their password gets a temporary one from an admin, which works once, or a link by mail if your app sends mail. A second factor they have is still asked. With mail on, a mailbox alone therefore opens an account that has no second factor.
- Whoever lost their second factor uses their recovery code, or an admin takes the factor away.
- A passkey is accepted from your app's exact origin by default. Keep that default if hosts you do not control share your domain ([The origin policy](webauthn.md#the-origin-policy)).
- Single sign-on sends a PKCE S256 challenge and checks the nonce of the ID token. What it has to remember meanwhile is in a sealed cookie, so your store holds nothing of a sign-in that nobody finishes.

## Requests

- The session cookie has the `__Host-` prefix and the attributes Secure, HttpOnly and `Path=/`, and no `Domain`. It is SameSite=Lax by default.
- A POST, PUT, PATCH or DELETE to a route of access, or to one of yours that the gate opens to a session, proves that it came from your app's own pages: `Sec-Fetch-Site: same-origin`, or an `Origin` equal to one of yours. Your own middleware cannot switch that off. A program that sends an API key needs neither where the route takes keys.
- The return from a login service is the one request that another site may start. Its sealed cookie ties it to the browser that began.
- People sign in over HTTPS alone. An API key may come over HTTP from the home network where `access.Config.PlainKeys` allows it, which is off by default ([An API key at home](plain-http.md#an-api-key-at-home)).
- An API key is read from `Authorization: Bearer` alone, never from an address.
- Hashes of passwords, keys and tokens are compared in constant time.
- `access.Config.Bypass` stands for an owner with the ID 0, who is nobody in the store. `account` refuses every change made under it, and the gate's rows for a session or a key refuse it too.

## Rights and keys

- A person or a key has a flat list of rights that your app names. A key uses a right only while its person has it too.
- A change to an account that is made with a key names the key in the security log. The key, and each account it made, keep the whole line of keys above them. What a key does on your own routes is yours to log.
- A key can get a new secret and stay the same key. The old secret works until the new one is first used, and for one hour at most by default. So programs that share a key have to change over together.

## The record

Sign-ins and changes of credentials, keys, rights and accounts write an entry into the security log in the same transaction. A lock gets its entry from the next sweep, or when the person sets the method anew. [The security log](security-log.md) says what it leaves out, such as a failed try or a new name for a passkey.

## How it is tested

- **Against the specifications.** access checks passkeys, ID tokens and authenticator codes with its own code. Its tests cite the section they check and run the examples that the specifications publish. The exchange of a single sign-on is `golang.org/x/oauth2`'s.
- **With random input.** Fuzz tests feed it passwords and their hashes, cookies, API keys, one-time tokens, the keys of the limiter, display names, redirect addresses, JSON bodies, ID tokens, discovery documents and key sets, authenticator codes, temporary passwords and recovery codes, and what a passkey answers.
- **With random order.** A model-based test runs random sequences of operations and checks after each that the rules on owners, temporary passwords, sessions and keys hold.
- **For leaks.** Tests go through setup, passwords, temporary passwords, authenticator apps, recovery codes, API keys and single sign-on, with changed tokens and cookies among them, and with a login service that repeats the request in its error. They check that no log line, error, event or log entry holds a secret that was used, in clear, escaped, as hex or as base64.
- **Stores.** `accesstest.StoreContract` runs the same tests against the SQLite store and against one you write.

Nobody from outside has audited the cryptography.
