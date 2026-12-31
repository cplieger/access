# @cplieger/access

There is no stable release yet. The API can change between `-dev` releases.

`@cplieger/access` is the browser half of [cplieger/access](https://github.com/cplieger/access): a typed client for the JSON routes the Go package `accesshttp` serves, with the passkey ceremonies, OIDC redirects and step-up flow those routes expect. Every response is validated against the server's wire types before your code sees it.

## Install

```sh
npm install @cplieger/access@dev @cplieger/httpwire@dev
```

The package ships TypeScript source as ES modules. Its one peer dependency is `@cplieger/httpwire` (1.0.0-dev.6 or later), whose `parseInstant` checks every instant in a body; it needs no `@cplieger/reactive`, and it runs as well over a transport you write on plain `fetch`. Its tests install the packed package with that one peer and nothing else, and run it against the real `accesshttp` routes. The usage below builds its transport with `@cplieger/reactive`'s `createFetch`; to follow it as written, install that too (`npm install @cplieger/reactive@dev`). The client sends through the transport you pass as `fetch`: an `@cplieger/reactive/fetch` instance from `createFetch`, so your credentials mode and error hook apply to every call, or any object whose `requestRaw(method, path, options)` resolves an `AuthResult` and never rejects for a failed request (`AuthTransport`). The client hands the transport an absolute URL, so build the transport with no `baseUrl`. Each view keeps an instant as the server's RFC 3339 text: compare or format one through httpwire's `parseInstant`, which answers its Unix milliseconds and throws a `SyntaxError` on any other text, never as text.

## Usage

Create one client with the same prefixes you gave `accesshttp.Config`:

```ts
import { createFetch } from "@cplieger/reactive/fetch";
import { createAuthClient, signInWithPasskey, withStepUp } from "@cplieger/access";

const auth = createAuthClient({
  fetch: createFetch({ credentials: "same-origin" }),
  prefix: "/api/auth",
  oidcPrefix: "/api/auth/oidc",
});

const res = await auth.loginPassword({ username, password });
if (!res.ok) {
  // authCode(res) and authReason(res) give the stable code and reason to branch on
} else if ("pending" in res.data) {
  // a second step: res.data.pending.next and .methods say which, res.data.pending.ticket carries it
}

const passkey = await signInWithPasskey(auth);
if (passkey.kind === "signed-in") {
  // passkey.result is the PasskeySignedInResponse
}
```

Each route path, `prefix` or `oidcPrefix` followed by the route's own path, resolves against `base`, an absolute URL that defaults to the page's `location.href`. Where no page exists, such as in Node, pass `base`, or `createAuthClient` throws a `TypeError`. A route path starts with `/`, so only the origin of `base` counts: mount the routes under a path through `prefix` and `oidcPrefix`, never through a path in `base`. A user name or password in `base` is never sent.

Before sending any call, the client checks it in this order. Each refusal sends nothing and answers `{ ok: false, status: 0, sent: false }` with its code:

1. A path that does not start with `/`, such as every route under a non-empty `prefix` or `oidcPrefix` with no leading `/`, or one that does not resolve against `base`, answers `invalid`.
2. The resolved URL must be `https:`, or `http:` on a loopback origin the browser treats as secure: the host `localhost`, an IPv4 literal in 127.0.0.0/8, or `[::1]`, in Node as in a browser. Any other URL answers `auth_https_required`, whatever its origin, a `file:` page's included.
3. The URL's origin must be the origin of `base` and, where a page exists, the page's. Any other origin answers `auth_cross_origin`.
4. A URL that carries a user name or password answers `invalid`.
5. Options it cannot read, such as one whose getter throws, answer `invalid`. `null` options are no options.

`state()` follows the rule too, though the server answers it over plain HTTP: your transport may add a credential to any call, so a page served over plain HTTP sends nothing unless it is a loopback page, and it shows "This app needs HTTPS" without the link `https_origin` would give.

Every call sets `redirect: "error"`: a followed 307 or 308 resends the body, a password included, to the redirect's target, so a redirect answers `{ ok: false, status: 0, code: "redirect" }` and its target is never contacted. The client retries no call. The guarantee holds on the browser's native `fetch` only: use no XMLHttpRequest polyfill and no service worker that rebuilds the client's requests, and a custom `fetchFn` returns the original `Response` or its `clone()`.

The client says which account the page was made for. It keeps the `Account-Hint` of the last sign-in or sign-out of this page, or of a `me()` while the page has nobody, and hands it to your transport with every write that names no account itself, as the option `expect`. `createFetch` sends it as `Account-Expect` ([Account-Expect and Account-Hint](https://github.com/cplieger/go/blob/main/httpwire/docs/concepts/accounts.md)). So call `me()` before the first write of a page, also when the person comes back from the login service. A write gets 409 `account_mismatch` once another person has signed in from another tab: load the page again then. A `me()` answers the same code then, with no data, so a form that still shows the one before cannot save into the other account. After a sign-out of the page the next `me()` names an account again, so take the old forms away with the sign-out. A write that you send past the client, not with `client.request`, needs `expect` from you with `createFetch`, and the header itself on a plain `fetch`. A transport of your own sends it too: `if (o.expect !== undefined) headers["Account-Expect"] = JSON.stringify(o.expect)`.

Every call returns an `AuthResult`: `ok` with the decoded `data` and the answer's `headers`, or the refusal, an `AuthErr` with the `headers` of any answer that arrived. The client reads the refusal's `code` and `reason` at the top level of your app's error body. When your `ErrorWriter` nests them, pass `refusal`, a function from the parsed body to `{ code, reason }`, to `createAuthClient`; what it answers is the refusal's `code` and `reason`. Every call of the client answers a `Settled` result, read that way once.

`AUTH_LOST_CODES` lists the codes that mean the caller is signed out (`auth_required`, `auth_session_expired`, `auth_key_invalid`), the list reactive's `authLostCodes` takes. `authCode` and `authReason` read the refusal's code and reason as the `AuthCode` and `AuthReason` unions, which mirror the server's `access.Codes()` and `accesshttp.Reasons()`.

`refusedFields(body)` reads the refused members of a `bad_body`, `invalid_body` or `bad_query` error body, each a `RefusedField` with its `path`, field `code`, `message` and, for a `range` field, the bounds it broke; a list that is not well formed, or longer than `MAX_FIELDS`, reads as none. A refused member is named there, never in the reason.

`EVENT_KINDS` lists every security-log kind the server writes, each with its `EventAudience`: `accounts` for a kind only admins read, `own` for one the entry's user reads too, so a log screen builds its kind filter from it; `AUDIT_KINDS` lists every kind `accesshttp.Config.Audit` receives. `CODES` and `REASONS` list every code and reason an answer can carry, so a test of yours notices one you have no words for.

`request(method, path, options)` sends your app's own call by the same rules. `path` starts with `/` and resolves against the origin of `base`, with no prefix; the destination checks apply, a redirect is refused, and the error answer's `code` and `reason` are read through `refusal`, so `authCode`, `authReason` and `withStepUp` read it as they read the client's. Pass a `decoder` to read a 2xx body as your type, and `data` is then `undefined` for an empty 2xx answer; with none, `data` is the parsed JSON as `unknown`. `method` is one of `AuthMethod`'s, `PUT` and `PATCH` included.

The client reads each option by name, so one held on a prototype, such as a class's `decoder`, is kept. The client hands `body` to your transport as it is; `@cplieger/reactive`'s transport sends it as `JSON.stringify` writes it, own fields only. An `AuthClient` you implement yourself answers plain JSON values, as the wire carries them.

The client reports a page that can be seen every 20 seconds, so that nobody who reads it is signed out. It starts with an answer of `me()`, says nothing while the page is hidden, and stops with a `logout()`. You call nothing for it, and `reportPresence()` is there for a page that decides the moment itself.

The client changes the session's cookie about once an hour while somebody uses the page, so that a copied cookie is noticed. It starts with an answer of `me()` and stops with a `logout()`. You call nothing for it, and `renewSession()` is there for a page that decides the moment itself. Your own streams end about once an hour with it, and connect again with the new cookie.

`withStepUp` runs an action that needs a recent sign-in. On an `auth_recent_auth_required` refusal with no reason, it asks your `prompt` which of the offered methods to use: those `methods.step_up` lists, which the server decides for this page by each step-up start's own admission, so `withStepUp` reads nothing else. It then re-authenticates with it and retries the action once.

The action may be your app's own call through `request`, as in `() => auth.request("PATCH", "/api/items/7", { body })`: `withStepUp` takes only a `Settled` result and reads it as it is. Its first argument is a `StepUpClient`, the `prefix` and the six calls it makes, which an `AuthClient` is. The reason `full_sign_in` means the action needs a recent full sign-in, which a code alone is not, so it offers the same methods without the code, and `password_and_code` where `methods.step_up_with_code` says that the server takes both together. A refusal with any other reason is returned as it is:

```ts
const out = await withStepUp(auth, () => auth.setPassword(change), {
  prompt: async (methods, offered) => askUser(offered), // one of offered, or "cancel"
  password: async () => askForCurrentPassword(), // null when the user cancels
  code: async () => askForAuthenticatorCode(), // null when the user cancels
});
```

The OIDC branch navigates to the identity provider and never returns to the action, so the app continues from its own redirect path.

`state()` answers what the sign-in screen can offer over the request's transport: `secure`, the methods it admits, `oidc_provider` (the single sign-on provider's display name, present whenever single sign-on is wired and its provider is built, even where `https_required` lists `oidc`; when it is absent, copy says "single sign-on"), `https_required` (what HTTPS would add: over plain HTTP the server admits no sign-in), `https_origin` (where to link for HTTPS), `password_length` (the `min` and `max` a password form states and checks before sending), `sso` (the stored SSO mode) and `registration` (whether to offer "Create an account"). `me()` and `sessions()` give each session's last full sign-in as `auth_time`, absent for a single sign-on session whose provider stated none: show that time as unknown, and expect its first sensitive action to need a step-up. `step_up_time` is the session's last step-up of any kind, an authenticator-app code's included, absent before the first one. [HTTPS only](https://github.com/cplieger/access/blob/dev/docs/plain-http.md#what-the-screens-learn) gives the screens' states.

## What it exports

- `createAuthClient` returns an `AuthClient` with one method per JSON route under the two prefixes, such as `me`, `loginPassword`, `sessions` and `createKey`, and `request` for your app's own calls; the `.well-known` routes, which password and credential managers read, have none.
- `adminSecurityLog` reads a page of the [security log](https://github.com/cplieger/access/blob/dev/docs/security-log.md) with its per-class counts, newest first, or oldest first with `sort: "seq"`. `seqFrom` and `seqTo` are the first and the last entry that may come, and `kind` goes out as one `kind` query key per kind.
- A method that puts an ID in the path, such as `revokeSession`, answers `{ ok: false, status: 0, sent: false, code: "invalid" }` and sends nothing for an empty ID, `"."` or `".."`. `adminRevokeInvite(id)` withdraws an unspent invite by the `id` `adminTokens` lists; one withdrawn, spent or expired answers `not_found`. A sign-in page that reads the callback's `auth_error` shows `auth_oidc_state_lost` as a sign-in that expired or began in another browser.
- `keys`, `createKey`, `renameKey`, `rotateKey` and `revokeKey` manage the user's own API keys. `createKey` and `rotateKey` return the secret once. After `rotateKey` the old secret keeps working until the new one is first used or `details.previous_until` passes. Rotating again before then keeps that old secret and its `previous_until`, and the secret the earlier rotation answered stops working at once. A leaked key is revoked instead.
- `signInWithPasskey`, `registerPasskey` (a passkey added from Account), `signUpWithPasskey` (an account created where `state().registration` is not `"off"`), `acceptInviteWithPasskey` (an invited account with no password) and `stepUpWithPasskey` run the WebAuthn ceremonies, and `loginSecondPasskey`, `loginSetPasskey` and `pendingPasskey` run them as a pending sign-in's next step.
- `passkeyProof` answers the passkey proof a second-factor change takes. Until it returns the proof, an abort ends the browser's prompt and answers `{ kind: "cancelled" }`.
- Each of these takes `{ signal }` (`PromptOptions`, `signInWithPasskey` also `mediation`), and `withStepUp` takes a `signal` for its passkey step. A signal already aborted sends nothing. Until a ceremony's finish is handed to the client, an abort ends the browser's prompt and answers `{ kind: "cancelled" }` with no finish sent. Once handed over, the finish's answer is awaited whatever the signal, since the server may have signed the person in or issued a recovery code.
- Chromium's refusal on a page with a certificate error answers `{ kind: "failed", error: "SecurityError" }`, so a screen says the certificate is the problem, and every other dismissal answers `cancelled`.
- Offer a passkey only where `state().passkeys`, a pending sign-in's `methods` or `me().methods.step_up` list it, and offer to add one only while `me().methods.passkeys_available` is true: the server leaves it out on a host where the browser refuses the ceremony. `passkeySupport` reports what the browser offers, and `sendSignals` keeps the credential manager's passkey list in step with the server.
- `loginCode`, `loginRecoveryCode`, `loginSetPassword` and `pendingTOTPBegin` with `pendingTOTPFinish` take a pending sign-in's next step. A step that replaces a temporary password answers `credential_set`, with no session, and the person then signs in with the new credential. `beginTOTP`, `finishTOTP`, `removeTOTP`, `stepUpCode` and `regenerateRecoveryCode` manage the user's authenticator app and recovery code. `removeTOTP(proof, { endOtherSessions: true })` and `removePasskey(id, proof, { endOtherSessions: true })` remove and end all other sessions in one write. An admin lets a person back in on the app's admin channel, never over HTTP ([The admin's reset](https://github.com/cplieger/access/blob/dev/docs/totp.md#the-admins-reset)). `looksLikeTemporaryPassword` recognises a temporary password before a sign-in screen sends it. [Keeping it off plain HTTP](https://github.com/cplieger/access/blob/dev/docs/totp.md#keeping-it-off-plain-http) gives what it catches and how often it mistakes a real password for one, as measured.
- `adminSetOwner`, `adminSSOReadiness`, `adminApplySSO`, `adminUnlinkOIDC`, `oidcCreatePending`, `oidcStartRecover`, `oidcLinkByAdmin` and `inviteAcceptOIDC` serve owners and the SSO mode ([Identity and single sign-on](https://github.com/cplieger/access/blob/dev/docs/identity.md)).
- `startOIDC`, `readOIDCReturn`, `pendingLink`, `confirmPendingLink` and `completePendingLink` handle the OIDC sign-in, link, step-up, invite and confirm redirects: each start is a POST answering the provider URL, which the page navigates to (`startOIDC(c, "signin", redirect)` for a sign-in). A link returns with `link` and has linked nothing yet: the page shows `pendingLink`'s `username_hint`, or says that the provider gave no name, and `completePendingLink` links it on the person's yes ([A link asks first](https://github.com/cplieger/access/blob/dev/docs/identity.md#a-link-asks-first)). A pending screen reads `pendingLink` first and passes its `attempt` to `confirmPendingLink`, `completePendingLink`, `oidcCreatePending` and `oidcLinkByAdmin`, so each acts only on the identity the screen shows: an attempt a later sign-in in the browser replaced answers `not_found`. A pending identity belongs to the browser session its callback ran in, so a local sign-in or a sign-out ends it, and every pending read and submit then answers `not_found`. To link the identity to an existing account from a signed-out browser, the screen signs the person in locally, then starts the link flow (`startOIDC(c, "link", redirect)`), which has the provider sign the person in again. Before it submits a link by `completePendingLink`, from a browser that was signed in when it went to the provider, or by `oidcLinkByAdmin`, it runs `confirmPendingLink` and navigates to its `url` whenever `fresh` is false, then reads the pending state again once `readOIDCReturn` answers `confirmed`. Any of the three submits that answers reason `confirm_required` takes the same confirmation and is sent again after it. The Account screen's own link never does: when `completePendingLink` refuses there, it starts the link again, because a confirmation returns to the sign-in page. A recovery screen starts single sign-on with `oidcStartRecover`, never `startOIDC(c, "signin")`: its return carries `not_linked` and a fresh pending identity, with no account created or signed in even where provisioning is on, for `oidcLinkByAdmin` under sso "only" with the temporary password an admin issued. The person's typed name and temporary password do not survive the navigation, so the form asks for them after the return ([Confirming a pending identity](https://github.com/cplieger/access/blob/dev/docs/oidc.md#confirming-a-pending-identity)).
- A link or step-up finishes only on the session that began it. `readOIDCReturn` answering the error `person_required` means another session holds the browser, or the session changed since the start; the person starts the link or step-up again ([The session a link or step-up finishes on](https://github.com/cplieger/access/blob/dev/docs/oidc.md#the-session-a-link-or-step-up-finishes-on)).
- `withStepUp` retries an action after a step-up; `StepUpClient` names the calls it makes.
- `storePasswordCredential` offers the password to the browser's password manager, and `continuation` and `takeFragmentToken` carry state and a one-time token across a redirect.
- A type for every JSON body the routes accept or return and a `parse*` validator for every one they return (the query structs are built by the client methods), the transport types `AuthTransport`, `AuthRequestOptions`, `AuthResult`, `AuthOk`, `AuthErr` and `AuthMethod`, `PromptOptions`, `Refusal` and `AUTH_LOST_CODES`, `AttestationJSON` and `AssertionJSON` for a passkey finish's body, `authCode`, `authReason`, `AuthCode` and `AuthReason`, and `refusedFields`, `RefusedField`, `RefusedRange`, `RangeUnit` and `MAX_FIELDS`, and `EVENT_KINDS`, `EventKind`, `EventAudience` and `AUDIT_KINDS`.

## Compatibility

The Go module and this package version separately. The client speaks the wire of the `github.com/cplieger/access` dev release whose source it ships with: pair it with a server built on that same release, with `accesshttp` serving the routes. A dev release may change the wire, and the client refuses a success body that carries a member its types do not declare, outside the WebAuthn options a passkey begin answers, so update the Go module and this package together.

## License

Apache-2.0. See [LICENSE](LICENSE).
