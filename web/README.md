# @cplieger/access

`@cplieger/access` is the browser half of [cplieger/access](https://github.com/cplieger/access): a typed client for the JSON routes the Go package `accesshttp` serves, with the passkey ceremonies, OIDC redirects and step-up flow those routes expect. Every response is validated against the server's wire types before your code sees it.

## Install

```sh
npm install @cplieger/access @cplieger/reactive@dev @cplieger/httpwire@dev
```

The package ships TypeScript source as ES modules. `@cplieger/reactive` 2.x, from 2.4, is a peer dependency: the client makes its requests through your `@cplieger/reactive/fetch` instance, so your base URL, credentials mode and error hook apply to every call, and the models that `createSessionsModel` and `shownOnce` return are `@cplieger/reactive/signal` signals, so read them from effects made with that same package. `@cplieger/httpwire` 1.x, from 1.0.0-dev.6, is a peer dependency too: the client accepts an instant in a body only when httpwire's `parseInstant` reads it, and each view keeps an instant as the server's RFC 3339 text, so compare or format one through `parseInstant`, never as text.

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
  // passkey.result is the SignedInResponse
}
```

Every call returns an `ApiResult`: `ok` with the decoded `data`, or the refusal. `authCode` and `authReason` read the refusal's code and reason as the `AuthCode` and `AuthReason` unions, which mirror the server's `access.Codes()` and `accesshttp.Reasons()`.

`withStepUp` runs an action that needs a recent sign-in. On an `auth_recent_auth_required` refusal with no reason, it asks your `prompt` which of the offered methods to use, the password only while `methods.password_step_up` and the authenticator-app code only while `methods.totp.usable`, re-authenticates with it and retries the action once. A session signed in over plain HTTP cannot step up, so its refusal carries the reason `sign_in_again`: `withStepUp` then never prompts, and calls your `signInAgain`, retrying the action once when it resolves true and answering `cancelled` when it resolves false. Without `signInAgain`, that refusal is returned as `done`. A refusal with any other reason, such as `reenable_needs_other_method`, is returned as it is, because a step-up cannot cure it:

```ts
const out = await withStepUp(auth, () => auth.setPassword(change), {
  prompt: async (methods, offered) => askUser(offered), // one of offered, or "cancel"
  password: async () => askForCurrentPassword(), // null when the user cancels
  code: async () => askForAuthenticatorCode(), // null when the user cancels
  signInAgain: async () => showPasswordSignIn(), // true once the user signed in again
});
```

The OIDC branch navigates to the identity provider and never returns to the action, so the app continues from its own redirect path.

`state()` answers what the sign-in screen can offer over the request's transport: `secure`, the methods it admits, `oidc_provider` (the single sign-on provider's display name, present whenever single sign-on is wired and its provider is built, even where `https_required` lists `oidc`; when it is absent, copy says "single sign-on"), `https_required` (what HTTPS would add), `plain_session` (a plain session's limits, on a plain request the server serves), `https_origin` (where to link for HTTPS), `password_length` (the `min` and `max` a password form states and checks before sending), `sso` (the stored SSO mode), `registration` (whether to offer "Create an account") and `temporary_password_https_only` (a plain form that must not send a temporary password). `me()` and `sessions()` mark each session's transport with `secure`, and give its sign-in time as `auth_time`, absent for a single sign-on session whose provider stated none: show that time as unknown, and expect its first sensitive action to need a step-up. [Plain HTTP](https://github.com/cplieger/access/blob/dev/docs/plain-http.md#what-the-screens-learn) gives the screens' states.

## What it exports

- `createAuthClient` returns an `AuthClient` with one method per route, such as `me`, `loginPassword`, `sessions` and `createKey`. `adminSecurityLog` reads a page of the [security log](https://github.com/cplieger/access/blob/dev/docs/security-log.md) with its per-class counts, newest first, or oldest first when `oldestFirst` is set; `after` and `before` are bounds only.
- `keys`, `createKey`, `renameKey`, `rotateKey` and `revokeKey` manage the user's own API keys. `createKey` and `rotateKey` return the secret once. After `rotateKey` the old secret keeps working until the new one is first used or `details.previous_until` passes. Rotating again before then keeps that old secret and its `previous_until`, and the secret the earlier rotation answered stops working at once. A leaked key is revoked instead.
- `signInWithPasskey`, `registerPasskey` (a passkey added from Account), `setupWithPasskey`, `signUpWithPasskey` (an account created where `state().registration` is not `"off"`) and `stepUpWithPasskey` run the WebAuthn ceremonies, and `loginSecondPasskey`, `loginSetPasskey` and `pendingPasskey` run them as a pending sign-in's next step. `passkeyProof` answers the passkey proof a second-factor change takes. `passkeySupport` reports what the browser offers, and `sendSignals` keeps the credential manager's passkey list in step with the server.
- `loginCode`, `loginRecoveryCode`, `loginSetPassword` and `pendingTOTPBegin` with `pendingTOTPFinish` take a pending sign-in's next step. `beginTOTP`, `finishTOTP`, `removeTOTP`, `stepUpCode` and `regenerateRecoveryCode` manage the user's authenticator app and recovery code, and `adminTemporaryPassword` and `adminResetSecondFactor` let an admin help a person back in. `looksLikeTemporaryPassword` recognises a temporary password before a plain sign-in screen sends it. [A temporary password over plain HTTP](https://github.com/cplieger/access/blob/dev/docs/totp.md#a-temporary-password-over-plain-http) gives what it catches and how often it mistakes a real password for one, as measured.
- `adminSetOwner`, `adminSSOReadiness`, `adminApplySSO`, `adminUnlinkOIDC`, `adminRelinkOIDC`, `oidcCreatePending`, `oidcLinkByAdmin` and `inviteAcceptOIDC` serve owners and the SSO mode ([Identity and single sign-on](https://github.com/cplieger/access/blob/dev/docs/identity.md)).
- `oidcSignInURL`, `startOIDC`, `readOIDCReturn`, `pendingLink`, `confirmPendingLink` and `completePendingLink` handle the OIDC sign-in, link, step-up, invite and confirm redirects. A pending screen reads `pendingLink` first. Before it submits a link, by `completePendingLink` or `oidcLinkByAdmin`, it runs `confirmPendingLink` with the intent of that submit, `"link"` for the signed-in account or `"admin_link"` with the typed account name, and navigates to its `url` whenever `fresh` is false, then reads the pending state again once `readOIDCReturn` answers `confirmed`. The confirmed proof serves that submit alone: a link from the same session, or an admin link to the same name and temporary password. Any of the three submits that answers reason `confirm_required` takes the same confirmation, `"create"` for a creation, and is sent again after it. A pending read or submit that answers `auth_not_found` means the identity's attempt ended (a newer sign-in or confirm, a refusal, a link or a creation), so the screen starts over with a sign-in at the provider. The person's typed name and temporary password do not survive the navigation, so the form asks for them after the return ([Confirming a pending identity](https://github.com/cplieger/access/blob/dev/docs/oidc.md#confirming-a-pending-identity)).
- A link or step-up finishes only on the session that began it. When `readOIDCReturn` answers `continue` (an app whose session cookie is `SameSite=Strict`, which the provider's return does not carry), the page calls `client.oidcContinue()` at once: it commits under the session the page sends and answers `outcome` `"linked"` or `"stepped_up"`, which the page handles as the `linked` or `stepped_up` return, and `continuation.take` accepts the `continue` return as it does `stepped_up` once `oidcContinue` answered `"stepped_up"`. `auth_session_required`, at the callback or from `oidcContinue`, means another session holds the browser, or the session changed since the start; `auth_not_found` from `oidcContinue` means the 2-minute continuation lapsed or is gone. Either way the person starts the link or step-up again ([The session a link or step-up finishes on](https://github.com/cplieger/access/blob/dev/docs/oidc.md#the-session-a-link-or-step-up-finishes-on)).
- `withStepUp` retries an action after a step-up, and `createSessionsModel` keeps a reactive list of the user's sessions.
- `shownOnce` holds a key or link shown once and clears it, `storePasswordCredential` offers the password to the browser's password manager, and `continuation` and `takeFragmentToken` carry state and a one-time token across a redirect.
- A `parse*` validator and a type for every JSON body the routes accept or return (the query structs are built by the client methods), `authCode`, `authReason`, `AuthCode` and `AuthReason`.

## Compatibility

The client speaks the v1.0.0 wire. It needs a server built on `github.com/cplieger/access` at v1.0.0 or later, with `accesshttp` serving the routes. The Go module and this package version separately, and a later release states its own floor here.

## License

Apache-2.0. See [LICENSE](LICENSE).
