# Sign-in through a login service

People can sign in to your app through a login service, an OpenID Connect provider such as Authentik, Authelia, Keycloak, Google or Microsoft Entra ID. This page says how to connect your app, what to set at the provider, and what helps when a sign-in fails.

**Most apps need only one line of this.** With [`accesswire/signin`](signin-settings.md#the-login-service) you name the path of your callback in `signin.Config.Callback`, and an owner enters the login service on the page "Sign-in". access then builds the provider and asks again while the provider is down. The page has a button that tests the values before a save. Read on from [What your pages do](#what-your-pages-do).

[What access checks at a login service](oidc-checks.md) has every rule for a token, a key and a cookie. [Identity and single sign-on](identity.md) says who gets in and what they may do.

## Build the provider

```go
cfg := oidc.Config{
	IssuerURL:    "https://auth.example.org/application/o/notes/",
	ClientID:     "notes",
	ClientSecret: masked.NewSecret(secret), // github.com/cplieger/go/core/masked
	RedirectURL:  "https://notes.example.org/api/auth/oidc/callback",
	Name:         "Authentik",
	FlowSealer:   flows,
}
provider, err := oidc.NewProvider(ctx, cfg)
```

| Field | What to set |
| --- | --- |
| `IssuerURL` | Required. The address the provider calls itself, to the last slash. It is `https`, or `http` on a loopback host for a provider you test with |
| `ClientID`, `ClientSecret` | What the provider gave you for this app. The ID is required |
| `RedirectURL` | Required. The address of the callback route under your app's address, entered at the provider too. People have to open your app by this address over HTTPS, or the way back finds no cookie |
| `Name` | Required. What the button on the sign-in page says, as [`oidc_provider`](plain-http.md#what-the-screens-learn). At most 64 characters after `access.NormalizeDisplayName` (RFC 8266), which also takes spaces around it away |
| `Scopes` | Leave it nil for `openid`, `profile`, `email` and, where the provider lists it, the scope of each claim your rules read. A list of your own has to include `openid` and the scopes of those claims, since access then adds none of them |
| `HTTPClient` | A client of your own, for example for a certificate authority of your own ([Outbound calls](oidc-checks.md#outbound-calls)) |
| `FlowSealer` | One sealer that outlives the provider. With nil each provider makes its own, so a sign-in that is under way fails when you build the provider anew or start the app again |
| `LastingKeys` | A sealer whose key outlives a restart. access then asks the provider about once an hour [whether somebody is still there](#so-that-access-can-ask-whether-somebody-is-still-there) |
| `Logger` | Where warnings about the provider's keys and its UserInfo endpoint go. With nil it is `slog.Default()` at each warning |

1. **Call `cfg.Validate()` when an owner saves the settings,** and show its error at the field it names. It asks the provider nothing and finds everything that can be wrong with the values themselves, so a save works while the provider is down.
2. **Call `oidc.NewProvider`.** It calls `Validate` first, then reads the provider's discovery document and its keys. Handle its three errors:

   | Error | What it means | What you do |
   | --- | --- | --- |
   | `oidc.ErrConfigInvalid` | `Validate` refuses the values | Correct them |
   | `access.ErrOIDCDiscovery` | The provider did not answer, or answered with a redirect or a fault. `Status` of the `*access.OIDCDiscoveryError` has the number, 0 for no answer | Try again after a short while |
   | `access.ErrOIDCProviderInvalid` | It answered with something access does not use, such as another issuer. The error says what | Show it at the issuer. Try again after the next save, or after a long while |

   The last two hold no address, so you can log and show them as they are.
3. **Put the provider into `account.Rules.OIDC`** with `oidc.Method(provider)`. Your [`account.Config.Rules`](configuration.md#account-service) answers it for each operation. A provider never changes: when the settings change, build a new one and answer that from then on.
   - Until `NewProvider` has succeeded, answer `oidc.Unreached(&cfg)`. Nobody signs in through it. The sign-in page can name the provider, and whoever is linked to it still counts as having a way in when access checks whether a save locks somebody out.
   - `oidc.Method(nil)` is single sign-on that is off. An app that leaves the field alone links none of this package.
4. **Offer a button that tests the provider,** if you have a settings page. `provider.CheckClient(ctx)` says whether it knows your client and its secret: `known`, `refused`, `unreached`, or `unclear` when only a sign-in will tell. `provider.Lists(scope)` says whether its discovery document names a scope. It knows `offline_access` alone once you set `Scopes` yourself.

## Mount the routes

[`accesshttp`](configuration.md#http-handlers) has all of them. Each start is a POST that refuses a request from another site, and answers `{"url": "..."}`. Your page then goes to that address. A plain sign-in is `POST {OIDCPrefix}/start/signin` with `{"redirect": "/notes"}`, the path in your app to come back to. Nothing works over plain HTTP.

With routes of your own you do what they do:

| To | Start with | Route in `accesshttp` |
| --- | --- | --- |
| sign in | `OIDCStart` | `authOIDCStartSignIn` |
| link the account that is signed in | `OIDCStartLink` | `authOIDCStartLink` |
| let somebody who is signed in confirm who they are (a step-up) | `OIDCStartStepUp` | `authOIDCStartStepUp` |
| accept an invite | `AcceptInviteOIDCBegin` | `authInviteAcceptOIDC` |
| confirm an identity that waits for its account | `OIDCStartConfirm` | `authOIDCStartConfirm` |
| get back in with a temporary password | `OIDCStartRecover` | `authOIDCStartRecover` |

1. **Refuse a start from another site.** access looks at `Sec-Fetch-Site` where the browser sends it. Your route checks the origin for the others.
2. **In the callback, find out who is signed in.** Let your `Authenticator` verify the request. No session or an expired one is no error here: pass on the zero `access.Principal` then. Only a store that does not answer is.
3. **Call `OIDCFinish`** with that principal and an `access.OIDCCallback` that has the query's `state`, `code` and `error`. It never reads the address of the request itself. Is one of `code`, `state`, `error`, `error_description`, `error_uri` and `iss` there twice, or cannot be read? Then set `Malformed`, and pass on only the `state`, if that was there once and is well formed.
4. **Write the session cookie** from `OIDCOutcome.SignedIn` after a sign-in, and from `Issued` after a step-up, as after every other sign-in. With each answer that sets or clears that cookie call `Service.EndPendingOIDC(w)` too. Otherwise the next person at a shared browser finds the sign-in that somebody else began.
5. **Send the browser on** to the outcome's `Redirect`, or to your sign-in page when an identity waits. After an error go to the redirect that `OIDCFinish` answers beside it, and to the sign-in page when that is empty.
6. **Serve the identity that waits:** `PendingOIDC` to read it, and `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` to end it. Each of the three answers a session cookie to write.

Do not make the session cookie `SameSite=Strict`. A browser leaves such a cookie out on the way back from the provider, so `account.New` refuses it.

## What your pages do

`accesshttp` comes back into your app with a word in the address:

| Word | Where | What your page does |
| --- | --- | --- |
| none | The path you asked for | Nothing. The person is signed in |
| `oidc=stepped_up` | The page where the step-up began | Goes on with what needed it |
| `oidc=link` | The page where the link began | Nothing is linked yet. It asks the person, then calls `authOIDCLinkPending` ([A link asks first](identity.md#a-link-asks-first)) |
| `oidc=not_linked` | `Config.SignInPath` | The provider knows the person, and your app has no account for them. It shows the screen below |
| `oidc=confirmed` | `Config.SignInPath` | The same screen once more |
| `auth_error=<code>` | The page where a link or a step-up began, otherwise `Config.SignInPath` | Says what helps ([When a sign-in fails](#when-a-sign-in-fails)) |

**Nobody gets an account by a first sign-in** until you switch `Rules.Provisioning` on. So `not_linked` is what you see first. The identity waits for ten minutes, and the screen for it does this:

1. Read it with `authOIDCPending`: its `attempt`, the name the provider gives (`username_hint`), `can_create` and `fresh`.
2. Offer a new account if `can_create` is true, with `suggested_username` in the field, and send it to `authOIDCCreatePending`.
3. Offer "Link to an existing account". The person signs in to that account as always and links it from there ([Linking an account](identity.md#linking-an-account)). Somebody with a temporary password from an admin uses `authOIDCLinkByAdmin` ([Linking with an admin's consent](identity.md#linking-with-an-admins-consent)).
4. Let the person confirm with `authOIDCStartConfirm` before a link, if `fresh` is false.

Send the `attempt` you read with each of these calls. So a page that was left open cannot use an identity that came later.

## When a sign-in fails

These are the most common codes. The descriptor of the callback lists all of them in `Markers`. The log has the reason ([Log lines](log-lines.md)).

| `auth_error` | What happened | What helps |
| --- | --- | --- |
| `auth_oidc_state_lost` | The browser has no sign-in under way. It took more than ten minutes, began in another browser or under another name of your app than the one in `RedirectURL`, somebody signed in or out meanwhile, or the app started again without a lasting `FlowSealer` | Say that it expired, with a button to begin again |
| `auth_oidc_provider_unavailable` | The provider does not answer, answers with something access does not use, or refuses your app itself, such as for a wrong client secret. Or its keys could not be fetched when they were needed, or for 7 days | Another way in, or later. An owner looks at the settings and the log |
| `auth_oidc_failed` | The provider said no to the person, or its answer breaks a rule. See the reasons below | Begin again |
| `auth_oidc_unavailable` | Single sign-on is off, or the provider has not been reached since the app started | Another way in |
| `auth_forbidden`, reason `not_admitted` | Your rules do not admit this person | An admin |
| `auth_invalid_credentials` | The account is switched off. Or somebody who is not its owner came to an app of one person, or a confirmation brought back another person | An admin for an account that is off, otherwise the right account at the provider |
| `auth_token_invalid` | The invite was used or withdrawn, or an account took its name | A new invite |
| `auth_identity_taken`, `auth_already_linked` | The account at the provider belongs to another account of your app, or this account is linked already | [Linking an account](identity.md#linking-an-account) |
| `person_required`, `auth_session_expired` | The session in which a link or a step-up began has ended, or another took its place | Sign in and begin again |
| `auth_recent_auth_required` | The sign-in to your app is too long ago for a link | A step-up, then begin again |
| `not_found` | The identity that waited has ended, or a newer one took its place | Begin again |
| `rate_limited` | Too many tries from this address | Wait |

The reasons of `auth_oidc_failed` that say what to change:

- **`stale_authentication`:** the provider did not ask the person to sign in, or its clock is behind yours. Everything but a plain sign-in wants a new sign-in at the provider. Keep both clocks on NTP. Where the provider ignores the question, the person signs out there first.
- **`flow_invalid`:** the browser came back from an older tab. Only the sign-in that began last can finish.
- **`token_invalid`:** the ID token breaks one of [these rules](oidc-checks.md#the-id-token-claims). Or the provider signs with a new key. access fetches the keys once a minute at most, so begin again after a minute.
- **`confirm_required`:** the identity has to sign in at the provider once more before it is linked ([Confirming a pending identity](oidc-checks.md#confirming-a-pending-identity)).

## What to set at the provider

- **The return address** is your `RedirectURL`, letter by letter.
- **A name for each person.** An account gets its name from the claim `email` where the provider says `email_verified`, or else from `preferred_username`. Authentik says that no address is verified, unless its administrator changes the scope mapping for emails, so people from there are named by their `preferred_username`.
- **The groups,** if your rules go by them. access asks for the scope that is called like your claim, such as `groups`, where the provider lists it. Allow your client that scope, or the provider refuses each sign-in with `invalid_scope`. Google has them only in an API of its own, which access does not ask, so name another claim in a rule for it, such as `hd`. Microsoft Entra ID puts them into the ID token once the app registration asks for it, and never into UserInfo.
- **The ID token can stay small.** What it leaves out, such as the groups and the name at Authelia, access reads from the provider's UserInfo endpoint. Do not register your client for a signed UserInfo answer, which access does not read.
- **The signing algorithm** is one that [this table](oidc-checks.md#accepted-algorithms) has, `RS256` for example, and never `HS256`. An RSA key has 2048 to 4096 bits.
- **Leave encryption of the ID token off.**

Google is the one provider whose tokens name their issuer in two ways, with and without `https://`. access takes both for `https://accounts.google.com`.

### So that access can ask whether somebody is still there

With `LastingKeys`, or `check_hourly` on the page "Sign-in", access asks the provider whether a person is [still there](identity.md#is-somebody-still-there), about once an hour while they use the app. For that a sign-in asks the provider for a refresh token. Most providers have a setting for it:

| Provider | What to set there |
| --- | --- |
| Authentik | At the app's provider, tick the scope `offline_access` and the grant "Refresh token" |
| Authelia | Allow the scope `offline_access` for the client, and set the life of its refresh tokens to 30 days, since 90 minutes is the default. It shows its consent page at each sign-in then |
| Keycloak | Nothing, as long as people keep the role `offline_access`, which everybody has at first. For somebody without that role the first sign-in fails once, and from then on they sign in once a week |
| Zitadel | At the app, tick the grant "Refresh Token". At the project, tick "Assert Roles on Authentication" if your rules go by roles |
| Pocket ID | Nothing. Choose the groups at the app if only some people may use it |
| Kanidm | Let the refresh token live longer: `kanidm system oauth2 set-refresh-token-expiry <app> 2592000`, and `kanidm group account-policy auth-expiry <group> 2592000`, which counts for every app of these people. Allow the scope `offline_access` |
| Rauthy | At the client, switch on the flow `refresh_token`, and set `refresh_token_lifetime = '30d'` in its configuration. Set a short life for its access tokens, since it takes a refresh token only once the access token has run out |
| Dex | A client of its own for each app, and any storage but `memory`. It does not say that somebody was deleted, so take them out of their group first |
| Casdoor | At the application, keep the grant `refresh_token` and set "Refresh token expire" to 720 hours. Add `offline_access` if the application has a list of scopes |
| Ory Hydra | It knows no people, so it says yes for everybody. A hook of your own (`oauth2.refresh_token_hook`) can ask your identity service. Set a rotation grace period of 60 seconds |
| Microsoft Entra ID | At the app registration, add the groups claim to the ID token, with "Groups assigned to the application". At the enterprise application, set "Assignment required" |
| Okta | At the app, tick "Refresh Token", and add the groups claim under "Sign On" |
| Auth0 | At the application, allow "Refresh Token". At the API, tick "Allow Offline Access". With rotation, set an overlap of 60 seconds |
| Google | Nothing. Each person sees its consent page once, and once more where the app has no refresh token of them |

Give refresh tokens the longest life your provider has. One that ran out while somebody was away costs them one more sign-in. Some providers end every refresh token after a fixed time, however often it is used, such as Zitadel after 90 days and Auth0 after 30. That looks like a no: the person signs in again, and the API keys of an account the provider manages do not work until then.

A few things a provider cannot tell your app, or tells wrongly:

- **Ory Hydra without a hook goes on saying yes** about somebody who has gone, and so does Dex with its own sessions switched on. Disable the account in the app too. Without them Dex gives no answer about somebody who was deleted, so they are out after a week.
- **Authelia says that somebody has gone by stating no name of them.** It states none while its LDAP server is down either. So that counts as a no once two questions in a row, an hour apart, bring no name.
- **Pocket ID lets a person untick `offline_access` on its page.** Then the refresh token ends with their session at the provider, and they sign in to the app again each time it does.
- **Google gives a refresh token at the first consent alone.** If your app has none for somebody, their next sign-in in that browser asks for their consent again.
- **A provider that refuses the scope** fails the sign-in once. That browser goes without it for a week, and the log has a warning. Kanidm and Casdoor show such a refusal on a page of their own, so allow the scope there before you set `LastingKeys`.
- **A wrong client secret** counts as no answer. Once it is right, the same refresh tokens work.
