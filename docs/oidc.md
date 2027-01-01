# Sign-in through a login service

People can sign in to your app through a login service, an OpenID Connect provider such as Authentik, Authelia, Keycloak, Google or Microsoft Entra ID. This page says what your app wires, what to set at the provider, and what helps when a sign-in fails. Read it if your app builds the provider itself.

**Most apps need only one line of this.** With [`accesswire/signin`](signin-settings.md#the-login-service) an owner enters the login service on the page "Sign-in". It builds the provider, asks again while the provider is down, and tests the values before a save.

[What access checks at a login service](oidc-checks.md) has every rule for a token, a key and a cookie. [Identity and single sign-on](identity.md) says who gets in and what they may do.

## Build the provider

```go
cfg := oidc.Config{
	IssuerURL:    "https://auth.example.org/application/o/notes/",
	ClientID:     "notes",
	ClientSecret: secret,
	RedirectURL:  "https://notes.example.org/api/auth/oidc/callback",
	Name:         "Authentik",
	FlowSealer:   flows,
}
provider, err := oidc.NewProvider(ctx, cfg)
```

| Field | What to set |
| --- | --- |
| `IssuerURL` | The address the provider calls itself, to the last slash. It is `https`, or `http` on a loopback host for a provider you test with |
| `ClientID`, `ClientSecret` | What the provider gave you for this app |
| `RedirectURL` | The address of the callback route under your app's address, entered at the provider too. `https`, with the same exception |
| `Name` | What the button on the sign-in page says. Required, at most 64 characters, and spaces around it go (`access.NormalizeDisplayName`). `Service.State` sends it as `oidc_provider` |
| `Scopes` | Leave it empty for `openid`, `profile`, `email` and the scope of each claim your rules read. A list of your own has to include `openid`, and gets nothing added |
| `HTTPClient` | A client of your own, for example for a certificate authority of your own ([Outbound calls](oidc-checks.md#outbound-calls)) |
| `FlowSealer` | One sealer that outlives the provider. Without it, a sign-in that is under way fails when you build the provider anew |
| `LastingKeys` | A sealer whose key outlives a restart. access then asks the provider about once an hour [whether somebody is still there](#so-that-access-can-ask-whether-somebody-is-still-there) |
| `Logger` | Where warnings about the provider's keys and its UserInfo endpoint go. Empty is `slog.Default()` |

1. **Call `cfg.Validate()` when an owner saves the settings,** and show its error at the field it names. It asks the provider nothing and finds everything that can be wrong with the values themselves, so a save works while the provider is down.
2. **Call `oidc.NewProvider`.** It reads the provider's discovery document and its keys. Its two errors want different things of you:

   | Error | What it means | What you do |
   | --- | --- | --- |
   | `access.ErrOIDCDiscovery` | The provider did not answer, or answered with a redirect or a fault. `Status` of the `*access.OIDCDiscoveryError` has the number, 0 for no answer | Try again after a short while |
   | `access.ErrOIDCProviderInvalid` | It answered with something access does not use, such as another issuer. The error says what | Show it at the issuer. Try again after the next save, or after a long while |

   Neither holds an address, so you can log and show both as they are.
3. **Put the provider into `Rules.OIDC`** with `oidc.Method(provider)`. A provider never changes: build a new one when the settings change. Until `NewProvider` has succeeded put `oidc.Unreached(&cfg)` there, so that the sign-in page can name the provider, and an account that is linked to it keeps its way in when a save is judged. `oidc.Method(nil)` is single sign-on that is off. An app that leaves the field alone links none of this package.
4. **Ask before anybody signs in,** if your settings page has a button for it. `provider.CheckClient(ctx)` says whether the provider knows your client and its secret, and `provider.Lists(scope)` what its discovery document names.

## Mount the routes

[`accesshttp`](configuration.md#http-handlers) has all of them, and needs nothing from you but the page that `Config.SignInPath` names. Each start is a POST that answers the address at the provider, and your page goes there. The callback comes back into your app with a word in the address: `oidc=link`, `oidc=stepped_up`, `oidc=not_linked` or `oidc=confirmed`, or `auth_error` with a code.

With routes of your own you do what they do:

| To | Start with | Route in `accesshttp` |
| --- | --- | --- |
| sign in | `OIDCStart` | `authOIDCStartSignIn` |
| link the account that is signed in | `OIDCStartLink` | `authOIDCStartLink` |
| confirm who somebody is | `OIDCStartStepUp` | `authOIDCStartStepUp` |
| accept an invite | `AcceptInviteOIDCBegin` | `authInviteAcceptOIDC` |
| confirm an identity that waits for its account | `OIDCStartConfirm` | `authOIDCStartConfirm` |
| get back in with a temporary password | `OIDCStartRecover` | `authOIDCStartRecover` |

- **The callback** calls `OIDCFinish` with an `access.OIDCCallback` and with the principal that the request's own credential verifies as, the zero `access.Principal` when there is none. Fail only when the store cannot answer. `OIDCFinish` never reads the address of the request. Set `Malformed`, and pass on only the `state`, when one of `code`, `state`, `error`, `error_description`, `error_uri` and `iss` is there twice or cannot be read ([The callback](oidc-checks.md#the-callback)).
- **Each answer that sets or clears your session cookie** calls `Service.EndPendingOIDC(w)` too. Otherwise the next person at a shared browser finds the sign-in that somebody else began.
- **The session cookie is not `SameSite=Strict`.** A browser leaves such a cookie out on the way back from the provider, so `account.New` refuses it.

## When a sign-in fails

The browser comes back to the page where a link or a confirmation began, and for everything else to `SignInPath`, with `auth_error` and one of these codes. The log has the reason ([Log lines](log-lines.md)).

| `auth_error` | What happened | What helps |
| --- | --- | --- |
| `auth_oidc_state_lost` | The browser has no sign-in under way: it took more than ten minutes, began in another browser, or somebody signed in or out meanwhile | Say that it expired, with a button to begin again |
| `auth_oidc_provider_unavailable` | The provider does not answer, answers with something access does not use, or refuses your app itself, such as for a wrong client secret. Or its keys could not be fetched for 7 days | Another way in, or later. An owner looks at the settings and the log |
| `auth_oidc_failed` | The provider said no to the person, or its answer breaks a rule. Each has a reason in the log, see below | Begin again |
| `auth_forbidden` | Your rules do not admit this person (`not_admitted`), or nobody gets an account by signing in (`provisioning_disabled`) | An admin |
| `auth_identity_taken`, `auth_already_linked` | The account at the provider belongs to another account of your app, or this account is linked already | [Linking an account](identity.md#linking-an-account) |
| `person_required`, `auth_session_expired` | Somebody else signed in to this browser while a link or a confirmation was under way, or the session ended | Sign in and begin again |
| `auth_recent_auth_required` | The sign-in to your app is too long ago for a link | Confirm who you are, and begin again |
| `auth_invalid_credentials` | An app of one person was opened by somebody who is not its owner | |

The route's descriptor lists every code in `Markers`.

The reasons of `auth_oidc_failed` that say what to change:

- **`stale_authentication`:** the provider did not ask the person to sign in, or its clock is behind yours. Everything but a plain sign-in wants a new sign-in at the provider. Keep both clocks on NTP. Where the provider ignores the question, the person signs out there first.
- **`flow_invalid`:** the browser came back from an older tab. Only the sign-in that began last can finish.
- **`token_invalid`:** the ID token breaks one of [these rules](oidc-checks.md#the-id-token-claims), or is signed by a key that access could not fetch within the last minute.
- **`confirm_required`:** the identity has to sign in at the provider once more before it is linked ([Confirming a pending identity](oidc-checks.md#confirming-a-pending-identity)).

## What to set at the provider

- **The return address** is your `RedirectURL`, letter by letter.
- **A name for each person.** An account gets its name from the claim `email` where the provider says `email_verified`, or else from `preferred_username`. Authentik says that no address is verified, unless its administrator changes the scope mapping for emails, so people from there are named by their `preferred_username`.
- **The groups,** if your rules go by them. access asks for the scope that is called like your claim, such as `groups`, where the provider lists it. Allow your client that scope, or the provider refuses each sign-in with `invalid_scope`. Google has no groups for an app, so name another claim in a rule for it, such as `hd`. Microsoft Entra ID puts them into the ID token once the app registration asks for it.
- **The ID token can stay small.** What it leaves out, such as the groups and the name at Authelia, access reads from the provider's UserInfo endpoint. Do not register your client for a signed UserInfo answer, which access does not read.
- **The signing algorithm** is one that [this table](oidc-checks.md#accepted-algorithms) has, `RS256` for example, and never `HS256`. An RSA key has at least 2048 bits.
- **The ID token is not encrypted.**

Google is the one provider whose tokens name their issuer in two ways, with and without `https://`. access takes both for `https://accounts.google.com`.

### So that access can ask whether somebody is still there

With `LastingKeys` a sign-in asks the provider for a key that lasts, and access asks with it about once an hour whether the person is [still there](identity.md#is-somebody-still-there). Most providers have a setting for it:

| Provider | What to set there |
| --- | --- |
| Authentik | At the app's provider, tick the scope `offline_access` and the grant "Refresh token" |
| Authelia | Allow the scope `offline_access` for the client, and set the life of its refresh tokens to 30 days, since 90 minutes is the default. It shows its consent page at each sign-in then |
| Keycloak | Nothing, as long as people keep the role `offline_access`, which everybody has at first. Whoever has it not sees a failed sign-in once, and signs in once a week |
| Zitadel | At the app, tick the grant "Refresh Token". At the project, tick "Assert Roles on Authentication" if your rules go by roles |
| Pocket ID | Nothing. Choose the groups at the app if only some people may use it |
| Kanidm | Let the key live longer: `kanidm system oauth2 set-refresh-token-expiry <app> 2592000`, and `kanidm group account-policy auth-expiry <group> 2592000`, which counts for every app of these people. Allow the scope `offline_access` |
| Rauthy | At the client, switch on the flow `refresh_token`, and set `refresh_token_lifetime = '30d'` in its configuration. Set a short life for its access tokens, since it takes a key only once the access token has run out |
| Dex | A client of its own for each app, and any storage but `memory`. It does not say that somebody was deleted, so take them out of their group first |
| Casdoor | At the application, keep the grant `refresh_token` and set "Refresh token expire" to 720 hours. Add `offline_access` if the application has a list of scopes |
| Ory Hydra | It knows no people, so it says yes for everybody. A hook of your own (`oauth2.refresh_token_hook`) can ask your identity service. Set a rotation grace period of 60 seconds |
| Microsoft Entra ID | At the app registration, add the groups claim to the ID token, with "Groups assigned to the application". At the enterprise application, set "Assignment required" |
| Okta | At the app, tick "Refresh Token", and add the groups claim under "Sign On" |
| Auth0 | At the application, allow "Refresh Token". At the API, tick "Allow Offline Access". With rotation, set an overlap of 60 seconds |
| Google | Nothing. Each person sees its consent page once, and once more where the app had no key of them |

Give keys the longest life your provider has. A key that ran out while somebody was away costs them one more sign-in. Some providers end every key after a fixed time, however often it is used, such as Zitadel after 90 days and Auth0 after 30. That looks like a no: the person signs in again, and the API keys of an account the provider manages rest until then.

A few things a provider cannot tell your app, or tells wrongly:

- **Ory Hydra without a hook goes on saying yes** about somebody who has gone, and so does Dex with its own sessions switched on. Disable the account in the app too. Without them Dex gives no answer about somebody who was deleted, so they are out after a week.
- **Authelia says that somebody has gone by stating no name of them.** It states none while its LDAP server is down either. So that counts as a no once two questions in a row, an hour apart, bring no name.
- **Pocket ID lets a person untick `offline_access` on its page.** Then the key ends with their stay there, and they sign in to the app again each time it does.
- **Google gives a key at the first consent alone.** Where your app has none of somebody, their next sign-in in that browser asks for their consent again.
- **A provider that refuses the scope** fails the sign-in once. That browser goes without it for a week, and the log has a warning. Kanidm and Casdoor show such a refusal on a page of their own, so allow the scope there before you set `LastingKeys`.
- **A wrong client secret** counts as no answer. Once it is right, the same keys work.
