# Upgrading between dev releases

To find the steps between two pins, run `git diff <old tag>..<new tag> -- docs/migrating.md`.

Each dev release that changes the API has a section here, newest first. Pin one exact dev tag of the Go module and of `@cplieger/access`, and move to the next one after reading its section. [Migrating from auth v6](migration-v7.md) covers a service moving from `github.com/cplieger/auth/v6`.

## A login service may sign with ML-DSA

Nothing to do. An ID token signed with `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) is taken now. It is the kind of signature made to withstand quantum computers. Your login service chooses how it signs. It has to name the kind in its discovery document and publish the key, as for every other kind. One that publishes the private half of a key of this type, `AKP`, is refused now ([Accepted algorithms](oidc-checks.md#accepted-algorithms)).

## The security standard is two pages

No rule has gone. The [security standard](app-security-standard.md) keeps the rules about signing in, and binds everybody who builds on access. Those about certificates, backups, settings, logs and pages are [on a page of their own](our-apps-standard.md) now. They bind the author's own apps. Any other app should meet them too, and writes into its documentation where it departs from one and why. Every rule keeps its number, and [one list](app-security-standard.md#all-the-rules-in-one-list) says where each stands. It takes the place of the checklist for reviewers.

## A sign-in goes on while the key file is away

Nothing to do. What `oidc.Config.FlowSealer` and `account.Config.PendingSealer` seal ends by itself after ten minutes now, and is no longer sealed as if it lay in a store. So somebody can still sign in through a login service while the key file of a running app is gone. A key file opened with `sealed.WithLongestTTL` under ten minutes is refused for both at the start.

## An admin ends a sign-in on a stolen laptop

1. **Offer it in your list of people,** for an app with several: `adminUserBrowsers(id)` shows where somebody is signed in, and `adminForgetBrowsers(id, { id: browser })` ends it, or `{}` for all of them. Their password, passkeys, authenticator app and API keys stay, and the temporary passwords they gave to others end ([Known browsers](configuration.md#known-browsers)).
2. **Mount the two routes** `authAdminUserBrowsers` and `authAdminUserBrowsersForget`, or leave them out with `Handler.Without`. With `accesswire` name both rows in `Mount` or `Skip`.
3. **A `Policy` of your own** is asked `OpForgetBrowsers`. `RightsPolicy` allows it to whoever manages people.

## The login service is set up on the page "Sign-in"

An app on [`accesswire/signin`](signin-settings.md#the-login-service) no longer builds its provider by itself.

1. **Name `Callback` in `signin.Config`,** the path of your OIDC callback, and take your own settings for the login service, its retry loop and `oidc.NewProvider` out. `Rules.OIDC`, `Rules.OIDCAdmission` and `Rules.Provisioning` follow from the section now, and `signin.New` refuses them. `Config.Sealer` is needed. Give it the sealer that `oidc.Config.LastingKeys` had, or everybody who came through the login service signs in once more within a week. An app for one person sets `OnePerson` too.
2. **Mount the four rows** `signin.provider.get`, `signin.provider.save`, `signin.provider.save.check` and `signin.provider.test`, and register `signin.ProviderOutcome` with `wiregen.StringEnum` in your generator. A page of your own takes the choices for `rights` from `authRights`, since they are your app's and not in the document.
3. **Tell your owner before the update:** first set the [SSO mode](identity.md#the-sso-mode) to `SSOAlongside` and sign in once with a password or a passkey of the app. With another mode the app does not start after the update. Then go back to the version before, set the mode, and update again. After the update they type the address, the client ID, the secret, the name, who gets in and what they may do once more, sign in through it, and set the mode again.
4. **Append `set.Conditions(ctx)` to your status,** if you do not have it for the mail server already. It has `login_service_unreachable`.
5. **Give `account.Config.Breach` the client `set.Breach()`.** The section `factors` has the new switch `refuse_breached`, off at first, and `signin.New` refuses `Rules.Breach`. A switch of your own for leaked passwords goes. `Adapter` refuses an app that forgot the client.

`authState` has the new field `oidc_unreachable`: the name of a login service that is set up and cannot be reached now. An app that builds its provider itself puts `oidc.Unreached(&cfg)` into `Rules.OIDC` in place of `oidc.Method(nil)` for it.

## A person hears when somebody tries passwords on their account

1. **Tell them, if your app has a way of its own to do so,** such as a push message: `account.Config.OnEvent` gets the new kind `password_attacked` once, when ten wrong passwords in a row have come from browsers the account does not know, with one of the next two sweeps. Ask the person to look at their sign-ins. Do not say that nobody got in: a later try may have been right. An app with [mail](mail.md) sends the note by itself.
2. **Word the kind** on your page of the security log and on a person's own.
3. **Show how many there were** when somebody signs in, if you like: `failed_tries` of `authActivity` has `count` and, new, `last_at`. A right password on a browser the account does not know ends the count.
4. **Your sentence under a refused password** can go by `single_user` of `authState`, which is new.
5. **A store of your own** has `UnreportedFailures` in place of `UnreportedLocks`. It returns every record whose `Unreported` is set, also one that is not `Locked`: the two marks no longer go together.

## A name under attack waits longer after each wrong password

It works by itself ([The wait on a name under attack](configuration.md#the-wait-on-a-name-under-attack)). From the tenth wrong password in a row by browsers an account does not know, no further one is looked at for 30 seconds, then a minute, and so on up to 12 hours.

1. **Show it to your admin:** `password_tries` in the list of people says how many were wrong and until when it waits. Whoever is kept out gets in with a temporary password, and the browser on which they set their new one is known from then on.
2. **A store of your own** keeps one more field of `account.FailureCount`, `LastAt`. `accessdb` adds its column at the next start, and the accounts stay.
3. **Your own look at the audit** meets the new reason `account_waiting` at a refused password sign-in.

A temporary password now works while others try passwords on the name. So does the second step of a sign-in, which counts in a window of its own (`ratelimit.StepKey`, and `StepNameKey` for somebody who is setting up an account). The limit of failures per address stays for both.

`credential_set` now comes with the cookie of a known browser (`account.CredentialSet.DeviceCookie`), but for a session still not. `accesshttp` sets it. An app that calls `account` itself sets it as it does after a sign-in.

`wait_until` is new in `failed_tries` of `authActivity`.

## A password sign-in may ask for a task first

No sign-in changes until your app sets `account.Config.Puzzle` ([A task after three wrong passwords](configuration.md#a-task-after-three-wrong-passwords)).

1. **Set it together with a sign-in page that solves the task,** such as the one of `@cplieger/ui`. Without one, three wrong tries on a name, by anybody, keep its person from signing in with a password on a new browser for an hour, and thirty in the app keep everybody from it for ten minutes.
2. **A page of your own** calls `loginPassword(login, { solve })`, and may solve a task ahead while `state().login_task` is true. Allow `worker-src 'self'`.
3. **A script that signs in with a password** gets 403 `auth_task_required` after a few wrong tries. Give it an API key.

Without `Puzzle`, `login_task` is false and `authLoginTask` answers 404.

`authLoginTask`, `login_task` in `authState`, `solved_task` in the body of `authLoginPassword` and the code `auth_task_required` are new.

## The key file is gone while the app runs

Somebody deletes the key file while your app runs, and types `new-key`. The command said that a file is there, and to stop the app. The stop is what loses the key then. It now says to put the file back first, and also where the file is damaged or that of another installation. An app on `accessdb` takes `accessdb.NewKey(set, keys, path)` for `accessadmin.Config.NewKey`, and its own function for it goes ([A whole small app](first-app.md)). Any other app answers `accessadmin.KeyGoneError` while it has its key and the file has not.

## An app that nobody has set up has an error of its own

Before the first setup `Service.Owner`, `Service.CreateUser` and `Service.FindUser` without a name answer `account.ErrNotSetUp`. Ask for it where your code asks the first and the last for `ErrNotFound`, or `CreateUser` for `ErrNoOwner`. `ErrNoOwner` now means a broken store alone. It is set up and has no owner, or in an app of one person another account is enabled beside the owner.

## A new password leaves the API keys alone

API keys and open invitations stay now whenever a password is replaced: by the person, by a link in a mail, by a temporary password and after a lost phone. Before, they ended unless somebody chose to keep them.

1. **Take the tick for the API keys out** of every form for a password, "End my API keys and open invitations too".
2. **Send no `keep_keys`.** `authPasswordSet`, `authLoginSetPassword`, `authLoginSetPasskeyBegin` and `authAdminFactorsRemove` refuse a body that has it, with `invalid_body`. `authAdminTemporaryPassword` takes no body.
3. **`by_link` has the username alone.** `api_keys` and `invites` are gone from it.
4. **In the web client** call `adminTemporaryPassword(id)` and `loginSetPassword(ticket, password)`. Write `TicketRequest` for `SetPasskeyBeginRequest`. `TemporaryPasswordRequest` is gone.
5. **In Go** `KeepKeys` is gone from `account.PasswordChange`, `account.TemporaryPasswordOptions` and `account.Lost`. `SetCredentialPassword`, `SetCredentialPasskeyBegin` and `GiveTemporaryPassword` lose their last argument. `ByLink.APIKeys`, `ByLink.Invites` and `IssuedTemporaryPassword.KeysEnded` are gone.
6. **On the server** `temporary-password` and `relink-oidc` have no `--keep-keys`. Take it out of your scripts, or the command stops with a message about it.

7. **A stream or a WebSocket of an API key** no longer ends when its person changes how they sign in, or is linked to the login service. Those of their sessions end as before.
8. **Whoever the login service refuses, and you take off it,** has their API keys and invitations back once they have signed in another way, and no longer at once.

Whoever fears that somebody else knew the password takes away the API keys and the open invitations they do not know ([What a new password leaves alone](configuration.md#what-a-new-password-leaves-alone)).

## An API key may do whatever its person ticks

Until now some changes were a person's alone. An API key makes them too now, once its person has ticked it, so a program can set the whole app up. The [security standard](app-security-standard.md) says so in rules 4.2, 4.6 and 8.4.

1. **List the two new rights** `access.RightSignIn` and `access.RightBackups` in `Config.Rights`. They are for API keys alone: an owner, or somebody who manages users, goes on doing these things in their own session without them ([Rights for API keys alone](configuration.md#rights-for-api-keys-alone)). In an app that leaves one out no key has it. An app with a right of its own by one of these names, or by one of their labels ("Set up the sign-in", "Manage backups"), renames it first and takes the old name off its API keys: a key that kept it would do from now on what the new right says.
2. **In your form for an API key** tick `view` at first, give it one button for everything the person has, and let them choose when the key ends, or never. Leave out of a form for people what `authRights` marks with `keys_only`.
3. **Your rows for the sign-in and the backups,** such as your trusted proxies, take `accesswire.SignInAccess()` or `accesswire.BackupsAccess()` in place of `PersonOnly` with `access.RightOwner`. In a gate of your own the row becomes `Either`, with the right, and its handler asks `RequireRecentFullAuth` of a session only. Each write of yours behind such a row, old or new, calls `Service.RequireRightIn` with the right in its own transaction, and writes its line into the [security log](security-log.md#app-entries) there. Before a restore or a deletion outside your database, do both in a write of their own. The rows of `accesswire/signin` do it already. `reachapi` and `backupapi` take both with the version of `storewire` that comes with this one.
4. **Your rows that connect another service** take the right `connections` and both schemes. Take `PersonOnly` and `RecentAuth` off: a person connects a service without signing in again. Leave `RecentAuth`, which asks people alone, where the other side decides what runs in your app. A call that changes an address has to bring every secret for it. Where a stored one would go along, ask `httpwire.RequirePersonOrKey(ctx, "secret_retarget")`, which lets an owner through after a recent full sign-in and a key with `sign_in`, and `Service.RequireRightIn` with `access.RightSignIn` inside the write. Ask the same before you change the proxy for outbound calls, or whom your app accepts at that address, such as a certificate check switched off. Where the other side decides what runs in your app, ask for `commands` as well. Where the other side decides who may sign in or what somebody may do, the row takes `accesswire.SignInAccess()`. Hold an import of settings to all of this.
5. **`RequirePerson` asks more of people.** `sign_in_methods`, `trusted_proxies` and `secret_retarget` are an owner's now, and `keep_fewer_backups` that of an owner or of whoever manages users. Anybody else gets `auth_right_required`, which every row with `PersonActions` may answer now. An API key still gets `person_required` there. It passes, with `sign_in` or `backups`, where your handler asks the new `httpwire.RequirePersonOrKey`.
6. **`Service.RequireOwnerIn` is `Service.RequireRightIn`,** with the right as its last argument: `access.RightSignIn` for what it was used for. It takes an API key as well, and refuses one whose secret was replaced while the write waited.
7. **The single sign-on mode** (`authAdminSSOApply`) can be changed by a key with `sign_in`. Its class is `recent_or_key_right`.
8. **`create-key` on the server** gives every right that you name, `users`, `api_keys` and `sign_in` too. The refusal `right_not_allowed` is gone.
9. **Over plain HTTP at home** a key with `sign_in` or `backups` is refused like one that manages people.
10. **The security log** has the changes of the sign-in settings now, by a person and by a key: `signin.address_changed`, `signin.factors_changed`, `signin.stay_changed`, `signin.mail_changed` and `signin.mail_tested`, and one for each section of your own there, such as `signin.reach_changed` for the trusted proxies ([What the log says](signin-settings.md#what-the-log-says)). Give each a sentence where you show the log, or take the shared ones of `@cplieger/ui`. The history of the settings names a key beside its person, `owner@example.org (API key Setup)`.
11. **`account.Right` has one field more,** `KeysOnly`. Name the fields where you write one without their names.
12. **How long somebody stays signed in** (`signin.stay`) has `other_ms` in place of `other_minutes`, in milliseconds: 30 minutes are `1800000`. In Go `Stay.OtherMinutes` is `Stay.OtherMS`, and `Minutes` is `Millis`. A page that shows minutes multiplies by 60,000 when it saves. A time that somebody had changed is the 30 minutes of the start again, until they set it anew.

Four smaller changes of the standard:

- **History (rule 4.2).** A key may erase the history of your jobs where your app has a right of its own for exactly that: name it on the row and take `PersonOnly` off. Nobody erases the security log.
- **Backups (rule 8.4).** Choosing the folder and the hour, switching the nightly backups on and keeping more of them take the right `settings`, of a person or of a key.
- **Programs (rule 3.5)** have no accounts. A program uses an API key of a person.
- **Limits (rule 1.17).** Set no limit on the sign-in tries of all clients together. One for each client address stays.

## Every admin hears that the second factor is off

Your app says it by itself once `accesswire.Conditions` and `accesswire.ConditionCodes()` are in its status: `second_factor_off` while nobody has to have a second factor, and `second_factor_off_outside` once somebody has used the app from the internet meanwhile ([A second factor that is off](configuration.md#a-second-factor-that-is-off)).

1. **Give both codes a sentence** in your words file, or take the shared ones of `@cplieger/ui`.
2. **Take out a warning of your own** about it, or it stands there twice.
3. **A store of your own** gains `FactorOff` and `SetFactorOff` ([the contract](storage.md#the-contract-rules), rule 32). `accessdb` has four more columns, so the accounts start empty with this version.

## A refusal says what to do next

Nothing to do. An answer's `remediation` was the same sentence as its message. Now it says what a person at a terminal or a program does next, such as where a password or a code confirms a session. `access.CodeSpecs()` has the sentences for a catalog of your own.

## A wrong password is a 403, and 401 means sign in again

A 401 now says one thing alone: the session or the API key of this request is missing or has ended. The shared client of an app may open its sign-in page at every 401, and no longer does so while somebody confirms a change with a mistyped code.

| Code | Before | Now |
| --- | --- | --- |
| `auth_invalid_credentials`, `auth_code_invalid`, `auth_token_invalid`, `auth_setup_token_required`, `auth_unknown_credential`, `auth_assertion_failed`, `auth_oidc_failed` | 401 | 403 |
| `auth_ceremony_invalid` | 401 | 400 |

1. **Read the code and not the status** where your page or script tells these answers apart. The codes, their reasons and their sentences are the same.
2. **A credential that your own `access.Config.Verifier` refuses** gets 401 `auth_required`, where it had `auth_invalid_credentials`, and so does the session of a disabled person. A refused API key keeps `auth_key_invalid`. The gate's event has the same reasons as before.
3. **Change a rule at your reverse proxy** that blocks an address after some 401 answers. Let it count the 403 answers to `POST` under `{Prefix}/login/` alone, because a 403 anywhere else is an ordinary refusal. A rule on the log is better: `auth.sign_in.refused` has the address ([Log lines](log-lines.md)). access also has [limits of its own](configuration.md#rate-limiter).

## A login service that does not work has a code of its own

`auth_oidc_provider_unavailable`, with 503, answers when the login service gives no usable answer, when it refuses the app itself, such as for a wrong client secret, and when its signing keys are too old. Before, this was `auth_oidc_failed` or `auth_oidc_unavailable`, so a page told a person that their sign-in had failed when it was not their doing.

1. **Give the new code a sentence** on your sign-in page, for example: "The login service does not work right now. Try again later." Its reason is `exchange_failed`, `provider_error:` with the service's code, or empty.
2. **`auth_oidc_unavailable` now means one thing:** this app runs without a login service, because single sign-on is off or your app has not built its provider yet.
3. **`auth_oidc_failed` stays** for what the person's own sign-in brought, such as "access denied", and for an ID token that is not valid.

A token answer without an ID token is an `*access.OIDCExchangeError` now, where it matched `access.ErrOIDCTokenInvalid`.

## A browser's origin has the shared type

access had a type of its own for an origin, such as `https://notes.example.org`. It takes the one of `github.com/cplieger/go/core/urlform`.

1. **Write `urlform.Origin` for `access.Origin`** and `urlform.ParseOrigin` for `access.ParseOrigin`. In place of `o.IsZero()` write `o == (urlform.Origin{})`. `Port()` is new.
2. **A refused text is a `*urlform.OriginError`,** whose `Reason` is one of `malformed`, `trailing_dot`, `empty_label` and `non_ascii`, as before. `access.OriginError` stays for an origin at which no passkey works, with its five reasons.
3. **`webauthn.OriginsError.Err` is an `error`,** one of these two.

An IPv6 address in another spelling, such as `[0:0:0:0:0:0:0:1]`, is rewritten where it was refused. A row of `gate` whose path has a letter outside ASCII writes it as `%C3%BC`, and `gate.New` says so.

In the log, a panic that access caught has its stack in `stack`, each function with its file and line. It was in `frames`, with the functions alone, so a search of yours for `frames` takes the new name. A line that would come with every request is held back for a minute by itself now, and no longer together with others.

## Where a request comes from, read by one function

An app that opens its ports with `OpenPorts` of `httpserver` v3.0.0-dev.104, and maps the answer of `ResolveClient` to an `access.ClientAddr` by itself, takes `access.ClientAddr(ports.Visitor(r))` in its place ([Authenticator configuration](configuration.md#authenticator-configuration)). It does what the function in the guide did. Nothing breaks if you keep yours.

## Failed sign-ins are counted without a key of your app

**Take `FailureKey` out of `account.Config`,** and the place where your app kept it. A count is stored under the number of the account, which needs no key. For a name that nobody has access makes a key itself at each start, and those counts never outlived one. From now on no count and no lock goes when your app's key changes or is lost.

The first start with this version begins every count at zero and ends every lock, with no entry in the security log. Somebody whose password or authenticator app was locked can use it again. A store of your own keeps `FailureRef.Name` as text: the number of an account in decimal digits, or 64 hexadecimal digits for a name nobody has.

## One type for a secret and one key for all of them

access had a type of its own for a secret and one for what seals. Both are gone, and it takes those of `github.com/cplieger/go/core`, which your app has for its own secrets already.

1. **Write `masked.Secret` for `access.Secret`** and `masked.NewSecret` for `access.NewSecret`, from `github.com/cplieger/go/core/masked`. Both do the same as before. `access.Hash` stays.
2. **Give access the sealer of your key file** ([What access seals](primitives.md#what-access-seals)): `keys.Sealer()` in `account.TOTPConfig.Sealer` and in `oidc.Config.LastingKeys`. A key file that you kept for access alone is not needed any more. `sealed.NewEphemeral()` takes the place of `access.NewEphemeralSealer()`.
3. **Change the key with `sealed.RunRotateKey`** and `account.ResealHook(store)` ([Changing the key](totp.md#changing-the-key)), in place of `Service.ResealTOTP` with two keys in a ring.
4. **Start with empty accounts,** or have everybody with an authenticator app set it up again: what was sealed before does not open.

The errors `ErrSealInvalid`, `ErrSealExpired` and `ErrSealTooLarge` are `sealed.ErrInvalid`, `sealed.ErrExpired` and `sealed.ErrTooLarge`. access keeps a login service's key of up to about 60 KB now, where the limit was 3 KB.

## An API key works over plain HTTP at home

For an app that wants it, two lines ([An API key at home](plain-http.md#an-api-key-at-home)):

1. **`access.Config.PlainKeys`** is `account.Locality`'s `Local`, so a script or a widget in the home network may send its key without your certificate.
2. **`httpserver.GateConfig.HomeKeys`** lets the HTTP port hand such a request on.

A key that may manage people or API keys gets 403 `auth_https_required` with the new reason `key_manages`. Say beside those two rights that such a key needs HTTPS. A call that takes a secret gets the same code with `secret_in_clear`, so take httpwire v1.0.0-dev.133 or later, and set `Access.TakesSecret` on a row whose secret is a plain string. An app that guards its calls with `gate` alone refuses such a call itself ([An API key at home](plain-http.md#an-api-key-at-home)). Without the two lines nothing changes.

## People get a new password by mail

An app that sends no mail changes only what steps 2 and 4 to 7 name.

1. **Set the mail up** ([Mail](mail.md#set-it-up)). An app with the settings of the sign-in names `Pages` and a `Sealer` in `signin.Config`, and gives `set.Mailer()` to `account.Config.Mailer`. It registers `signin.Encryption` and `signin.MailOutcome` with `wiregen.StringEnum` in its generator, which refuses to run without them. Any other gives a `mailsend.Sender` there, and sets `Rules.Mail` while mail is on.
2. **Offer the button for a lost phone** in your list of people, for an app with several: `authAdminUserFactors` and `authAdminFactorsRemove` ([A lost phone](totp.md#a-lost-phone)). It works without mail too. With mail, `authAdminTemporaryPassword` refuses somebody who has a passkey alone (`link_only`), and this button sends them a link.
3. **Mount the calls:** `authAddressBegin` and `authAddressFinish` on the page of one's account, `authPasswordForgot` on the sign-in page, and `authLoginLink` on a page for the link. An app for several people also mounts `authAdminInviteSend`, and offers an invitation by mail.
4. **`Service.SetCredentialPassword` and `Service.SetCredentialPasskeyBegin` take one more value,** `keepKeys`, which [is gone again](#a-new-password-leaves-the-api-keys-alone). Pass `false` where no link is used. `loginSetPassword` and `loginSetPasskeyBegin` of the web client take `keepKeys` and `keep_keys`, and work without them.
5. **`Service.CreateInvite` takes one more value,** how the invitation goes out. Pass `account.DeliverLink` for what it did until now.
6. **A store of your own** keeps three more fields of `access.OneTimeToken`: `UserID`, `Generation` and `Mailed`.
7. **The tables of `accessdb` changed,** so the accounts start empty with this version. Keep a copy of the old file if you may go back: the version before does not open the new one.

A temporary password asks for a recovery code its person still has, also while nobody has to have a second factor. Whoever removes their authenticator app then loses the code with it.

`address_confirmed`, `password_link_sent` and `password_link_used` are new in the security log, and so are the codes `mail_busy` and `mail_off` and the reason `code_expired`.

## Two commands on the server for the way into the app

Nothing breaks. `accessadmin.Config` has `AddProxy` and `ResetReach`, for `set-address <address> --proxy <proxy>` and the new command `reset-reach`. An app with the section `reachapi` of `storewire` gives `reach.AddProxy` and `reach.Reset` ([Commands on the server](server-commands.md)). Without them both answer `no_reach_settings`.

## The lines in the log name the person

Nothing breaks. `username` stands beside `user_id` in the lines about sign-ins and changes, whose names begin with `auth.`, and in those of the commands on the server. `by_username` stands beside `by_user_id` ([The lines in your app's log](log-lines.md)). `AuditEvent.Username` is set for a refusal too, wherever its account is known. A name that somebody typed and that nobody has still stands nowhere.

## The sign-in settings are on the new store

`accesswire/signin` needs `sqlitestore` v1.0.0-dev.44, `httpwire` v1.0.0-dev.139 and `storewire` v1.0.0-dev.31. Take the three together with it, and do the steps in their own docs/migrating.md for the sections of your own.

1. **`Set.Conditions(ctx)`** is new. It has each section with a stored value that this version does not take. Add it to your status, and `settings.ConditionCodes()` to your list of codes ([The settings of the sign-in](signin-settings.md)).
2. **When one of the two calls answers an error,** nobody can tell now. Give `health.LastKnown` the names of its codes as unknown, those of `settings.ConditionCodes()` for `Set.Conditions` and those of `accesswire.ConditionCodes()` for `accesswire.Conditions`, so that each stays as it was.

## A page keeps the account it was made for

A later `me()` of the browser client no longer changes the account that the page writes for. When somebody signed in from another tab and the page read who is there once more, a form that still showed the person before saved into the new account.

1. **Take the code `account_mismatch` from `me()` too,** as you do from a write: load the page again. It comes with no data, and `status` is that of the answer, 200. A sign-in and a sign-out through the client change the account as before, and after a sign-out the next `me()` names one again.
2. **A detour of your own** that reads past `me()` for this reason can go.

## The password and a code confirm somebody in full

Whoever has a password and an authenticator app, and neither a passkey nor single sign-on, had no way to a recent full sign-in but to sign out and in again.

1. **Offer it on your page:** `withStepUp` has `password_and_code` among what it offers. Ask for both in one form. It calls your `password` and then your `code`.
2. **`Service.StepUpPassword` takes one more value,** a code of the authenticator app. Pass `""` for the password alone.
3. **`methods.step_up_with_code`** is new in `me()`, and `code` in the body of `authStepUpPassword`.

## An app whose key file is gone makes no new one by itself

1. **Ask before you make a key:** `accessdb` needs `sqlitestore` v1.0.0-dev.44, whose `Set.CheckKey` counts what is sealed. While something is, start without the file, with `Away: true` in `account.TOTPConfig` in place of its sealer ([When the key file is gone](totp.md#when-the-key-file-is-gone)).
2. **`accessadmin.Config.NewKey`** is new, for the command `new-key`. Without it the command says that your app has no key file. An app that skipped a second factor it requires while its key file was missing takes that out: with the new key, `reset-second-factor` lets them set up another app.

## A stored authenticator app is asked for without its key too

1. **An empty `account.Config.TOTP` no longer reads a stored authenticator app as absent.** Whoever has one is asked for it, and a code answers `auth_second_factor_unavailable`. Until now such a person signed in with the password alone, unless they had a passkey and the app required a second factor. That was so too in an app that had only lost its key file.
2. **An app that takes authenticator apps out for good sets `Rules.DisableTOTP`.** Then a stored one counts as absent, as before.
3. **`TOTPState.Usable`** (`totp.usable` of `me()`) is false too while the key is `Away`.

## The log says how the first person gets in

Call `accessadmin.LogSetup` at each start. While nobody has an account it writes one line, `access.setup.open`, with the address and the command that prints the setup code.

## An app of one person has no calls about other people

For an app whose `Policy` is `account.SingleOwnerPolicy{}`, or one of its own that admits one account.

1. **22 calls are gone there:** those about users, invitations, sign-ups, other people's API keys and tokens, and the recovery at the login service that needs the mode `sso_only` ([One person or several](configuration.md#one-person-or-several)). What changes something always refused. The lists answered with the one person, their own API keys and nothing else: read `authMe` and `authKeys` in their place. Take the names out of `Mount`, `Skip`, `Select` and `Without`, which refuse a name they do not know.
2. **An API key reads the security log with `api_keys`,** in place of `users`, which nobody has there. The sentence beside the tick says so, also behind a sentence of your own. Look through the keys that have it. Leave `users` out of your list of rights, since it opens nothing there.
3. **A test of yours over `accesshttp.Descriptors`** sets `DescriptorConfig.OnePerson`.

Nothing changes for an app of several people.

## Nobody has more than 50 sessions

1. **Leave `Rules.MaxSessionsPerUser` out,** or name a lower number. Zero is 50 now, and was no limit until now. A sign-in past it ends the session that was used longest ago.
2. **`accesswire/signin` refuses your app's name in a password.** Take it out of your `Rules.ForbiddenWords`.

## Whoever changes their password decides about their API keys

**This is gone again:** see [the section above](#a-new-password-leaves-the-api-keys-alone). Only steps 1 and 5 still count, without `KeepKeys`. What follows is how it was in between.

`Rules.RevokeKeysOnCredentialChange` is gone. The person decides each time they set or change it, and without a word from them the keys end, and the open invitations they gave. A password is often changed because somebody else may know it, and whoever did could have made a key.

1. **Take `RevokeKeysOnCredentialChange` out of your `Rules`.** With it off until now, a set or changed password ends the person's API keys and the open invitations they gave from this version on, unless the call keeps them.
2. **Add a tick to the form for the password, "End my API keys and open invitations too",** ticked at first. Show it to whoever has API keys or may invite people, also when they set their first password. Leave the invitations out of its words where they may not invite. Send `keep_keys: true` with `authPasswordSet` only when the person took the tick out, and leave it out otherwise, also where the page shows no tick. The pages of `@cplieger/ui` have it.
3. **What is held open ends all the same,** a stream or a WebSocket of an API key that was kept too, and connects again. A program that cannot do that has to be started again.
4. **A password in place of a temporary one asks nothing.** Whoever gave the temporary password has decided about the keys (`KeepKeys`).
5. **`Service.SetPassword` takes an `account.PasswordChange`** in place of the two secrets: `Current`, `Password` and `KeepKeys`.

## Every line in the log has a name

access writes the lines about sign-ins, changes of accounts and refusals itself now, the same in every app ([The lines in your app's log](log-lines.md)).

1. **Take out your own lines about them,** the ones you write from `account.Config.OnEvent` and from `Audit`, or each stands there twice. Keep both hooks for whatever else you do there. A visitor who goes away before the answer is no refusal any more: `Audit` does not hear of it, and the log has `auth.request.abandoned`.
2. **Give each `Config` your `Logger`,** or leave it nil for `slog.Default()`. An app that logs from the level WARN on does not see the lines at INFO.
3. **The older lines have names in place of sentences.** An alert, a dashboard, a test, or a program such as fail2ban or CrowdSec that locks an address out takes the new name, also in place of the lines of your own that you take out. Say so in your release notes. The sentence stands in the field `detail`, `err_class` is called `error_type`, `err` is `error` or `error_type`, and `key_id` is `api_key_id`, also in the log value of an `access.Principal`.

| Before | Now |
| --- | --- |
| `access: Bearer value is not an API key` | `access.api_key.malformed` |
| `access: API key not found` | `access.api_key.unknown` |
| `access: API key expired` | `access.api_key.expired` |
| `access: API key paused` | `access.api_key.paused` |
| `access: API key previous secret retired` | `access.api_key.secret_retired` |
| `access: API key resolved to missing or disabled user` | `access.api_key.user_gone` |
| `access: API key touch failed` | `access.api_key.touch_failed` |
| `access: the session cookie keeps the default name; give it a name of this app's own, or ...` | `access.cookie.default_name` |
| `access: authentication bypass hook installed; requests are bypassed only while it reports true` | `access.bypass.installed` |
| `access: authentication bypass is active; matching requests are granted synthetic admin ...` | `access.bypass.active` |
| `access: a request claims HTTPS but is not secure; if its peer is your TLS proxy, add it ...` | `access.proxy.untrusted` |
| `access: a session cookie from before its last change came back, so the session ended` | `access.session.old_cookie` |
| `access: session user missing or disabled` | `access.session.user_gone` |
| `access: the app keeps a session alive` | `access.session.kept_alive` |
| `access: session activity update failed` | `access.session.touch_failed` |
| `accesshttp: hook refusal outside its codes` | `access.hook.code_unknown` |
| `accesshttp: contract break` | `access.request.error_unknown` |
| `accesshttp: the page for plain HTTP was not sent whole` | `access.request.page_cut_off` |
| `accesswire: a call that holds its connection was refused` | `access.hold.unavailable` |
| `accesswire: the recent sign-in check failed` | `access.recent_sign_in.failed` |
| `accesswire: the recent sign-in check is unavailable` | `access.recent_sign_in.unavailable` |
| `accesswire: the setup code cannot be checked` | `access.setup_token.unavailable` |
| `signin: the settings cannot be read; nobody can sign in until they are` | `access.settings.unreadable` |
| `oidc: the provider refused a sign-in that asked for offline_access; that browser's next ...` | `access.oidc.scope_refused` |
| `oidc: the provider's lasting key is too long to keep, so nobody is asked about with it` | `access.oidc.key_too_long` |
| `oidc: the provider's UserInfo endpoint gave no usable answer, so this sign-in has no name ...` | `access.oidc.userinfo_unusable` |
| `access/oidc: JWKS refetch failed and the cached key set is 7 days or more past its last ...` | `access.oidc.keys_expired` |
| `access/oidc: JWKS refetch failed; the cached key set stays in use` | `access.oidc.keys_fetch_failed` |
| `access/oidc: verifying from a JWKS key set older than 24 hours; its refresh failed, and ...` | `access.oidc.keys_old` |
| `access/oidc: two JWKS keys share a kid and fit one algorithm; both are tried` | `access.oidc.keys_ambiguous` |
| `access/ratelimit: evicted keys at their limit; past max_entries keys a dimension forgets ...` | `access.rate_limit.evicted` |
| `access/ratelimit: a request with no client address is counted on the one IP key every ...` | `access.rate_limit.address_unknown` |
| `account: password rehash skipped; the next sign-in retries` | `access.password.rehash_skipped` |
| `account: a question to the single sign-on provider panicked and was ended; it is asked ...` | `access.oidc.question_panicked` |
| `account: the store or the rules failed while the single sign-on provider was asked about ...` | `access.oidc.question_failed` |
| `account: the single sign-on provider gave no answer about somebody, who stays signed in; ...` | `access.oidc.question_unanswered` |
| `account: the single sign-on provider does not let this app ask whether people are still ...` | `access.oidc.question_not_allowed` |
| `account: the OIDC pending link does not fit its cookie; none set` | `access.oidc.pending_too_long` |
| `access: the single sign-on provider states no claim that a rule reads; if it is missing ...` | `access.oidc.claim_missing` |
| `account: ResealTOTP left a TOTP record no sealer key opens` | `access.totp.unopenable` |
| `account: a TOTP record opens under no sealer key; restore the key or reset the user's ...` | `access.totp.unopenable` |
| `account: a changed session policy waits until its write commits; the next verification retries` | `access.session.policy_waits` |
| `account: the second-factor rule waits until every owner holds the break-glass path, a ...` | `access.second_factor.waits` |
| `account: breached-password check unavailable; the password is accepted` | `access.password.breach_unchecked` |
| `account: the rules leave no owner the break-glass path, a password that signs in, with an ...` | `access.rules.owner_shut_out` |
| `account: the rules give a right that Config.Rights does not list, so nobody gets it; ...` | `access.rules.right_unknown` |
| `account: known-browser sweep failed; retrying next tick` | `access.sweep.browsers_failed` |
| `account: a sweep pass panicked and was ended; the next tick runs it again` | `access.sweep.panicked` |
| `account: untrusted allowance spent; failure-record sweep started` | `access.sweep.failures_started` |
| `account: failure-record sweep finished; untrusted allowance refilled` | `access.sweep.failures_finished` |
| `account: sweep started` | `access.sweep.started` |
| `account: sweep finished` | `access.sweep.finished` |
| `account: expired-token sweep failed; retrying next tick` | `access.sweep.tokens_failed` |
| `account: waiting-registration sweep failed; retrying next tick` | `access.sweep.registrations_failed` |
| `account: retired key-secret sweep failed; retrying next tick` | `access.sweep.key_secrets_failed` |
| `account: expired-session sweep failed; retrying next tick` | `access.sweep.sessions_failed` |
| `account: failure-record sweep failed; once the untrusted allowance is spent, untrusted ...` | `access.sweep.failures_failed` |
| `account: security-log age prune failed; retrying next tick` | `access.sweep.log_failed` |
| `account: OnEvent panicked` | `access.hook.panicked` |
| `account: Config.Rules returned invalid rules; the operation is refused` | `access.rules.invalid` |
| `account: Config.Rules cannot be read; the operation is refused` | `access.rules.unreadable` |
| `account: a stored password hash was made with parameters ...` | `access.password.hash_unknown` |
| `account: a stored temporary password hash was made with parameters ...` | `access.temporary_password.hash_unknown` |
| `account: a stored recovery code hash was made with parameters ...` | `access.recovery_code.hash_unknown` |
| `gate: request ended, accesshttp: request ended` | `access.request.ended` |
| `gate: verifier error access does not map` | `access.credential.error_unknown` |
| `gate: authentication unavailable` | `access.credential.unavailable` |

## An API key may let a machine in

The [security standard](app-security-standard.md) changed in two rules.

1. **Machines (rule 3.13).** A join token may come from an owner's API key with a right of its own for it. Nobody has that right until a person ticks it.
2. **The admin socket (rule 9.1)** lies at `admin/admin.sock` below your data folder, `/data/admin/admin.sock` in most containers. Change the path where your app listens and where its commands ask.

The guard of `accesswire` asks for a recent full sign-in for storewire's `keep_fewer_backups` too.

## The provider is asked once an hour whether somebody is still there

Somebody who is switched off at the single sign-on provider is out of the app within an hour of use, their API keys included. At Authelia it takes two hours, and a few providers cannot say it ([Is somebody still there](identity.md#is-somebody-still-there)).

1. **Set `oidc.Config.LastingKeys`** to a sealer whose key outlives a restart, such as the one of `Config.TOTP`. Offer a switch for it in your settings, "Ask whether people are still there", on at first.
2. **Allow the app to ask at the provider.** The table under [What the provider needs](oidc.md#so-that-access-can-ask-whether-somebody-is-still-there) says what to tick at each. Repeat it in your own guide.
3. **Take `access.MethodOIDC` out of your `Rules.SessionCaps`** if you gave it 24 hours. access ends such a sign-in itself where the provider cannot be asked, and an absolute limit of yours would end the others too.
4. **An app that sets no `LastingKeys` signs people out who came through the provider 7 days after their last sign-in there.** Until now that was up to your rules.
5. **Show why somebody is away.** A listed user has `away`, and the security log the kind `provider_withdrew`. Append `accesswire.ConditionCodes()` to your list of conditions and `accesswire.Conditions` to your status.
6. **A store of your own** implements `account.ProviderCheckStore` and keeps `access.User.Away` and `access.Session.ViaProvider`. Delete the stored sessions of everybody who is linked, since nobody can tell which of them came through the provider. The time of somebody without a record begins at their first request. `accesstest.StoreContract` checks all of it.
7. **`accessdb` has the three in its first step,** so a file from before does not open. Begin with a new one, as with every change of these tables before 1.0.
8. **A claim that is an object of objects now counts as the list of its names,** as Zitadel states roles. Until now such a claim counted as absent.

## The page's account goes to your transport as an option

In v1.0.0-dev.95 and v1.0.0-dev.96 no write of the browser client left the page, once a `me()` or a sign-in had named the account, where `createFetch` of `@cplieger/reactive` 3.0.0-dev.17 or later was its transport: the client set the header `Account-Expect`, which `createFetch` sets itself and refuses from anybody else. The client hands over `expect` now.

1. **Take this version of `@cplieger/access`** with `@cplieger/reactive` 3.0.0-dev.14 or later. Nothing else changes for you.
2. **A transport of your own** reads `options.expect` and sends it: `if (options.expect !== undefined) headers["Account-Expect"] = JSON.stringify(options.expect)`. Without it a page writes for whoever signed in from another tab.
3. **A call of your own through `client.request`** that named another account by the header names it by `expect`, without the quotes around it and the backslashes before a quote or a backslash in it.

## Settings for the address, for what people need to sign in, and for how long they stay

Nothing breaks here. The new package `accesswire/signin` is a page "Sign-in" for your settings: it keeps the app's address, whether everybody needs a second factor, whether passwords are left to the owners, and the times of a stay, answers the page's calls for an owner alone, and gives `account` and `access` what follows. [The settings of the sign-in](signin-settings.md) shows how to add it.

1. **Take your own settings for these things out** when you add it: the public address, the origins of passkeys, the list of hosts, a second factor for everybody, and the times of a session. They are not carried over. The first setup saves the name it was opened by, and an owner saves it later from a page that was opened by it. If your app is set up already, no first setup follows: run `set-address` with the address it had, and passkeys go on working.
2. **Set `account.Config.TOTP`.** A second factor is asked of everybody until an owner turns it off, so the first setup asks for an authenticator app, and without `TOTP` an app that has no address does not start.
3. **An app that has accounts already and asked for no second factor** asks for one from its first start with this package:
   - Let each owner set up an authenticator app before the update. While one has none, the app logs an error that names them and goes on without asking anybody.
   - Everybody who signed in with a password alone signs in once more, and sets up an authenticator app or a passkey then. That works in a browser the app still knows from an earlier sign-in. In any other they need a temporary password.
   - An owner turns it off on the page, if your home wants none.
4. **An app that set `RequireSecondFactor` or `OwnerPasswordsOnly` itself** takes both out: `signin.New` refuses them. An owner saves `owner_passwords_only` on the page right after the update, since passwords work for everybody until then.
5. **`account.Client.OriginHeader`** is new: the request's own `Origin` header. `accesshttp` sets it. An app that builds an `account.Client` itself sets it too, or its first setup saves no address.
6. **`accessadmin` has a sixth command,** `set-address`. Set `accessadmin.Config.SetAddress` for it. Without that it answers `no_address_setting`.

## The first setup can say that a backup is back

Nothing breaks. `restored` of `state()` is true while the accounts come from a backup and nobody has set the app up since. Say on the setup page that the backup is back, and ask for the address the person had ([Local clients](configuration.md#local-clients)).

## Whoever came through the provider is managed there

1. **On the account page leave out the password, the passkeys and the authenticator app where `sso_only` of `me()` is true.** It is true now for an account too that is linked and has no password and no passkey of the app. Adding one is refused with `auth_sso_only` ([Accounts managed at the provider](identity.md#accounts-managed-at-the-provider)). Before, such a person could make a password for themselves, and it went on working after you had switched them off at the provider.
2. **In the list of people offer the temporary password for a linked person too who has a password or a passkey of the app.** For anybody else who is linked it is refused with `auth_sso_only`, as before, while the app has a provider. The command `temporary-password` on the server opens such an account.
3. **An account that had a password or a passkey before the link changes nothing.**

## A page that can be seen keeps its person signed in

1. **Mount `authSessionPresent`** (`auth.session.present` in an httpwire table, where it has to stand in `Mount` or `Skip`). The browser client reports a visible page from its next `me()` on ([A page in front keeps its person signed in](configuration.md#a-page-in-front-keeps-its-person-signed-in)).
2. **Take out your own timer** that reported an open page with `KeepAlive`. Keep the calls for a film or a task.
3. **Say beside the tick "This is a trusted device"** that a page left open in front stays signed in on any device.

## The client names the account of the page in every write

1. **Call `me()` before the first write of a page,** also when the person comes back from the login service. The client keeps the account that the server names and sends it with every write, so take out your own `Account-Expect`. A page made for one person then never writes for another who signed in from another tab: the write answers 409 `account_mismatch`.
2. **A `StepUpClient` of your own gives `prefix` and `request` in place of `me`.** An `AuthClient` has them.

## The app asks for no second factor of people who come through single sign-on

The provider takes the place of the app's own sign-in, its second factor included. The app no longer asks for proof of it ([The provider's second factor](identity.md#the-providers-second-factor)). Until now single sign-on stayed off under `Rules.RequireSecondFactor` until you named a claim for that proof.

1. **Take out what is gone:** `Rules.OIDCMultiFactor`, `account.ErrOIDCMultiFactorUnset`, `account.ErrOIDCAssurance`, `account.CauseMultiFactorUnset`, and the reasons `oidc_multi_factor_unset` and `oidc_assurance`, also in the browser client (`accesshttp.ReasonOIDCMultiFactorUnset`, `accesshttp.ReasonOIDCAssurance`). A setting of your app for the claim goes with them. `CheckRules` refuses no save for want of a claim.
2. **Single sign-on answers no `auth_second_factor_required` any more:** not the callback, and not `authOIDCCreatePending`, `authOIDCLinkPending` and `authOIDCLinkByAdmin`.
3. **Turning the second factor on ends no session that single sign-on makes from now on.** `access.Session.MultiFactor` is true for each of them. A session stored from before keeps what it says, so one without the proof ends when you turn the rule on, and the person signs in once more. A step-up changes the mark of no session.
4. **A new owner, and a way to sign in that is taken away, are decided by the rules of that moment.** `SetOwner`, `UpdateUser`, `UnlinkOIDC`, `AdminUnlinkOIDC`, `RemovePassword`, `RemoveTOTP`, `RemovePasskey` and `ResetSecondFactor` read `Config.Rules` again inside their write, with its `Tx`. Before, two changes at the same moment could leave somebody without a way in.

## The security log is sorted as every list of httpwire is

For an app that mounts access's routes with `accesswire`. Calls and answers are the same as before.

1. **Take httpwire v1.0.0-dev.129 or later** with this version of `accesswire`. httpwire refuses the older versions of `accesswire` since its v1.0.0-dev.128.
2. **Register `accesswire.LogOrder` in your generator:** `Enums: []wiregen.EnumRef{wiregen.StringEnum[accesswire.LogOrder]()}` beside your own. It stops with an error that names this step while it is missing.
3. **`accessdb` needs sqlitestore v1.0.0-dev.23.** Going back to the state before an update that changed the tables of the accounts now asks first, since today's accounts are lost by it. `sqlitestore.Back` answers `ErrToday`, and goes on once it is given the name of your file.

## The check before a second factor for everybody runs inside your save

`Service.CheckSecondFactorReady` takes the `Tx` of the write and no `Client`: `CheckSecondFactorReady(ctx, tx, p)`. Call it beside `CheckRules`, in the write that saves `RequireSecondFactor` on. Before, somebody could take their factor away between the check and the save.

## A setting that leaves passwords to the owner

1. **Offer the setting "Only the owner may use a password",** off at first: `Rules.OwnerPasswordsOnly` ([Passwords for the owners alone](identity.md#passwords-for-the-owners-alone)). Before you save it, say how many people have no other way in: `LockedOut` of `Service.RulesImpact`.
2. **Your sign-in page** reads `owner_passwords_only` of `state()`: the passkey and the provider first, and the password form behind a link for the owner. The pages of a sign-up and an invitation leave the password out then.
3. **Word one more code,** `auth_password_owner_only`. It answers a password set, confirmed or chosen by somebody who is no owner.
4. **An app that leaves the setting out changes nothing.**

## A person keeps by name who invited them, and the log says which browser

1. **Show who invited somebody by name.** Each step of `made_by` has `name`: what the user or the API key was called when the account was made. Take the current name from the list of people where the step is still in it, and `name` where it is gone. In the browser client `TreeNode.name` has it. In Go it is `access.Maker.Name`.
2. **Say at a sign-in in the log whether the browser was known.** A `signed_in` and a `stepped_up` have `browser_id`, and `new_browser` where the account did not know that browser before. `browser_id` is the one of the list of browsers, so a page can say since when the person has used it. A `browser_forgotten` about one browser has it too. In Go they are `Event.BrowserID` and `Event.NewBrowser`.
3. **A store of your own** keeps the two new fields of `Event`, and `Name` in each step of `User.MadeBy`. What it holds from before has none.
4. **The tables of `accessdb` changed,** so the accounts start empty with this version, as the sections below say.

## The security standard's rules on backups are new

No code changes. [Section 8](app-security-standard.md#backup-and-restore) of the security standard now describes backups that hold no secret, as `accessdb` and `sqlitestore` make them.

1. **An app that still writes exports with its secrets in them stops doing so** (rule 8.2). Delete the exports made so far, the copies elsewhere too, or keep them encrypted: they hold every password hash and every key. Where one has leaked, replace each key in it.
2. **A restore leaves today's people and their access alone,** and the settings of the installation too (rule 8.7).
3. **A backup may come back from inside the app,** for an admin within a recent full sign-in, after the page has said what will be gone (rule 8.4), and at the first setup for whoever has the setup code.
4. **No warning about the folder's rights any more,** and no question: the page of the backups says in one line when others can read or change them (rule 8.10).
5. **A restore in a running app leaves the machines it has admitted alone** (rule 3.13). A new app admits them again. After a return to an older state of the accounts, replace the trust root.
6. **Say in your documentation what a backup leaves out,** and what a person gives again in a new installation (rule 8.9).

## No setting comes from the environment

No code changes. Rules 4.5 and 7.7 of the security standard no longer let a variable or a file fill in a setting at the first start, the trusted proxies and the host allowlist among them. An app that did so takes it out and says in its release note what a person enters instead. A new app is opened by its IP address, and its first owner saves its name and its proxy there.

## A call of your own can belong to the first setup

Nothing breaks. A row of your httpwire table with `accesswire.SetupAccess()` runs before there is an owner, for whoever has the setup code that a command on the server prints, such as bringing a backup into a new app ([A call of the first setup](accesswire.md#a-call-of-the-first-setup)). Without `accesswire` ask `account.Service.AdmitSetup`.

## An invited person may choose a passkey alone

1. **Offer it on the page of an invitation:** a password, or a passkey alone where `state().passkeys` is true. `acceptInviteWithPasskey(client, { token })` runs it and answers the session ([Invites](identity.md#invites)). Say before the choice that there is no recovery code, and advise a second passkey. Whoever loses the only one is helped on the server, by a temporary password that also resets the second factor.
2. **Two routes more:** `authInviteAcceptPasskeyBegin` and `authInviteAcceptPasskeyFinish`. If your app does not want this way, leave both out with `Handler.Without` and do not offer the choice. In `accesswire` put them into `Mount` or `Skip`, or your app stops at the start.
3. **`Rules.MethodUsable` is asked about the new account,** at an invitation's passkey and now at a sign-up with a passkey too. Where it refuses, both answer `auth_passkeys_unavailable` and create nobody.

## A used temporary password ends the sessions since its issue

Setting the new credential with a temporary password now ends every session of the account. The issue already ended those before it, and a passkey or single sign-on can have made one since. Your app changes nothing. When there was one, the security log has a `user_sessions_revoked`, by the person, before the entry of the new credential. Passkeys, a linked account, API keys and invites from that time stay ([Using it](totp.md#using-it)).

## The security log says who it was

1. **Show the names in your security log.** `username` in each entry and in its `actor` is what they were called when the entry was written, also for somebody who was renamed or deleted since ([Reading the log](security-log.md#reading-the-log)). In Go they are `LogEntry.Username` and `LogEntry.ActorUsername`. If your page looks the numbers up in the list of users, drop that. An entry about nobody has no name.
2. **Say what a renamed account was called before.** At `user_renamed` there is `former_name`, in the security log and in a person's own log.
3. **Your own log keeps the numbers.** No event of `OnEvent` carries a name.
4. **A store of your own** keeps the three new fields of `LogEntry`: `Username`, `ActorUsername` and `FormerName`. Entries it holds from before have none, so show the number there.
5. **The tables of `accessdb` changed,** so the accounts start empty with this version, as the sections below say.

## A person reads what happened on their account

1. **Add it to your account page,** below the browsers: `activity()` in the browser client, `Service.Activity` in Go ([A person's own log](security-log.md#a-persons-own-log)). If your app serves a person's entries itself, drop that. Mount `authActivity`, or leave it out with `Handler.Without`. In `accesswire` put its row, `auth.activity`, into `Mount` or `Skip`, or your app stops at the start.
2. **A store of your own** obeys the new `LogRange.UserID` in `ListLog`: the entries about that user alone. Give it an index on the user and the `Seq`.
3. **The tables of `accessdb` changed,** so the accounts start empty with this version, as the next section says.

## The account knows its browsers, and a person can forget one

A completed sign-in made a browser a trusted one by a sealed cookie, which nobody could take back, and a stolen one could lock all of them. The browsers are rows of your store now, each with its own count of failed tries ([Known browsers](configuration.md#known-browsers)).

1. **Start with an empty accounts store.** The tables of `accessdb` changed, and nothing is carried over before 1.0.
2. **Take `ratelimit.Config.Devices` out, with its key.** Nothing is sealed any more, so no key has to outlive a restart. `Config.Device` is gone, and `Config.Trusted` is `Config.Known`. Every browser counts as new until its next completed sign-in.
3. **Add the list to your account page.** `browsers()` lists what the account knows, `forgetBrowser(id)` ends one and the sessions on it, and `forgetOtherBrowsers()` is `revokeOtherSessions()` that forgets the other browsers too. `browser_id` in `sessions()` names the browser, so the page can show one list of both. Mount the three routes, or leave them out with `Handler.Without`: `authBrowsers`, `authBrowserForget` and `authBrowsersForgetOthers`. In `accesswire` put their rows, `auth.browsers`, `auth.browsers.delete` and `auth.browsers.forget_others`, into `Mount` or `Skip`, or your app stops at the start.
4. **`methods.locks` of `authMe` is a list of methods,** such as `["password"]`, without `trusted` and `untrusted`: a lock is for browsers the account does not know. In Go `account.Methods.Locks` is `[]access.Method`, and `account.MethodLock` and `accesshttp.MethodLockView` are gone.
5. **The security log has a kind more, `browser_forgotten`,** and its entries no `trusted`. Give the kind a sentence in your page. `account.Event.Trusted` is gone.
6. **A store of your own** gets the seven methods of `account.BrowserStore` ([rule 31](storage.md#the-contract-rules)), deletes a user's browsers with the user, keeps `access.Session.BrowserID` with the session, through `RotateSession` too, and keys a failure record by `Name` and `Method` alone, since `account.FailureRef.Trusted` is gone. Leave the browsers out of a backup.
7. **An app that uses `ratelimit` by itself:** `Limiter.DeviceCookie`, `Limiter.KnownBrowser` and `Limiter.Trusted` are gone. Name a browser you know in `Attempt.Browser`, count its failures yourself, and ask `Limiter.Known` with its ID first. `Reservation.Known` is what `Reservation.Trusted` was.

## The security log is asked like every other list

1. **`GET {Prefix}/security-log` has other names for its query.** `kinds` is `kind`, still one key per kind. `after=8` is `seq_from=9`, and `before=8` is `seq_to=7`: both numbers are part of the page now. A page that goes back stops at the entry 1, since `seq_to=0` is refused. `oldest_first=true` is `sort=seq`, and without it, or with `sort=-seq`, the newest come first. The old names are refused as unknown, and a refused kind is named `kind[0]`.
2. **`adminSecurityLog` in the browser client follows:** `kind`, `seqFrom`, `seqTo` and `sort`. `accesshttp.AdminSecurityLogQuery` has the fields `Kind`, `SeqFrom`, `SeqTo` and `Sort`. `account.LogFilter` stays as it is.

## No code for old stores is left

Accounts start empty with this release ([Who made or invited whom, and what a deletion takes with it](#who-made-or-invited-whom-and-what-a-deletion-takes-with-it)), so what carried an older store over is gone.

1. **`Service.MigrateSSO` is gone.** The mode is set once, by an owner on the settings page or by your server's command with `ApplySSO`.
2. **`account.New` no longer makes somebody an owner.** A store that is set up and has no enabled owner is refused with `account.ErrNoOwner`. No operation leaves one, so `Service.CreateUser` answers an error before the first setup too, `ErrNotSetUp` by now. A test or a command of yours that makes people in an empty store runs the setup first. `account.LogDetailOwnerNeedsBreakGlass` and the actor `migration` are gone from the security log.
3. **Records of failed sign-ins from before v1.0.0-dev.33** are no longer moved to their new names.
4. **A backup that `accessdb` restores into a new installation** no longer brings the mode of single sign-on along, since the new installation has no login service yet. Everybody is switched off there as before, and first setup follows.

## A right for owners, and what a save of rules needs

Use it where your app has settings that only an owner changes.

1. **The name `owner` is taken.** `account.New` refuses a right of your own with that name in `Config.Rights`. If your app has one, give it another name there, in the `Scope` of its rows and in your page, and give the renamed right to the people and API keys that had it: the old name in the store gives nobody anything.
2. **`access.RightOwner`** on a `Session` row admits an owner's own session and nobody else ([Rights](configuration.md#rights)). An app that checked `User.Owner` in a handler can ask for it in its table, in `accesswire` as the `Scope` of a `Session` row.
3. **`Service.RequireOwnerIn` and `Service.RulesImpact`** belong to the save itself ([Saving rules from a settings page](configuration.md#saving-rules-from-a-settings-page)).

## The first setup's hook runs inside the write

`account.FirstOwner` has `Save(ctx, tx, first)` in place of `Owner(ctx, choice, commit)`. It runs as the last step of the write that creates the first owner, so what you save there, such as your app's address, is never missing beside an owner. There is no `commit` to call: write through `tx`, and answer an error to undo the setup ([First setup's hook](configuration.md#first-setups-hook)).

## The rules carry the relying party and the provider

An operation read the rules, the relying party and the provider one after the other, so it could run on two sides of a save. They are one value now, and settings that cannot be read are an error.

1. **`Config.Rules` takes `(ctx, tx)` and answers `(account.Rules, error)`.** Set `Rules.Passkeys` and `Rules.OIDC` there; `Config.Passkeys` and `Config.OIDC` are gone. `tx` is nil but inside a write that a save of your settings can race. If your settings lie in the store of the accounts, read them through `tx` there. If they lie anywhere else, ignore both. Answer an error only when your settings cannot be read. Each operation is then refused with 503 `accounts_unavailable`, and nobody is signed out.
2. **`webauthn.Method` and `oidc.Method` take the thing itself** in place of a func: `webauthn.Method(rp)`, `oidc.Method(provider)`. A nil one is a method that is set up and off now, such as a provider that cannot be reached. Leave the field unset while your settings name no provider: only then does `CheckRules` see that a save takes it away.

   ```go
   Rules: func(context.Context, account.Tx) (account.Rules, error) {
   	now, err := settings.Now() // your own settings, one read
   	if err != nil {
   		return account.Rules{}, err
   	}
   	r := account.Rules{HTTPSOrigin: now.Address}
   	if now.HasPasskeys {
   		r.Passkeys = webauthn.Method(now.RelyingParty)
   	}
   	if now.HasProvider { // the settings name one, whether or not it can be reached now
   		r.OIDC = oidc.Method(now.Provider)
   	}
   	return r, nil
   },
   ```

3. **Give `Service.CheckRules` the whole rules you save,** the relying party and the provider with them. It refuses rules without a provider while the stored SSO mode sends people through it, and a provider beside a session cookie with `SameSite=Strict`, which the way back from the provider never carries.
4. **`Service.UsableMethods` takes the rules** in place of `account.MethodState`, which is gone.
5. **An owner can go back to `SSOAlongside` while the provider is down.** `ApplySSO` and `SSOReadiness` refused it with `ErrOIDCUnavailable` before. If your page closes that choice while the provider is off, open it.

## The switch that turned passwords off is gone

1. **Take `Rules.DisablePasswordLogin` out of your code and your settings.** `CheckRules` refused it already, since no owner could then get in while the login service is down. To send everybody but the owners through the login service, use the mode `SSOOnly`: link them to the provider, set `Rules.Registration` to `RegistrationOff`, and call `ApplySSO` as an owner who holds the [break-glass path](identity.md#break-glass-sign-in). Older steps on this page that name the switch no longer apply. If a stored setting of yours still has the switch on, passwords work again from the first start of this version, so apply `SSOOnly` with the `account.OutOfBand` actor before you serve.
2. **`password_login` is gone** from `authState` and `authMe`, with `account.State.PasswordLogin` and `Methods.PasswordLogin`. Over HTTPS the sign-in page always shows the password form, and the account page goes by `sso_only`. Over plain HTTP `https_required` lists `password`, as before.
3. **`account.ErrPasswordLoginDisabled` and the code `auth_password_login_disabled` (`access.CodePasswordLoginDisabled`) are gone.** An app whose own `Admit` answered that code takes one of its own: declare it in `AdmitCodes`, give the `access.Error` its `Status` and `Detail`, which access filled in for its own code, and word it in your page.
4. **A password manager finds your change-password page** (`/.well-known/change-password`) whenever `Pages.ChangePassword` is set.

## An API key can ask about itself

1. **`GET {Prefix}/apikeys/self`** (`authKeySelf`, `account.Service.KeySelf`) answers an API key its own entry: what it may do and when it ends ([What a key can ask about itself](configuration.md#what-a-key-can-ask-about-itself)). Mount it, or leave it out with `Handler.Without("authKeySelf")`. In `accesswire` put its row, `auth.apikeys.self`, into `Mount` or `Skip`, or your app stops at the start.
2. **A switch over `accesshttp.Class` gets one more case,** `ClassKey` (`"key"`): an API key alone, whatever it may do. In `accesswire` it is `httpwire.Key` without a scope.

## Who made or invited whom, and what a deletion takes with it

Every account now keeps the whole way it came, so an admin can delete somebody together with whoever they invited ([Who made or invited whom](identity.md#who-made-or-invited-whom)).

1. **Start with an empty accounts store.** The tables of `accessdb` changed, and nothing is carried over before 1.0.
2. **Delete with `adminDeleteUsers`** (`Service.DeleteUsers`, `POST {Prefix}/users/delete`) in place of `adminDeleteUser` (`Service.DeleteUser`, `DELETE {Prefix}/users/{id}`). It answers 200 with what it deleted. Before you ask "Delete?", show who is below with `belowUser` or `belowKey`.
3. **Word two refusals:** 409 `auth_tree_changed`, somebody joined since the page looked, and reason `owner_alone`, an owner in a list with others.
4. **`GET /users?key=` and `key_lineage` in a user's view are gone,** with `account.UserFilter`: `Service.Users(ctx, p)`. The user list has `made_by` instead. What a key switched on or off stands in the security log (`actor_key`).
5. **A change that ends somebody's invites ends theirs alone.** Before, disabling one admin withdrew every admin's.
6. **A store of your own** keeps `User.MadeBy` and `OneTimeToken.IssuedByUser`, and loses `CreateKeyAttribution` and `ListKeyAttributions`. `access.KeyAttribution` is gone.

## The passkey button, and names in the log

1. **An event for a refused sign-in no longer repeats a name that is nobody's.** `access.AuditEvent.Username` is an account's name or `""`, and `UserID` is now set beside it. The new `UnknownName` is true when a name was typed that no account has ([Audit](configuration.md#http-handlers)). Write both to your log.
2. **`authState` says whether to show the passkey button.** `passkey_login` (`account.State.PasskeyLogin`) is true when a passkey works on this page and somebody who may sign in with one has one. `passkeys` stays what it was, whether one can be used or added here. A page that shows the button by `passkeys` changes to `passkey_login`.
3. **A store of your own** gets one method, `AnyPasskey` ([rule 30](storage.md#the-contract-rules)). `accessdb` has it.
4. **Two errors no longer repeat the value they refuse:** `webauthn.ValidateRPID`, and the `account.RulesError` for a right your app does not have. Name the value yourself where you show the error beside its field.
5. **An app that lets an API key make credentials of its own** refuses to issue or renew one while `Principal.PreviousSecret()` is true, the overlap after a rotation (rule 3.4 of the [security standard](app-security-standard.md)).
6. **A folder that the operator names may be a symlink** now, by rule 7.11 of the security standard: judge the folder it leads to, let nothing below lead out of it (`os.Root`), and warn when others can change where it leads.

## Groups and names that a provider gives only when asked

access now asks the provider's UserInfo endpoint for the groups a rule reads and for a name, when the ID token leaves them out ([What UserInfo adds](oidc-checks.md#what-userinfo-adds)). Authelia works without a claims policy.

1. **You change nothing.** Your app makes one more request to the provider at such a sign-in, through `oidc.Config.HTTPClient`. If that client allows only listed addresses, add the endpoint's.
2. **A sign-in can end in `auth_oidc_unavailable`** while that endpoint does not answer. Before, it ended in `auth_forbidden`, or went through with the rights everybody gets. An answer that is signed (`application/jwt`) counts as none, so do not register your client for one.
3. **`oidc.NewProvider` refuses a discovery document** whose `userinfo_endpoint` is no `https` address, and any endpoint of it with a fragment or without a host name. The error names the field. Correct it at the provider.
4. **Tests with `accesstest.NewIdP`:** `IdPOptions.AtUserInfo` leaves claims out of the ID token, `UserInfoHandler` answers in the endpoint's place, and `UserInfoRequests` counts.

## A link to the login service asks first

Linking an account to the provider no longer happens on the way back. The page shows which account it is, and the person says yes ([A link asks first](identity.md#a-link-asks-first)).

1. **Your Account screen comes back with `oidc=link`** in place of `oidc=linked`. `readOIDCReturn` answers `{ kind: "link" }`. Read `pendingLink`, show its `username_hint`, which can be absent, and call `completePendingLink` on the yes. A screen from `@cplieger/ui` does it. If you mount access's routes one by one, `authOIDCPending` and `authOIDCLinkPending` belong to a link now.
2. **Show which account is linked.** `oidc_name` is new in `AccountView` and `UserView`, and `access.User.OIDCName` in Go ([The name of a linked account](identity.md#the-name-of-a-linked-account)).
3. **An app that calls `account` itself:** `OutcomeLinked` is gone. `OIDCFinish` answers `OutcomeLink`, writes nothing and sets no session. Give it and `PendingOIDC` the session cookie's hash in `Client.Presented`, since the identity waits for that session alone. `LinkPendingOIDC` links, and its session takes the provider's sign-in time when the link moves it onto single sign-on.
4. **`Rules.MethodUsable` is asked before a person adds a passkey.** Where it refuses, `passkeys_available` is false and the two registration routes answer `auth_passkeys_unavailable`.
5. **A store of your own:** keep `access.User.OIDCName` with the user.

## The session cookie changes once an hour

A copied session cookie is noticed: a session gets another cookie about once an hour while somebody uses the page, and an old one that comes back later ends the session ([The cookie changes once an hour](configuration.md#the-cookie-changes-once-an-hour)).

1. **Mount `authSessionRenew`.** The browser client calls it by itself after a `me()`. In `accesswire` put its row, `auth.session.renew`, into `Mount`, or your app stops at the start.
2. **Add a sentence to your sign-in page** for a 401 with the reason `old_cookie`: "Your sign-in was used from two places, so it has ended. That also happens once when you add this app to the Dock of a Mac. If it was neither, change your password."
3. **Let your streams connect again.** A held request now also ends about once an hour while somebody uses the page, with the cause `ErrHoldEnded` alone, as after a change of rights. An `EventSource` connects again by itself. Look at your WebSockets, and at a download that can take longer than an hour: hold it no longer than its first byte, or let it go on from where it was.
4. **A store of your own:** `access.Session.RenewedAt`, `PreviousUntil`, `Renewal` and `PreviousRenewal` are new, and so is `SettleSession` ([rule 29](storage.md#the-contract-rules)).

## An API key can be changed, paused and resumed

A person changes what their API key may do without a new secret, and switches it off for a while ([Keys that manage people or keys](configuration.md#keys-that-manage-people-or-keys)).

1. **Put it on the page of the keys.** `setKeyRights(id, {rights})`, `pauseKey(id)` and `resumeKey(id)` in the browser client, `authKeyRights`, `authKeyPause` and `authKeyResume` as routes. A `Policy` of your own decides a change of rights as `OpCreateOwnKey` and a resume as `OpRotateKey`. `KeyView.paused` says that a key was switched off, and `paused_above` that a key above it was. In `accesswire` the rows are `auth.apikeys.rights`, `auth.apikeys.pause` and `auth.apikeys.resume`: put each into `Mount` or `Skip`, or your app stops at the start.
2. **Read `KeyStatePaused`** where your app asks `Service.KeyLive`. Keep what hangs on the key.
3. **A store of your own:** `access.Key.Paused` and `PausedAbove` are new, `UpdateAPIKeyUse` writes both with the key's rights, and `TouchAPIKey` leaves a key alone that is off.

## The commands on the server come with the library

The package `access/accessadmin` has the five commands for the day when nobody can sign in: `setup-token`, `temporary-password`, `reset-second-factor`, `relink-oidc` and `create-key` ([Commands on the server](server-commands.md)). If your app wrote its own, mount `accessadmin.Handler` on your admin socket, call `accessadmin.Run` in `main`, and delete yours. The names, the texts, the log line and the exit codes are then the same in every app.

`Service.FindUser` is new: the user a command on the server names.

## The shared helpers come from go/core

The small modules `cplieger/go/errcode`, `keylock` and others are packages of one module now, `github.com/cplieger/go/core`.

1. **Change the import path in the same step** where your app names one of them beside access: `github.com/cplieger/go/errcode` is `github.com/cplieger/go/core/errcode`. access's exported types carry its codes, so the old and the new one do not fit together.
2. **Raise what exchanges such a type with access too:** `accessdb`, `accesswire`, and every other library of `cplieger/go`. Go builds one version of access for your whole app, so an adapter that still stands on the old path no longer compiles.

## An authenticator app keeps its code when the page is opened anew

The begin of an enrolment answers the same secret when the same browser asks again for the same account within ten minutes ([A page that is opened anew](totp.md#enrolling-from-a-session)).

1. Let the settings page call `authTOTPBegin` whenever it shows the code, also after it was loaded anew. The sign-in page changes nothing.
2. access sets one cookie more, `__Host-<Name>_setup`, and `CookieConfig.Names()` has it. An app that lists access's cookies by hand adds it.
3. An app that calls `account` itself: `BeginTOTP` takes the `Client` before the principal. Read the cookie into `Client.TOTPSetup`, set it to `Setup` of the answer when that is not zero, and clear it at a sign-out.

## At home the first start needs no code

Somebody who opens a fresh app directly from the home network, by its address in numbers or as `localhost`, sets it up without a setup token, once your app passes the rule. Everybody else needs one, as before ([Local clients](configuration.md#local-clients)).

1. **Pass the rule:** `rules.SetupTokenRequired = account.Locality{Forwarder: check.IsForwarder, Copy: copyFound}.TokenRequired`, with `check` from `httpserver.NewForwarderCheck`. An app beside which other people's programs run, such as agents or jobs, answers true for loopback and for their networks as well. Rule 5.3 of the security standard asks for it now, where it forbade it. A nil rule still asks everybody.
2. **Delete `Locality.Hosts`.** A name asks for the token at home too.
3. **`Locality.Copy` is new:** answer true while your app holds nothing a person made and has found a copy of an older one, and when it cannot tell.
4. **Show the field for the token only when `setup_token_required` of `state()` says so,** and when a setup answers `auth_setup_token_required` all the same: then read the state again and begin anew with the token. `StateResponse` has it, and `account.State` has `SetupTokenRequired`.
5. **A command that resets the accounts** calls `Service.AccountsReset` on the new store, closes that store, and only then puts it in the old one's place. An update that empties the accounts calls it too. The event kind `accounts_reset` is new.

## access/accesswire ends a long call with the sign-in that opened it

A `Held`, `Stream` or `Socket` row of an app's table now runs under a hold the guard makes, unless it is `Public`. Its context ends when the session or key ends, when the user is disabled, and when the rights change. A step-up and a new password end it too.

1. Take `Authenticator.Hold` out of the handlers of such rows, and out of `httpwire.WithHold`. A call that is held twice takes two places. Keep `WithHold` for a `Public` one, which has nobody to count by.
2. Serve until the handler's context is done, look at it before each write, and let the client ask again. That answer says whether they are still signed in, not the cause the call ended with.
3. Set `access.Config.MaxHolds` when one session or key may keep more than 16 calls open at once. The next one gets 429 `held_limit` with a `Retry-After`.

## access/accesswire asks for the rights of your app

A row's `Scope` is the name of one of your [rights](configuration.md#rights), and the guard reads the list from your account service. Take this version together with [the rights in access](#each-app-names-what-people-and-keys-may-do).

- Delete `Allow` and `Scopes` from `accesswire.Config`. A row for people alone names its right as a `Session` row. An owner has every right of your list.
- Rename each row's `Scope` to a name of your list. One that is not in it stops `httpwire.New` with a panic that names it. Rename the `Scope` in each event's `Readers` as well.
- A person without the right gets `auth_right_required` now, as a key does. It was `auth_forbidden`.
- `accesswiretest.Guard` and `Credentials` take your list, `[]account.Right`, where they took the scopes. The user they store has no right.
- The rows that can sign somebody in declare the header `X-Auth-Trusted-Device`, so generate your document and your client again.
- `Guard.Shapes` and `Guard.Admits` are gone, since httpwire asks for neither.
- The rows `auth.rights` and `auth.users.temporary_password` are new. Put each into `Mount` or `Skip` of access's own routes, or your app stops at the start.
- It stands on httpwire v1.0.0-dev.117. [Its steps](https://github.com/cplieger/go/blob/dev/httpwire/docs/migrating.md) are yours too: an address of your table has no version segment such as `v1`, and each `DELETE` under `If-Match` names its `Gone`.

## An app's document and client can hold access's calls

wiregen writes an app's OpenAPI document and browser client from its table. It refused a table with the routes of `access/accesswire`, since access's numbers did not say how large they get. Nothing changes in what a route sends or takes.

- The IDs in `accesshttp`'s views are an `accesshttp.Number`, and what is counted is an `accesshttp.Count`. Both are an `int64`: where your Go code or a test reads one, write `int64(view.ID)`. Where it fills `Hours` or `ExpiresInDays` from a variable, write `accesshttp.Count(n)`.
- `PublicKeyAlgorithm` and `CredentialParameter.Alg` are an `int32`, as WebAuthn says.
- Take it with the version of `access/accesswire` that stands on it, and with wiregen v3.0.0-dev.99. You register none of access's types.

## A ready store in an SQLite file

[`access/accessdb`](../accessdb/README.md) is a new module: the accounts in an SQLite file, beside your app's own tables. An app that uses it writes no store. Your own store still works, and nothing changes for it.

## Setup after a restored backup, and how far the log has come

Setup also runs while a store holds users and none of them is enabled, as a backup leaves them that was restored into a new app. It then asks for a setup token whatever `Rules.SetupTokenRequired` says, and the owner who is set up under an address of the backup gets that person's number back. The event kind `accounts_restored` is new.

**A store of your own:** delete `CreateInitialUser` from its `Tx`. Setup reads and creates in one `Update`, so the method is gone from `account.Tx` and from the contract. `LogHead` is new in the contract: how far the log has come, and whose accounts they are ([The security log](storage.md#the-security-log)).

## An admin gives a temporary password in the app

`Service.GiveTemporaryPassword`, `authAdminTemporaryPassword` and `adminTemporaryPassword(id)` in the browser client are new: an admin helps somebody who forgot their password without a command on the server ([The temporary password](totp.md#the-temporary-password)). Put a button beside each user in your list, and show the password once with the words "Hand it to them in person or by phone". Ask for a recent sign-in as `authKeyCreate` does. A `Policy` of your own decides `OpGiveTemporaryPassword`; one that refuses what it does not know refuses it.

Two things about temporary passwords act differently. A user who holds a passkey is asked for it before they set a new password, also while `RequireSecondFactor` is off: use `ResetSecondFactor` for somebody who lost it. A passkey works only at its own address, so with one as the only second factor the app has to be opened there, not by its IP address. And one that an admin gave works only while that admin may still give it: give somebody a right the admin does not have after they set their own password. Somebody whose only way in is such a password cannot be made an owner (`owner_needs_break_glass`).

**A store of your own:** `access.TemporaryPassword.GivenBy` and `GivenUnder` are new, the number of the user who gave it, 0 for the server, and that user's `GrantGeneration` at the time, a new field of `access.User`. Store them as they are written.

## An owner's way in is one browser's way

`Service.BreakGlass`, `CheckRules` and every check before a sign-in method is removed count a password with its second factor only when one kind of browser gets through both. After too many wrong tries, a password can be locked for new browsers and a code for the known ones, and nobody gets in with that. Such an owner is now listed as in need of help, and a change that would leave them so is refused. You change nothing. The help is the same: a temporary password from the command on your server.

## A page opened without encryption says where to go

`accesshttp.Handler.SecurePages` is new. Wrap the handler of your pages in it, and a browser that opens one over plain HTTP gets a sentence and a link to `Rules.HTTPSOrigin` ([A page opened without encryption](plain-http.md#a-page-opened-without-encryption)). Your own screen for that case can go. API calls are answered as before.

## The recovery code and the copied-passkey warning stand where they are sent

`recovery_code` and `clone_warning` are now only in the answers of the steps that can send them, and the signed-in user no longer has the fields only an admin reads. The names in the JSON stay. Bring your server and your page out together: each refuses the other's older answers.

1. **Show the recovery code where an enrolment ends.** `pendingTOTPFinish` and `pendingPasskeyFinish` answer it, in `EnrolledResponse`. A function of yours that takes a `SignedInResponse` still accepts that answer and no longer sees the code. The code is shown once, so look for every such function.
2. **Show the warning where a passkey signs in.** `loginPasskeyFinish` answers `PasskeySignedInResponse`, and `loginSecondPasskeyFinish` answers `PasskeyStepOutcome`, whose `signed_in` is that type. Both have `clone_warning`. `PasskeySignInOutcome` and `SecondPasskeyOutcome` carry them.
3. **Read the user from `AccountView`.** The user in a sign-in's answer and in `MeResponse` has `id`, `username`, `display_name`, `rights`, `address_confirmed`, `oidc_linked`, `owner` and `created_at`. `updated_at` and `enabled` are gone from it. `UserView` is what an admin sees of a user.
4. **Change the answers you fake in tests.** The browser client refuses a sign-in or `me()` answer whose user has the old fields. The waiting answer of `RegistrationOutcome` has no `recovery_code` in its type, since that route never sent one.

## A session lasts since its last use, longer on a trusted device

A session in use no longer has a fixed end. It ends after 30 minutes without use, or after 7 days when the person ticked "This is a trusted device" at the sign-in. Before, it was 1 hour, and 24 hours in all. [A trusted device](configuration.md#a-trusted-device) has the whole picture.

1. **Add the tick to your sign-in screens,** off at first, and give the browser client `trustedDevice: () => tick.checked`. It then sends `X-Auth-Trusted-Device: true` with each call that can sign somebody in. Until you add it, everybody has the 30 minutes.
2. **Change your configuration.** An `ActivityThrottle` of 30 minutes or more is refused under the new default. `Config.AbsTimeout` and `DefaultAbsTimeout` are gone. `Config.TrustedIdleTimeout` and `DefaultTrustedIdleTimeout` are new. `SessionTimeouts` has `Idle` and `TrustedIdle`, for a `TimeoutSource` as well. If your app has single sign-on, let `Rules.SessionCaps` answer an absolute limit of 24 hours for `access.MethodOIDC` (rule 2.5 of the security standard), since no default ends those sessions any more. The absolute limit it answers is now the end itself: it was cut to `AbsTimeout` before.
3. **Change your settings page.** Offer both times to an owner, in place of the two you had. The old longest time is not the new one for a trusted device, so do not carry its value over. Take out the checks the standard asked for before: an idle limit over 1 hour only with one owner and the second factor on, none over 30 days, and the cut to 1 hour when the second factor is turned off. They would refuse the 7 days.
4. **Change your store.** `access.Session.TrustedDevice` is new, and a rotation keeps it. `account.SessionPolicy.Timeouts` holds the two new times. `CleanupExpiredSessions` still asks `access.ValidateSession`. `AbsoluteCap` is zero for a session with no fixed end. Delete the sessions stored before, so that none goes on under the new times: everybody signs in once more. A single sign-on under way during the update starts again.
5. **Read the new answers.** `SessionView` and `MeResponse.session` have `trusted_device`, and `absolute_deadline` is absent for a session with no fixed end.

`Authenticator.KeepAlive` is new: your app reports a use that sends no request, such as a film that plays ([A use without a request](primitives.md#a-use-without-a-request)).

A session cookie without the tick has no `Max-Age`, so the browser drops it when it closes. With the tick it has 400 days, the longest a browser keeps one. An app that sets the session cookie itself does the same by `Session.TrustedDevice`, in place of `Timeouts().Absolute`.

## Each app names what people and keys may do

Roles and scopes are gone. A user and an API key have rights: names from a list your app writes in `account.Config.Rights`. An owner has every right, and everybody else has what was ticked for them. [Rights](configuration.md#rights) has the rules and an example. An app that uses `access/accesswire` takes this version together with [the next version of that module](#accessaccesswire-asks-for-the-rights-of-your-app), since the two change at once.

1. **Write your list.** `Config.Rights` takes the six names access brings (`view`, `settings`, `connections`, `commands`, `users`, `api_keys`) and your own. A right of your own needs a label and a sentence. access's own names bring their label, so leave it empty. `Rules.Scopes`, `Config.AdminScope`, `Config.ManageUsersScope` and `Config.CreateKeysScope` are gone: `users` and `api_keys` do their work, for people and for keys.
2. **Ask for a right.** `Principal.May("delete")` takes the place of `HasRole` and `HasScope`. In a table for `access/gate`, `Scope` is `Right`, `Scoped` is `Either`, and a `Session` row takes a `Right` as well. `gate.Config.Allow` is gone. `account.RolePolicy` is `account.RightsPolicy`, without `KeysAdminOnly`: whoever has `api_keys` makes keys. `account.RequireKeyScope` and `RequireKeyPermission` are `RequireKeyRight` and `RequireRecentOrKeyRight`, `accesshttp.ClassKeyScope` and `ClassKeyPermission` are `ClassKeyRight` and `ClassRecentOrKeyRight`, a `Descriptor` and a `KeyLiveness` name rights, and `Authenticator.Challenge` loses its last parameter.
3. **Change your store.** `access.User.Role` is `Rights []string`. `access.Key.Scopes` and `access.OneTimeToken.Role` are `Rights` too. `account.Event.Role` is `Added` and `Removed`, the rights a change gave and took. Each is a list of short names, kept in the order it comes in.
4. **Give rights where an account is made.** `NewUser`, `UserChange`, `NewKey` and an invite take `Rights`, at least one (`no_rights`). `Rules.RegistrationRights` is what a sign-up gets. `Rules.Provisioning` has `Rights`, `RightsClaim`, `RightsByValue` and `SyncRights` for `Role`, `RoleClaim`, `AdminValues` and `SyncRole`.
5. **Read the new answers.** `auth_scope_required` is `auth_right_required`, whose detail names the missing right (`access.Error.Right`), for a person as for a key: a person without a right got `auth_forbidden` before. `auth_unknown_scope` is `auth_unknown_right`. The reasons `right_not_held`, `right_required` and `owner_rights` take the place of `scopes_not_subset`, `not_admin`, `permission_not_admin` and `owner_role`. `role_changed` and `role_synced` are `rights_changed` and `rights_synced`.
6. **Change your screens.** `UserView.rights` and `KeyView.rights` are lists of `{name, counts}`, where `counts` is false for a right a key has and its user does not. `GET {Prefix}/rights`, `rights()` in the browser client, answers your list with its labels, sentences and warnings for the form. Requests carry `rights` where they carried `role` or `scopes`. `UserView.self` marks the caller's own row in the admin list.

What acts differently:

- Only an owner's session gives or takes `users`, and only an owner's session changes or removes somebody who has it. Before, one admin could change another.
- Whoever manages people gives only rights they have themselves.
- A change of rights counts from the next request on. It ends the person's sessions only when it gives or takes `users`, and the owner flag does the same for somebody who did not have `users`. Open streams always end.
- Only an owner's session makes or removes an owner, whatever your own `Policy` allows.
- A `Config.Verifier` that returns a `Principal` your app got from `Authenticate` earlier grants no session, no key and no right with it. Decide on such a request in your handler.
- The keys of a person who loses a right lose it with them, and have it again when the person does.

## A user's name is their mail address

Every new account is named by a mail address: at the first start, by an admin, by an invite, at a sign-up and where a person picks a name after single sign-on. Renaming an account takes one too. Signing in looks the name up as before, so an account with another name still signs in.

- A name without the shape of an address is refused with `auth_username_invalid` and the new reason `not_an_address` (`account.ReasonNotAnAddress`). Word it on your screens. `name@home` is an address, so an app without mail asks for nothing real.
- `access.User.Email` is gone. `User.ConfirmedAt` is new: when the user proved that mail to their name reaches them. Nothing sets it in this release, and a new name sets it to zero. A store of your own drops one field and keeps the other.
- `UserView.email` is gone from the answers, and `address_confirmed` is new. `PendingLinkResponse.email` is gone, and `username_hint` is what the provider sent as the name, for display only.
- An account that single sign-on creates is named by the provider's verified email, and by `preferred_username` only without one. It was the other way round. Accounts that exist keep their names. When the name is taken, `suggested_username` is the address with `+2` before the `@`, and it is absent when the provider gave no address. It can be taken as well.
- `account.MaxUsernameLength` is 254, counted in bytes. It was 64 characters.
- Your sign-in field is `inputmode="email"` with `autocomplete="username"`. Do not use `type="email"`: it refuses addresses that access takes.

## A program beside your proxy that calls over TLS itself is secure

If your resolver follows [the example for `httpserver`](configuration.md#authenticator-configuration), take its new version with `ForwardingSeen`. A trusted peer that sends none of the headers a proxy writes speaks for itself, so `Secure` is `r.TLS != nil` for it. Before, such a call over HTTPS was refused as plain, for example one container calling another in a network you listed as trusted.

## access/fleet is called access/accesswire

The module has the name of what it brings: access's rules on the rows of an httpwire table. `access/fleet` gets no further version, and its old tags stay.

- Import `github.com/cplieger/access/accesswire` where you imported `github.com/cplieger/access/fleet`, and `accesswire/accesswiretest` for `fleet/fleettest`. The package names change with the paths. Every type and function keeps its name.
- Its codes are `errcode.Code` as access's are, so drop conversions between the two.
- `accesswire.RouteSpecs` marks a code `NoEffect` where a refusal wrote nothing, as `access.CodeSpecs` does. It marked none before.
- `accesswire.Specs` no longer marks `auth_forbidden` and `auth_session_expired` as `NoEffect`, because access's own routes can answer both after a write. A client asks before it sends such a write again.

## A temporary password leaves the second factor on

`SetTemporaryPassword` deletes the password and keeps the authenticator app, the recovery code and the passkeys. The sign-in with the temporary password asks for one of them before the new password is set. Before this, it deleted the authenticator app and the recovery code each time.

- `TemporaryPasswordOptions.ResetSecondFactor` takes the place of `RevokePasskeys`. It deletes the authenticator app, the recovery code and the passkeys. Set it where your command helps somebody who lost their phone, and offer it as an option of that command.
- `AdminRelinkOIDC` takes the same options. Set `ResetSecondFactor` there when the account goes to somebody else.
- An issue is refused with `account.ErrSecondFactorUnusable` when the kept second factor is locked or cannot be read. Tell the admin to add the option.
- Your sign-in screen needs nothing new: `second_factor` can now be followed by `set_credential`, and both are steps it has.

## A store reads several records from one moment

`account.Store` has one more method, `View(ctx, fn func(tx account.Tx) error) error`. Everything `account` reads outside an `Update` goes through it now, so records it reads together never mix two saves. The `Authenticator` reads and writes through `account.AuthStore`, each call in a `View` or an `Update` of its own.

- A store of your own implements `View`: one read-only transaction over the last committed state. [Rule 28](storage.md#the-contract-rules) says how on SQLite and PostgreSQL. A write inside it fails and changes nothing, and `errors.Is` finds the callback's error in the one `View` returns. `accesstest.StoreContract` checks it as rule 28.
- `Rules.MethodUsable` gets that `View`'s `tx` where it got the store itself.
- `account.Store` is now `Update`, `View` and the three cleanups of `Sweeper`. A store of your own keeps each other function once, on the `tx` its `Update` and `View` hand out, and deletes the direct copy.
- Pass `account.AuthStore(store)` to `access.New`. A session's last activity and a key's last use are then written in an `Update`, so they wait in the same queue as every other save.
- In a test, `accesstest.Direct(store)` reaches a store one call at a time.
- A test wrapper that catches a read on the `Store` value catches it on `View`'s `tx` instead, as it does for `Update`.

## access's error codes have the shared type

`access.Code` is gone. Every code is an `errcode.Code` from `github.com/cplieger/go/errcode`, with the same name and the same text on the wire.

- Write `errcode.Code` where your code names `access.Code`, for example in `Config.AdmitCodes`, and drop conversions between the two.
- `access.CodeSpecs()` answers every code as an `errcode.Spec`: its status, its words, and `NoEffect`, which is false for a code that can follow a write, such as a counted wrong password. An app that keeps a catalog of its own takes access's codes from there.

## A stream or a terminal ends with the sign-in behind it

`Authenticator.Hold` keeps a request your server holds open (a long wait, an event stream, a WebSocket) only as long as its session or API key is good. [Held requests](primitives.md#held-requests) has the order and a whole handler.

- Register each held request with `Hold(ctx, p, admit)` after you admitted it, defer `release`, serve it on the context it returns, and close when that context is done. Take out your own timer around `Recheck`.
- A revoked session or key, a disabled or deleted user and a changed role or credential end the holds before the call that changed them returns. A change your app makes to what its `admit` reads, and one written past access, end them at the next check, 15 seconds later by default (`Config.HoldRecheck`). A new name and a withdrawn invite end none.
- A held request counts as no activity. A page that shall stay signed in while it is in front, such as a terminal somebody only watches, sends an ordinary request now and then, at least one within the idle limit, and none while it is hidden.
- When your app takes something from a user itself, such as a shared list, call `Authenticator.EndHolds(userID)` after your save.
- One session or key holds at most `Config.MaxHolds` requests, 16 by default. The next one gets 429 with the new code `held_limit`.
- `EventKind.EndsStreams` says which events end holds.

## access's routes can stand in an httpwire table

`access/fleet` has `Guard.Routes`, which answers access's own routes as an adapter of your app's table, and `fleet.RouteSpecs` for their codes. [access's own routes](accesswire.md#accesss-own-routes) shows the wiring. An app that mounts `accesshttp` itself changes nothing. When you move, take your registration of `accesshttp`'s handlers out in the same change, send `Account-Expect` with every write of a signed-in person, and use the paths below `/auth`. If your single sign-on routes had another prefix, change the return address in your `oidc.Config` and at the identity provider with it. Route `/.well-known/` on your root mux to the API.

## Small changes to access's routes

- `accesshttp.Config.Answering` takes a third argument, `changed`: true for the person a sign-in signed in and for nobody after a sign-out, false for the person of the session a request carries. It is called for a session access refuses too, such as one whose sign-in is no longer recent.
- The route that links a waiting identity with an admin's temporary password (`authOIDCLinkByAdmin`) is now `POST {prefix}/oidc/pending/link-by-admin`. Bring server and page out together.
- The security log takes `oldest_first=false` as well as `true`.
- A hook's refusal keeps the `Fields` of its `*access.Error`.
- `accesshttp.Descriptor` has `SetsSession`, which says that a success may set or clear the session cookie.

## Settings and temporary passwords that lock an owner out are refused

An owner signs in with a password while the identity provider or the proxy is down. Some settings left no owner that way, and a temporary password could clear an owner's account and lead nowhere.

- `Service.CheckRules` refuses `DisablePasswordLogin`, and `RequireSecondFactor` with authenticator apps off or `Config.TOTP` unset, whatever the owners hold. The `*RulesError` names the field, with the reason that no owner could hold the break-glass path. An app that offers one of these switches takes it away, or shows the refusal. While the stored rules hold such a value, every save of the rules is refused, so clear the stored value in the same release.
- To send everybody but the owners through the provider, use the mode `SSOOnly` in place of the switch. First turn `DisablePasswordLogin` off, link the users to the provider, and set `Rules.Registration` to `RegistrationOff`. Then an owner who holds the break-glass path calls `ApplySSO`. The users' own passwords and passkeys rest under that mode and come back with a looser one.
- `New` still starts under such rules and logs one ERROR that names the field.
- `SetTemporaryPassword` and `AdminRelinkOIDC` answer `account.ErrNoUsableMethod` and change nothing when the step after the temporary password could offer no method. For an owner that is whenever `DisablePasswordLogin` is on: turn it off before you issue.
- A temporary password counts as an owner's way in only while it is not locked and its next step can set a password. For the last-method checks it counts for anyone only while it is not locked and its next step can set something.
- A disabled owner under `SSOOnly` or `SSOForLinked` gets a temporary password that signs in, linked or not, so that the account can be enabled again. A linked one answered `account.ErrSSOLinked` before.

## An app can decide on the caller access admitted

`accesshttp.Config` has two hooks more. Both are optional, and an app that sets neither changes nothing.

- `AdmitCaller` runs after access's own guard, with the principal it admitted and before the request's body is read, and on a sign-out with the session it ends. An app compares the account a page was made for there, and spends an API key's budget. List its codes in `AdmitCallerCodes`, and pass the same to `DescriptorConfig.AdmitCallerCodes`.
- `Answering` is told whose account an answer speaks for: the session's person, the person a sign-in signed in, or nobody after a sign-out. Its `changed` is true for the last two.

## A second-factor reset no longer leaves the lost phone in charge

While `Rules.RequireSecondFactor` is on, a user with a password and no second factor binds one at the next sign-in, from a browser the account already knows. After `ResetSecondFactor` for a lost phone, the phone's own browser was still known, and the holder's new one was refused.

- `ResetSecondFactor` now answers `account.ErrResetLeavesEnrolment` and changes nothing for a user it would leave a password and no usable passkey, while the rule is on.
- Show the host the remedy: `SetTemporaryPassword`, which clears the lost second factor too and opens the enrolment on any browser. `KeepKeys` [is gone again](#a-new-password-leaves-the-api-keys-alone): the API keys stay.
- After a reset, a new password, a change of role, owner flag or enabled state, or the removal of a factor with `EndOtherSessions`, a browser may bind the user's first second factor only once the user signed in on it again. So a reset made while the rule is off, or one that leaves a passkey, does not bring the phone back when a setting changes later. A user who holds no second factor while the rule is on and whose role changes needs a temporary password. So does a user you reset for a lost phone before this upgrade: that reset did not end the phone's trust.
- `ratelimit.Limiter.DeviceCookie(acct, generation, presented)` seals a counter of the caller's, which `Binding.Generation` answers. Only a caller of `ratelimit` itself passes it: 0 when it has none. `account` seals `User.RecoveryGeneration`. A browser known before the upgrade stays known, except for binding a first second factor to an account whose `RecoveryGeneration` rose before.
- `SetPassword` answers a known browser its device cookie anew for a first password too.
- A rename no longer raises `RecoveryGeneration`, so it ends no temporary password's step already open.

## Small repairs to sign-in and to the config checks

- `ratelimit.New` refuses a `Devices` that holds no key, the zero `access.Sealer`, and `oidc.Config.Validate` and `NewProvider` refuse such a `FlowSealer`. Before, the app crashed: at its first device cookie, or inside the OIDC check itself.
- A person who is renamed while their own password is being checked keeps their check: a step-up, a password change and a password removal no longer refuse the right password then.
- An owner can be enabled again, and an admin made an owner, in an app whose `Rules.MethodUsable` reads the account through its transaction. It read the account as it was before the change, so either could always be refused. The owner that `New` marks is judged as the owner it becomes.
- A role sync by single sign-on ends a temporary password's step already open, as an admin's role change does. The step answers `access.ErrTokenInvalid`.
- When password sign-in is turned off after a person chose a new password with a temporary one, enrolling an authenticator app beside it answers `access.ErrTokenInvalid`. It reported the account as set up before, though nobody could sign in to it. A passkey can still be enrolled by the same step.
- The app security standard's rule 6.5 says that the admin hands a temporary password to its holder alone, outside the app.

## An admin's invites end when their account is given back

Whoever takes over an admin account can invite themselves as an admin. A temporary password then gave the account back to its holder, but the invite still worked, for 7 days by default. Now the changes below also withdraw every open invite no key issued, in the same write, as disabling, deleting or changing the role of an admin already does.

- `SetTemporaryPassword` and `AdminRelinkOIDC` for an admin. Both [leave the invites alone again](#a-new-password-leaves-the-api-keys-alone) since then, and so does `SetPassword`.
- `AdminUnlinkOIDC` and `ResetSecondFactor` for an admin.
- `SetPassword` by an admin while `Rules.RevokeKeysOnCredentialChange` is on.
- `SetOwner` that takes the owner flag away.

An invite does not record who made it, so the other admins' open invites go too: issue those again. Each withdrawal is an `invite_revoked` entry in the security log. The app security standard's rule 3.12 now asks to disable the account of a person who leaves. Ending their sessions and revoking their keys leaves them a password or a passkey the single sign-on mode allows, and provisioning creates a deleted account anew while the provider still admits them.

## Every change is refused once its session has ended

A change a person makes to their own account now reads their session and user again inside its own write, as an admin's change already does. Before, a request sent just before the session was ended, or before the person was disabled, could still finish after it.

- `UpdateProfile`, `UnlinkOIDC`, `RenamePasskey`, `RenameSession`, `RevokeSession`, `RevokeOtherSessions`, `RenameAPIKey` and `RevokeAPIKey` answer `account.ErrSessionGone` and write nothing when the session has ended, expired or been given a new token by another request, or the user is disabled or deleted.
- The routes `authPasskeyRename`, `authSessionRename`, `authSessionRevoke`, `authSessionsRevokeOthers`, `authKeyRename` and `authKeyRevoke` can now answer `auth_session_expired` with reason `session_gone`. A client that labels each route's codes adds it. The other routes list it already.
- Every change that asks for a recent sign-in now checks inside its write that it is still recent: setting, changing or removing a password, adding or removing a passkey, enrolling an authenticator app or removing one the app no longer reads, a new recovery code, `UnlinkOIDC`, `RevokeOtherSessions`, and an API key's creation and rotation, which ask for a full sign-in. If not, it answers `access.ErrRecentAuthRequired`, as it already does before the write.
- A test that calls one of these methods with a principal it built itself signs that user in first, so the store holds the session.

## An access/fleet guard without its own rule passes a scope only to admins

This is `access/fleet`, a module with a version of its own: raise its pin as well as the root module's. `fleet.Config.Allow` left nil now decides as `gate.Config.Allow` does since the version before. It passes a row's `Scope` to an admin's session, and to an admin's key that holds it. It used to pass every user's session on every scope, and every API key holding the scope.

- An app whose only user is its admin changes nothing.
- An app whose other users reach a row with a `Scope` sets `Allow` to say which role passes which scope. Its rule decides alone, so for a key it also checks `p.HasScope(scope)`. Until it does, a user's session gets 403 `auth_forbidden` on a row that takes sessions, and a user's key 403 `auth_scope_required` on a row that takes keys.
- `fleettest.Credentials` has one credential more, a user's key. Its `Scopes` are empty, as the user's sessions' are now, since they name what the default passes. A test that counts the credentials or looks one up by its scopes changes with it.

## A gate without its own rule admits only admins to a scoped row

`gate.Config.Allow` left nil used to admit every full session to a `Scoped` row, whatever scope the row named, and every API key holding the row's scope. In an app with users who are not admins, any of them reached such a row by signing in. They could also give a key of their own the scope, unless it was one of the permission scopes the app configured in `account`. Left nil, it now admits an admin's session, and an admin's key that holds the scope.

- An app whose only user is its admin changes nothing.
- An app that lets other users reach a `Scoped` row, or their keys a `Key` row with a `Scope`, sets `Allow` to say which role passes which scope. Until it does, their session gets 403 `auth_forbidden` on a `Scoped` row, and their key 403 `auth_scope_required` on both.
- `access/fleet` has the same default and changes in a version of its own, as the section above says. Until you take that one, `fleet.Config.Allow` left nil still admits every user's session, and every API key holding the scope, so set it yourself.

## An owner's unreadable authenticator app no longer counts as a way in

`Service.BreakGlass` and every check of the owner's break-glass path now ask whether a code can still match the owner's authenticator app. An app whose secret no sealer key opens, as after a lost key, or that is locked in both trust contexts, no longer counts, whether or not `Rules.RequireSecondFactor` is on.

- `Service.BreakGlass` can name an owner it did not name before. Show the host remediation as for any other: a temporary password from the admin channel, then a new enrolment.
- Until then `ApplySSO` to `SSOOnly`, `SetOwner` for that account and turning `RequireSecondFactor` on are refused, with the reasons they already use. An owner with a saved recovery code is not affected.

## An admin's change is refused once their session has ended

A write an admin makes from a session (`CreateInvite`, `RevokeInvite`, `CreateUser`, `UpdateUser`, `DeleteUser`, `AdminUnlinkOIDC`, `SetOwner`, `ApplySSO` and `RevokeAnyAPIKey`) now reads the session and its user again inside its own write, as a key's write reads the key again, and your `Policy` decides on the stored role. Before, a request an admin had sent before they were disabled or deleted could finish after it and leave an invite, an account or a new owner behind.

- A write whose session ended after its request was authenticated answers `account.ErrSessionGone` and writes nothing. Its route (`authAdminInvite`, `authAdminInviteRevoke`, `authAdminUserCreate`, `authAdminUserUpdate`, `authAdminUserDelete`, `authAdminOIDCUnlink`, `authAdminOwner`, `authAdminSSOApply` or `authAdminKeyRevoke`) answers `auth_session_expired` with reason `session_gone`, so a client that labels each route's codes adds it.
- Each of these methods but `RevokeAnyAPIKey` asks for a recent sign-in, and now checks inside its write that it is still recent. If not, it answers `access.ErrRecentAuthRequired`, as it already does before the write.
- Every write that gives the session a new token, such as `CreateAPIKey`, `RotateAPIKey`, a password change or a step-up, answers `account.ErrSessionGone` when the session expired before the write ran. Its route answers that code already.
- A test that calls one of these methods with a principal it built itself signs that user in first, so the store holds the session.

## access supports Linux only

access and access/fleet support Linux only, by the maintainer's decision for every library. They had no code for another system, so nothing changes on Linux. A service that targets another operating system moves to Linux before it upgrades. The app security standard's rule 7.11 and its checklist line drop their Windows and Unix-like text.

## access/fleet refuses the development bypass

This release of access/fleet requires httpwire v1.0.0-dev.85.

The guard now refuses the principal `access.Config.Bypass` grants on every row but a `Public` one, as it refuses a custom verifier's principal. It used to admit that principal as the session `bypass:admin` on a row that takes a session and a key, where `Allow` passed it and the row asked no recent sign-in. Now the row answers with the gate's own code where its class refuses it, else 403 `auth_forbidden`, with no `Account-Hint`. When `Config.Audit` is set, it gets one `gate.forbidden` event naming the bypass. A valid cookie or key beside it does not help, since the hook answers before any verifier runs. A principal a custom verifier returns with `Method` set to `access.MethodBypass` is refused the same way; it was admitted as `bypass:admin` on the same rows. access's own gate and `accesshttp` still honour the hook.

If a test or a development setup runs fleet rows with the hook on, unset `Config.Bypass` on the `access.Authenticator` of the account service the guard reads. Then sign in, or use `fleettest.Guard`, `fleettest.Credentials` and `fleettest.Expect` ([Testing your table](accesswire.md#testing-your-table)).

## access/fleet records the refusals httpwire hands its guard

The guard now records each 403 httpwire hands its `Refused`: one it sends after admission that neither `Admit` nor `Person` returned, such as a handler's own refusal, a hold's, or the `person_required` that `httpwire.RequirePerson` answers an API key with. httpwire hands no replay of a kept refusal. Each reaches `Config.Audit` once, as a `gate.forbidden` event ([The audit](accesswire.md#the-audit)). If your app records those refusals through the same audit sink itself, remove that code, or each one is recorded twice.

## access/fleet answers access's codes and runs on the newer httpwire

This release of access/fleet requires access v1.0.0-dev.36 and httpwire v1.0.0-dev.83. An app that does not use access/fleet needs nothing here.

### 1. Take httpwire's steps

Your module's httpwire pin moves with access/fleet's. Work through [httpwire's migrating page](https://github.com/cplieger/go/blob/dev/httpwire/docs/migrating.md) from the version you pinned. These of its steps concern every table a fleet guard serves:

- Build each port's `GateConfig.CredentialNames` from `table.CredentialNames()` of every table it serves, merged with your own names. A table holding `fleet.SchemeSession` names the session cookie, so each of its writes needs a gate whose cross-origin check covers that cookie, or httpwire answers it `internal_not_run`.
- In a test, mark a write as gated with `httpserver.WithTestAuthorityCovering(ctx, host, table.CredentialNames())` in place of `httpserver.WithTestAuthority`.
- Give a row whose verb is not reserved a path ending in its verb, each `_` written as `-`, such as `notify.send` at `/notify/send` and `runners.stop_now` at `/runners/{id}/stop-now`, or rename a read of one resource to `get`. Bind a renamed row under its new name. For a renamed `Keyed` row, let the writes in flight settle before the deploy, and have a client that never read a write's answer read that write's outcome before it resends it to the renamed row, as httpwire's page says.
- Then regenerate each table's API document, its reference and its clients, and commit them together, since a document regenerated on httpwire v1.0.0-dev.83 carries a new `Wire-Version` whether or not a row was renamed.

### 2. Read a fleet row's refusals by access's codes

On a fleet row, match `accounts_unavailable` where you matched `auth_unavailable`, and `auth_mixed_credentials` where you matched `auth_bad_request`, as steps 1 and 2 of the section below name them. A 503 `accounts_unavailable` from the guard's admission now carries no `Account-Hint`, since httpwire answers it without looking the principal up, and a request carrying more than one credential records no audit event, as access's gate records none for it. A read whose client marks it `Wire-Passive: ?1` no longer counts as the session's activity, as on a `Passive` row.

## The browser client owns its transport, and every route follows one contract

This release completes the route and client contract. Work through the steps below in order; a step that names an API you do not use needs nothing.

### 1. Read the shared transport codes

`auth_bad_request`, `auth_body_too_large`, `auth_not_found`, `auth_method_not_allowed` and `auth_rate_limited` are gone. Match the code each reason or refusal now answers:

| Reason or refusal | Old code | New code |
| --- | --- | --- |
| `mixed_credentials`: a session cookie beside a Bearer credential, or two `Authorization` lines | `auth_bad_request` | `auth_mixed_credentials`, with no reason |
| `content_type` | `auth_bad_request` | `unsupported_media_type` (415) |
| `body` (an unreadable body), `malformed_json`, `trailing_data` | `auth_bad_request` | `bad_body` |
| `body` (a JSON value that is not an object), `unknown_field` | `auth_bad_request` | `invalid_body` |
| a body member's name (missing, mistyped or empty), `redirect_too_long`, `ttl_too_long`, `ttl_negative`, `expiry_invalid`, `current_password_required`, `no_change`, `second_factor_proof_required`, `label_*` and `display_name_*` | `auth_bad_request` | `invalid_body` |
| a malformed code (reason `code` or `current_code`), an unknown single sign-on mode on `authAdminSSOApply` | `auth_bad_request` | `invalid_body` |
| `token_in_query`, a query key's name, `log_limit`, `log_kind`, `log_id`, `log_range`, an unknown mode on `authAdminSSOReadiness` | `auth_bad_request` | `bad_query` |
| the path value (reason `id`) | `auth_bad_request` | `not_found`, with no reason |
| a body past its cap | `auth_body_too_large` | `body_too_large` |
| an unknown resource, a path no gate row has | `auth_not_found` | `not_found` |
| a method the route does not serve | `auth_method_not_allowed` | `method_not_allowed` |
| a limiter refusal | `auth_rate_limited` | `rate_limited` |

- In Go, `access.CodeBadRequest` is gone: match `access.CodeMixedCredentials` for a request carrying more than one credential, and `access.CodeBadBody`, `access.CodeInvalidBody`, `access.CodeBadQuery` and `access.CodeUnsupportedMediaType` for the others. A request with two `Authorization` lines and no session cookie now answers `auth_mixed_credentials`, where it answered `auth_required`.
- `access.CodeBodyTooLarge`, `access.CodeNotFound`, `access.CodeMethodNotAllowed` and `access.CodeRateLimited` keep their names and take the new values.
- `access.CodeInternalError`, `internal_error` (500), joins the code table.

### 2. Read `accounts_unavailable`

Match `accounts_unavailable` where you matched `auth_unavailable`, and rename `access.CodeUnavailable` to `access.CodeAccountsUnavailable`. Its status, its `Retry-After` and its uncounted attempt are unchanged.

### 3. Read one registration code

Match `auth_registration_closed` where you matched `auth_registration_full`, and drop `access.CodeRegistrationFull`. Its reason `full` says sign-up is open but at its cap of waiting accounts; with no reason, sign-up is off.

### 4. Expect a refused path value to answer `not_found`

A path value outside its grammar, such as a key ID that is not a positive decimal, answers 404 `not_found` with no reason, where it answered 400 `auth_bad_request` with reason `id`.

### 5. Write `fields` in your error body

When `e.Fields` is not empty, write `"fields": access.FieldViews(e.Fields)` beside `code` and `reason` in your `ErrorWriter` ([HTTP handlers](configuration.md#http-handlers) has an example).

### 6. Read a refused member from `fields`

Read the refused member's name from `fields[].path` (`refusedFields(body)` in the browser), never from `reason`, which no longer carries a member or query key name. A mistyped, missing, unknown or `null` member answers `invalid_body` with a field for each, and a repeated query key `bad_query` with a `duplicate` field. A malformed code answers `invalid_body` with a `pattern` field at `code` or `current_code` and no reason.

### 7. Send no `null` member

Leave an optional member out instead of sending `null`, which answers `invalid_body` with a `malformed` field, as a `null` array element does. A key's `scopes` is required: send `[]` for none.

One `invalid_body` answer names every refused member of a body: an empty password, token, ticket or attempt, a second-factor proof that sets both arms or half the passkey one, and a `setup_choice` that is not an object, is over 1 KiB or reaches a setup route with no first-owner hook, beside a mistyped member, where an answer named only one of them. A body that leaves out a member it always needs, such as `password` or an invite's `token`, answers the same `required` field before the operation runs, where the decoder passed it to the operation; the setup routes' `token`, needed only when the setup rule asks for one, is still checked by the setup. An empty `current_password` on `authPasswordRemove` answers a `required` field at `current_password` with no reason, as every empty member a request always needs does, so its `Descriptor.Codes` no longer list `current_password_required` there; `authPasswordSet` still answers it for an account that holds a password.

### 8. Read a passkey finish's body type from its `Descriptor`

A code generator or route census that reads `Descriptor.Request` gets `RegistrationResponseJSON` or `AuthenticationResponseJSON` on each passkey finish, where it got `nil`; generate the body from it, and drop any list of routes whose body you treated as opaque. Send each passkey finish with the headers in `Descriptor.RequestHeaders` (`X-Auth-Ceremony`, the ceremony its begin answered). Take each route's access level, codes with their reasons, path parameter types, resend class, success status and response headers from `Descriptor.Class`, `Scope`, `PersonOnly`, `Answers`, `Params`, `Resend`, `Status` and `ResponseHeaders` (or `web/testdata/wire/routes.json`) instead of a table of your own. In TypeScript, `PublicKeyCredentialJSON` is `AttestationJSON | AssertionJSON`.

A passkey finish body that is not one JSON value (malformed, a repeated member, trailing data) now answers 400 `bad_body`, and one whose root is not an object 400 `invalid_body` with reason `body`, each leaving its ceremony usable, where both answered `auth_assertion_failed` or `auth_registration_failed`.

### 9. Mount a named subset with `Select` or `Without`

Replace a filter of `Routes()` by route name with `h.Select(names...)`, which mounts only the routes named and none a later version adds, or `h.Without(names...)`, which mounts every other route. Handle the error either returns, which names each unknown or repeated name, before you listen.

Mount what either returns by path with `accesshttp.ByPath(routes)` (`mux.Handle(path, h)` for each entry) where you mounted each route at `Method+" "+Path`: your router then no longer answers a wrong method with its own 405, and access answers `method_not_allowed` with the path's `Allow`.

Every route now refuses in one order, each check where the route makes it: a plain request first (on every route but `authState`, whose `Descriptor.PlainHTTP` is set), then a wrong method with 405 `method_not_allowed` and the path's `Allow`, then, on every route but a `GET`, a request from another origin with `auth_cross_origin`. Before, a wrong method from another origin answered `auth_cross_origin`.

### 10. Refuse at admission with `Config.Admit`

Move a wrapper that refuses requests before access's routes into `accesshttp.Config.Admit`: return an `*access.Error` with the code to answer, list every such code in `Config.AdmitCodes`, and give a code of your own a `Status` of 400 to 599 and a `Detail`. Pass the same codes as `DescriptorConfig.AdmitCodes` to `accesshttp.Descriptors`. A route census that lists each route's codes expects the declared codes and `internal_error` on every route. Keep `AdmitCodes` apart from your `account.Config.FirstOwner`'s `OwnerCodes`: `accesshttp.New` refuses a code both list. Drop `bad_request` from both lists: the shared request decoder answers it inside a handler that may have acted, so `accesshttp.New` refuses either declaration that lists it as a reserved code.

### 11. Read an auth route's refused credential as a gate row's

An `accesshttp.Config.Audit` sink that matched reason `invalid_credentials` for a credential your custom verifier refused matches `credential_invalid`, as on `gate.failure`. Expect no audit event for a 503 `accounts_unavailable` that `Authenticate` answered, an error of your verifier's that access does not map or a request whose client went away included, and alert on the ERROR and WARN lines `accesshttp.Config.Logger` now writes for them, as you do for the gate's.

### 12. Answer `Direct` from your `ClientAddr` resolver

`access.Via` and its constants are removed, and `access.ClientAddr` gains `Direct`. In your resolver, set `Direct: true` where you returned `Via: access.ViaDirect`, set `Forwarded` only to the client a proxy you trust sent, and delete every other `Via` value. `IP()` answers `Forwarded` whenever it is set. Code that read `c.Via == access.ViaDirect` reads `c.Direct`.

### 13. Match audit kinds by their constants

Replace a hand-written audit kind with the constant that names it: an `accesshttp.Config.Audit` sink matches the suffixes `accesshttp.AuditFailure`, `AuditRateLimited`, `AuditSuccess`, `AuditPending`, `AuditCredentialSet` and `AuditWaiting`, or the full kinds `accesshttp.AuditKinds()` lists, and a `gate.Config.Audit` sink matches `gate.KindFailure` and `gate.KindForbidden`. A security-log screen builds its kind filter from the client's `EVENT_KINDS`, offering an admin every kind and a user's own log the kinds whose `audience` is `own`.

### 14. Send `kinds` as a repeated key

Send the security log's kinds filter as one `kinds` key per kind, `?kinds=signed_in&kinds=myapp.x`, in place of one comma-separated value; a comma is now part of the kind and refused. In Go, `accesshttp.AdminSecurityLogQuery.Kinds` is a `[]string`. A sink reading the refused field reads `kinds[i]`, the index of the refused kind, in place of `kinds`.

### 15. Show `auth_oidc_state_lost` on the sign-in page

On the page `Config.SignInPath` names, show `auth_error=auth_oidc_state_lost` as a sign-in that expired or began in another browser, with a way to start again. A callback whose flow cookie is missing, expired or unreadable lands there in place of `auth_oidc_failed` with reason `flow_invalid`. In Go, match `access.ErrOIDCStateLost` where you matched `access.ErrOIDCFlowInvalid` for those cases.

An app with its own callback route sets `access.OIDCCallback.Malformed` for a query that repeats a parameter the authorization response defines (`code`, `state`, `error`, `error_description`, `error_uri` and RFC 9207's `iss`), or holds a malformed one, and keeps only its `state`, and only when that was sent once and well formed. `OIDCFinish` then refuses the callback before any token call, and a state that is the flow cookie's still ends that flow and clears the cookie ([The callback](oidc-checks.md#the-callback)).

### 16. Pass a real ID to a path method of the client

The client's `revokeSession` and `renameSession` answer `{ ok: false, status: 0, code: "invalid" }` and send nothing for an ID of `""`, `"."` or `".."`; pass the session's ID.

### 17. Pass an `account.Removal` to a factor removal

Call `RemovePasskey(ctx, c, p, id, account.Removal{Proof: proof})` and `RemoveTOTP(ctx, c, p, account.Removal{Proof: proof})` where you passed the proof. Set `Removal.EndOtherSessions` to remove and end all other sessions of the user in the same write; over HTTP send `end_other_sessions: true` in the body of `authTOTPRemove` or `authPasskeyRemove` (`accesshttp.FactorRemovalRequest`), and from the client pass `{ endOtherSessions: true }` as `removeTOTP`'s second argument or `removePasskey`'s third.

### 18. Implement `APIKeyByID`

`account.KeyStore` gains `APIKeyByID(ctx, id) (key, found, err)`, which `Service.KeyLive` and the key checks inside an operation's `Update` read ([Implementing the store](storage.md#key-secrets), rule 23).

- Store: a store that implements `account.Store` adds `APIKeyByID`, answering the key whose `ID` is `id` as the same current record `APIKeyByHash` reads, a copy the caller owns, and nothing for an ID no key has, zero included. `accesstest.StoreContract` checks it under rules 1, 2, 18 and 23 (`rule_23_key_secrets/lookup_by_id`).

### 19. Call `CheckRules` inside your rules save

`Service.CheckRules(ctx, rules)` is `Service.CheckRules(ctx, tx, rules)`. Call it from inside the `Update` that writes the rules and pass that `Tx`; where no store write holds the rules (a reload from a file), pass the `Store`.

### 20. Read method readiness

Where your code combines `Rules` fields and your wiring to decide whether password, TOTP, passkey or single sign-on sign-in works, call `Service.MethodReadiness(ctx)` and show each method's `State`, `Cause` and `Since` instead.

### 21. Route the `.well-known` routes

`Handler.Routes()` holds `authWellKnownChangePassword` and `authWellKnownPasskeyEndpoints` at `/.well-known/change-password` and `/.well-known/passkey-endpoints`, outside both prefixes ([The `.well-known` routes](configuration.md#the-well-known-routes)). Set `accesshttp.Config.Pages` to your account pages' paths and send `/.well-known/` on your HTTPS listener to those two handlers. A mux that dispatches on `Descriptor.Path` already holds them; one that forwards only your prefixes adds `/.well-known/`. If you serve either path yourself, leave the route out with `Handler.Without`.

### 22. Store a token's ID and delete by it

`access.OneTimeToken` gains `ID`, which `access.NewOneTimeToken` draws, and `account.TokenStore` gains `DeleteOneTimeToken(ctx, id, purpose)`, which `Service.RevokeInvite` calls ([Implementing the store](storage.md#the-contract-rules), rules 4 and 6). A route list or mux that names every route adds `authAdminInviteRevoke`.

- Store: a store that implements `account.Store` keeps `OneTimeToken.ID`, unique across tokens, and adds `DeleteOneTimeToken`, which deletes and returns the token whose `ID` is `id` and whose `Purpose` is `purpose`, expired or not, and answers `account.ErrNotFound` with nothing deleted when no such token exists or `id` is empty. `accesstest.StoreContract` checks it under rules 4 and 6 (`rule_04_uniqueness/token_id`, `rule_06_scoping/delete_by_id`).
- Store: before the app serves this release, give every one-time token you already hold an `ID`, 32 random lowercase hex characters unique across tokens, as `access.NewOneTimeToken` draws it. A live invite stored with no ID is listed and can be redeemed, but no admin can withdraw it.

### 23. Decide `OpRename` in your Policy

`account.UserChange` gains `Username`, which `UpdateUser` decides under the new `account.OpRename` with the account as `Target`. A custom `account.Policy` answers `OpRename`; one that answers an unknown operation with a refusal refuses every rename. To rename an account over HTTP, send `username` in `UserUpdateRequest`.

### 24. Drop the client's reactive peer

`@cplieger/access` no longer requires `@cplieger/reactive`: keep it only for your own imports. `@cplieger/httpwire` stays a peer. Pass `createAuthClient` reactive's `createFetch(...)` instance as `fetch`, or any object whose `requestRaw` resolves an `AuthResult`. In your annotations, replace `ApiResult` with `Settled` for a client call's answer and with `AuthResult` for a transport's, and `ApiErr` with `AuthErr`. Read a refusal's reason from `AuthErr.reason`, never from its `body`.

- Send your app's own call that may need a step-up through `auth.request(method, path, options)`, as in `withStepUp(auth, () => auth.request("PATCH", "/api/items/7", { body }), options)`. `withStepUp` takes only a `Settled` result and reads it as it is; nothing settles a result after the fact.
- Keep `Settled` in an action's annotation, `() => Promise<Settled<T>>`, where `AuthResult` would widen it.
- Pass `withStepUp` an `AuthClient`, or any `StepUpClient`: the calls it makes.
- In an `AuthClient` you implement yourself, such as a test double, add `request` and answer a `Settled` result from every call, `stepUpPasskeyBegin` included.
- Expect `Settled` from `startOIDC`, `pendingLink`, `confirmPendingLink`, `completePendingLink` and `withStepUp`'s `done` result.
- Expect a passkey finish, once handed to the client, to be awaited whatever the prompt's signal: an abort after that answers the finish's result, not `cancelled`.
- Expect `failed` where `signInWithPasskey`, `loginSecondPasskey`, `passkeyProof` or `stepUpWithPasskey` threw on request options the browser cannot read.

### 25. Replace the removed client exports

Use `shownOnce` from `@cplieger/ui/secret` in place of access's, and `client.sessions()` with your own state in place of `createSessionsModel`. The `parse*` validators of request types (`parseLoginRequest`, `parseSecondFactorProof`, `parseFactorRemovalRequest` and the rest) are gone from the root: requests are typed, and the client validates only answers.

### 26. Give the client a transport with no `baseUrl`

Build the transport you pass as `fetch` with no `baseUrl`, since the client now hands it an absolute URL. Mount the routes under a path through `prefix` and `oidcPrefix` only: every route path starts with `/`, so the client takes only the origin of `base` and drops any path in it. In a browser, serve the routes on the page's origin: the client sends a call only there, so a `base` on another origin answers `auth_cross_origin` with nothing sent. Where no page exists, as in Node, pass `base`, an absolute URL, to `createAuthClient`. Serve the page, or in Node the origin `base` names, over `https:`, or over `http:` only on `localhost`, an IPv4 literal in 127.0.0.0/8 or `[::1]`: any other URL answers `auth_https_required` with nothing sent, checked before the origin. Use the browser's native `fetch`, with no XMLHttpRequest polyfill and no service worker that rebuilds the client's requests; a custom `fetchFn` returns the original `Response` or its `clone()`.

### 27. Read the client's local refusals

Treat `code` `"auth_https_required"` and `"auth_cross_origin"` with `status` 0 as refusals for which nothing reached the server. `"redirect"` means the server answered with a redirect, which the client did not follow: the request reached the server once and the redirect's target never. Retry none of them. `state()` now follows the same destination rule as every call: it goes only to a secure origin, and to the page's own origin where a page exists, so pass a `base` on your own origin, over HTTPS. A page served over plain HTTP, other than a loopback one, no longer reads `state()`: it answers `sent: false`, with `auth_https_required` for a `base` on the page's own origin and `auth_cross_origin` for an HTTPS `base`, so a plain screen shows "This app needs HTTPS" without the `https_origin` link. A path method's `"invalid"` refusal now carries `sent: false`. Drop your own `redirect: "error"` on the client's calls.

### 28. Keep escaped dots and separators out of gate row paths

If a `gate.Route` `Path` has a segment that percent-decodes to `.` or `..`, one holding `%2F`, `%5C` or a raw `\`, or one with a malformed escape, such as `/files/a%2Fb`, change the row's path, or `gate.New` refuses the table.

### 29. Call the moved routes at their new methods and paths

Route names stay, and the client follows with no code change. Where you call a route by its path, or test one by its method and path, use the new ones:

| Route | Old | New |
| --- | --- | --- |
| `authProfile` | `PUT {Prefix}/profile` | `POST {Prefix}/profile/set-display-name` |
| `authPasswordSet` | `PUT {Prefix}/password` | `POST {Prefix}/password/set` |
| `authPasswordRemove` | `DELETE {Prefix}/password` | `POST {Prefix}/password/remove` |
| `authTOTPRemove` | `DELETE {Prefix}/totp` | `POST {Prefix}/totp/remove` |
| `authPasskeyRename` | `PUT {Prefix}/passkeys/{id}` | `POST {Prefix}/passkeys/{id}/rename` |
| `authPasskeyRemove` | `DELETE {Prefix}/passkeys/{id}` | `POST {Prefix}/passkeys/{id}/remove` |
| `authSessionRename` | `PUT {Prefix}/sessions/{id}` | `POST {Prefix}/sessions/{id}/rename` |
| `authKeyRename` | `PUT {Prefix}/apikeys/{id}` | `POST {Prefix}/apikeys/{id}/rename` |
| `authAdminUserUpdate` | `PUT {Prefix}/users/{id}` | `POST {Prefix}/users/{id}/update` |
| `authAdminOwner` | `PUT {Prefix}/users/{id}/owner` | `POST {Prefix}/users/{id}/set-owner` |
| `authAdminSSOApply` | `PUT {Prefix}/sso` | `POST {Prefix}/sso/apply` |
| `authOIDCCreatePending` | `POST {Prefix}/oidc/pending/create` | `POST {Prefix}/oidc/pending/create-account` |

- Expect 200 from `authPasskeyRegisterFinish`, not 201.
- Send `authAdminUsers`, `authAdminSecurityLog` and `authAdminSSOReadiness` only the query keys each takes: any other key answers 400 `bad_query` with an `unknown` field at it.
- The client's own calls no longer send `"PUT"`. A custom transport still handles every `AuthMethod`, `"GET" | "POST" | "PUT" | "PATCH" | "DELETE"`, since `request` passes your app's method on.
- `account.IssuedToken` gains `ID`, the invite's ID. `authKeyCreate`, `authAdminUserCreate` and `authAdminInvite` now set `Location` to the created item's path, and every GET route but `authOIDCCallback` answers HEAD.

### 30. Key the limiter on the user, not the name

A user's failures, locks and trusted browsers now follow its ID, so a rename keeps them and a new user given a freed name inherits none.

- In `ratelimit`, `AccountKey` is gone. Key an attempt on a known user with `UserKey(user.ID)`, and on a typed name no user holds with `NameKey(name)`. `DeviceCookie` seals a cookie for a `UserKey` only.
- Every device cookie issued before the upgrade is untrusted once: each browser counts as new until its next completed sign-in. A device cookie now seals the user ID it was issued for, the device ID, and a device generation and a granted flag, both 0, and only that form opens. Under `Rules.RequireSecondFactor`, a user who holds no second factor and no usable recovery code (one is asked on every browser) reaches the enrolment step only from a known browser, and no browser is known after the upgrade, so that user's password sign-in answers 403 `auth_second_factor_required` with reason `enrol_needs_known_device` whenever your rules allow the user an enrolment method; with none allowed it answers 403 with reason `no_usable_method` first, as before. Have those users bind a factor before you upgrade, or issue each a temporary password on your admin channel after it ([The admin's reset](totp.md#the-admins-reset)).
- Failure counts and locks carry over. The first `account.New` after the upgrade moves every user's failure records, in both trust contexts, from the typed name to the user's ID, in one `Update` that also writes the marker record `moved:user-id-names`. Later starts read the marker alone. If your store does not confirm the move, `New` refuses ("could not confirm the move of the failure records to their user-ID names"), and a later start that succeeds completes it, or reads the marker if your store kept the move after reporting an error. The refusal matches `context.Canceled` or `context.DeadlineExceeded` when the context you passed `New` had ended, else `access.ErrAuthBackend`: fix the store and start again. A record of a name no user held is pruned by the next sweep, as before.
- Password sign-in tries the request's device cookie first. `ratelimit.Limiter.KnownBrowser` counts one sign-in in the new `ratelimit.Config.Trusted` window of the user the cookie seals (10 a minute by default, over all that account's browsers, successes included), then `account` reads that user by ID; when the user holds the typed name and is enabled, the typed name is not looked up before the attempt is admitted. Past a full `Trusted` window the sign-in skips the cookie's read of its user by ID and goes on as a new device to its last step: the IP and account windows apply, its failures count as a new device's, and a user who must still enrol a second factor gets `enrol_needs_known_device` from that try, unless no method is usable, which answers `no_usable_method` first. A sign-in's later steps (a TOTP or recovery code, a passkey, the enrolment after a recovery) now trust a device cookie only when it seals the device step 1 trusted, for the same user (the first step's `ratelimit.Reservation.Binding`, passed as the later step's `ratelimit.Attempt.Binding`), a fresh seal of that device included; before, each trusted any valid cookie of the account its request carried, so a cookie of another device, added or swapped after step 1, now counts as a new device's. Any other request reads the typed name's user once before the limiter, after the IP check (`ratelimit.Limiter.CheckIP`), whether or not a user has the name. An app that starts its limits from `ratelimit.DefaultConfig()` gets `Trusted` and `Lookup` ([step 43](#43-expect-breach-lookups-charged-to-the-caller)); one that fills a `ratelimit.Config` itself sets both, or `ratelimit.New` refuses it with a `*ratelimit.ConfigError` for `Trusted.Limit` or `Lookup.Limit`.

### 31. Read a mixed-credential refusal from your request log

A request carrying the session cookie beside a Bearer credential, or two `Authorization` lines, is refused before either credential is read. `accesshttp`'s and the gate's `Config.Audit` no longer receive it, and the audit reason `mixed_credentials` is gone. Your request log records it with its status and code, as it does every refusal made before a credential is read.

### 32. List every origin your passkeys are offered at

`State.Passkeys` and a pending sign-in's `Methods` now offer a passkey only where the request's `https://` origin passes the relying party's origin check, the same check every ceremony start makes. Before, a name under the relying-party ID was enough, so a second name or port of the app showed a passkey button whose ceremony the relying party then refused. If your app answers at more than one HTTPS origin, list each one in `webauthn.RPConfig.Origins`, or set `AllowSubdomains` where every host under the ID is yours.

### 33. Send a Bearer credential as a token68 value

An `Authorization: Bearer` value outside the token68 grammar ([RFC 6750 section 2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)), such as one holding a space or a non-ASCII character, is now no credential, answered as a request without one, where it answered `auth_key_invalid` with an audit event. The mixed-credential and cross-origin checks still count the line. A key `GenerateAPIKey` returned is always token68.

### 34. Give your fixtures and your own Client the new members

A TypeScript fixture of `UserView` needs `updated_at`, and one of `KeyView` its `lineage_ids`: both are required. Go code that builds an `account.Client` itself sets `Host` to the request's Host, port included, and `Origin` to the origin of the page the request came from (`https://` and that Host, or `http://` for a loopback page served over plain HTTP): a passkey is offered only where the relying party accepts `Origin`, so the zero `Origin` offers none.

### 35. Show `unchanged` on a password change

`SetPassword` (`authPasswordSet`) now refuses a new password that NFC-normalises to the current password sent with it: `access.PasswordUnchanged`, `auth_password_rejected` with reason `unchanged`, before the attempt is counted or anything is written. Before, the change succeeded and rotated the session, so a client resending it got a second success where the route's `single_use` class promised a refusal. Tell the person to choose a password that differs from the current one.

### 36. Pass the Client to the passkey begins, and keep the browser's Host at your proxy

Every passkey begin binds its ceremony to the request's page origin, `account.Client.Origin`, the origin the passkey offers read, and no longer takes an origin of its own: `PasskeyLoginBegin(ctx, c)`, `PasskeyRegisterBegin(ctx, c, p, proof)`, `StepUpPasskeyBegin(ctx, c, p)`, `SecondFactorPasskeyBegin(ctx, c, ticket)`, `PendingPasskeyBegin(ctx, c, ticket)` and `SetCredentialPasskeyBegin(ctx, c, ticket)`, and `account.RegistrationPasskey` drops `Origin`. `StepUpPasskeyBegin` and `PasskeyRegisterBegin` refuse a plain `c` with `ErrHTTPSRequired`. Before, a begin read the request's `Origin` header while the offer read the Host, so behind a proxy that rewrites the Host a screen offered a passkey the begin refused, or the reverse, and a client that sent no `Origin` header could begin no ceremony. `accesshttp`'s passkey begins now need no `Origin` header, refuse one that names another page than the request's page origin with 403 `auth_cross_origin`, and answer `auth_origin_refused` only with the relying party's own reasons (`no_origin`, `insecure_scheme`, `ip_host`, `host_not_covered`, `not_allowlisted`): `malformed`, `trailing_dot`, `empty_label` and `non_ascii` are gone from the route contract and from `REASONS`. `Methods.PasskeysAvailable` (`passkeys_available`) is now true only where the request's page origin passes the relying party's check, as `State.Passkeys`, and `Service.RelyingParty` takes the request's `Client` and answers ok only there, so `/.well-known/passkey-endpoints` answers only where its pages work. Make your reverse proxy pass the browser's Host unchanged, its port included.

### 37. Read `step_up` for the step-up methods

`account.Methods.PasswordStepUp` (`password_step_up` on the wire) is replaced by `StepUp` (`step_up`): every method the request's client can step its session up with now, each listed by the same admission its step-up start asks. That is the password while password sign-in is on, it is held, no second factor is and its failure record is unlocked in the device's trust context; a passkey under the relying party's current ID from a page origin the relying party accepts; an identity linked at the current provider's issuer while single sign-on is on; and a usable code unlocked in the device's trust context; the local methods only while the SSO mode leaves them live. Before, a screen offered methods whose start then failed: a passkey under an old relying-party ID or from another name of the app, a locked password or code, an identity of a previous provider. So `Service.Me`, `UpdateProfile` and `LinkPendingOIDC` take the request's `account.Client` after the context and refuse a plain one with `ErrHTTPSRequired`. `OIDCStartStepUp` answers a user deleted since `ErrSessionGone` and a user not linked at the provider's issuer `ErrNotFound` (404 `not_found`), before it sets a cookie, and `StepUpPassword` and `StepUpCode` refuse a method locked in the device's trust context before the limiter, with the answer they gave after it. `ratelimit.Limiter.Trusted(acct, presented)` reports the trust context `Attempt` gives a device cookie. Read `slices.Contains(m.StepUp, access.MethodPassword)` where you read `PasswordStepUp`, and offer the methods `step_up` lists. `withStepUp` offers what `step_up` lists and reads nothing else, so it works on a mount without `authState`.

### 38. Expect a wrong-password answer from a full account window

A password sign-in that the account's window of attempts without a device cookie refuses now answers 401 `auth_invalid_credentials`, not 429 `rate_limited` with `Retry-After`. The old answer told any caller that others had failed on that name, and when. The attempt does the same work as a wrong password, even for the right one, takes its IP slot and adds nothing to the failure count. The IP window, a device cookie's bucket and the allowance still answer 429 `rate_limited`. If your sign-in page shows a wait for `rate_limited`, nothing changes there. If your audit handler counted `login.rate_limited` events to spot account attacks, also count `login.failure` events whose `Reason` is `account_limited`. In your own tests, expect `account.ErrInvalidCredentials` from `PasswordLogin` once that window is full. `ratelimit.DefaultConfig().Account` is now 20 per hour, where it was 100, below the lock at 100 consecutive failures (`account.FailureCap`), so within one retained window attempts without a device cookie add at most 20 an hour to the failure count; a restart or an evicted key starts the window over, and the stored count stays. The same rate also bounds a sign-in's later step without a cookie of the device its step 1 trusted, and, without a device cookie, a step-up or another signed-in code check, the current-password check of `SetPassword` and `RemovePassword`, and the OIDC admin link per identity, so 20 failures an hour now refuses each of them too. If you set `Account` yourself, keep it below 100, so a full window masks sign-ins before one window can reach the lock. A full `Trusted` window (step 30) answers nothing of its own: the sign-in goes on as a new device, under these limits.

### 39. List the parameters your stored hashes were made with in `Previous`

Every verification now derives at `HasherConfig.Params` and then at each set in the new `HasherConfig.Previous`, so every stored hash, an unknown username and a refused attempt cost the same work. A stored hash made with any other set no longer verifies. Before, a hash made before you changed the parameters verified at its own, so its time told it apart; its sign-in, admin link or recovery code now answers as a wrong secret, and `account` logs an ERROR naming `HasherConfig.Previous`. An app on `DefaultArgon2Params` needs no change: every release wrote that set. If you set `Params` yourself and changed them while hashes made with the old set are stored, list that set in `Previous`, at most two, until no stored hash was made with it: a password is rehashed at `Params` at its user's next sign-in, a recovery code goes when it is used or its user makes a new one, and a temporary password when it is used, expires or is replaced. Each set you list adds one derivation, at that set's own cost, to every verification. `Reserve` and `Verify` hold the largest `HashCost` of the sets, and a nil `Budget` holds four of those shares ([Password hasher](configuration.md#password-hasher)).

### 40. Keep your store's failure-record write-backs serialisable

`accesstest.StoreContract` has a new case, `rule_05_update/failure_write_back`. An `Update` that reads a failure record and writes it back must never undo a write or a delete that committed after its read, from another `Update` or a single call; the case checks both, each both ways. A masked sign-in writes its record back that way while a new password deletes it. [The transaction boundary](storage.md#the-transaction-boundary) already asked for this, and a store with one writer at a time, such as SQLite, meets it. A store fails the case when it runs each `Update` on the state at its start and publishes over writes committed since, or when its single-call failure-record writes skip the writer lock.

### 41. Keep the failure record's `Revision`

`account.FailureCount` has a new field, `Revision`, which changes on every count `account` writes. A masked sign-in adds nothing to `Count`, so without it its write equals the stored record, and a store that skips an unchanged write, as bolttable/v2 does, would commit nothing: during a write outage that attempt would answer as a wrong password while every other one answers 503. A store that maps the record field by field keeps `Revision` like the others, across a close and a reopen; `rule_20_fidelity` in `accesstest.StoreContract` fails one that drops it. Read a record stored before the upgrade, which has no `Revision`, as `Revision` 0, and keep all 64 bits: the value wraps from the largest `uint64` to 0.

### 42. Give a hash budget two verifications' shares, and expect `auth_busy` for new devices first

Work no proof backs now hashes in the budget's anonymous share, which never waits and never takes the largest verification share on the budget. Before, it waited for the whole budget with every other hash, so a spray over many names made known browsers wait too.

- Give a `HashBudget` you build yourself at least two shares of the largest `HashCost` of your `Params` and `Previous` sets: `NewHasher` refuses a smaller one with `ErrHashBudgetTooSmall`, where one share was enough. A nil `Budget` still holds four shares, three of them open to new devices.
- Expect 503 `auth_busy` at once, for every name alike, when the anonymous share is full: a password sign-in from a new device takes its permit after the IP check and before it reads the typed name, and `RegisterPassword`, `SetupWithPassword` without a setup token, and a recovery code drawn for either's pending enrolment hash there, and so does a known browser's sign-in once its account's `Trusted` window is full. A sign-in from a browser admitted within its account's `Trusted` window, a step-up, an invite acceptance and every other check keep the rest of the budget.
- In your own tests, hold every share to make a hasher busy, and size a budget for the new devices a test runs at once: they never wait.
- `access.Hasher.ReserveAnonymous` takes an anonymous permit for a compare, and `access.Hasher.HashAnonymous` hashes in the anonymous share at `HashCost(Params)`, as `Hash` does in the rest; neither waits.

### 43. Expect breach lookups charged to the caller

With `Rules.Breach` on, every outbound breach lookup is now charged once, before the call, to the window of the caller that triggered it, and a refused charge answers 429 `rate_limited` with no call made. Before, setup, invite acceptance, `SetCredentialPassword` and `SetPassword` called the breach service on every submission, uncharged.

- `SetupWithPassword` charges the IP key's `Request` window once per lookup, after its IP attempt; `RegisterPassword`'s begin charge still counts its lookup.
- `SetPassword`, `SetCredentialPassword` and `AcceptInvitePassword` charge the new `ratelimit.Config.Lookup` window, 20 an hour by default, of the account the session or sign-in ticket proved, or of the name the invite reserves, whatever address each request comes from. `SetPassword` looks a changed password up only once the current one verified, so a wrong current password reaches neither the breach service nor the window.
- A setup the Policy refuses (`OpCreateUser`, `ViaSetup`) now answers that refusal before the breach lookup and the hash.
- Size `Lookup` for the password changes your users make in an hour; a lookup stays counted whatever it answers.

### 44. Echo a passkey sign-in's ceremony as an opaque string, and expect `rate_limited` from its finish

A passkey sign-in's ceremony is now sealed into its `ceremony` value, so the begin keeps nothing and no flood of begins can void a ceremony already handed out. Before, every sign-in begin took a place in a table that dropped its oldest entry when full.

- Echo `CeremonyResponse.ceremony` (`PendingCeremony.ID`) in `X-Auth-Ceremony` as you received it. A sign-in's value is unpadded base64url and longer than the 64 hexadecimal characters every ceremony value was, and a restart voids it as before.
- Expect 429 `rate_limited` from `authLoginPasskeyFinish` (`PasskeyLoginFinish`). The finish now counts against the IP key's `Request` window as its begin does, so a passkey sign-in takes two requests from one address: size `Request` for both. One user holds at most 100 verified uses at a time, and past that the finish answers 429 and leaves its ceremony open.
- A sign-in finish whose assertion is refused leaves its ceremony open, so the same `ceremony` value finishes on a later try. Only the first verified finish uses it. A finish from another page origin than its begin's answers 401 `auth_ceremony_invalid`.

### 45. Expect `rate_limited` from a registration while its table is full

A full table of passkey registration ceremonies (`RegisterPasskeyBegin`) or of registration drafts (`RegisterPassword` under `Rules.RequireSecondFactor`) now refuses a newcomer with 429 `rate_limited`, retrying when its earliest entry expires. Before, it dropped its oldest entry, which voided a registration already under way. Show the refusal as a busy registration that can be retried.

## Session policy changes reach existing sessions, and single sign-on starts with a POST

This release closes more gaps the security standard names. Work through the steps below in order; a step that names an API you do not use needs nothing.

### 1. Store the session policy access applied

`account.Store` gains the role `SessionPolicyStore`: one `account.SessionPolicy` record, the session timeouts access last applied to the stored sessions and whether the second-factor rule was on, with a bit that says whether one was ever written ([Implementing the store](storage.md#the-contract-rules), rule 27). access writes it; no setting of your app carries it.

- Store: a store that implements `account.Store` adds `SessionPolicyStore` (`SessionPolicy` and `SetSessionPolicy`), one record with a set bit stored beside it, never derived from it, committed and rolled back with its `Update` and kept across a reopen. `accesstest.StoreContract` checks it under rule 27 (`rule_27_session_policy`). A store that keeps whole values in one map needs only the two methods. `RotateSession` takes a `Next` that keeps the stored `TokenHash`, which access now writes to lower a session's `IdleCap` and `AbsoluteCap`: a store that refuses a rotation onto a hash it holds, its own included, or deletes by the old hash after writing the new row, writes the session over itself instead. `accesstest.StoreContract` checks it under rule 21 (`rule_21_activity/rotation_in_place`).

### 2. Expect a lowered session timeout to shorten existing sessions

Under an `account.Service`, a changed session timeout, through `TimeoutSource` or a release of your app that changes a static `IdleTimeout` or `AbsTimeout`, applies in one store write that records it ([Authenticator configuration](configuration.md#authenticator-configuration)). A lowered timeout lowers every live session's `IdleCap` and `AbsoluteCap` to it and ends the sessions it expires in that write, with an `EventSessionsExpired` event; raising it back revives none. A raised timeout writes only the record and reaches the sessions created after it, as before. Until the write commits, every verification and `Authenticator.Timeouts` keep the applied timeouts, and a restart applies the same write. The first start on this release writes the timeouts in force as every stored session's caps where they are lower, so a session an earlier release stored stops following later raises. `TimeoutSource` and `Config.Rules` are read at every session verification, so they must not block. Tell your users that a lowered limit can end their session at once and a raised one applies from their next sign-in.

- `account.New` returns the store's error when that first write fails.

### 3. Expect turning the second-factor rule on to end weaker sessions at once

The store write that applies `Rules.RequireSecondFactor` turned on deletes every session without `access.Session.MultiFactor` and journals, for each user it ended sessions of, a `user_sessions_revoked` entry with `Detail` `second_factor_rule` and no actor; turning the rule off again restores none ([Requiring a second factor](totp.md#requiring-a-second-factor)). While an enabled owner lacks the break-glass path, that write records the rest of the change with the rule still off, logs an ERROR naming the owner and `Service.BreakGlass` reports the owner; the next sweep retries, so show your readiness condition. A password sign-in that began before the rule applied and proved one factor stores no session and is refused 403 `auth_second_factor_required`; show your second-factor message. A credential or ownership change, `ResetSecondFactor` on the admin channel included, decides with the rule on while your `Rules` or that write's record holds it on, so it never leaves an owner without the second factor sign-in asks for.

- The sweep's `sweep finished` log line loses its `second_factor_sessions` attribute.

### 4. Offer the recovery code at password sign-in

Under `Rules.RequireSecondFactor`, a password sign-in of a user holding no authenticator app or passkey but a recovery code answers `Pending` with `Next` `NextSecondFactor` and `Methods` `["recovery_code"]` on every device, where it answered `NextEnrol` on a known device and 403 `auth_second_factor_required` with reason `enrol_needs_known_device` elsewhere ([Requiring a second factor](totp.md#requiring-a-second-factor)). The code then answers the Recovered `NextEnrol` it answers at any recovery. Show the recovery-code input when the second step lists only `recovery_code`, then the enrolment.

- `UpdateUser` enabling an owner that lacks the break-glass path is refused with a `*PolicyError` with reason `owner_needs_break_glass` (403 `auth_forbidden`), as `SetOwner` refuses a promotion, and `UpdateUser`'s answers list the reason; show the host remediation there as you do for the promotion.
- In a single-user app, `account.New` journals `owner_set` with `Detail` `owner_needs_break_glass` and logs its ERROR naming the host remediation when the one admin it marks owner lacks the path, as it does in a multi-user store.

### 5. Keep the base role unprivileged under `SyncRole`

`Rules.Validate`, and so `account.New` and `Service.CheckRules`, refuse `Provisioning.SyncRole` with `Provisioning.Role` `admin` as a `*RulesError` on `Provisioning`, since an absent role claim maps to the base role; set `Role` to `user` or leave it empty ([Provisioning and role sync](identity.md#provisioning-and-rights-from-the-provider)). The sync now also runs at `LinkPendingOIDCByAdmin`'s sign-in, from the claims the pending identity carries, and at every single sign-on step-up, so a provider that no longer asserts the admin value demotes the account there, ends its other sessions in the same write and journals `role_synced`; a step-up keeps the stepped-up session under the new role. Under `SyncRole` the admin link's sign-in answers `account.ErrConfirmRequired` (`auth_oidc_failed` with reason `confirm_required`) when the pending identity's claims were narrowed for another role mapping, as the account creation from it does.

- (Gone again, see [the section above](#the-app-asks-for-no-second-factor-of-people-who-come-through-single-sign-on).) `Service.CheckRules` refuses turning `RequireSecondFactor` on, or clearing `OIDCMultiFactor` while it is on, for want of the provider's claim only while single sign-on is configured and on now (`Config.OIDC` resolves a provider); with your provider func answering none, the save passes ([Multi-factor evidence](identity.md#the-providers-second-factor)).

### 6. Expect one credential per request on every auth route, and the transport decided first

Every `accesshttp` route, its public ones included (`authLogout`, the single sign-on callback and every sign-in), now refuses a request carrying a session cookie beside a Bearer credential with 400 `auth_bad_request`, reason `mixed_credentials`, and the RFC 6750 challenge before it reads either, so logout ends no session and the callback signs no one in; a gate `Public` row still serves the pair ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)). A plain request on an unsafe `accesshttp` route or a gate `Session` or `Scoped` write gets 403 `auth_https_required` before the origin check, where one that did not prove its origin got `auth_cross_origin` ([HTTPS only](plain-http.md)). Delete any strip of the cookie or of the `Authorization` header in front of access's routes: the refusal replaces it on every route.

- The `Descriptor.Codes` of every public `accesshttp` route now list `auth_bad_request` with reason `mixed_credentials`, so an error union built from them gains it.
- A plain request refused on an `accesshttp` route or a gate write now logs `Authenticate`'s rate-limited WARN when it claims HTTPS but is not secure, the line that names a TLS proxy missing from your trusted set.

### 7. Record a key's use after your own admission

`Authenticate` no longer writes an API key's `LastUsedAt`, so a key sent to a route that refuses it changes nothing, and a rotated key's new secret sent to a person-only route no longer ends the previous secret's overlap. Gate rows and `accesshttp` routes call the new `Authenticator.RecordUse(ctx, p)` once their class admits the request. A handler of yours that calls `Authenticate` itself calls `RecordUse(r.Context(), p)` after its own admission check and refuses the request on its error (`ErrAuthBackend`, when the first use of a rotated key's new secret cannot be written while the previous secret still verifies), or a rotated key's overlap runs to its end and the key's last use is never recorded ([API keys](primitives.md#api-keys)).

- `accesshttp.Descriptor` gains `FullSignIn`, set on `authKeyCreate`, `authKeyRotate` and `authAdminSSOApply`: a session there without a recent full sign-in gets `auth_recent_auth_required` with reason `full_sign_in` at admission, so `withStepUp` asks for a password, passkey or single sign-on step-up and never a code. A session signed in and stepped up longer ago than `Rules.RecentAuth` got the reasonless refusal there before; the `Descriptor.Codes` of these routes are unchanged.

### 8. Start single sign-on with a POST

`authOIDCStartSignIn` is now `POST {OIDCPrefix}/start/signin` with the body `{"redirect"?: string}`, answering 200 `{"url": string}` once the request proves its origin, as the link and step-up starts do; a GET answers 405 and a cross-site or headerless POST 403 `auth_cross_origin`, so a cross-site page can no longer begin a sign-in in the browser. A `redirect` over `access.MaxOIDCRedirectBytes` is refused with 400 `auth_bad_request`, reason `redirect_too_long`, where the query start landed on `/`. `accesshttp.OIDCSignInQuery` and the web client's `oidcSignInURL` are removed: a page or tool that linked to the start URL calls `startOIDC(client, "signin", redirect)` (or `client.oidcStartSignIn({ redirect })`) and navigates to the answered `url` ([The flow cookie](oidc-checks.md#the-flow-cookie)).

- A callback whose `state` is not the flow the browser's cookie seals is refused with `access.ErrOIDCFlowInvalid` and leaves that cookie, so the flow begun last still finishes; only a callback with the cookie's own state, or one with no cookie that opens, clears it.
- `account.Service.OIDCStart`, for a handler of yours that calls it, now refuses a request whose `Sec-Fetch-Site` is present and not `same-origin` with `access.ErrOIDCFlowInvalid` before it sets the flow cookie, as every other begin does; serve it from a POST behind your own exact-origin check.
- The route's `Descriptor` has `Kind` `json`, `Request` `RedirectRequest` and `Response` `OIDCStartResponse`, and its `Codes` gain `auth_body_too_large` and `auth_cross_origin`; `authOIDCCallback` is the one `KindRedirect` route left.

### 9. Expect a sign-in or a sign-out to end a single sign-on flow in progress

`account.Service.EndPendingOIDC`, which `accesshttp` calls on every response that sets or clears the session cookie, now clears the flow cookie beside the pending cookie, so a logout or a new sign-in also ends a single sign-on flow begun in that browser, whose callback then lands with `auth_error=auth_oidc_failed` (`access.ErrOIDCFlowInvalid`, reason `flow_invalid`) ([The flow cookie](oidc-checks.md#the-flow-cookie)). An app that writes the session cookie itself and calls `EndPendingOIDC` gets the same with no change.

- A confirm's callback whose pending cookie names another attempt than the one `OIDCStartConfirm` began for, because a later provider sign-in in that browser replaced it, answers `account.ErrNotFound` (`auth_error=auth_not_found`) and keeps the newer cookie, where it renewed the newer attempt; a page showing that marker reads the pending identity again ([The attempt a write names](oidc-checks.md#the-attempt-a-write-names)). The flow cookie's format changed to carry the attempt, so a confirm begun before the upgrade fails once at its callback with `auth_oidc_failed` (reason `flow_invalid`); the person starts it again.

### 10. Read the provider from `issuer` in key-set warnings

The single sign-on key-set warnings name the provider as `issuer`, the configured `oidc.Config.IssuerURL`, in place of `jwks`, the key set's URL from the provider's discovery document, and the warning about two keys sharing a `kid` names `kid_length` in place of `kid`. A log query or alert on `jwks` or `kid` moves to `issuer` and `kid_length` ([The key cache](oidc-checks.md#the-key-cache)).

- A token whose key needed a fetch of the key set that failed answers that fetch's error, an `*access.OIDCDiscoveryError` matching `access.ErrOIDCDiscovery` or, for a key set the provider served and access refuses, an error matching `access.ErrOIDCProviderInvalid`, where it answered `access.ErrOIDCTokenInvalid`; the callback lands on `auth_error=auth_oidc_unavailable` where it landed on `auth_error=auth_oidc_failed` with reason `token_invalid`.
- `accesshttp.Config.Audit`'s event for a refused API key, an expired or retired one included, names its `Method` and `KeyID`, where it named neither ([HTTP handlers](configuration.md#http-handlers)).

## Every write proves its origin, and account recovery runs on your admin channel

This release closes more gaps the security standard names. Work through the steps below in order; a step that names an API you do not use needs nothing.

### 1. Expect a plain logout to be refused

`authLogout` now refuses a plain request with 403 `auth_https_required`, as every other route but `authState` does, and its `Codes` list the code: a session cookie sent over plain HTTP ends nothing. In this release a plain request that does not prove its origin got 403 `auth_cross_origin` first; v1.0.0-dev.30 refuses it with `auth_https_required` ([v1.0.0-dev.30 step 6](#6-expect-one-credential-per-request-on-every-auth-route-and-the-transport-decided-first)). `accesshttp` reads no session or device cookie from a plain request, so the `Client` it hands `State` there has no `Presented` and no `Device`. A browser never sends the Secure `__Host-` cookie over plain HTTP, so a sign-in screen sees no change. A client of yours that logs out over plain HTTP moves to the HTTPS address.

### 2. Send one credential per request

A request carrying both a cookie of the session's name and an `Authorization` header of the Bearer scheme is now refused with 400 `auth_bad_request`, reason `mixed_credentials`, and `WWW-Authenticate: Bearer realm="R", error="invalid_request"`, on every `access/gate` row and every `accesshttp` route that authenticates, whatever either value is; before, the session won. A Bearer value for your own `Config.Verifier` is refused the same way beside the cookie ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)). A page or tool that sends a key with `fetch` sets `credentials: "omit"`. Delete any strip of the cookie or of the `Authorization` header your own middleware does in front of access: the refusal replaces it on every route that authenticates.

- `gate.Codes` of every row but `Public`, and the `Descriptor.Codes` of every `accesshttp` route that authenticates, now list `auth_bad_request`, so an error union built from them gains it where it lacked it; `accesshttp.Reasons()` gains `mixed_credentials`.
- `Authenticator.Challenge` takes the refusal, an `access.Error`, in place of its code, since the challenge for `auth_bad_request` depends on its reason. A handler of yours that calls it passes the `Error` it answers: `authn.Challenge(w.Header(), e, scope)`.

### 3. Read `person_required` where you read `auth_session_required`

A key, a bypass principal or a custom verifier's principal on a person-only row, a `gate.Session` row or an `accesshttp` route that needs a session, now gets 403 `person_required`, the code the security standard names, in place of `auth_session_required`, which is gone. `access.CodeSessionRequired` is renamed `access.CodePersonRequired`; `account.ErrSessionRequired` keeps its name and maps to the new code. The gate's `gate.forbidden` audit event carries the reason `person_required`, and a single sign-on link or step-up that returns on another session lands with `auth_error=person_required`.

- A client, a test or an error union that names `auth_session_required` or `CodeSessionRequired` names `person_required` or `CodePersonRequired`; in `@cplieger/access`, `CODES` and `AuthCode` carry the new code.

### 4. Expect an admin key to revoke only its own user's and regular users' keys

`Service.RevokeAnyAPIKey`, served as `authAdminKeyRevoke`, now refuses a key actor revoking a key of another admin or of an owner with a `*PolicyError` reason `admin_target`, writing nothing, as the user-management writes already refuse a key acting on an admin. A key revokes its own user's keys and any `RoleUser`'s. An admin's session and an `account.OutOfBand` actor revoke any key, as before. A tool that offboards an admin with a key moves to the admin socket or a session.

### 5. Ask for a full sign-in where a code's step-up no longer counts as one

A step-up by an authenticator-app code is one factor, so it no longer refreshes a session's `AuthTime`. `access.Session` and `access.Principal` gain `StepUpTime`, the last step-up of any kind; `AuthTime` is the last full sign-in, a sign-in or a step-up by password, passkey or single sign-on, which sets both. `RequireRecentAuth` passes either time within the window, so every recent-sign-in route still admits a code's step-up. `access.RequireRecentFullAuth`, and `account.Service.RequireRecentFullAuth` under `Rules.RecentAuth`, read `AuthTime` alone and refuse with `access.ErrRecentAuthRequired` carrying the reason `full_sign_in`.

- A store that writes a session field by field writes `StepUpTime` in `CreateSession` and `RotateSession` and reads it back, a zero one as zero, as it does `AuthTime`. A store that keeps the whole `Session` value needs nothing. `accesstest.StoreContract` checks it.
- `CreateAPIKey` and `RotateAPIKey` from a session, served as `authKeyCreate` and `authKeyRotate`, `ApplySSO`, served as `authAdminSSOApply`, and `CheckSecondFactorReady` now need a recent full sign-in; a session stepped up by a code alone gets 403 `auth_recent_auth_required` with the reason `full_sign_in`, and those routes' `Codes` list the code. `accesshttp.Reasons()` gains `full_sign_in`.
- Guard your own changes to how anyone signs in, who the app believes a client is and where a secret goes, and the opening of a person's shell, with `RequireRecentFullAuth` in place of `RequireRecentAuth`, and answer its refusal with `access.ErrorFor` so the client reads the reason.
- In `@cplieger/access`, `withStepUp` answers a `full_sign_in` refusal by offering the password, a passkey or single sign-on and never the code; a `prompt` of yours that offers its own choices offers only those it is given. `me()` and `sessions()` carry `step_up_time` beside `auth_time`, which is now the last full sign-in.

### 6. Prove each write's origin

Every unsafe auth route and every non-GET `gate.Session` and `gate.Scoped` row now pass a request only when it proves it came from your app's own origin: `Sec-Fetch-Site: same-origin`, or with no `Sec-Fetch-Site` one `Origin` header equal by scheme, host and port to `Rules.HTTPSOrigin` or an entry of the new `Rules.Origins`. A request with neither header, with `Sec-Fetch-Site: same-site` or `none`, or with an `Origin` that matches none of them, `http://` for an `https://` address included, is refused with 403 `auth_cross_origin` before its credential is read. Go's `http.CrossOriginProtection`, which access ran until now, let a request with neither header and an `Origin` of the right host but the wrong scheme through. Every current browser sends `Sec-Fetch-Site`, so a browser screen needs nothing.

- List your app's public addresses, such as the URL your reverse proxy serves, in `Rules.Origins`, each in `HTTPSOrigin`'s canonical form, `https://host` or `https://host:port`. `Rules.Validate` refuses another form and names the entry by its position. A browser that sends no `Sec-Fetch-Site` is admitted only at an address you list or at `HTTPSOrigin`.
- Set `gate.Config.Origins` to `Service.Origins`, so your own rows admit the same origins ([Guarding your own routes](gate.md#the-classes)). Left nil, a row admits only `Sec-Fetch-Site: same-origin` and a Bearer key.
- A client outside a browser that writes with an API key on a route that authenticates one sends its `Authorization: Bearer` header and needs nothing more. One that writes through the session cookie, or calls a sign-in, setup or other public route, sends `Sec-Fetch-Site: same-origin`, or an `Origin` that is one of your addresses.

### 7. Read the refusals made before a credential from your request log

`accesshttp.Config.Audit` and `gate.Config.Audit` no longer receive an event for a refusal made before any credential is read, as the security standard's rule 10.5 asks: a cross-origin request, a method a route does not serve, a plain request, a request with no credential, and on an `accesshttp` public route a malformed body, path value or query. Your request log records each with its status and code. A refusal made once a credential was read, a malformed body on a signed-in request included, still sends one.

- A sink or an alert that counted `gate.forbidden` with reason `cross_origin`, or an `accesshttp` `.failure` event with reason `cross_origin`, `method_not_allowed`, `https_required` or `required`, counts those refusals from the request log instead.

### 8. Name your provider's multi-factor evidence

**This is gone again:** see [the section above](#the-app-asks-for-no-second-factor-of-people-who-come-through-single-sign-on). What follows is how it was in between.

Under `Rules.RequireSecondFactor`, a single sign-on now counts as two factors only on the provider's own evidence of it. Set `Rules.OIDCMultiFactor` to the claim, `amr` or `acr`, and the values your provider gives a multi-factor sign-in ([Multi-factor evidence](identity.md#the-providers-second-factor) lists what Authelia, authentik, Keycloak and Google send). Every single sign-on sign-in, link, invite acceptance, step-up and pending link without that evidence, an owner's included, is refused with 403 `auth_second_factor_required`, reason `oidc_assurance`, writing nothing; the callback lands with `auth_error=auth_second_factor_required`. With the rule off, nothing changes.

- Until the claim is set, an app with the rule on and single sign-on wired starts, its local sign-in works, and every single sign-on operation answers `auth_oidc_unavailable` with reason `oidc_multi_factor_unset` (`account.ErrOIDCMultiFactorUnset`, matching `ErrOIDCUnavailable`); `State` offers no provider, and `SSOReadiness` reports it as its `Refusal`. Show that condition on your settings screen, naming the setting.
- `Service.CheckRules` refuses a save that turns the rule on, or clears the claim while it is on, with single sign-on configured and on now and no claim, a `*RulesError` for `OIDCMultiFactor` ([v1.0.0-dev.30 step 5](#5-keep-the-base-role-unprivileged-under-syncrole)). `Rules.Validate` refuses a claim other than `amr` or `acr`, a `Claim` without `AllowedValues` and `AllowedValues` without a `Claim`.
- An `amr` that is not an array of strings and an `acr` that is not a string, the shapes OpenID Connect Core 1.0 section 2 gives them, are now absent from the claims every rule reads, `Rules.OIDCAdmission` and `Rules.Provisioning.RoleClaim` included.
- `accesshttp.Reasons()` gains `oidc_assurance` and `oidc_multi_factor_unset`, and the callback, `authOIDCCreatePending`, `authOIDCLinkPending` and `authOIDCLinkByAdmin` list `auth_second_factor_required` in their `Codes`.

### 9. Sign everyone in once under the second-factor rule

`access.Session` gains `MultiFactor`, whether the sign-in that made the session proved two factors: a passkey, a password finished by a code, a passkey or an enrolment, or a single sign-on carrying `Rules.OIDCMultiFactor`'s evidence. While `Rules.RequireSecondFactor` is on, the Authenticator refuses a session without it as `access.ErrSessionExpired` (401 `auth_session_expired`), from the first verification after `Config.Rules` answers the rule on, and it is deleted with a `user_sessions_revoked` entry whose `Detail` is `second_factor_rule` (`account.LogDetailSecondFactorRule`); v1.0.0-dev.30 deletes it in the write that applies the rule ([step 3](#3-expect-turning-the-second-factor-rule-on-to-end-weaker-sessions-at-once)). Every session an earlier release stored reads `MultiFactor` false, so with the rule on everyone signs in once after the upgrade.

- A store that writes a session field by field writes `MultiFactor` in `CreateSession` and `RotateSession` and reads it back. A store that keeps the whole `Session` value needs nothing. `accesstest.StoreContract` checks it, a rotation's `Next` included.
- `account.New` installs the rule into `Config.Authenticator`, so give each `Service` an Authenticator of its own. `Config.Rules` is read at each verification of a session without the flag while the rule is on, so it must not block.

### 10. Expect a raised session limit to reach new sessions only

`account` now stores the idle and absolute timeouts in force when it creates a session as that session's `IdleCap` and `AbsoluteCap`, each lowered by `Rules.SessionCaps`, so raising a timeout through `TimeoutSource` never revives a session already past the old one, and lowering one still applies to every session at once. v1.0.0-dev.30 applies a changed timeout in one recorded write ([step 2](#2-expect-a-lowered-session-timeout-to-shorten-existing-sessions)). A raised timeout reaches the sessions signed in after it; tell your users a longer limit applies from their next sign-in. `Rules.SessionCaps` returning a value above the timeout in force no longer raises the session's limit, and returning zero leaves the session the timeouts in force rather than no cap.

### 11. Send the role claim on every single sign-on sign-in under `SyncRole`

Under `Rules.Provisioning.SyncRole`, a sign-in whose ID token carries no `RoleClaim`, or carries it as null or as anything but a string or an array of strings, now maps to `Provisioning.Role`, as a claim without an admin value does, where it kept the account's role. A linked admin who signs in that way becomes a user, and their other sessions end in the same write with a `role_synced` entry. Configure your provider to send the role claim to the app's client on every sign-in before you upgrade. The `role_sync_skipped` log kind and `account.EventRoleSyncSkipped` are removed: drop them from any filter or label of yours.

### 12. Expect a sign-in to end the browser's previous session, whatever its account

A full sign-in now deletes the session its request presented (`account.Client.Presented`) whatever account that session belongs to, where it ended only a session of the account signing in. Signing in as another account on a browser therefore signs the previous account out of that browser, and the `session_revoked` entry whose `Detail` is `signed_in_again` is journalled under the previous account. The enrolment that completes a recovery-code sign-in (`PendingTOTPFinish` or `PendingPasskeyFinish` after `SignInWithRecoveryCode`) now also ends every other session of the user in its own write, with a `user_sessions_revoked` entry after `recovery_code_used`. Present an account switch as signing the current account out, and a notice you send on `recovery_code_used` can say the user's other devices were signed out.

### 13. Send the person to sign in after a temporary password's replacement

The step that replaces a temporary password now writes the new credential and issues no session, so the person then signs in with it through your sign-in screen, second factor included. `SetCredentialPassword` (`authLoginSetPassword`) answers `account.LoginResult.CredentialSet` with `RequireSecondFactor` off, and the pending enrolment as before with it on; `SetCredentialPasskeyFinish` (`authLoginSetPasskeyFinish`) returns an `account.CredentialSet` in place of an `account.SignedIn`; and `PendingTOTPFinish` and `PendingPasskeyFinish` (`authPendingTOTPFinish`, `authPendingPasskeyFinish`) answer `EnrolmentResult.CredentialSet`, with the recovery code they issued, for the enrolment a staged password leads to. On the wire each answers `{"credential_set": {"recovery_code"?: string}}` with no cookie, and `accesshttp.Config.Audit` receives `login.credential_set` in place of `login.success`. The client's `SignInOutcome` and `EnrolmentOutcome` carry the arm, and `loginSetPasskey` answers it as its result: show the recovery code once when the answer has one, then the sign-in screen.

### 14. Recover accounts on your admin channel

An admin over HTTP no longer chooses, issues or receives another user's credential or erases their second factor. `SetTemporaryPassword`, `ResetSecondFactor` and `AdminRelinkOIDC` run only for an `account.OutOfBand` actor; any other actor, an admin session or a `ManageUsersScope` key included, is refused with a `*PolicyError` whose reason is `out_of_band_only` before anything is read, whatever your `Policy`.

- `authAdminTemporaryPassword`, `authAdminSecondFactorReset` and `authAdminOIDCRelink` are removed, with `accesshttp.TemporaryPasswordOptions` and `TemporaryPasswordResponse`, and in `@cplieger/access` `adminTemporaryPassword`, `adminResetSecondFactor`, `adminRelinkOIDC`, `TemporaryPasswordOptions`, `TemporaryPasswordResponse` and their parsers. Call the three verbs from your admin socket with `account.OutOfBand("<channel>")`, and show the issued secret and its `HTTPSOrigin` there.
- `account.ReasonSelfRecovery` (`self_recovery`) and the `linked` reason of `auth_sso_only` are removed, since only those routes answered them; the admin socket reads `account.ErrSSOLinked` itself.
- `RolePolicy` and `SingleOwnerPolicy` now answer `out_of_band_only` for `OpSetTemporaryPassword` and `OpResetSecondFactor` from any principal.
- `access.AttributionTemporaryPasswordSet` is removed: no key issues a temporary password.

### 15. Create accounts without a password

`account.NewUser.Password` and `authAdminUserCreate`'s `password` member are removed, so a body naming one is refused with 400 `auth_bad_request`, reason `unknown_field`, and no account is made. `CreateUser` makes an account with no sign-in method. A new account comes from an invite, or is created and then given a temporary password on your admin socket. In `@cplieger/access`, `NewUserRequest` loses `password`. `authAdminUserCreate`'s `Codes` lose `auth_busy`, `auth_breach_check_unavailable` and `auth_password_rejected`.

### 16. Expect an admin unlink to keep the last way in

`AdminUnlinkOIDC` (`authAdminOIDCUnlink`) now applies the last-method guard for every actor, the admin socket included: an unlink that would leave the account no method able to sign in now answers `account.ErrLastMethod`, 409 `auth_last_method`, and writes nothing. Its `Codes` list `auth_last_method`. To replace a link that is the account's only way in, call `AdminRelinkOIDC` on your admin socket, which leaves a temporary password.

### 17. Drop the temporary password's issuer

`access.TemporaryPassword` loses `IssuedByUser` and `IssuedByKey`, `account.Event` loses `IssuerUserID`, and the security log's `LogEntryView` loses `issuer_user_id`, since every issue now comes from the admin channel. A temporary password is no longer checked against its issuer when it is spent.

- Store: a store that writes a temporary password field by field stops writing `IssuedByUser` and `IssuedByKey`; one that keeps the whole value needs nothing. `accesstest.StoreContract` no longer checks them. Old log entries keep their stored bytes, and the log view no longer shows the issuer.
- A temporary password an admin session or key issued over HTTP before this release would stay valid until it expires (24 hours by default, at most 7 days), without the issuer check, so [step 24](#24-end-every-session-and-void-every-unused-temporary-password) deletes it.

### 18. Derive only the cookies access sets

`access.CookieConfig.Derive` now accepts only the suffixes of the companion cookies access sets, `device`, `oidc` and `oidc_pending`, and panics on any other, so every cookie access sets is one `CookieConfig.Names()` returns. Name a cookie of your own app with `http.Cookie` directly in place of `Derive`.

### 19. Bind a locked method again in place of re-enabling it

`Service.ReenableMethod`, `authMethodReenable` (`POST {prefix}/methods/{method}/reenable`) and the client's `reenableMethod` are removed, with `account.ErrMethodNotLocked`, `access.CodeMethodNotLocked` (`auth_method_not_locked`) and the `reenable_needs_other_method` reason of `auth_recent_auth_required`. A locked method comes back only bound again, which ends its lock in both trust contexts: a password with a new password, set by `SetPassword` from a browser where it is not locked or chosen after a temporary password from your admin socket; an authenticator app with a new enrolment through `FinishTOTP`, or the enrolment a recovery-code sign-in leads to; a recovery code with `RegenerateRecoveryCode`. Replace an unlock control with those actions; `Me`'s `Methods.Locks` still lists each lock.

### 20. Name the account in the invite

`Service.CreateInvite(ctx, p, in, ttl)` takes an `account.NewUser{Username, Role}` in place of a role, and `authAdminInvite`'s `InviteRequest` takes a required `username`: the username rule refuses an invalid name with `auth_username_invalid`, and a name an account holds answers `account.ErrUsernameTaken` (409 `auth_username_taken`) and stores no invite. The route's `Codes` list both. `account.AcceptInvite` and `authInviteAcceptPassword`'s `InviteAcceptRequest` lose `Username`, so a body naming one is refused with 400 `auth_bad_request`, reason `unknown_field`. The account takes the invite's name, and an invite accepted by single sign-on takes it in place of the provider's `preferred_username`. An invite whose name an account took after it was issued answers `auth_token_invalid`, as a spent one does, and the acceptance's `Codes` lose `auth_username_taken` and `auth_username_invalid` ([Invites](identity.md#invites)). An invite accepted by single sign-on no longer leaves a pending identity with a name to pick, so `CreatePendingOIDC` serves a provisioning offer alone, `PendingLinkView.CanCreate` is set only by one, and `authOIDCCreatePending`'s `Codes` lose `auth_token_invalid`. `TokenView` (`authAdminTokens`) gains `username`. An invite issued before this release names no account and answers `auth_token_invalid`: issue it again.

- Store: `access.OneTimeToken` gains `Username`, the canonical name of the account an invite creates. A store that writes tokens field by field stores it in `CreateOneTimeToken` and reads it back; `accesstest.StoreContract` checks it.

### 21. Keep every owner's break-glass path

An owner keeps a password that signs in and, while `Rules.RequireSecondFactor` is on, an authenticator app or a recovery code, since no passkey signs in at an IP address ([Break-glass sign-in](identity.md#break-glass-sign-in)). A `RemovePassword`, `RemoveTOTP` or `ResetSecondFactor` that would take that from an owner answers `account.ErrOwnerNeedsBreakGlass`, which matches `account.ErrLastMethod`, as 409 `auth_last_method` with reason `owner_needs_break_glass`, whatever passkeys the owner holds; show it where you show `auth_last_method`. `SetOwner` refuses an account without the path with `owner_needs_break_glass`, so a passkey-only admin is no longer made an owner, and `Service.CheckRules` refuses, with a `*RulesError` naming the field, a save that would take the path from an owner who holds it or that turns `RequireSecondFactor` on while any owner lacks it. An owner's temporary-password replacement lists only `password` in its `methods`. An owner that lacks the path may still add a password and then a second factor. `account.ReasonOwnerNeedsLocalMethod` (`owner_needs_local_method`) and `account.LogDetailOwnerNeedsLocalMethod` are renamed `account.ReasonOwnerNeedsBreakGlass` (`owner_needs_break_glass`) and `account.LogDetailOwnerNeedsBreakGlass`, and `SetOwner`, `ApplySSO` and `SSOReadiness` answer it where they answered the old one.

Call `Service.BreakGlass(ctx, tx)` for your readiness condition: while it returns any owner, show the host remediation, a temporary password from your admin socket, and do not report the app ready for break-glass sign-in. An owner with passkeys only, as `account.New` could mark one before, adds a password and an authenticator app after upgrading.

### 22. Set up with a password

First setup by passkey is removed: `Service.SetupPasskeyBegin`, `Service.SetupPasskeyFinish`, `account.SetupPasskey`, the `authSetupPasskeyBegin` and `authSetupPasskeyFinish` routes, `accesshttp.SetupPasskeyBeginRequest`, and in `@cplieger/access` `setupWithPasskey`, the client's `setupPasskeyBegin` and `setupPasskeyFinish`, `SetupPasskeyBeginRequest` and `parseSetupPasskeyBeginRequest`. Set the owner up with `SetupWithPassword` (`setupPassword`), then add a passkey from Account.

### 23. Send the attempt with each pending write

`PendingOIDC`'s `PendingLinkView.Attempt` (`attempt` in `authOIDCPending`'s `PendingLinkResponse`) names the pending identity a provider sign-in left, and each write on it takes that name back: `CreatePendingOIDC(ctx, c, w, r, attempt, username)`, `LinkPendingOIDCByAdmin(ctx, c, w, r, attempt, username, secret)`, `LinkPendingOIDC(ctx, p, w, r, attempt)` and `OIDCStartConfirm(c, w, r, attempt)` take an `account.PendingAttempt`. `PendingCreateRequest` and `PendingLinkByAdminRequest` gain a required `attempt`, and `authOIDCStartConfirm` and `authOIDCLinkPending`, which took no body, take a `PendingAttemptRequest` (`{"attempt": ...}`). In `@cplieger/access`, `oidcStartConfirm` and `oidcLinkPending` take that body, `confirmPendingLink(c, attempt)` and `completePendingLink(c, attempt)` take the attempt, and `oidcCreatePending` and `oidcLinkByAdmin` send it in their bodies. Send the attempt from the pending read that the screen shows: one a later sign-in in the browser replaced answers 404 `auth_not_found`, as a pending identity that ended does, and keeps the newer one, so read the pending state again. A confirm keeps the attempt. A body without it is refused with 400 `auth_bad_request`, reason `attempt`, so `authOIDCStartConfirm` and `authOIDCLinkPending` list `auth_bad_request` in their `Codes`. A pending identity left before the upgrade names no attempt and answers `auth_not_found`: the person signs in with the provider again ([The attempt a write names](oidc-checks.md#the-attempt-a-write-names)).

### 24. End every session and void every unused temporary password

End every session and void every unused temporary password when you upgrade from an earlier release: a session's recorded sign-in times and a temporary password's issuer are not carried over. An earlier release set `AuthTime` at a step-up by an authenticator-app code, which this release reads as a full sign-in ([step 5](#5-ask-for-a-full-sign-in-where-a-codes-step-up-no-longer-counts-as-one)), and a temporary password an admin issued over HTTP is no longer checked against its issuer when it is spent ([step 17](#17-drop-the-temporary-passwords-issuer)), so one issued by an admin who lost that right since would still work.

- Before the first start on this release, delete every stored session and every stored temporary password. Each person signs in once more.
- Issue each person who still needs a temporary password a new one on your admin socket with `SetTemporaryPassword`, which runs only for an `account.OutOfBand` caller. `KeepKeys` [is gone again](#a-new-password-leaves-the-api-keys-alone): the API keys stay.

### What else changes

- `account.New`, marking an owner in a store with none, prefers the enabled admin created first that holds the break-glass path, where it preferred one holding a password or passkey; with none it still marks the first and logs an ERROR naming the remediation, where it logged a WARN.
- A new password, authenticator app or recovery code journals `method_reenabled` for each lock it ends, after `method_locked` for one the sweep had not reported, before its own entry ([Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks)). A password change ends the lock of the other trust context too, where it cleared only its own.
- A temporary password issued while the account's local methods are dormant keeps their locks, where it ended them: a locked password, authenticator app or recovery code is still locked when the mode brings it back, until it is bound again.
- `account.Service.OIDCStartRecover(c, w, r)`, served as `authOIDCStartRecover` (`POST {OIDCPrefix}/start/recover`, no body, `OIDCStartResponse`), and `oidcStartRecover()` in `@cplieger/access` begin a recovery by single sign-on. Its callback holds the identity as the pending one and lands on `Config.SignInPath` with `oidc=not_linked`, creating no account even with `Rules.Provisioning` on and signing no one in, so under `SSOOnly` a person whose link `AdminRelinkOIDC` replaced reaches `authOIDCLinkByAdmin` with the temporary password the admin issued. An identity linked to an account is refused with `auth_identity_taken`. Start it from your recovery screen in place of the sign-in start ([Linking with an admin's consent](identity.md#linking-with-an-admins-consent)).
- `access.CookieConfig.Names()` returns the exact name of every cookie access sets, the session cookie's first, then the device, single sign-on flow and pending-identity cookies, for a listener that must refuse them, such as a plain one ([Session cookie](configuration.md#session-cookie)).
- `docs/totp.md`'s notification list gains `oidc_linked`, `oidc_unlinked`, `key_minted` and `key_rotated`, and `user_sessions_revoked`, `session_revoked`, `user_disabled` and `role_changed` when someone other than the person caused them ([Notifications](totp.md#notifications)): a notifier that sends from that list sends those too.
- `Service.AdmitsSecurityLog(ctx, p)` answers whether `SecurityLog` admits `p`, with the same refusal, asking the `Policy` and reading no store, so an app that relays `accounts` events sends each one only to a recipient it admits ([Reading the log](security-log.md#reading-the-log)).
- `accesshttp.Config.Audit` receives an event for every refusal made once a credential was read, on every route, where it received one only for the setup, sign-in, step-up, registration, invite, password and single sign-on routes. A route outside those flows names its events after itself, such as `authKeyCreate.failure` ([HTTP handlers](configuration.md#http-handlers)). A sink that counts every kind it receives also counts the new ones.
- The log lines of `gate`, `accesshttp`, the session and key verifiers and the single sign-on key set name a failed call's error by its Go type as `err_class`, in place of `err` or `error`, the error's text, which a store's driver fills with connection strings and record data. An alert or a search that reads `err` or `error` on these lines reads `err_class`.
- The refusal of an invalid `Rules.Scopes` entry names its position, and of an invalid `Rules.Provisioning.Role` names the field, where both quoted the value.
- `gate.Refuse(w, r, e)` answers a handler's own refusal and sends its `gate.forbidden` event to `gate.Config.Audit` in one call ([Guarding your own routes](gate.md#the-classes)). A handler that builds an `access.AuditEvent` for its refusal and then calls your `ErrorWriter` can call `Refuse` in place of both.
- A `gate.forbidden` event for a session, and an `accesshttp` refusal event on a signed-in request, name the session by `SessionID`, beside the `UserID` they already carried.
- `oidc.NewProvider` fails for a provider that could not be reached with an `*access.OIDCDiscoveryError`, which still matches `access.ErrOIDCDiscovery`: read its `Status` with `errors.As` (the HTTP status of the discovery or key-set answer, 0 when none came) in place of parsing the error's text, which no longer holds the transport's error, the address or `answer <status>, want 200`. The key set's refetch warnings name the same `status`.

## access takes no credential over plain HTTP

This release closes security and correctness gaps in the sign-in paths. Work through the steps below in order; a step that names an API you do not use needs nothing.

### 1. Serve every address over HTTPS

access takes no credential over plain HTTP ([HTTPS only](plain-http.md)). `CookieConfig.Posture`, `access.CookiePosture`, `PostureSecure` and `PosturePerRequest` are removed: every cookie is `__Host-<Name>` with Secure, and `Authenticate` refuses every plain request with 403 `auth_https_required` before the bypass and every verifier, as `PostureSecure` did. Every `accesshttp` route but `authState` and `authLogout` refuses a plain request before it reads its body, and each route's `Codes` lists `auth_https_required`. Every `account` operation that takes a `Client`, a `Principal` or an `Actor` refuses a plain one first, `State` and `Logout` aside, with `access.ErrHTTPSRequired`; an `OutOfBand` actor has no transport and is never refused, and the zero `Actor` and the zero `Principal` read plain.

- Delete `Posture` from your `CookieConfig`.
- Serve your app's own port over HTTPS too, with a self-signed certificate when it has no other, so an admin can still sign in at `https://<address>:<port>` while the reverse proxy is down. A LAN client, a Prometheus scraper with an API key included, that reached the app over plain HTTP moves to an HTTPS address.
- Delete `HTTPS` from your `gate.Route` rows: the field is removed, since every authenticating row already refuses a plain request.
- Removed with the plain-HTTP rules: `account.State.PlainSession` and `TemporaryPasswordHTTPSOnly`, `Service.TemporaryPasswordHTTPSOnly`, `account.ErrTemporaryPasswordExposed`, `account.Event.Plain`, and in `accesshttp` `PlainSessionView`, `StateResponse.PlainSession` and `TemporaryPasswordHTTPSOnly`, `TemporaryPasswordResponse.HTTPSOnly`, `LogEntryView.Plain` and `ReasonTemporaryPasswordExposed`. On the wire, `plain_session` and `temporary_password_https_only` leave `StateResponse`, `https_only` leaves `TemporaryPasswordResponse`, `plain` leaves a security-log entry, and the reason `temporary_password_exposed` is gone. In `@cplieger/access`, `PlainSessionView` and those fields go from the types and their strict decoders; `looksLikeTemporaryPassword` stays. Every temporary password is used over HTTPS only, so an admin channel that showed `Service.TemporaryPasswordHTTPSOnly` beside an issue shows `IssuedTemporaryPassword.HTTPSOrigin`, the HTTPS address to use it at, instead.
- `access.RequireRecentAuth` refuses a principal whose `Secure` is false with `ErrHTTPSRequired`, however fresh its sign-in, so the reason `sign_in_again` is gone: `access.ReasonSignInAgain` is removed, and in `@cplieger/access` `StepUpOptions.signInAgain` is removed and `withStepUp` returns any refusal with a reason as `done`.

### 2. Delete the sessions signed in over plain HTTP

No session is made over plain HTTP any more, so a session no longer records its transport. `access.Session.Secure` is removed, with the plain-session limits `access.PlainSessionIdle` and `access.PlainSessionAbsolute` and the refusal of a session presented on the other transport. A session an earlier release signed in over plain HTTP, under `PosturePerRequest`, sent its token across the network in clear, and nothing now tells it apart: presented over HTTPS it would live under your idle and absolute timeouts.

- Before the first start on this release, delete every stored session whose `Secure` is false, then drop the field from your store. An app that never set `PosturePerRequest` holds none, and `accesstest.MemStore` keeps nothing across a restart. A store that cannot tell its sessions apart deletes them all instead, and each person signs in once more.
- A custom store stops writing and reading `Session.Secure`; the store contract no longer checks it.
- Removed with it: `access.ErrSessionTransport`, `access.ReasonTransportChanged` and `access.ErrorReasons`, which listed only that reason; `access.SessionRevoker`, `Authenticator.UseSessionRevoker`, `account.Service.RevokeTransportMismatch` and `account.LogDetailTransportChanged`; `account.CurrentSession.Secure`, `accesshttp.SessionView.Secure` and `accesshttp.CurrentSessionView.Secure`. On the wire, `secure` leaves every session view and the session in `me`'s answer, and the reason `transport_changed` is gone. In `@cplieger/access`, `SessionView.secure` and `CurrentSessionView.secure` go from the types and their strict decoders, and `REASONS` loses `transport_changed`. `StateResponse.secure` stays: the state route still answers a plain request.
- `CookieConfig.CookieName()`, `SetCookie(w, value, maxAge)`, `ReadCookie(r)` and `ClearCookie(w)` take no transport, since every cookie already took the one `__Host-` name with Secure. A positive `maxAge` is always kept.
- `ratelimit.Limiter.DeviceCookie(acct, presented)` takes no transport, and `Reservation.KnownDevice` is removed: a device is known when `Reservation.Trusted` reports its valid cookie. A device cookie sealed by an earlier release no longer opens, so each browser is new to the limiter once, at its next sign-in. Under `RequireSecondFactor`, a person who holds no second factor yet then answers `enrol_needs_known_device` until a browser of theirs completes a sign-in; issue a temporary password to let them in.

### 3. Delete the single sign-on sessions an earlier release signed in

An earlier release stored a single sign-on session's sign-in time (`Session.AuthTime`) as the time of its callback, where this release stores the provider's `auth_time` ([step 6](#6-read-a-sessions-sign-in-time-as-optional)). A session that a silent provider sign-in made just before the upgrade, from a provider session hours old, would still pass `access.RequireRecentAuth` for the rest of `Rules.RecentAuth` after it, so its holder could change a password, a second factor or a key without a recent sign-in.

- Before the first start on this release, delete every stored session whose `AuthMethod` is `oidc`: an earlier release set it on every single sign-on sign-in, link and step-up, and it stamped the callback time on each of them. Each person signs in through the provider once more. An app that never wired single sign-on holds none.

### 4. Set both route prefixes

`accesshttp.New` refuses a `Prefix` or `OIDCPrefix` that is not a path to mount the routes under: `/` followed by one or more segments, such as `/api/auth` and `/api/auth/oidc`. An empty prefix, `/`, a trailing slash, an empty or dot segment, and any character outside RFC 3986's path characters or a `%` are refused, naming the field. An app that left `OIDCPrefix` empty, because it wires no single sign-on, sets it too: the single sign-on routes are among `Routes()` either way. Pass the same values to `accesshttp.Descriptors`, which lists the routes `New` mounts for them.

### 5. Point single sign-on at the final token endpoint

The token exchange follows no redirect and no longer calls `oidc.Config.HTTPClient`'s `CheckRedirect`, as discovery and the key-set fetch already did not. A token endpoint that redirects is asked once more at the same address with the client's credentials in the body, as `golang.org/x/oauth2` does after any failed answer, and one that redirects again fails the callback with `access.ErrOIDCExchange`: `OIDCFinish` answers it, and the browser lands on `auth_error=auth_oidc_failed` (a link or step-up on its own page), a redirect that carries no reason. A 307 or 308 would send the code, the PKCE verifier and the client secret again to wherever it points.

- If your provider's token endpoint redirects, configure the provider so its discovery document names the final address.
- Delete any `CheckRedirect` you set only to refuse redirects on the token call; it is no longer asked.

### 6. Read a session's sign-in time as optional

A single sign-on session's sign-in time is now the provider's `auth_time`, and a provider that states none leaves it unknown.

- Store: `Session.AuthTime` may be the zero time, for a single sign-on session whose provider stated no sign-in time; store it and read it back zero, never another time. `accesstest.StoreContract` checks it under rule 11 (`rule_11_time/zero_auth_time`).
- `access.Principal.AuthTime` and `account.CurrentSession.AuthTime` may be zero for such a session, and `access.RequireRecentAuth` refuses it.
- On the wire, `auth_time` in a session view and in `me`'s `session` is absent for such a session (`omitzero` on `accesshttp.SessionView.AuthTime` and `accesshttp.CurrentSessionView.AuthTime`). In `@cplieger/access`, `SessionView.auth_time` and `CurrentSessionView.auth_time` are optional: a screen that shows the time shows it as unknown when it is absent.

### 7. Handle `confirm_required` on your own pending screen

`CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` now decide on the rules as they stand when they run, from the claims the callback verified ([The pending link](oidc-checks.md#the-pending-link)). An app that mounts `accesshttp`'s pending routes and uses `@cplieger/ui`'s pending screen needs nothing here.

- When the rules name a claim the pending cookie does not carry, the three answer `account.ErrConfirmRequired`, served as 401 `auth_oidc_failed` with reason `confirm_required`, and keep the cookie. Confirm the identity with the provider (step 8) and submit again; the confirm's callback seals a pending cookie carrying what the rules read now.
- Carried claims the admission rule no longer admits answer `account.ErrNotAdmitted`, 403 `auth_forbidden` with reason `not_admitted`, from all three, where only the callback answered it before.
- A pending cookie whose issuer is not the configured provider's answers `account.ErrNotFound`. A submit clears it; the pending read (`PendingOIDC`) writes no response, so it leaves the cookie.
- `authOIDCCreatePending`, `authOIDCLinkByAdmin` and `authOIDCLinkPending` list `auth_oidc_failed` in their `Codes`, and the two links list `auth_forbidden` too; `accesshttp.Reasons()` gains `confirm_required` (`accesshttp.ReasonConfirmRequired`). A client that labels each code and reason adds them.

### 8. Confirm a pending identity before linking it

`LinkPendingOIDC` and `LinkPendingOIDCByAdmin` now link only a pending identity whose provider proof is fresh: its flow made the provider sign the person in again, within `Rules.RecentAuth` ([Confirming a pending identity](oidc-checks.md#confirming-a-pending-identity)). A sign-in's pending identity never is, so both answer `account.ErrConfirmRequired` (401 `auth_oidc_failed`, reason `confirm_required`) for it, before any attempt is counted or hashed, and keep the cookie. `CreatePendingOIDC` is unchanged in this. An app that mounts `accesshttp` and uses `@cplieger/ui`'s pending screen at the matching release needs nothing here.

- The new route `authOIDCStartConfirm` (`POST {OIDCPrefix}/start/confirm`, no body, `OIDCStartResponse`) runs `account.Service.OIDCStartConfirm(c, w, r)`. Its callback lands on `Config.SignInPath` with `oidc=confirmed` and signs no one in. An app that serves the single sign-on routes itself mounts the start, and its callback handles the new `account.OutcomeConfirmed` the way it handles `account.OutcomeNotLinked`: the pending cookie is already set.
- `account.PendingLinkView.Fresh` and the always-present `fresh` field of `PendingLinkResponse` say whether the proof is within the recent sign-in window.
- In `@cplieger/access`: `oidcStartConfirm()` on the client, the helper `confirmPendingLink(c)`, `readOIDCReturn`'s new `{ kind: "confirmed" }`, and the required `PendingLinkResponse.fresh`. A pending screen confirms before it submits a link whenever `fresh` is false, and after a `confirm_required` from any submit: it calls `confirmPendingLink(c)`, navigates to the `url` it answers, and after the return asks again for what the person typed, such as an admin link's name and temporary password.
- The flow cookie's format changed to carry the confirm's subject and a link's or step-up's session digest, so a single sign-on flow begun before the upgrade fails once at its callback with `auth_oidc_failed` (reason `flow_invalid`); the person starts it again.

### 9. Link an existing account through the session's own link flow

A pending identity now belongs to the browser session its callback ran in ([The browser session a pending link belongs to](oidc-checks.md#the-browser-session-a-pending-link-belongs-to)), so a sign-out or any sign-in in that browser ends it: every `accesshttp` response that sets or clears the session cookie clears the pending cookie, and a copy kept from before, presented beside another session cookie, answers `auth_not_found` at the pending read, the confirm and every submit, which clear it. On a shared browser, the next person can no longer read, confirm, link or create from it.

- An app that sets or clears the session cookie itself, rather than through `accesshttp`'s routes, calls the new `account.Service.EndPendingOIDC(w)` on every such response: each sign-in, rotation and sign-out. Without it, a pending identity set while the browser was signed out comes back after a later sign-in and sign-out in that browser, until its 10 minutes lapse.

- A pending screen that offers "link an existing account" by signing the person in locally and then calling `LinkPendingOIDC` (`authOIDCLinkPending`, `completePendingLink` in `@cplieger/access`) signs the person in locally, then starts the session's own link flow (`OIDCStartLink`, `authOIDCStartLink`, `startOIDC(c, "link", redirect)`), which forces a provider sign-in as a confirm does. After the local sign-in, the pending cookie answers `auth_not_found`; start the link flow then.
- `LinkPendingOIDC` still links the pending identity for a browser that was signed in to the account before it went to the provider, once confirmed. Its proof must have been set or confirmed under that same session.
- `LinkPendingOIDCByAdmin` and `CreatePendingOIDC` take the cookie only in the browser session it was set under, which on the pending screen is the signed-out one.

### 10. Store the user's recovery generation

`access.User` gains `RecoveryGeneration`, which `account` raises in the transaction of a temporary-password issue, `SetPassword`, a role, owner or enabled-state change, and the finish of a temporary password's pending sign-in. That pending sign-in finishes only while the value it was minted under is stored, so a copy of its ticket finishes nothing after any of them.

- Store: `User.RecoveryGeneration` is stored and read back as written, by `CreateUser` and by `UpdateUser`. `accesstest.StoreContract` checks it under rule 20 (`rule_20_fidelity/write_read` and the new `rule_20_fidelity/update_read`).
- A store of your own adds the field's column; a user stored before the upgrade reads zero, which needs no backfill.

### 11. Finish a link or step-up on the session that began it

A single sign-on link or step-up commits only under the session it began on, with the token that session held at the begin ([The session a link or step-up finishes on](oidc-checks.md#the-session-a-link-or-step-up-finishes-on)). An app that mounts `accesshttp` needs only the cookie step below.

- `OIDCFinish(ctx, c, p, w, r, cb)` takes `p`, the principal the callback request's own credential verifies as, or the zero `access.Principal` when none does. A callback route of your own authenticates the request first and passes what `Authenticate` answered; it fails the callback only on `access.ErrAuthBackend`.
- A callback that presents another session than the flow's, or none, answers `account.ErrSessionRequired` (`auth_session_required`) and links or rotates nothing. A session cookie that does not verify answers `account.ErrSessionGone`.
- With `account.Config.OIDC` wired, `account.New` refuses a session cookie set `SameSite=Strict`, which the provider's cross-site return never carries: set `access.CookieConfig.SameSite` to `http.SameSiteLaxMode`, or leave it unset.
- A direct link checks the session's own sign-in time against `Rules.RecentAuth` when it commits, where it checked the time the flow began: a session whose sign-in left the window during the provider round trip answers `auth_recent_auth_required` and links nothing.

### What else changes

- A pending account creation takes the role the rules give when it runs, or the invite's role as stored then, never the role mapped at the callback.
- A pending-link cookie set before the upgrade carries no provider binding, so it reads as absent, an invite's and a provisioning offer's alike: the pending read and every submit answer `auth_not_found`, and a submit clears it. The person signs in at the provider again, or, for an invite whose name was taken, follows the invite link again, since the invite was not used.
- The pending read's `can_create` follows provisioning as it stands: an offer made at the callback reads false once provisioning is off, as the creation would refuse it, and then carries no `suggested_username`. An invite still offers it. In Go, `account.PendingLinkView.SuggestedUsername` is empty whenever `CanCreate` is false.
- The confirm's callback refuses, with `auth_forbidden`, an identity the admission rule no longer admits, and clears the pending cookie.
- A pending-link cookie is bound to the provider client that set it, a SHA-256 over the issuer, client ID and redirect URL (`wiring` carries it to `account`). After a change of client ID or redirect URL at the same issuer, the pending read and every submit answer `auth_not_found` and the submits clear the cookie, where the cookie of the old client still created or linked an account.
- A creation, a link or an admin link refused with `auth_forbidden` and reason `not_admitted` now clears the pending cookie, where it kept the cookie. The person signs in at the provider again once admitted.
- A single sign-on session's sign-in time is the provider's `auth_time`, not the time of the callback. After a silent sign-in from an old provider session, or from a provider that states no `auth_time`, the first action that needs a recent sign-in answers 403 `auth_recent_auth_required`, and the single sign-on step-up refreshes it. This covers sign-in, invites, the pending screen's create and admin link, and a link that moves the session onto single sign-on; a step-up moves the time to the provider's too.
- The single sign-on callback refuses a query that repeats `code`, `state`, `error`, `error_description`, `error_uri` or `iss`, or holds a malformed one, and one holding both a `code` and an `error`: the flow cookie is cleared, no token call is made, and the browser lands on `auth_error=auth_oidc_failed` (a link or step-up on its own page). Before, the first value of each was used. Other parameters, repeated or not, are still ignored.
- A key set whose last good fetch was 7 days ago or more verifies no new provider proof: sign-in, linking, step-up and invites through the provider answer `auth_oidc_unavailable` (`access.ErrOIDCKeysStale`) until a fetch succeeds. Signed-in sessions are not affected. A failed refresh of a set older than 24 hours logs a WARN, once per set.
- An ID token whose `auth_time` is later than now plus 5 minutes is refused with `access.ErrOIDCTokenInvalid` on every flow, sign-in included.
- A link, step-up, invite or confirm takes only an `auth_time` at or after the second its flow began, where it took one up to 60 seconds earlier, so a provider's earlier sign-in answers `auth_oidc_failed` with reason `stale_authentication`. Keep the provider's clock and your app's on NTP: a provider clock behind yours by more than a sign-in takes fails every such flow.
- An ID token's `auth_time` of `0` is the Unix epoch, a sign-in long past, where it read as no `auth_time`.
- `oidc.NewProvider` refuses, with `access.ErrOIDCProviderInvalid` naming the parameter, a provider whose discovered `authorization_endpoint` has a query holding `max_age`, `prompt`, `nonce`, `state`, `response_type`, `client_id`, `redirect_uri`, `scope`, `code_challenge` or `code_challenge_method` in any case, or a query that does not parse. Before, the provider could read that copy in place of the one access sends. Remove the parameter from the provider's authorization endpoint; other parameters are kept.
- A failed token exchange returns an `*access.OIDCExchangeError` holding the answer's HTTP `Status` and its RFC 6749 `Code` alone, still matching `access.ErrOIDCExchange`. It no longer wraps `golang.org/x/oauth2`'s error, so its text carries no `error_description`, body or URL, and `errors.As` finds no `*oauth2.RetrieveError`: code that read either reads the two fields.
- A temporary password issued while the account's local methods were dormant (`IssuedTemporaryPassword.Dormant`) is for the admin link only: password sign-in answers it as a wrong password. Before, an owner disabled when it was issued and re-enabled since could sign in with it. Re-enabling such an owner with `UpdateUser` now withdraws it and logs `temporary_password_withdrawn`. An owner re-enabled before the upgrade whose dormant temporary password is still stored needs a new one.
- `SetCredentialPassword` refuses, with `is_temporary_password`, a chosen password that NFC-normalises to the temporary password, such as one spelling `K` as U+212A KELVIN SIGN. Before, that spelling passed the check and was stored as the temporary password itself.
- Turning `Rules.DisablePasswordLogin` on ends every pending sign-in a password started: its code, passkey or recovery-code step answers 401 `auth_token_invalid`, and the person signs in another way. Before, a ticket minted while password sign-in was on still finished. A temporary password's pending step still finishes.
- A temporary password's pending step answers 401 `auth_token_invalid` and sets nothing once a new issue, `SetPassword`, or a role, owner or enabled-state change has committed since step 1, a request already under way included, and a second finish of the same ticket does the same. Before, a request holding the ticket could still set the password and sign in, under a role granted after the issue too.
- The gate and each `accesshttp` route ask `Config.ClientAddr` once per request, through the new `Authenticator.ResolveClient`, and every reader of the request reads that answer. Middleware of yours that reads the client address calls `ResolveClient` first and passes on the request it returns, so it reads the same answer.
- `access.New` logs a WARN when the session cookie keeps the default name `auth_session`, set or left empty. Set `CookieConfig.Name` to a name of your app's own: two apps on one host share their cookies across ports.
- The rate limiter logs a WARN, at most once a minute, for every attempt or request with no client address, which all share one IP key. Make your resolver answer each client's address.
- A ceremony begun to add a passkey or to step up with one, a step-up's ceremony sent as a second-factor proof included, finishes only on the session that began it, as a TOTP enrolment does. Finished on another session of the same user, it answers 401 `auth_ceremony_invalid` and spends the ceremony, storing, asserting and rotating nothing; begin it again on the session that finishes it.
- A passkey sign-in, step-up or second step whose passkey was deleted after its assertion verified, by the user or by an administrator's recovery, answers 401 `auth_unknown_credential` and writes no session. Before, it signed in or rotated the session on the deleted passkey, and a deletion during the custody write answered `access.ErrAuthBackend`.
- Adding or removing a passkey, removing or enrolling TOTP and replacing the recovery code commit only while the user is enabled and the session that authorised them is still stored, with its token, and within its idle and absolute limits; otherwise they answer 401 `auth_session_expired` with reason `session_gone` (`account.ErrSessionGone`) and store nothing. A passkey assertion sent as their second-factor proof records its sign count in that same transaction, so a refused change leaves the count as it was.
- A passkey added under a begin that took no second-factor proof answers 400 `auth_bad_request` with reason `second_factor_proof_required` (`account.ErrSecondFactorProofRequired`) and stores nothing when the user bound a second factor after that begin. Begin the add again with a proof of the factor.
- A passkey ceremony finishes only under the relying-party ID it was begun under. Finished after your `webauthn.Method` func switched to a relying party with another ID, it answers 401 `auth_ceremony_invalid` (`access.ErrCeremonyInvalid`) and stores nothing, where it verified the response against the new ID; the person begins again.
- A passkey's sign-in time is when its ceremony's challenge was issued, where it was when the response arrived. Every session a passkey ceremony signs in carries that time as its `AuthTime`, and a passkey step-up rotates the session to it. A passkey step-up, or a step-up's ceremony sent as a second-factor proof, whose challenge was issued longer than `Rules.RecentAuth` ago answers 401 `auth_ceremony_invalid`, spends the ceremony and stores nothing; begin it again. Under the default 10-minute `RecentAuth` a five-minute ceremony never reaches it.
- A passkey sign-in's clone warning is decided against the sign count stored when its custody write commits, and reports a warning the passkey already holds. Two sign-ins asserting the same count both succeed and the second sets the warning, where both read clean, and every later sign-in with that passkey answers `clone_warning` true (`account.SignedIn.CloneWarning`), a passkey second step's included, where only the sign-in that set it did. The sign-in still succeeds.
- A request body read as a route's request type, every JSON body but a passkey finish's authenticator response, that repeats a member name at any depth, or holds invalid UTF-8 or a lone surrogate escape anywhere, answers 400 `auth_bad_request` with reason `malformed_json`. Before, the last repeated value won, and invalid text was replaced with U+FFFD. A mistyped value inside an array now names its top-level member, `scopes` where it named `scopes.1`.
- A request body of `null` answers 400 `auth_bad_request` with reason `body`, as an array, a number or a string already did. Before, it named the first required member, or, on a route whose members are all optional, such as a second-factor proof, it read as an empty request.
- Registration waits for owner setup. While the store holds no user, `RegisterPassword`, `RegisterPasskeyBegin` and every registration finish answer 403 `auth_registration_closed` (`ErrRegistrationClosed`) in open and approval modes, and the state route's `registration` reads `"off"`. Before, a registration on an empty store created a regular account, which closed setup, and the next start refused the store for holding no enabled admin.
- A passkey setup, or a password setup under `RequireSecondFactor`, begun with no setup token finishes only while `Rules.SetupTokenRequired` still asks none of the finishing request. Otherwise `authSetupPasskeyFinish`, `authPendingTOTPFinish` and `authPendingPasskeyFinish` answer 401 `auth_setup_token_required` (`ErrSetupTokenRequired`), create nothing and end the attempt, and setup starts again with the token. Before, the finish created the owner.
- `account.New` calls `Config.Rules` once and validates, warns and marks the owner under that one value. Before, it called it three times, so a reload during `New` could start the Service under a value it never validated.
- A record your store answers for a name, an identity or a hash it does not hold is treated as absent: the session cookie, sign-in, single sign-on, setup token and invite paths refuse instead of acting on the other record. A store that meets the contract sees no change.
- A panic from your store in the background sweep no longer ends the process. It ends that pass with one ERROR naming the panic's type (`panic_type`) and the function names on its stack (`frames`), and the next `CleanupInterval` runs the whole sweep again.
- `account`'s log lines about a failed store call carry the error's Go type as `err_class` in place of `err`, the error's text, which a store's driver fills with connection strings and record data: the sweep's legs and the security-log prune. A recovered `OnEvent` panic logs `panic_type` and `frames` in place of `panic`. An alert or a search that reads `err` or `panic` on these lines reads the new attributes; the store's own logs keep the text.
- The refusal of an invalid `Rules.HTTPSOrigin` names the field and no longer quotes the value, which can hold credentials or a query.
- A single sign-on identity the admission rule (`Rules.OIDCAdmission`) refuses answers `auth_forbidden` (`account.ErrNotAdmitted`) at every callback, whether it is linked to an account, to a disabled one or to none, in a single-user app too. Before, a single-user app answered an unlinked or disabled identity `auth_invalid_credentials` and logged nothing; it now logs one `oidc_not_admitted` entry, naming the account only when the identity is linked to one. A refusal at a confirm, an invite or a pending submit also names the linked account now.
- `account.Service.CheckSSOReady` is removed. Preview a mode change with `SSOReadiness`, whose `Readiness.Refusal` is the state refusal `ApplySSO` would give the reader, an owner session's own, and take `ApplySSO`'s answer for the rest: it refuses a principal that is no owner with `not_owner`, and an owner whose sign-in is older than `Rules.RecentAuth` with `auth_recent_auth_required`, writing nothing.
- A single sign-on write reads `Config.Rules` and `Config.OIDC` again inside the transaction that writes, and decides admission, provisioning, the role mapping and a pending proof's freshness on that value: a sign-in that signs in or provisions, an invite acceptance, a link or step-up at its callback, and the pending screen's create and both links. A reload published while the write waited on its store decides it. A provider switched or turned off in that window refuses the write, `auth_not_found` or `auth_oidc_unavailable`, and invalid rules refuse it as at any begin. Your `Rules` source is called once more for each of these writes.
- An invite's account is created only when your `Policy` allows `OpCreateUser` (`ViaInvite`) for the role the invite holds when the transaction consumes it, for a password, a passkey and a single sign-on acceptance alike; a refusal spends nothing. Before, the Policy was asked for the role read before the write.
- A pending proof is fresh only while its provider sign-in time lies between `Rules.RecentAuth` before now and now, so a clock stepped back behind a confirm answers `confirm_required`; both links check it again in the transaction that writes the link, and `LinkPendingOIDC` checks the session's own sign-in time there too (`auth_recent_auth_required`).
- Every verification of a password, a temporary password or a recovery code holds one share of the hash budget, `HashCost` of the hasher's parameters, whatever hash is stored. A stored hash of a higher `HashCost`, made before the memory parameter was lowered, no longer verifies: `Verify` returns `ErrHashInvalid`, and the sign-in, admin link or recovery code answers as a wrong secret and logs an ERROR naming the fix. Before, its verification waited for its own cost, so a full budget answered `auth_busy` for that account alone. Raise `Argon2Params.Memory`, never lower it below that of stored hashes; if you lowered it, restore the old value until those users have signed in again.
- A pending link lapses with its cookie: a create or link that waited past the cookie's 10 minutes on a name lock, the hash budget or your store answers `auth_not_found` and clears the cookie, writing nothing.
- The resolver mapping in [Authenticator configuration](configuration.md#authenticator-configuration) sets `Secure` from `ForwardedHTTPS` alone for a peer you trust, and from `r.TLS` only for any other peer. The mapping it replaces, `r.TLS != nil || res.ForwardedHTTPS`, read a plain request as secure whenever your proxy reached the app over TLS, so a temporary password sent over plain HTTP could be kept live, or shown in a plain answer. If your resolver uses that form, replace it, and make every proxy you trust set `X-Forwarded-Proto` itself: a trusted proxy that sends none, or sends `http`, now reads as plain.

## An app links only the sign-in methods it wires

An app now links only the sign-in methods it wires. `account` and `accesshttp` import neither the `webauthn` nor the `oidc` package, and `webauthn.Method` and `oidc.Method` are the only way to wire one. Passkey ceremonies and single sign-on flows run only through `account`'s operations. Every name a person reads follows RFC 8266's Nickname profile, and the sign-in state names the single sign-on provider. Work through the steps below in order; a step that names an API you do not use needs nothing.

### 1. Wire each method with `Method`

`account.Config.RP` is gone. Set `Config.Passkeys` with `webauthn.Method` and `Config.OIDC` with `oidc.Method`, each given the func you passed before:

```go
var rp atomic.Pointer[webauthn.RelyingParty]
var provider atomic.Pointer[oidc.Provider]

svc, err := account.New(ctx, account.Config{
	// ... your other fields
	Passkeys: webauthn.Method(rp.Load),
	OIDC:     oidc.Method(provider.Load),
})
```

- The fields' types are `account.PasskeyMethod` and `account.OIDCMethod`. Their zero value wires nothing, so an app that uses neither method sets neither field and imports neither package, and its binary links no passkey or single sign-on code and no `golang.org/x/oauth2`.
- A `current` func that returns nil still turns the method off for that operation. A stored SSO mode other than `SSOAlongside` still needs `Config.OIDC` set at `New`, where a set `current` that returns nil starts.
- While passkeys are unwired, `Me`, `Users` and the SSO readiness counts read no passkey rows and count none. Listing, renaming and removing stored passkeys, and deleting their user, still work.
- `webauthn.New`, `RPConfig`, `RelyingParty`, `RelyingParty.ID`, `RelyingParty.CheckOrigin`, `ValidateRPID`, `ErrIllegalRPID` and `OriginsError` do not change.

### 2. Rename what moved to the root package

| Before | Now |
| --- | --- |
| `webauthn.Origin`, `ParseOrigin`, `OriginError`, `OriginRejection`, `OriginRejections` | `access.Origin`, `access.ParseOrigin`, `access.OriginError`, `access.OriginRejection`, `access.OriginRejections` |
| `webauthn.RejectMalformed`, `RejectTrailingDot`, `RejectEmptyLabel`, `RejectNonASCII`, `RejectNoOrigin`, `RejectInsecureScheme`, `RejectIPHost`, `RejectHostNotCovered`, `RejectNotAllowlisted` | `access.OriginRejectMalformed` and likewise for each, with the same string values |
| `webauthn.ErrResponseTooLarge`, `webauthn.MaxResponseBytes` | `access.ErrPasskeyResponseTooLarge`, `access.MaxPasskeyResponseBytes` |
| `webauthn.ErrNotDiscoverable`, `webauthn.ErrUnknownCredential` | `access.ErrNotDiscoverable`, `access.ErrUnknownCredential` |
| `webauthn.CeremonyTimeout` | `access.PasskeyCeremonyTimeout` |
| `account.ErrCeremonyInvalid`, `webauthn.ErrCeremonyUnbound` | `access.ErrCeremonyInvalid` |
| `oidc.ErrRedirectTooLong`, `ErrFlowInvalid`, `ErrStaleAuthentication`, `ErrDiscovery`, `ErrProviderInvalid`, `ErrExchange`, `ErrTokenInvalid`, `ErrNonceMismatch` | `access.ErrOIDCRedirectTooLong`, `access.ErrOIDCFlowInvalid`, `access.ErrOIDCStaleAuthentication`, `access.ErrOIDCDiscovery`, `access.ErrOIDCProviderInvalid`, `access.ErrOIDCExchange`, `access.ErrOIDCTokenInvalid`, `access.ErrOIDCNonceMismatch` |
| `oidc.ProviderError`, `oidc.MaxRedirectBytes`, `oidc.Callback` | `access.OIDCProviderError`, `access.MaxOIDCRedirectBytes`, `access.OIDCCallback` |

`oidc.ErrConfigInvalid` stays in `oidc`. `access.Origin` gains `Scheme()`, the lowercase scheme beside `Host()`. A check that reads an origin's scheme from its text, such as `strings.HasPrefix(o.String(), "http:")`, reads `o.Scheme() == "http"` instead.

### 3. Run ceremonies and flows through `account`

The engines no longer export a ceremony or a flow. `webauthn` drops `BeginRegistration`, `FinishRegistration`, `BeginLogin`, `BeginConditionalLogin`, `BeginReauthentication`, `CompleteLogin`, `CompleteReauthentication`, `LoginResult`, `Store`, `User`, `NewUser`, `Ceremony`, `Signals`, `NewSignals`, `SignalAllAcceptedCredentials`, `SignalCurrentUserDetails`, `Base64URL`, `Mediation`, `PasskeyFriendlyName`, `AuthenticatorName` and the options types with their constants. `oidc` drops `Provider.Begin`, `Provider.Finish`, `BeginRequest`, `Flow`, `Claims`, `Intent` and its constants, `UsernameCandidate`, `UsernameError`, `ErrNoUsername` and `MaxInviteHashBytes`. An app configures its relying party or provider, passes `Method` the func that returns it, and calls `account.Service`'s passkey and single sign-on operations, or mounts `accesshttp`.

- Single sign-on begins with `OIDCStart(c, w, r, redirect)`, `OIDCStartLink(c, p, w, r, redirect)`, `OIDCStartStepUp(c, p, w, r, redirect)` or `AcceptInviteOIDCBegin(ctx, c, w, r, token)`. Each sets the flow cookie and answers the provider URL. `OIDCFinish(ctx, c, w, r, cb)` answers the outcome and, on a failure, the redirect of a link or step-up flow. `OIDCStartLink` needs a session signed in within `Rules.RecentAuth`, and `OIDCStartStepUp` a session.
- `AdmitOIDC`, `AdmitOIDCSession` and `OIDCComplete` are removed. `OIDCOutcome` loses `Pending`: a not-linked outcome carries only its kind.
- One passkey sign-in begin serves the modal dialog and the autofill form. `account.LoginMode`, `LoginModal`, `LoginConditional`, `PasskeyLoginBegin`'s mode argument, `accesshttp.PasskeyBeginQuery` and the login begin's `mediation` query are removed. The page chooses the mediation when it calls the browser.
- Tests that drove an engine directly drive these operations instead, with `accesstest.PasskeyDevice` and `accesstest.IdP` over `httptest`: the start sets the flow cookie, and the callback query reaches `OIDCFinish` as an `access.OIDCCallback`. `accesstest.IdPOptions.Claims` writes further ID-token claims.

### 4. Move the pending-link sealer to `account`

`accesshttp.Config.PendingSealer` is now `account.Config.PendingSealer`. Nil still means an ephemeral sealer, and `New` refuses a `Sealer` with no key. `PendingOIDC(c, r)`, `CreatePendingOIDC(ctx, c, w, r, username)`, `LinkPendingOIDC(ctx, p, w, r)` and `LinkPendingOIDCByAdmin(ctx, c, w, r, username, secret)` read the pending-link cookie themselves and clear it only when they commit; `OIDCFinish` sets it on a not-linked outcome. `PendingOIDC` answers a `PendingLinkView`, which never holds the subject. `account.PendingLink` and `account.Provision` are no longer exported. A pending link too large for its cookie answers `account.ErrPendingTooLarge`.

### 5. Name your single sign-on provider

- `oidc.Config.Name`, the provider's display name, is required. `Validate`, and so `NewProvider`, refuses a name that is empty after mapping, invalid, or longer than 64 code points, matching `oidc.ErrConfigInvalid`. A name passes when `access.NormalizeDisplayName(name, 64)` accepts it, so a name read from your own configuration can be checked there first.
- `StateResponse.oidc`, a boolean, is now `oidc_provider`, an optional string, and `account.State.OIDC` is now `OIDCProvider`. It is present whenever single sign-on is wired and its provider is built, on any transport, and holds the provider's mapped `Name`.
- Show the provider button when `oidc_provider` is present and `https_required` does not list `oidc`. Where it is absent, a sentence that names the provider says "single sign-on". A sign-in screen needs no provider option, and an app route that only served the provider's name can go.

### 6. Expect RFC 8266 names

Display names, passkey names, key and session labels and the OIDC provider name follow RFC 8266's Nickname profile. A name with invisible, control, bidi-override or private-use characters is refused with `disallowed_character`. That includes emoji written with a variation selector or a joiner (❤️, 🏳️‍🌈, 👨‍👩‍👧); plain emoji, skin tones and every script still pass (RFC 8264 §9.13 and §9.8). A required name that is empty after mapping is refused, an optional one is cleared, and a valid name is stored in its mapped form. A value already stored is read as it is. Copy for `disallowed_character` can say that some characters, such as emoji made of several symbols, cannot be used in a name.

### 7. Read the bare WebAuthn dictionaries

`CeremonyResponse.public_key` and `account.PendingCeremony.Options` carry WebAuthn's own `PublicKeyCredentialCreationOptionsJSON` or `PublicKeyCredentialRequestOptionsJSON` dictionary, every binary member unpadded base64url, with no `{"publicKey": ..., "mediation": ...}` wrapper: code that read `public_key.publicKey` reads `public_key`. `PendingCeremony` loses `Creation` and `Assertion`. `Service.WebAuthnSignals` answers its payload as `json.RawMessage`, which the `authWebAuthnSignals` route sends unchanged, and that route's `Descriptor.Response` is `accesshttp.Signals`. `accesstest.PasskeyDevice` reads the bare dictionary and refuses a wrapped one.

### 8. Update the TypeScript client

- Install the second peer dependency beside `@cplieger/reactive`: `npm install @cplieger/httpwire@dev` (1.0.0-dev.6 or later). The client checks every instant in a body with its `parseInstant`. A screen that compares or formats an instant from a view reads it through `parseInstant`, never as text or through `Date.parse`.
- `CeremonyOptions` is the two dictionaries, and `CeremonyResponse<O>` names the one its route answers. `loginPasskeyBegin()` takes no argument. `loginPasskeyBegin`, `loginSecondPasskeyBegin` and `stepUpPasskeyBegin` answer `CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>`, and `setupPasskeyBegin`, `loginSetPasskeyBegin`, `pendingPasskeyBegin`, `registerPasskeyBegin` and `passkeyRegisterBegin` answer `CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>`, through `parseRequestCeremonyResponse` and `parseCreationCeremonyResponse`.
- `CeremonyResponse` with no argument is still the union, and each narrowed answer is assignable to it, so code that reads a begin's answer compiles unchanged. A fake `AuthClient` must answer its route's dictionary. `registerPasskey`, `signInWithPasskey` (with or without `mediation`) and the step-up passkey call are unchanged.
- Screens read the provider's name from `state().oidc_provider` (step 5).

### 9. A custom store

Store contract rule 23 covers a rotation that keeps the stored previous secret. `Tx.UpdateAPIKeySecret` drops from the index every stored hash the write keeps as neither `KeyHash` nor `PreviousHash`, so a write that hands back the stored `PreviousHash` and `PreviousUntil` with a new `KeyHash` leaves only those two hashes finding the key. `accesstest.StoreContract` checks it in `rule_23_key_secrets/rotate_keeping_previous`, and its `rotate_during_overlap` case is now `rotate_over_previous`. A store that derives its index from the record's own two hash columns needs no change.

### What else changes

- Rotating a key again while the previous secret is still in its overlap keeps that previous secret working, instead of cutting off the clients that use it.
- The web client reads every instant the server writes, including nine-digit fractions, instead of relying on `Date.parse`.
- A passkey finish whose ceremony the engine itself refuses answers `auth_ceremony_invalid`, where it answered `auth_assertion_failed` or `auth_registration_failed`; `account`'s own ceremony checks answer first, so no client observes it.
- A passkey finish runs on the relying party `Config.Passkeys` resolves to then, so one rebuilt from the same `RPConfig` finishes a ceremony its predecessor began. A finish under a relying party that no longer accepts the ceremony's origin is refused as the response's verification failure.
- A single sign-on token whose `name` claim is an object or a boolean now verifies; `name` is an optional profile claim (OpenID Connect Core 1.0 §5.1) that nothing reads.
- An invalid `Config.Rules` refuses the OIDC starts and the pending-link routes' admission too.
- Every `account` operation resolves `Config.Passkeys` and `Config.OIDC` once at its start, so each `current` runs once per call.
- The pending link's ten minutes run on `account.Config.Now`, and its WARN for a link that does not fit its cookie goes to `account.Config.Logger`.
- `CreatePendingOIDC` and `LinkPendingOIDCByAdmin` charge the IP request limit themselves, so an app calling them directly is charged as their routes are.
- `authLoginPasskeyBegin` reads no query, so its `Descriptor.Codes` no longer lists `auth_bad_request`. A begin answer holding the other ceremony's dictionary is the client's `decode` failure at the answer's status.
