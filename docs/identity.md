# Identity and single sign-on

This page explains who keeps a way in when your app uses single sign-on (SSO): owners, break-glass sign-in, the SSO mode, linking, admission, the provider's second factor, rights from the provider, invites, offboarding and an outage. Read it before you turn on SSO for a multi-user app, or before you change how its accounts sign in. [Sign-in through a login service](oidc.md) says how your app is wired to the provider, and [what access checks there](oidc-checks.md) every rule of the protocol.

## Owners

An owner is an enabled admin that carries `access.User.Owner`. Owners are the break-glass accounts: they keep their password and passkeys under every SSO mode, so they can sign in while the identity provider is down or misconfigured.

- First setup creates its account as an owner.
- `Service.SetOwner` (`authAdminOwner`) adds or removes an owner, from an owner's session within `Rules.RecentAuth` or an out-of-band caller such as an admin socket. A new owner needs the break-glass path below (`owner_needs_break_glass`).
- At least one enabled owner always exists. The last one cannot be demoted, disabled, deleted or have the flag removed (`last_owner`).
- Only an owner or an out-of-band caller may change an owner's account: its rights, enabled state, password, temporary password, second factor, link or owner flag, or delete it. Anyone else gets `owner_target`. An owner has every right, so the rights stored for an owner never change (`owner_rights`).
- An account created again after a deletion is never an owner.

Keep two owners, and give at least one of them no SSO link, as Microsoft's [emergency access guidance](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) advises. An owner still meets `Rules.OIDCAdmission` when it signs in by SSO, so a provider account its admins removed stops working there, and the owner signs in locally instead. An owner with no local method that admission refuses recovers with a temporary password issued out of band at the admin socket ([Second factors and temporary passwords](totp.md#the-temporary-password)).

A single-user app has one account, its owner, and accepts no other SSO identity. Any other identity answers as invalid credentials, with no pending link, so nothing reveals whether the owner exists.

### Break-glass sign-in

The break-glass address is the app's own HTTPS port at its IP address, which an admin opens while the proxy or the identity provider is down. WebAuthn refuses an IP address as a relying-party ID ([WebAuthn Level 3, RP ID](https://www.w3.org/TR/webauthn-3/#rp-id)), so no passkey signs in there. Every owner therefore keeps the break-glass path: a password that signs in (held and allowed by your rules) or a live temporary password whose next step can set a password, and an authenticator app or a recovery code where that sign-in asks for a second factor: while `Rules.RequireSecondFactor` is on, or for an app the owner has enrolled. All of it has to be open to one kind of browser. Too many wrong tries lock a password or a code for the browsers the account knows, or for the others ([Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks)), so a password open to one kind and a code open to the other are no way in. A passkey never counts, and an account that is no owner may sign in by passkey alone.

access checks the path inside the write that commits each change:

- A removal that takes it from an owner who holds it, a `RemovePassword`, a `RemoveTOTP` or an out-of-band `ResetSecondFactor`, answers `account.ErrOwnerNeedsBreakGlass` (409 `auth_last_method`, reason `owner_needs_break_glass`) and writes nothing, whatever passkeys the owner holds. Removing a passkey or a single sign-on link never takes it.
- `SetOwner` refuses to make an owner of an account that lacks it, and `UpdateUser` refuses to enable an owner that lacks it, each as a `*PolicyError` with reason `owner_needs_break_glass` (403 `auth_forbidden`).
- `Service.CheckRules`, called inside the `Update` that writes your rules with its `Tx`, refuses a save that would take it from an owner who holds it, or that turns `RequireSecondFactor` on while any owner lacks it, as a `*RulesError` naming the field. The store write that applies the rule turned on reads the owners again inside it: while one lacks the path, that write records the rule still off with the rest of the change, logs an ERROR naming the owner, and the next sweep retries. A credential or ownership change decides with the rule on while your `Rules` or that write's record holds it on, reading the record inside its own write, so a factor reset on the admin socket and the rule turned on never both commit, and no change leaves an owner without the second factor sign-in asks for.
- An owner's temporary password replacement offers only a password, never a passkey.
- First setup creates its owner with the path.
- While `RequireSecondFactor` is on, a password sign-in of an account holding a recovery code and no authenticator app or passkey asks for the code at its second step (`Methods` `["recovery_code"]`) on every device, and the code leads to enrolling a new factor, so a recovery code is a break-glass second factor wherever such an enrolment is offered. At the break-glass address that is an authenticator app, so authenticator apps have to be wired and on.

An owner that already lacks the path, such as one from a restored backup or after a change of the rules, may still add a password and then a second factor one change at a time; a removal from it is decided by the last-method guard alone. `Service.BreakGlass(ctx, tx)` returns the IDs of the enabled owners lacking the path, read through your Store or your own transaction. While it answers any, show the host remediation, a temporary password issued at the admin socket, or the rules to change where `CheckRules` refuses them for the path, and do not report the app ready for break-glass sign-in. A restore hook calls it inside the install.

## Passwords for the owners alone

`Rules.OwnerPasswordsOnly` leaves passwords to the owners. Everybody else signs in with a passkey or single sign-on, which a false page cannot steal. The owners keep theirs, so they still get in while the provider or the reverse proxy is down. Offer it as a setting that is off at first.

- **A password of anybody else rests.** It is kept and works again once the rule is off, or once its holder is an owner. Until then it signs nobody in and answers as a wrong one, after the same work. It confirms nothing in a session, and it is no way in: somebody cannot remove their last passkey because of it.
- **Nobody else gets a new one.** A sign-up, an invitation and a changed password are refused with `ErrPasswordOwnerOnly` (`auth_password_owner_only`), and the invitation stays good. Offer the passkey there.
- **A temporary password still works,** and its next step offers a passkey alone, so its holder needs the app's https address for it. An admin helps somebody who has no way in with it. Whoever has lost their only passkey needs the command on the server, `temporary-password` with `--reset-second-factor` ([Commands on the server](server-commands.md)), since the button leaves the passkey and asks for it.
- **Say before the save who would be left without a way in.** `Service.RulesImpact` counts them as `LockedOut`: everybody who has a password alone, except those who are switched off now. Sessions and API keys they have stay. Look at the same when you switch somebody on or take the owner flag from them: with a password alone they are out until an admin gives them a temporary password.
- **On the sign-in page,** `owner_passwords_only` of `state()` says to put the passkey and the provider first, and the password form behind a link such as "Sign in as the owner".
- **Somebody without a password cannot become an owner** ([Break-glass sign-in](#break-glass-sign-in)). Switch the rule off until they have set one.

A passkey needs the app's own https address, so nobody but an owner signs in at an address in numbers.

## The SSO mode

The store holds one SSO mode for every account but the owners, so no reload of your settings can change it. `Service.ApplySSO` (`authAdminSSOApply`) changes it, for an owner's secure session whose last full sign-in is within `Rules.RecentAuth` (a step-up by an authenticator-app code alone is not one), for an API key with `sign_in`, or for an out-of-band caller. [The SSO mode](configuration.md#the-sso-mode) lists the operations.

| Mode | A linked account | An account with no link |
| --- | --- | --- |
| `SSOAlongside`, the default | signs in by SSO or with its own password or passkey | signs in locally |
| `SSOForLinked` | signs in only by SSO | signs in locally |
| `SSOOnly` | signs in only by SSO | cannot sign in until an admin links it |

A local method the mode forbids is dormant. It is kept, never deleted, and a looser mode brings it back. A dormant password or passkey fails as a wrong password would, after the same work, so no answer tells an owner's name from anyone else's. A forbidden account cannot add a password, passkey, authenticator app or recovery code (`auth_sso_only`), and steps up by SSO only. `MeResponse.sso_only` tells the Account screen to hide those forms.

Before an owner applies a mode, the settings screen shows `Service.SSOReadiness` (`authAdminSSOReadiness`). It counts the accounts the mode leaves unable to sign in, those that lose or regain their local methods, and the temporary passwords it withdraws. `ApplySSO` ends each session the new mode forbids, in the same change.

`ApplySSO` refuses `SSOOnly` until the owner applying it holds the [break-glass path](#break-glass-sign-in), or, for an out-of-band caller, until any owner does, and while `Rules.Registration` is anything but `RegistrationOff`. It refuses every mode but `SSOAlongside` in a single-user app, whose one account is an owner.

API keys stay allowed under every mode. An app that wants none for its users does not list `api_keys` in `Config.Rights`.

Under `SSOOnly`, new accounts come only from provisioning or an invite accepted by SSO. Password invites, open registration and a temporary password on the sign-in form are refused for anyone but an owner.

## Linking an account

An identity is linked to at most one account, and an account to at most one identity. The key is the token's issuer and subject, `iss` and `sub`. access never links by email or username, so an address that is the name of an account links nothing, verified or not. The identity waits, and the person proves the account to link it.

There are two ways to link an existing account.

- **From a session of that account.** The Account screen's link (`authOIDCStartLink`), which has the provider sign the person in again and then asks them ([A link asks first](#a-link-asks-first)). The pending screen's "Link to an existing account" signs the person in locally, then runs that same link flow: a local sign-in or a sign-out ends the pending identity, so the next person on a shared browser cannot claim it ([The browser session a pending link belongs to](oidc-checks.md#the-browser-session-a-pending-link-belongs-to)). A browser that was already signed in to the account when it went to the provider links the pending identity itself (`authOIDCLinkPending`), once it is confirmed with the provider ([Confirming a pending identity](oidc-checks.md#confirming-a-pending-identity)). Under `SSOForLinked` and `SSOOnly`, the link of an account other than an owner's ends its other local sessions and moves the current one onto SSO, since its local methods are now dormant. That session's sign-in time is then the provider's ([The session's sign-in time](oidc-checks.md#the-sessions-sign-in-time)).
- **With an admin's consent, under `SSOOnly` only.** See below.

A conflict is refused, never merged. An identity linked to another account answers `auth_identity_taken`, and an account already linked answers `auth_already_linked`. access cannot move an app's data between two local accounts, so delete or disable the duplicate yourself.

### A link asks first

The person's browser may still be signed in to another account at the provider, or offer the wrong one. A link to it would let whoever holds that account sign in as them. So the way back from the provider links nothing.

1. The Account screen calls `authOIDCStartLink` with its own address as `redirect`, and goes to the answered URL.
2. The callback checks everything a link needs. A refusal comes back to that address with `auth_error`. Otherwise it holds the identity as the pending one and comes back with `oidc=link`.
3. The screen reads the name with `authOIDCPending` and asks, for example "Link this account to `kim@example.org` at Google?". Show the name as plain text. When the provider gives no name a page can show, neither a verified email nor a `preferred_username`, `username_hint` is absent: say so, for example "Google gave no name for the account you just signed in to. Link it?"
4. On "Link", it calls `authOIDCLinkPending` with the `attempt` it read. On "Not now", it calls nothing: the pending identity ends after ten minutes, and with any sign-in or sign-out in that browser.

The link is refused when more than `Rules.RecentAuth` has passed since the person signed in to your app (`auth_recent_auth_required`) or at the provider (`auth_oidc_failed`, reason `confirm_required`), and when the pending identity has ended (`not_found`). In each case let the person confirm who they are where your app asks for it, and begin again at step 1. A confirmation renews the session, which ends the pending identity too.

### The name of a linked account

`AccountView.oidc_name` says which account at the provider is linked, and `UserView.oidc_name` says it to whoever manages people. It is the verified email, or else the `preferred_username`, as `access.NormalizeDisplayName` allows it. access keeps it with the link, takes a newer one from each sign-in, keeps the last when a sign-in brings none, and drops it when the link goes. It is absent when the provider gave no name a page can show.

Use it for nothing but showing it. A person can often choose their `preferred_username`, so it may be the name another person has.

### Linking with an admin's consent

Under `SSOOnly` an unlinked account other than an owner's has no local session to link from. An owner signs in with the temporary password as always, and links the new identity from their account. In an app of one person that is the only way.

1. An admin issues the account a temporary password with `SetTemporaryPassword` on the admin channel, or replaces a lost link with `AdminRelinkOIDC` there.
2. The person starts single sign-on from the recovery screen (`authOIDCStartRecover`), and the provider signs them in again. Its callback holds the identity as the pending one and lands on the pending screen. It never creates an account, even with `Rules.Provisioning` on, and never signs anyone in, so an identity a sign-in would turn into a new account still reaches the account the admin chose. An identity already linked to an account is refused with `auth_identity_taken`.
3. A pending identity reached through a sign-in instead is confirmed first: the pending screen has the provider sign the person in again (`authOIDCStartConfirm`), because a link takes a fresh proof that the person at the provider is there now.
4. The person chooses "Link to an existing account" and enters the account's name and the temporary password. `LinkPendingOIDCByAdmin` (`authOIDCLinkByAdmin`) links the identity, spends the password and signs in by SSO.

The account's own password never works here, only a live temporary password. Every failure gives one answer, and failures count against the pending identity, so a stranger's guesses never lock the account. The account keeps its dormant password, which a later loosening brings back.

### Unlinking

- A user unlinks from Account under the last-method guard, which counts only local methods the mode allows. A linked account other than an owner's therefore cannot unlink itself under `SSOForLinked` or `SSOOnly`.
- `AdminUnlinkOIDC` (`authAdminOIDCUnlink`) removes a link made by mistake, and ends every session of the account. It keeps the last-method guard for every caller, the admin socket included: an unlink that would leave the account no way to sign in now is refused with `account.ErrLastMethod` (409 `auth_last_method`) and writes nothing. Under `SSOForLinked` the unlinked account signs in with its own methods again, so an admin unlink brings them back for that one account. Under `SSOOnly` it signs in again only through the admin link.
- `AdminRelinkOIDC` unlinks and issues a temporary password in one change, for an identity that changed hands or a provider account that was deleted, the link the account's only way in included, since the temporary password it leaves is the way back. It runs only for an `account.OutOfBand` caller, such as your admin socket, as `SetTemporaryPassword` does; any other actor is refused `out_of_band_only`, and no HTTP route serves it. The API keys and the open invitations stay. When the account goes to somebody else, switch it off first, run `relink-oidc --reset-second-factor`, and switch it on again. So nobody gets in meanwhile, and the old holder's API keys and invitations end.

## Who may sign in

`Rules.OIDCAdmission` names a claim, such as `groups`, and the values that admit an identity. The callback checks it at every SSO sign-in, link, invite acceptance, step-up and confirm, owners' included, before anything is written. Every write that creates or links an account, or signs one in, checks it again in the transaction that writes, and the pending screen's create, its link from a local session and its admin link do so on the claims the callback verified, under the rule as it stands then, so a rule tightened while a sign-in is pending, or while the write waits, refuses them; a rule that names a claim the callback did not carry sends the person back to the provider ([The pending link](oidc-checks.md#the-pending-link)). The claim may stand in the ID token or at the provider's UserInfo endpoint ([What UserInfo adds](oidc-checks.md#what-userinfo-adds)). Name one the provider asserts, never a profile field that people edit there. It may be a string or an array of strings. Any other shape is refused, including Microsoft Entra's group overage, where `_claim_names` replaces the groups. A refused identity is `account.ErrNotAdmitted`, whether it is linked to an account, to a disabled one or to none, in a single-user app too, so the answer says nothing about the accounts the app holds. The callback's redirect carries it as `auth_error=auth_forbidden`, with no reason, so the person gets no pending screen, and the log appends one `oidc_not_admitted`, naming the account only when the identity is linked to one. A person removed from the group at the provider is refused at their next SSO sign-in.

### The provider's second factor

The app asks nobody who comes through single sign-on for a second factor of its own, and checks nothing about the one they have. The provider manages these people, their second factor and their recovery, and how strong that is, is set there. A single sign-on therefore meets `Rules.RequireSecondFactor` as it is, for owners too: every session it makes has `access.Session.MultiFactor`, and turning the rule on ends none of them. A step-up through the provider makes no new session and leaves this mark as it was.

### Provisioning and rights from the provider

`Rules.Provisioning` is off by default. With `Enabled`, an admitted identity with no account gets one at its first SSO sign-in, with `Rights`, which names at least one. When the name is taken, the pending screen offers "Create a new account" under a name the person picks, and the account takes the rights the rules give when it is created.

- `RightsClaim` names a claim, such as `groups`, and `RightsByValue` says what each of its values adds. A person has `Rights` and what every value they hold adds. An app where a group makes admins puts `users` under that value.
- `SyncRights` gives those rights again at each SSO sign-in and step-up, in place of what the account had. A sync that gives or takes `users` ends every other session of the user in the same write, as the same change by an owner does, and its `rights_synced` entry names what was added and removed. A claim that is missing, null or not a string or an array of strings adds nothing, so the person keeps `Rights` alone. `Rules.Validate`, and so `account.New` and `Service.CheckRules`, refuse `SyncRights` with `users` in `Rights`, which would make an admin of a person whose claim is missing. The sync also runs at the admin link's sign-in (`LinkPendingOIDCByAdmin`), from the claims the pending identity carries. An owner's rights never change. While `SyncRights` is on, the provider decides: a change in the app holds only until the next sign-in, and `UserMethodsView.rights_from_provider` lets the Users screen say so.

Use a claim the provider asserts, such as a group, never a profile field the user can edit at the provider.

An invite accepted by SSO creates the account the invite names, with the invite's rights, and needs no provisioning, since the invite is the admin's consent. Under `SyncRights` those rights hold until the first sync.

### Accounts managed at the provider

An account that came through the provider, by provisioning or by an invite accepted there, has no password and no passkey of the app. It is managed at the provider alone:

- **Its person adds neither.** `SetPassword` and `PasskeyRegisterBegin` answer `ErrSSOOnly` (`auth_sso_only`), an authenticator app needs a password first, and `sso_only` of `authMe` is true. So leave these parts out of the account page then. Once they are switched off at the provider, no password and no passkey of the app goes on working, and their sessions and API keys stop within an hour of use ([Is somebody still there](#is-somebody-still-there)).
- **An account that had a password or a passkey before it was linked stays a local one** beside the link, and its person goes on managing both. When they remove the last of them, it is managed at the provider from then on.
- **An admin's button gives them no password** while the app has a provider: `GiveTemporaryPassword` answers `ErrSSOLinked` (`auth_sso_only`). Whoever has forgotten something gets help at the provider. The command `temporary-password` on the server opens such an account ([Commands on the server](server-commands.md)). The person then sets a password or a passkey and keeps the link, and switching them off at the provider no longer keeps them out.
- **When the provider goes,** nobody who was managed there has a way in. Once it is out of your app, an admin gives each of them a temporary password. `LockedOut` of `Service.RulesImpact` counts them before.

An owner is never managed: they keep a password ([Break-glass sign-in](#break-glass-sign-in)). To make somebody an owner who is, give them a temporary password on the server first.

### Is somebody still there

With `oidc.Config.LastingKeys` set, access asks the provider whether a person is still there, as soon as they use the app and the last answer is an hour old. A request, an API key, an invitation of theirs that somebody accepts, and your calls of `Recheck` and `KeepAlive` count as use. So call `Recheck` for a stream that stays open. Do not call either inside a transaction of your store, since the answer is written there. No clock runs for people who are away. The request that brings the question about waits for the answer, five seconds at most, and every other one goes on.

- **The provider lets them in no more.** They were switched off or deleted there, or `Rules.OIDCAdmission` no longer admits them, for example because they left a group. Every sign-in that came through the provider ends. An account that is [managed there](#accounts-managed-at-the-provider), or whose own password the mode keeps asleep, loses all its sign-ins, and its API keys and open invitations rest. They work again after the next sign-in through the provider, and nothing has to be made anew. When the command `relink-oidc` takes such a person off the provider, they rest until the person has signed in again, with a password or a passkey or by another link. After `AdminUnlinkOIDC` the API keys do the same, while the invitations end. An account with a password or a passkey of the app keeps the sign-ins, the API keys and the invitations of its own.
- **The provider gives no answer.** Nobody notices at first, and it is asked again after five minutes. After a week without an answer the same happens as after a no, until they sign in again. A provider that is not there when your app starts counts the same way, as long as `Rules.OIDC` stays `oidc.Method(nil)`.
- **The provider cannot be asked about somebody.** It gave no lasting key, the key ran out while they were away, or your rules read a claim now that they did not read at the sign-in. Then a sign-in through the provider ends after 7 days, and the next one usually takes one click. The API keys of a managed account go on for as long. In an app that sets no `LastingKeys` the sign-ins end the same way, and API keys go on.
- **Your rules name no claim that admits people.** Many providers say yes about somebody from whom only this app was taken. So a sign-in ends after 7 days in that case too. Name a claim in `Rules.OIDCAdmission`, and somebody from whom you took the app is out within an hour of use.

Not every provider can say all of it. [What each tells your app](oidc.md#so-that-access-can-ask-whether-somebody-is-still-there) stands with what to set there: Authelia needs two hours in place of one, Ory Hydra says yes about everybody, and many do not notice that only your app was taken from somebody. Where a provider says yes about somebody who has gone, disable the account in the app too.

An owner is never asked about. Each answer also gives the rights of `Rules.Provisioning.SyncRights` again.

For your pages:

- `away` of a listed user (`UserMethodsView`, `account.ListedUser.Away`) is why their API keys rest: `refused`, `not_admitted` or `unreachable`.
- The [security log](security-log.md#what-is-logged) has a `provider_withdrew` entry, with the same three words as its `Detail`. The audit reason of a refused API key is `provider_withdrew`.
- `accesswire.Conditions` answers two conditions for the status an admin sees. `login_service_silent` begins once somebody who uses the app has not been heard of for three days, and says when the first of them are signed out. `login_service_not_asked` means that the provider does not let the app ask ([What the provider needs](oidc.md#so-that-access-can-ask-whether-somebody-is-still-there)). When it answers an error, nobody can tell now: name both as unknown to `health.LastKnown`, and each stays as it was. Outside httpwire, `Service.ProviderSilence` has the same facts.

## Invites

An invite names the account it creates. It goes to its person by mail, or by a link that whoever gives it hands over ([An invitation](mail.md#an-invitation)). `Service.CreateInvite(ctx, p, account.NewUser{Username, Rights}, ttl, how)` (`authAdminInvite`, body `{"username", "rights", "hours"?, "deliver"?}`) applies the username rule every creation path applies, then refuses a name an account holds with `account.ErrUsernameTaken` (409 `auth_username_taken`), inside the write that stores the invite: the admin can list the accounts anyway. The stored token keeps the name (`access.OneTimeToken.Username`), and the admin token list shows it (`TokenView.username`).

Acceptance takes no name. The account gets the invite's name and rights, and the person chooses how they sign in:

- **A password**, with a second factor where the app asks for one: `AcceptInvitePassword` (`authInviteAcceptPassword`, body `{"token", "password"}`).
- **A passkey alone:** `AcceptInvitePasskeyBegin` and `AcceptInvitePasskeyFinish` (`authInviteAcceptPasskeyBegin`, body `{"token"}`, and `authInviteAcceptPasskeyFinish`), or `acceptInviteWithPasskey` in the browser client. A passkey counts as both factors, so it meets `RequireSecondFactor`. Offer it only where `state().passkeys` is true. Such an account has no password and no recovery code. Say so before the choice, and advise a second passkey on another device. When somebody loses the only one, an admin takes it away and opens the way back ([A lost phone](totp.md#a-lost-phone)). To become an owner later, the person first sets a password ([Break-glass sign-in](#break-glass-sign-in)).
- **Single sign-on**, where the app has it: `authInviteAcceptOIDC`.

An invite whose name an account took after it was issued answers exactly as a spent or expired one, `access.ErrTokenInvalid` (403 `auth_token_invalid`), and creates nothing, so the person holding the link learns nothing about the accounts the app holds (ASVS 5.0 6.3.8). The invite is read before the password is hashed, and by a passkey or single sign-on at the start and again at the end, and a name taken while the acceptance waits for its write answers the same as an invite spent then. Issue a new invite under another name.

## Offboarding and deletion

Disabling a person at the identity provider works within an hour of use where access can ask it ([Is somebody still there](#is-somebody-still-there)), because back-channel logout is not supported. Disable the account in the app to be sure at once: that blocks every sign-in, SSO included, ends its sessions and deletes its keys. Taking them out of a group is no lockout: it refuses only their next SSO sign-in, and not even that while another value of theirs is one `Rules.OIDCAdmission` allows. Disabling or deleting somebody, or taking `users` from them, also withdraws every open invite they gave, in the same write. So does taking their owner flag, and so does each change that may take the account back from somebody else: `AdminUnlinkOIDC` and `ResetSecondFactor`. A new password withdraws none, and neither does a temporary one. Everybody else's invites stay. A person removed from the admission group is also refused at their next SSO sign-in, and a session they have ends with the next question, or after 7 days where the provider cannot be asked (rule 2.5 of the [security standard](app-security-standard.md)).

Disabling is the revocation. Delete an account only when the person must lose its ID. Deleting removes the link with it, and under provisioning the next SSO sign-in creates a new account with a new ID. Data your app stored under the username or the identity is not cleared by access, and attaches to that new account.

### Who made or invited whom

Every account keeps the whole way it came: `User.MadeBy`, `made_by` in the user list, lists the users and keys from the first to the one who made or invited it. It is written with the account and never changed, and it names each step by its number, which no other user or key ever gets, and by its `name` of then: the username, or the label of the key. So it still says who invited somebody after that account is gone. A backup holds it too. An account that came by itself, by the first setup, a sign-up, the provider or a command on the server, has none. Whoever has a user or a key in their way is below it, also once somebody in between is gone.

When you delete somebody or a key, show who is below and let the person choose. access's browser client makes the tree from the two lists you show already:

1. `belowUser(users, keys, id)` or `belowKey(users, keys, id)` answers the tree. Name somebody who is gone by the `name` of their node. A user with `locked` cannot be ticked: `owner`, `manages_people` or `self`.
2. **Only this one** sends `adminDeleteUsers({ users: [id] })`, and for a key alone `adminRevokeKey(id)`.
3. **This one and everybody below** sends the one, `treeUsers(...)` of the tree and `whole: true`. Offer it only while nobody in the tree has `locked` and the one is no owner. Otherwise the person ticks, and an owner is deleted alone afterwards. While somebody is below who is not on the list, because they accepted an invite meanwhile, the answer is 409 `auth_tree_changed` and nobody is deleted: read the lists again, show the new tree and ask again.
4. **This one and the ones I tick** sends the one and the ticked. The others stay, and their way still names whoever is gone.

`Service.DeleteUsers` (`authAdminUsersDelete`, `POST {Prefix}/users/delete`) deletes all of the list or none of it, asking your `Policy` about one after the other, with the ones before already gone. An owner is deleted alone, never in a list (`owner_alone`). A key goes with every key below it, and a user with all their keys and open invites. Whoever is gone already is left out of the answer. A key that runs out deletes nobody, and its tree can still be opened.

## An identity-provider outage

Owners sign in locally while the provider is down, and `Service.MethodReadiness` answers single sign-on unavailable with `CauseUnresolved` while `Rules.OIDC` is `oidc.Method(nil)` ([Account service](configuration.md#account-service)). A provider that could not be reached fails `oidc.NewProvider` with an `*access.OIDCDiscoveryError`, whose `Status` is the HTTP status the discovery document or the key set answered, 0 when no answer came, so the settings screen can say "the provider answered 503" or "the provider could not be reached" without logging the provider's text ([The provider](oidc.md#build-the-provider)). A provider that is wired but unavailable leaves the mode in force, so every other account waits for it. An owner may loosen the mode to `SSOAlongside`, which brings back every dormant local method, of linked and unlinked accounts alike. That works while the provider is down too, `Rules.OIDC` being `oidc.Method(nil)`. Any other mode is refused then with `account.ErrOIDCUnavailable` (`auth_oidc_unavailable`), which `SSOReadiness` reports as its `Refusal`. Review both kinds of account in `SSOReadiness`'s counts, and disable those that should not come back, before you loosen.

## Turning single sign-on off

Before you remove the provider from your app, apply `SSOAlongside` as an owner. Whoever is [managed there](#accounts-managed-at-the-provider) has no way in afterwards, until an admin gives them a temporary password. `Service.CheckRules` refuses rules without a provider otherwise, and `account.New` refuses to start on a stored mode other than `SSOAlongside` while `Rules.OIDC` is unset. Its error names the repair: wire the provider again and apply `SSOAlongside`, or set the stored mode to `SSOAlongside` with the app stopped.
