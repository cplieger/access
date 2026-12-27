# Identity and single sign-on

This page explains who keeps a way in when your app uses single sign-on (SSO): owners, break-glass sign-in, the SSO mode, linking, admission, multi-factor evidence, role sync, invites, offboarding and an outage. Read it before you turn on SSO for a multi-user app, or before you change how its accounts sign in. [OIDC sign-in](oidc.md) explains the protocol side.

## Owners

An owner is an enabled admin that carries `access.User.Owner`. Owners are the break-glass accounts: they keep their password and passkeys under every SSO mode, so they can sign in while the identity provider is down or misconfigured.

- First setup creates its account as an owner. `account.New` marks one in a store that has users and none, as [Owners](configuration.md#owners) describes.
- `Service.SetOwner` (`authAdminOwner`) adds or removes an owner, from an owner's session within `Rules.RecentAuth` or an out-of-band caller such as an admin socket. A new owner needs the break-glass path below (`owner_needs_break_glass`).
- At least one enabled owner always exists. The last one cannot be demoted, disabled, deleted or have the flag removed (`last_owner`).
- Only an owner or an out-of-band caller may change an owner's account: its role, enabled state, password, second factor, link or owner flag, or delete it. Anyone else gets `owner_target`. An owner's role never changes while it is an owner (`owner_role`).
- An account created again after a deletion is never an owner.

Keep two owners, and give at least one of them no SSO link, as Microsoft's [emergency access guidance](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) advises. An owner still meets `Rules.OIDCAdmission` when it signs in by SSO. When its provider account is removed or loses admission, the owner signs in locally instead. An owner with no local method that admission refuses recovers with an admin code issued out of band at the admin socket ([Second factors and admin codes](totp.md#the-admin-code)).

A single-user app has one account, its owner, and accepts no other SSO identity. Any other identity answers as invalid credentials, with no pending link, so nothing reveals whether the owner exists.

### Break-glass sign-in

The break-glass address is the app's own HTTPS port at its IP address, which an admin opens while the proxy or the identity provider is down. WebAuthn refuses an IP address as a relying-party ID ([WebAuthn Level 3, RP ID](https://www.w3.org/TR/webauthn-3/#rp-id)), so no passkey signs in there. Every owner therefore keeps the break-glass path: a live `second_factor` or `everything` admin code that redeems there, or a password that signs in (held, allowed by your rules and not locked in both trust contexts) with, while `Rules.RequireSecondFactor` is on, an authenticator app or a recovery code, either one not locked in both trust contexts, with TOTP wired and on. A passkey never counts, and an account that is no owner may sign in by passkey alone. Before typing any credential there, a password, an admin code or a setup token, compare the serving certificate's fingerprint the browser shows with the one your host command prints ([rule 5.2](app-security-standard.md#https-and-first-setup)).

access checks the path inside the write that commits each change:

- A removal that takes it from an owner who holds it, a `RemovePassword` or a `RemoveTOTP`, answers `account.ErrOwnerNeedsBreakGlass` (409 `auth_last_method`, reason `owner_needs_break_glass`) and writes nothing, whatever passkeys the owner holds. Removing a passkey or a single sign-on link never takes it.
- `SetOwner` refuses to make an owner of an account that lacks it, and `UpdateUser` refuses to enable an owner that lacks it, each as a `*PolicyError` with reason `owner_needs_break_glass` (403 `auth_forbidden`). An enable that also renames the owner to a name another account holds answers `account.ErrUsernameTaken` (409 `auth_username_taken`) first.
- `Service.CheckRules`, called inside the `Update` that writes your rules with its `Tx`, refuses a save that would take it from an owner who holds it, or that turns `RequireSecondFactor` on while any owner lacks it, as a `*RulesError` naming the field. It also refuses, whatever the owners hold, rules under which no owner could hold the path: `DisablePasswordLogin`, or `RequireSecondFactor` with TOTP off or unwired. The store write that applies the rule turned on reads the owners again inside it: while one lacks the path, that write records the rule still off with the rest of the change, logs an ERROR naming the owner, and the next sweep retries. A credential or ownership change decides with the rule on while your `Rules` or that write's record holds it on, reading the record inside its own write, so a `RemoveTOTP` and the rule turned on never both commit, and no change leaves an owner without the second factor sign-in asks for.
- An owner's set-credential step after an admin code offers only a password, never a passkey.
- First setup creates its owner with the path, and `account.New`, marking an owner in a multi-user store with none, prefers the enabled admin created first that holds it. An owner it marks without the path, there or as a single-user app's one admin, is journalled with `Detail` `owner_needs_break_glass` and logged as an ERROR naming the host remediation. Rules under which no owner could hold the path never stop `account.New`: it logs an ERROR naming the field to change. Its other startup checks, such as the methods' wiring, still apply.
- While `RequireSecondFactor` is on, a recovery code is a break-glass second factor of a password sign-in, on every browser ([Requiring a second factor](totp.md#requiring-a-second-factor)).

An owner that already lacks the path, as an earlier release or `account.New` could leave one, may still add a password and then a second factor one change at a time. A removal from it is decided by the last-method guard alone. `Service.BreakGlass(ctx, tx)` returns the IDs of the enabled owners lacking the path, read through your Store or your own transaction. While it answers any, show the remediation and do not report the app ready for break-glass sign-in. The remediation is an admin code issued at the admin socket. When the rules leave no owner the path, it is the field `CheckRules` names for the rules in force: a settings screen calls `CheckRules` on those rules to tell which. A restore hook calls `BreakGlass` inside the install.

One more case is access's gap: `BreakGlass` counts an authenticator app record without opening it, so a record sealed under another key, as after a restore under the wrong key file, counts though it verifies no code.

## The SSO mode

The store holds one SSO mode for every account but the owners, so no reload of your settings can change it. `Service.ApplySSO` (`authAdminSSOApply`) changes it, for an owner's secure session whose last full sign-in is within `Rules.RecentAuth` (a step-up by an authenticator-app code alone is not one) or an out-of-band caller. [The SSO mode](configuration.md#the-sso-mode) lists the operations.

| Mode | A linked account | An account with no link |
| --- | --- | --- |
| `SSOAlongside`, the default | signs in by SSO or with its own password or passkey | signs in locally |
| `SSOForLinked` | signs in only by SSO | signs in locally |
| `SSOOnly` | signs in only by SSO | cannot sign in until it is linked with an admin's link code |

A local method the mode forbids is dormant. It is kept, never deleted, and a looser mode brings it back. A dormant password or passkey fails as a wrong password would, after the same work, so no answer tells an owner's name from anyone else's. A forbidden account cannot add a password, passkey, authenticator app or recovery code (`auth_sso_only`), and steps up by SSO only. `MeResponse.sso_only` tells the Account screen to hide those forms.

Before an owner applies a mode, the settings screen shows `Service.SSOReadiness` (`authAdminSSOReadiness`). It counts the accounts the mode leaves unable to sign in, and those that lose or regain their local methods. `ApplySSO` ends each session the new mode forbids, in the same change.

`ApplySSO` refuses `SSOOnly` until the owner applying it holds a password or passkey it signs in with, or, for an out-of-band caller, until any owner does, and while `Rules.Registration` is anything but `RegistrationOff`. It refuses every mode but `SSOAlongside` in a single-user app, whose one account is an owner.

API keys stay allowed under every mode. An app that wants none for its users sets `RolePolicy.KeysAdminOnly`.

Under `SSOOnly`, new accounts come only from provisioning or an invite accepted by SSO. Password invites and open registration are refused for anyone but an owner.

## Linking an account

An identity is linked to at most one account, and an account to at most one identity. The key is the token's issuer and subject, `iss` and `sub`. access never links by email or username, so an email that matches an account links nothing, verified or not.

There are two ways to link an existing account.

- **From a session of that account.** The Account screen's link (`authOIDCStartLink`), which has the provider sign the person in again. The pending screen's "Link to an existing account" signs the person in locally, then runs that same link flow: a local sign-in or a sign-out ends the pending identity, so the next person on a shared browser cannot claim it ([The browser session a pending link belongs to](oidc.md#the-browser-session-a-pending-link-belongs-to)). A browser that was already signed in to the account when it went to the provider links the pending identity itself (`authOIDCLinkPending`), once it is confirmed with the provider ([Confirming a pending identity](oidc.md#confirming-a-pending-identity)). Under `SSOForLinked` and `SSOOnly`, the link of an account other than an owner's ends its other local sessions and moves the current one onto SSO, since its local methods are now dormant. A link through the Account screen also moves its sign-in time to the provider's ([The session's sign-in time](oidc.md#the-sessions-sign-in-time)).
- **With an admin's consent, under `SSOOnly` only.** See below.

A conflict is refused, never merged. An identity linked to another account answers `auth_identity_taken`, and an account already linked answers `auth_already_linked`. access cannot move an app's data between two local accounts, so delete or disable the duplicate yourself.

### Linking with an admin's consent

Under `SSOOnly` an unlinked account other than an owner's has no local session to link from.

1. An admin issues the account an admin code with `IssueAdminCode` on the admin channel, or replaces a lost link with `AdminRelinkOIDC` there. For such an account it is a link code ([The admin code](totp.md#the-admin-code)).
2. The person types the code on the code page, which spends nothing and answers `{"sso": true}` for a link code, while single sign-on is off too. See [Redeeming](totp.md#redeeming) for the code page's outcomes. The page posts the same code to the recovery start, `OIDCStartRecover` (`authOIDCStartRecover`, `POST {OIDCPrefix}/start/recover`, body `{"code"}`), which answers the provider's URL.
3. The provider signs the person in again. The callback links the identity it proved for this flow, spends the code and signs the person in by SSO. It never creates an account, even with `Rules.Provisioning` on, so an identity a sign-in would turn into a new account still reaches the account the admin chose.

The account's own password never works here, and the account keeps its dormant local methods as the code's issue left them: a later loosening brings them back.

The recovery start spends no code. A wrong, expired or spent code, or a sign-in code, counts as an admin-code miss on the IP ([Rate limiter](configuration.md#rate-limiter)). A sign-in code it refuses stays live for the code page, and a person who gives up at the provider keeps a live code. For the start's codes and reasons, see `authOIDCStartRecover`'s `Descriptor.Answers` ([Error bodies](configuration.md#error-bodies)).

The callback links only an identity that signed in at the provider within `Rules.RecentAuth` and meets the admission rule ([Who may sign in](#who-may-sign-in)). It also needs the evidence `Rules.RequireSecondFactor` asks for ([Multi-factor evidence](#multi-factor-evidence)), and an identity linked to no account. The write that links checks these again under the rules it reads then, with the flow's 10 minutes and its provider.

The code is settled in that write. It is spent once the account is linked, and also after a failure that may have committed the link ([storage rule 10](storage.md#the-contract-rules)). Two refusals delete it: the stored mode no longer keeps the account's local methods dormant, so the account takes no link code, and the account was linked meanwhile. Every other refusal keeps the code, so the person can start again while it is live, after an admin enables the account included. A change that ends a set-credential step ([The set-credential step](totp.md#the-set-credential-step)), a promotion to owner included, also ends a code issued before it: issue a new one. Every refusal lands on the sign-in page with its code as `auth_error` ([The callback](oidc.md#the-callback)).

The link is bound to the identity this person's own round trip proved, never to a pending identity someone else left in the browser. A recovery left open on the provider's sign-in page can still be finished in that browser, within the flow's 10 minutes, by someone who signs in there with an admitted identity linked to no account. Finish or close the provider page before you leave a shared browser. The account's security log records the link (`oidc_linked`), and an app with a notifier tells the person.

### Unlinking

- A user unlinks from Account under the last-method guard, which counts only local methods the mode allows. A linked account other than an owner's therefore cannot unlink itself under `SSOForLinked` or `SSOOnly`.
- `AdminUnlinkOIDC` (`authAdminOIDCUnlink`) removes a link made by mistake, and ends every session of the account. It keeps the last-method guard for every caller, the admin socket included: an unlink that would leave the account no way to sign in now is refused with `account.ErrLastMethod` (409 `auth_last_method`) and writes nothing. Under `SSOForLinked` the unlinked account signs in with its own methods again, so an admin unlink brings them back for that one account. Under `SSOOnly` it signs in again only through an admin's link code.
- `AdminRelinkOIDC` unlinks and issues an admin code in one write, for an identity that changed hands or a provider account that was deleted. It replaces a link that is the account's only way in too, since the code it leaves is the way back. It takes `IssueAdminCode`'s options and answers its `IssuedAdminCode`. Like `IssueAdminCode`, it runs only for an `account.OutOfBand` caller. Your `Policy` decides both `OpUnlinkOIDC` and `OpIssueAdminCode`, and a refusal of either writes nothing. The unlink ends every session. An account with no link is refused with `ErrNotFound`. The code is judged on the account as the unlink leaves it, so under `SSOOnly` a non-owner gets a link code and every other account a sign-in code. See [Issuing](totp.md#issuing) for the shared issuance contract. When the provider account changed hands, answer `everything` without `KeepKeys`, so the keys and invites the other holder made go too.

## Who may sign in

`Rules.OIDCAdmission` names a claim, such as `groups`, and the values that admit an identity: the claim must hold one of them. The claim may be a string or an array of strings, except `amr`, which must be an array, and `acr`, which must be a string (OpenID Connect Core 1.0 section 2). Any other shape is refused, including Microsoft Entra's group overage, where `_claim_names` replaces the groups. Withdrawing a person's admission therefore means removing every allowed value from their claim. It refuses only their next SSO sign-in and ends no session or key: to offboard a person, follow [Offboarding and deletion](#offboarding-and-deletion).

The callback checks the rule for every flow, owners' included, before it writes anything. Once the provider's token verifies, each flow first makes its own checks:

- a sign-in makes none;
- an invite acceptance reads the invite and asks your `Policy` whether it may create the account;
- a link or step-up checks that the browser sends a session cookie and no other verified session ([The session a link or step-up finishes on](oidc.md#the-session-a-link-or-step-up-finishes-on));
- a confirm checks the browser's pending link, for this provider and browser session, then the pending attempt and that the provider proved the same identity. Its refusal for admission clears the pending link ([Confirming a pending identity](oidc.md#confirming-a-pending-identity));
- a link code's recovery checks the sign-in's age ([Linking with an admin's consent](#linking-with-an-admins-consent)).

A refused identity is `account.ErrNotAdmitted`, whether it is linked to an account, to a disabled one or to none, in a single-user app too, so the answer says nothing about the accounts the app holds. The callback's redirect carries it as `auth_error=auth_forbidden`, with no reason, so the person gets no pending screen.

Each refusal appends one `oidc_not_admitted` entry before it answers ([What is logged](security-log.md#what-is-logged)). A link or step-up callback, and the pending screen's link from a local session (`LinkPendingOIDC`), name the session's own account, and a session that ended meanwhile answers `account.ErrSessionGone` with no entry. Every other refusal names the account the identity is linked to, and none when it is linked to none. When that entry cannot be written, the answer is the store's error.

Every write that creates or links an account, or signs one in, checks the rule again in the transaction that writes, under the rule as it stands then. The pending screen's create and its link from a local session decide on the claims the callback verified, and a link code's recovery on the claims its own callback verified. So a rule tightened while a sign-in is pending, or while the write waits, refuses them. A rule that names a claim the callback did not carry sends the person back to the provider ([The pending link](oidc.md#the-pending-link)).

### Multi-factor evidence

While `Rules.RequireSecondFactor` is on, a single sign-on counts as two factors only on the provider's own evidence of it, read by that provider's own values (OpenID Connect Core 1.0 section 2). `Rules.OIDCMultiFactor` names the claim, `amr` (an array of strings, with values such as [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)'s `mfa`) or `acr` (a string), and the values your provider gives a multi-factor sign-in. Every SSO sign-in, link, invite acceptance and step-up, owners' included, needs a token holding one of them, checked again in the transaction that writes, and the pending screen's create and its link from a local session decide on the evidence the callback verified, and a link code's recovery on the evidence its own callback verified, under the rule as it stands then. A token without it is `account.ErrOIDCAssurance`, which matches `ErrSecondFactorRequired` and answers 403 `auth_second_factor_required` with reason `oidc_assurance`; the callback's redirect carries `auth_error=auth_second_factor_required`, and nothing is written. An `amr` sent as a string and an `acr` sent as an array are no evidence. A group proves admission, not a second factor, so `Validate` refuses any other claim. With the rule off, a token without the evidence is not refused, and each session records whether its token carried it (`access.Session.MultiFactor`), so turning the rule on later ends only the sessions that lacked it.

What each provider sends, from its own documentation:

- Authelia puts `mfa` in `amr` when the person used more than one factor ([Authentication Method Reference Values](https://www.authelia.com/reference/guides/authentication-method-references/)): `{Claim: "amr", AllowedValues: []string{"mfa"}}`.
- authentik puts `mfa` in `amr` when a multi-factor device completed the sign-in, beside `pwd` for a password; a passwordless WebAuthn sign-in sends `user` and no `mfa` ([its ID-token code](https://github.com/goauthentik/authentik/blob/main/authentik/providers/oauth2/id_token.py)): `{Claim: "amr", AllowedValues: []string{"mfa"}}`.
- Keycloak names in `acr` the level of authentication the flow reached, through the realm's ACR to LoA mapping. Map the level whose flow asks for OTP or WebAuthn to a name, make that name the client's default ACR value, and list it: `{Claim: "acr", AllowedValues: []string{"<that name>"}}` ([Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html)). Keycloak's `amr` holds only the reference values you set on the flow's steps, through its AMR protocol mapper.
- Google puts `mfa` in `amr` when more than one factor was used, but sends `amr` only to a published, verified app that turned on authentication strength claims and asks for the claim in the `claims` request parameter ([Security bundle](https://developers.google.com/identity/siwg/security-bundle)), which access does not send, so a Google provider cannot meet the rule.

While the rule is on and `OIDCMultiFactor` names no claim, wired single sign-on is off: every SSO operation, the callback of a flow begun before included, answers `account.ErrOIDCMultiFactorUnset`, which matches `ErrOIDCUnavailable` and answers `auth_oidc_unavailable` with reason `oidc_multi_factor_unset`; `State` offers no provider, the last-method guard counts no link, `SSOReadiness` reports it as its `Refusal`, naming the setting, and `MethodReadiness` answers single sign-on unavailable with `CauseMultiFactorUnset`. `account.New` starts in that state, so an install upgraded with the rule on keeps local sign-in, as in [An identity-provider outage](#an-identity-provider-outage). `Service.CheckRules` refuses a save that would enter it while single sign-on is configured and on now (`Config.OIDC` resolves a provider), turning the rule on or clearing the claim, with a `*RulesError` for `OIDCMultiFactor`, and accepts any other save of an install already in it. With your provider func answering none, single sign-on is unavailable and holds no save back; a save that turns it on later meets `oidc_multi_factor_unset` instead.

### Provisioning and role sync

`Rules.Provisioning` is off by default. With `Enabled`, an admitted identity with no account gets one at its first SSO sign-in, with `Role`. When the name is taken, the pending screen offers "Create a new account" under a name the person picks, and the account takes the role the rules give when it is created.

- `RoleClaim` and `AdminValues` make an identity whose claim holds an admin value an admin.
- `SyncRole` applies that mapping again at each SSO sign-in and step-up. A sync that changes the role ends every other session of the user in the same write, as an admin's role change does, and its `role_synced` entry names the ended sessions; one that keeps the role ends none. That write also deletes the invites the user issued. A claim that is missing, null or not a string or an array of strings asserts no privilege, so it maps to `Role` like a claim without an admin value: with `Role` left at `user`, a linked admin signing in without it becomes a user and their other sessions end. `Rules.Validate`, and so `account.New` and `Service.CheckRules`, refuse `SyncRole` with a `Role` of `admin`, which would grant admin on such a claim. The sync also runs at a link code's recovery, from the claims its callback verified, and at every SSO step-up, where the stepped-up session keeps going under the new role and the user's other sessions end. An owner's role never changes. While `SyncRole` is on, the provider owns the role: a change in the app holds only until the next sign-in, and `UserMethodsView.role_from_provider` lets the Users screen say so.

Use a claim the provider asserts, such as a group, never a profile field the user can edit at the provider.

An invite accepted by SSO creates the account the invite names, with the invite's role, and needs no provisioning, since the invite is the admin's consent. Under `SyncRole` that role holds until the first sync.

## Invites

An invite names the account it creates. `Service.CreateInvite(ctx, p, account.NewUser{Username, Role}, ttl)` (`authAdminInvite`, body `{"username", "role", "hours"?}`) applies the username rule every creation path applies, then refuses a name an account holds with `account.ErrUsernameTaken` (409 `auth_username_taken`), inside the write that stores the invite: the admin can list the accounts anyway. The stored token keeps the name (`access.OneTimeToken.Username`), and the admin token list shows it (`TokenView.username`).

Acceptance takes no name. `AcceptInvitePassword` (`authInviteAcceptPassword`, body `{"token", "password"}`) and an invite accepted by SSO create the account under the invite's name, with its role. An invite whose name an account took after it was issued answers exactly as a spent or expired one, `access.ErrTokenInvalid` (401 `auth_token_invalid`), and creates nothing, so the person holding the link learns nothing about the accounts the app holds (ASVS 5.0 6.3.8). The invite is read before the password is hashed, and by single sign-on at the start and again at the callback, and a name taken while the acceptance waits for its write answers the same as an invite spent then. Issue a new invite under another name.

## Offboarding and deletion

To offboard a person, disable their account in the app. That one write blocks every sign-in, by SSO and by the account's own password or passkey, ends its sessions and deletes its keys. It also deletes every invite the account issued, from a session or a key. A role change, a deletion and the removal of an owner flag delete those invites too, as does every write that deletes the account's keys, so an invite an admin issued never creates an account after that admin is demoted, disabled, deleted or evicted.

Removing the person at the identity provider leaves their sessions and API keys working, because back-channel logout is not supported. It also leaves a linked account its own password and passkeys under `SSOAlongside`, and an owner its own under every mode ([The SSO mode](#the-sso-mode)). Ending the sessions and revoking the keys leaves those local methods working too. For shorter SSO sessions, lower them in `Rules.SessionCaps`, which receives the sign-in method.

Disabling is the revocation. Delete an account only when the person must lose its ID. Deleting removes the link with it, and under provisioning the next SSO sign-in creates a new account with a new ID. Data your app stored under the username or the identity is not cleared by access, and attaches to that new account.

## An identity-provider outage

Owners sign in locally while the provider is down, and `Service.MethodReadiness` answers single sign-on unavailable with `CauseUnresolved` while `Config.OIDC` resolves no provider ([Account service](configuration.md#account-service)). A provider that could not be reached fails `oidc.NewProvider` with an `*access.OIDCDiscoveryError`, whose `Status` is the HTTP status the discovery document or the key set answered, 0 when no answer came, so the settings screen can say "the provider answered 503" or "the provider could not be reached" without logging the provider's text ([The provider](oidc.md#the-provider)). A provider that is wired but unavailable leaves the mode in force, so every other account waits for it. While `Config.OIDC`'s `current` still returns a provider, an owner may loosen the mode to `SSOAlongside`, which brings back every dormant local method, of linked and unlinked accounts alike. While it returns nil, as for a provider whose issuer was down when the app started, `ApplySSO` refuses every mode with `account.ErrOIDCUnavailable` (`auth_oidc_unavailable`), and `SSOReadiness` reports it as its `Refusal`, so set the stored mode to `SSOAlongside` with the app stopped instead. The same holds while `RequireSecondFactor` is on and `Rules.OIDCMultiFactor` names no claim ([Multi-factor evidence](#multi-factor-evidence)), which naming the claim ends. Review both kinds of account in `SSOReadiness`'s counts, and disable those that should not come back, before you loosen.

## Turning single sign-on off

Before you remove the provider from your app, apply `SSOAlongside` as an owner, and refuse to clear the provider otherwise. `account.New` refuses to start on a stored mode other than `SSOAlongside` while `Config.OIDC` is unset. Its error names the repair: wire the provider again and apply `SSOAlongside`, or set the stored mode to `SSOAlongside` with the app stopped.
