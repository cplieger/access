# Second factors and temporary passwords

This page explains authenticator-app codes, the recovery code, `RequireSecondFactor`, the admin's reset and the temporary password. Read it before you wire TOTP or choose how users recover an account.

A second factor is a passkey, or a time-based one-time password from an authenticator app: TOTP, [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238). A password sign-in asks for one when the user holds an authenticator app. Under `RequireSecondFactor`, every password sign-in proves a held code or passkey, or binds one first. Passkey sign-ins and single sign-on never ask, since a passkey is already two factors and the identity provider owns the second factor of a single sign-on. See [The provider's second factor](identity.md#the-providers-second-factor).

## Setting up TOTP

TOTP is optional. Set `account.Config.TOTP` to wire it, and leave it zero to offer no authenticator apps. Whoever has one stored is asked for it all the same, since an app may have lost only its key ([When the key file is gone](#when-the-key-file-is-gone)):

```go
cfg.TOTP = account.TOTPConfig{Sealer: keys.Sealer(), Issuer: "My App"} // keys is your app's key file
```

- `Sealer` seals each user's TOTP secret before your store sees it ([What access seals](primitives.md#what-access-seals)). Keep the key file for the life of your store, because a secret no key opens cannot check a code. Seal with the key file itself, never with a key of your own in a table: a backup leaves such a table out, while a restore keeps the people of today with their authenticator apps, and then no code counts any more.
- `Issuer` is the app's name in the authenticator app. `account.New` refuses an issuer that holds a colon, a sealer with no key, and a value with only one of the two fields set, unless `Away` takes the place of the sealer.
- `Rules.DisableTOTP` turns enrolment and the code step off at run time. A stored record is kept and counts as absent until the switch is off again.

The `totp` package does the arithmetic on Go's standard library. A code is six digits from HMAC-SHA-1 over a 30-second step, and a 20-byte secret is drawn for each enrolment. A code from the step before or after the current one is accepted, as RFC 6238 allows for the time a code is on its way ([section 5.2](https://www.rfc-editor.org/rfc/rfc6238#section-5.2)) and for a clock that drifts ([section 6](https://www.rfc-editor.org/rfc/rfc6238#section-6)), so one code works for up to 90 seconds. OWASP ASVS 6.5.5 asks for 30; [rule 1.16](app-security-standard.md#where-this-standard-departs-from-a-published-one) says why access stays with the RFC. Each accepted code moves the record's `LastStep`, so the same code, or an older one, never works twice.

## Enrolling from a session

The Account screen enrols an authenticator app in two calls, because the person scans a QR code between them.

1. `BeginTOTP` (`authTOTPBegin`) draws a secret and answers it as an `otpauth://` URI for the QR code, as base32 text to type in, and a ticket. A user holds one enrolment ticket at a time, so a new `BeginTOTP` replaces the earlier one ([In-flight entries](configuration.md#in-flight-entries)). The secret stays the same when the same browser begins again for the same account within ten minutes, so call it whenever the page shows the code.
2. `FinishTOTP` (`authTOTPFinish`) takes the ticket and a code from the app, and stores the record.

**A page that is opened anew.** A phone often drops the page, or ends your app, while the person is in the authenticator app. So access remembers for ten minutes which secret it has shown to which browser, and for whom. A cookie names that memory, `__Host-<Name>_setup`: `HttpOnly`, `SameSite=Strict`, and it opens nothing by itself. Each begin asks what it asks without it. In a first sign-in the person gives the password again and is then shown the code they have scanned.

- Another account in that browser gets a secret of its own, and so does another browser, whoever holds a copy of the session's cookie included.
- An account that does not exist yet is known by its invitation, or in the app's first setup by its address. An open sign-up is not remembered.
- The finish, a sign-out, a changed password and a recovery end it.
- An app that calls `account` itself does the same at both begins. It reads the cookie of `CookieConfig.Derive("setup", http.SameSiteStrictMode)` into `Client.TOTPSetup`. When `Setup` of the answer is not zero, the app sets that cookie to it for 600 seconds. It clears the cookie at a sign-out.

Enrolling needs a full session signed in within `Rules.RecentAuth`, a secure request and a password on the account. A user with no password gets `ErrPasswordRequired`, answered 403 `auth_forbidden` with reason `totp_needs_password`, because the code is the second factor of a password sign-in. Replacing an existing authenticator app also needs a current code of the old one, sent as `current_code`.

`RemoveTOTP` (`authTOTPRemove`) needs a proof of a current second factor: a code, or a passkey assertion. A user cannot remove their last usable second factor while `RequireSecondFactor` is on. A record that is dormant, because TOTP is turned off, is removed under recent auth alone. `MethodsView.totp` tells the screen whether the record is `usable` and `removable`. The screen can offer to remove and end all other sessions: `account.Removal.EndOtherSessions` (`end_other_sessions` in the body, `{ endOtherSessions: true }` in the client) ends every other session of the user in the removal's own write, so either both happen or neither does, and the session that removed it stays signed in.

A user whose password sign-in asks for a second factor steps up with a code or a passkey, or with the password and a code together, never with the password alone. `StepUpCode` (`authStepUpCode`) takes a code, and `MethodsView.step_up` lists every method the request's client may step up with, by each step-up start's own admission, so the password only while no second factor is held and a code only while its record is unlocked for that device. A code is one factor, so its step-up sets the session's `StepUpTime` and keeps its `AuthTime`: it renews a recent sign-in and is never a full sign-in. Creating or rotating a key, applying a single sign-on mode, `CheckSecondFactorReady` and every app action guarded by `RequireRecentFullAuth` answer such a session `auth_recent_auth_required` with the reason `full_sign_in` once its last full sign-in is no longer recent, and `withStepUp` then offers a passkey, single sign-on, the password where it is enough, or the password and a code, never the code alone.

The password and a code together (`StepUpPassword` with a `code`, `authStepUpPassword`) are what a sign-in asks, so they are a full step-up. That is the way for somebody who has an authenticator app and no passkey, and for whoever has one at an address in numbers, where no passkey works. `MethodsView.step_up_with_code` says when to offer it. The code is looked at once the password is right.

## Signing in with a second factor

A correct password from a user who holds a usable TOTP answers a pending sign-in, not a session ([Pending sign-ins](configuration.md#pending-sign-ins) gives the ticket's rules). The ticket's `methods` list the second steps the user may take:

- `totp`: `SignInWithCode` (`authLoginCode`) takes a code.
- `passkey`: `SecondFactorPasskeyBegin` and `SecondFactorPasskeyFinish` (`authLoginSecondPasskeyBegin` and `authLoginSecondPasskeyFinish`) take a passkey assertion.
- `recovery_code`: `SignInWithRecoveryCode` (`authLoginRecoveryCode`) takes the recovery code, described below.

Each wrong code counts against the account in the code's own failure record, before the code is compared. After 100 consecutive failures the authenticator app is locked for that account on every browser it does not know, as a password is. A [known browser](configuration.md#known-browsers) counts its own wrong codes, up to ten. A locked authenticator app comes back only bound again: a new enrolment through `FinishTOTP`, whose proof is a code of the old app and so comes from a known browser, or the enrolment a recovery-code sign-in leads to. The first refused second step of a ticket appends `second_factor_failed` to the [security log](security-log.md), because someone holding the right password failed it.

A record whose sealer key is gone cannot check any code. It answers 503 `auth_second_factor_unavailable`, is logged at ERROR and counts as no failure. The user's way back is the recovery code, an admin's reset, or a temporary password issued with `ResetSecondFactor`.

While authenticator apps are on, a record that cannot be read, or that no browser can answer together with the password, because each is locked for the other kind of browser, stops the ordinary password beside it from counting as a way to sign in. A temporary password counts only while its sign-in can be finished: when it was issued with `ResetSecondFactor`, or a passkey, a readable code or a recovery code can pass its second step. A change that would leave the user nothing else, such as removing their last passkey or their single sign-on link, answers 409 `auth_last_method`. `Service.UsableMethods` counts the same way, so your app's own check before a settings change sees it too. A user who still has a passkey can remove the record with it and enrol the app again. The owner's [break-glass path](identity.md#owners) counts the same way, except that a recovery code keeps it: without one, `Service.BreakGlass` lists that owner, and turning on single sign-on only is refused with `owner_needs_break_glass`.

## The recovery code

A user whose password sign-in asks for a second factor holds one recovery code, the saved recovery code of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) section 4.2.1.1. That is a password user with a usable TOTP, or, under `RequireSecondFactor`, with a usable passkey. The code holds 80 random bits, shown as `XXXX-XXXX-XXXX-XXXX` in [Crockford's base32](https://www.crockford.com/base32.html), and is stored only as a salted hash from the password hasher.

- A change that leaves such a user with no recovery code issues one. That is a `FinishTOTP`, the enrolment that ends a pending sign-in, and, under `RequireSecondFactor`, a passkey added from Account or a first password, one set after a temporary password and a kept passkey included. The answer of that change carries it once, in `recovery_code`.
- At a pending sign-in, `SignInWithRecoveryCode` accepts it in place of the lost factor and answers a new pending step that enrols a new authenticator app or passkey. Only that enrolment spends the code, deletes the lost TOTP, ends every other session of the user, binds the new factor and shows a new recovery code in `SignedInResponse.recovery_code`, all in one write. An abandoned recovery leaves the old code and the old TOTP in place.
- `RegenerateRecoveryCode` (`authRecoveryCodeRegenerate`) replaces it, with a proof of a current second factor.
- Each wrong code counts against the account in the recovery code's own failure record, before the code is compared, and 100 consecutive failures lock it for new browsers. A correct code clears that count, even when the enrolment after it is abandoned. On a known browser both count on it instead, up to ten. A locked code comes back only as a new one, from `RegenerateRecoveryCode`, which ends the lock.
- On input, dashes, spaces and letter case do not matter, `O` reads as `0`, and `I` and `L` read as `1`. A value holding any other character is refused as malformed and is not counted.

A passkey-only user gets no recovery code, since no step accepts one without a password. If they lose the passkey, an admin takes it away and opens the way back ([A lost phone](#a-lost-phone)). An owner is never passkey-only: it keeps a password and, under `RequireSecondFactor`, an authenticator app or a recovery code ([Break-glass sign-in](identity.md#break-glass-sign-in)). NIST section 4.2.1 allows such a method when the service documents its risk analysis. Here an admin hands the secret over by hand, and it lives 24 hours by default. It is spent when a correct entry opens the next step, and its issue is logged and can be notified. Ask passkey-only users to set up another way to sign in that your rules allow, with any second factor it needs, so that losing the passkey leaves them a way in.

## Requiring a second factor

`Rules.RequireSecondFactor` makes every password sign-in prove a second factor, or bind one first. It needs `Config.TOTP` or `Rules.Passkeys` set: `account.New` and every operation refuse it with neither factor wired, as a `*RulesError` for `RequireSecondFactor` whose reason names what is missing. `Service.CheckRules` refuses it whenever authenticator apps are unwired or off, since an owner needs one while the provider or the proxy is down.

- A user who holds no second factor reaches the enrolment step at their next password sign-in, from a [known browser](configuration.md#known-browsers) only, one on which they signed in or stepped up since the account's last reset, new password, or change of owner flag, enabled state or the right `users`. The browser that changed the password stays known, and so does a known browser that set a first one. From a new browser, step 1 answers 403 `auth_second_factor_required` with reason `enrol_needs_known_device`. A stolen password then cannot bind the thief's own authenticator, and the person asks an admin for a temporary password.
- A user who holds a recovery code and no authenticator app or passkey is asked for the code at the second step instead, from any device (`Methods` `["recovery_code"]`), and the code leads to the enrolment, as a recovery does ([The recovery code](#the-recovery-code)).
- Setup, invite acceptance and registration by password create the account only when the second factor is bound, so an abandoned enrolment leaves nothing behind.
- A single sign-on meets the rule as it is, an owner's included ([The provider's second factor](identity.md#the-providers-second-factor)).
- Before your settings screen saves the rule on, call `Service.CheckSecondFactorReady` inside that write, with its `Tx`. It refuses with `auth_recent_auth_required`, reason `full_sign_in`, unless the admin's last full sign-in is within `Rules.RecentAuth`, and then with reason `enable_without_second_factor` unless the admin making the change holds a usable second factor.
- The first session verification, sign-in or sweep after `Config.Rules` answers the rule on applies it in one store write that records it, and that write deletes every session whose sign-in proved no second factor: a password sign-in with no second step (`access.Session.MultiFactor` false). Each user's ended sessions get one `user_sessions_revoked` entry whose `Detail` is `second_factor_rule`, and turning the rule off again restores none. While an enabled owner lacks the break-glass path, that write keeps the rule off and logs an ERROR naming the owner, and the next sweep retries ([Break-glass sign-in](identity.md#break-glass-sign-in)). A passkey sign-in, a password sign-in finished by a code, a passkey or an enrolment, and a single sign-on keep their sessions. A sign-in begun before the change meets the rule in force when it finishes, and one that proved a single factor stores no session once the rule is applied and is refused `auth_second_factor_required`; a step-up keeps its session's record.
- With the rule off, a password sign-in still asks for a usable TOTP the user holds, offering a passkey or recovery code it holds beside it.
- With the rule off, whoever removes their authenticator app loses the recovery code with it, since no sign-in asks for that alone. A new app brings a new code.

## The admin's reset

`ResetSecondFactor` is for a lost phone whose passkeys are still the user's. It deletes the user's TOTP record and recovery code, ends their sessions, drops their pending sign-ins ([Pending sign-ins](configuration.md#pending-sign-ins) says what a drop leaves), clears both locks and appends `second_factor_reset`. The password, passkeys and API keys stay. It also withdraws every open invite they gave.

While `Rules.RequireSecondFactor` is on, it refuses with `account.ErrResetLeavesEnrolment` a user it would leave a password and no usable passkey, even a password that rests under the single sign-on mode. No browser could bind that user's next second factor, since the reset makes every browser a new one for it, the lost phone's own included. Issue a [temporary password](#the-temporary-password) with `ResetSecondFactor` set instead: it opens the enrolment on any browser. A user whose methods rest under the single sign-on mode signs in through the provider until the mode changes.

After a reset, only a browser on which the user signs in again may bind their next second factor, whatever setting changes later. The lost phone's browser may only if somebody signs in on it again with the password, so the user also changes the password if the phone could hold it.

- It runs only for an `account.OutOfBand` caller, such as your admin socket. Any other actor, an admin's session or a key with `users` included, is refused with a `*PolicyError` whose reason is `out_of_band_only` before anything is read, whatever your `Policy`, because erasing a factor over HTTP removes its holder's protection without their proof. No HTTP route serves it.
- Your `Policy` still decides `OpResetSecondFactor` for the out-of-band caller, and the user that caller names may be an owner.
- A person removes their own second factor from Account with a current factor.
- A user holding neither record answers `ErrNotFound`, and nothing is written.

This is the server's own command. In the app an admin has [a button](#a-lost-phone). To help an owner who lost everything, issue a temporary password with `ResetSecondFactor` set.

## The temporary password

An admin makes a user, or lets one back in, with a temporary password, and hands it to the person. There are two ways to one:

- **The admin's button.** `GiveTemporaryPassword` (`authAdminTemporaryPassword`, `adminTemporaryPassword(id)` in the browser client) helps somebody who forgot their password. It takes a session with the right `users` that signed in fully within `RecentAuth`, and the password is valid for a day. The second factor stays, and what the person holds is asked, a passkey too. An owner is refused, somebody who has `users` is helped by an owner alone, and an admin helps nobody with a right they do not have themselves. Somebody whom the SSO mode sends through the provider is refused (`auth_sso_only`), since a password would be of no use to them, and so is somebody who is [managed at the provider](identity.md#accounts-managed-at-the-provider) alone. Whoever had a password or a passkey before they were linked gets one. The person's API keys stay.
- **The button for a lost phone.** `RemoveFactors` (`authAdminFactorsRemove`, `adminRemoveFactors(id, lost)`) takes away what somebody has lost and opens the way back in the same write ([A lost phone](#a-lost-phone)).
- **The server's command.** `SetTemporaryPassword` runs only on the admin channel. It helps an owner too, and somebody who lost everything (`ResetSecondFactor`).

Each answers the password once. Whoever gave it knows it, so one from an admin works only while that admin may still give it ([Using it](#using-it)). The person enters it on the ordinary sign-in form, and the sign-in answers a pending step that sets their own credential, never a session.

The secret is 16 characters of Crockford's base32, shown as `XXXX-XXXX-XXXX-XXXX`: 64 random bits and the low 16 bits of their CRC-32. The check protects nothing. It lets the sign-in screen recognise a temporary password without asking the server. It lives 24 hours by default and 7 days at most.

### Which way for which loss

| The user lost | The way back |
| --- | --- |
| The password, or a stranger locked it | A temporary password. The authenticator app, the recovery code and the passkeys stay, and the sign-in asks for one of them. |
| The authenticator app | Their recovery code at the sign-in. Without one, an admin takes the app away ([A lost phone](#a-lost-phone)). |
| The only passkey, or everything | An admin takes it away in the same place. An owner is helped by the server's command alone, by a temporary password with `ResetSecondFactor` set. It deletes the authenticator app, the recovery code and every passkey. |

### A lost phone

The page of a person in your list of people shows `adminUserFactors(id)` (`authAdminUserFactors`): the authenticator app, whether there is a recovery code, and each passkey with its name and last use. The admin ticks what is lost and presses one button, `adminRemoveFactors` (`authAdminFactorsRemove`).

- **What it takes** is what the admin ticked. What the person still has stays, and is asked for on the way back, a recovery code too. So tick the code as well when it is lost.
- **What ends** is every sign-in, every known browser and the password, so whoever has the phone has nothing. API keys and open invitations stay ([What a new password leaves alone](configuration.md#what-a-new-password-leaves-alone)).
- **The way back** is a link by [mail](mail.md) to the confirmed address, good for 24 hours. The answer says `mail` then, and there is nothing to hand over. Without mail, for an address nobody confirmed, or for somebody who is linked to a provider too, the answer has a temporary password.
- **When the mail never comes,** the list of people says `no_way_in` beside the person, and `link_mail` how the mail is doing. The same button with nothing ticked opens the way once more, and the link from before ends. When too many mails wait already, the button answers `mail_busy` and takes nothing away.

It takes a recent full sign-in, and refuses whom `GiveTemporaryPassword` refuses. Whoever presses it can get into the account, so say that beside the button. The person hears of it by mail, and the security log has `second_factor_reset` and `passkey_removed` with the admin's name.

Somebody with a passkey alone and a confirmed address gets such a link and no temporary password while the app sends mail: `GiveTemporaryPassword` answers `link_only`.

### Issuing

- `SetTemporaryPassword` runs only for an `account.OutOfBand` caller, such as your admin socket, which crosses no network. Any other actor is refused with a `*PolicyError` whose reason is `out_of_band_only` before anything is read, whatever your `Policy`, and no HTTP route serves it. The user that caller names may be an owner.
- Your `Policy` decides both: `OpGiveTemporaryPassword` for the admin's session and `OpSetTemporaryPassword` for the out-of-band caller.
- Issuing replaces any earlier temporary password, clears the user's password, ends their sessions and the locks of what it clears, and drops their pending sign-ins. API keys and open invites stay. The second factor stays, with any lock it holds, unless `ResetSecondFactor` is set: that deletes the TOTP record, the recovery code and the passkeys.
- An issue that keeps a second factor nobody can pass is refused with `account.ErrSecondFactorUnusable` and clears nothing: the authenticator app and the recovery code are each absent, unreadable, or locked while the account knows no browser, and no passkey is usable. Issue it with `ResetSecondFactor`.
- Under `account.SSOOnly`, an unlinked account other than an owner's keeps its password, TOTP and recovery code, which are dormant, with any lock they hold. `ResetSecondFactor` still deletes the second factor and the passkeys. Such a temporary password is marked dormant, and its one use is the admin link ([Identity and single sign-on](identity.md#linking-with-an-admins-consent)): password sign-in answers it as a wrong password. A change that brings the account's local methods back withdraws it in the same transaction and logs `temporary_password_withdrawn`: re-enabling an owner, `SetOwner` making it an owner, and `ApplySSO` loosening the mode.
- Under `SSOForLinked` and `SSOOnly`, a linked account other than an owner's is refused with `account.ErrSSOLinked`, which matches `ErrSSOOnly`, because it signs in only by single sign-on. For an identity that changed hands, use `AdminRelinkOIDC` ([Unlinking](identity.md#unlinking)), with `ResetSecondFactor` set when the account goes to somebody else, who cannot pass the old holder's second factor. Switch such an account off before, and on again after it: that ends the old holder's API keys and invitations, which stay otherwise. Under `SSOOnly` the old holder's password stays asleep beside the new link and works again once you allow passwords. So on that day switch the account off first, change the mode, give a temporary password, which takes the place of the old one, and switch the account on again.
- A disabled owner is helped as an owner under every mode, linked or not, so that the account can be enabled again.
- An issue for the sign-in form whose next step could offer no method is refused with `account.ErrNoUsableMethod` and clears nothing. That is while `RequireSecondFactor` is on and nothing can be enrolled. Change the rules first.

`IssuedTemporaryPassword.HTTPSOrigin` is `Rules.HTTPSOrigin` as the issue read it: show it with the secret where your app prints one on the server, so the holder signs in on the HTTPS address. The route's answer has no such field, since its page is on that address already.

### Using it

- The sign-in form checks a live temporary password first, normalised as a recovery code is. A correct one is spent when it opens the pending step that follows, so it opens that step only once. Where the kept second factor is locked for this kind of browser, known or new, the sign-in answers `no_usable_method` and spends nothing: use a browser of the other kind, or issue again with `ResetSecondFactor`. The same answer comes where the only second factor is a passkey of another address than the page's, such as when the app is opened by its IP address: open it at the address the passkey belongs to, or issue again with `ResetSecondFactor` on the server.
- For a user who kept a second factor, the pending step that follows is `second_factor`, on a remembered browser too. A kept passkey is asked whatever `RequireSecondFactor` says. A code or a passkey opens the set-credential step. A recovery code opens it as well. The code is then spent by the finish: a chosen password is written only with a newly enrolled second factor, under either setting of `RequireSecondFactor`, and a passkey registered in its place is enough by itself and issues no new recovery code.
- The set-credential step offers `password` and, to anyone but an owner, `passkey`, each only where it may be set and used. `SetCredentialPassword` (`authLoginSetPassword`) checks the chosen password as every password write does, and refuses the temporary password itself with reason `is_temporary_password`. Every check reads the chosen password NFC-normalised, as it is hashed, so a spelling with other code points for the same characters, such as U+212A KELVIN SIGN for `K`, is refused as the temporary password too. `SetCredentialPasskeyBegin` and `SetCredentialPasskeyFinish` register a passkey instead.
- The step writes the new credential, ends every session of the account and signs nobody in. The issue ended the sessions before it, and somebody with a passkey or a linked single sign-on account can have signed in since. Their passkey and their link stay, and so do all API keys and open invites. Remove what the person does not know. The step answers `account.CredentialSet` (`credential_set` on the wire) with no session and no cookie, and the person then signs in with the new credential as anyone does, its second factor included. The credential is the account's from that write, so a person who leaves before signing in signs in with it later.
- The pending step is one grant. Its finish, a new issue, `SetPassword`, a change of the owner flag or the enabled state, and one that gives or takes `users` each end every copy of its ticket, a request already under way included: such a copy answers 403 `auth_token_invalid` and sets nothing. A temporary password an admin gave with `GiveTemporaryPassword`, and the step it opened, work only while that admin may still give the user one: not when the admin loses `users`, and not when the user gets a right the admin does not have. Both end for good when the user is disabled, and with whatever may take the admin's account back from somebody: the admin is disabled or deleted, sets, replaces or removes one of their sign-in methods, gets a temporary password, uses or replaces a recovery code, ends their other sessions or one of them, moves to single sign-on, or has a session ended by a second-factor rule that was switched on. A user promoted after the issue therefore finishes no recovery with rights beyond those of whoever helped them.
- Under `RequireSecondFactor`, a user who passed a kept second factor needs no new one. For anybody else the chosen password is written only with the second factor the next step enrols, and that enrolment's finish answers `CredentialSet` with the recovery code it issued in place of a session. An abandoned enrolment leaves the account with no password, and the person needs a new temporary password.

### Keeping it off plain HTTP

A temporary password sent over plain HTTP is refused before it is read, as every credential is, so it is neither verified nor spent; but it has crossed the network in clear. A sign-in screen served over plain HTTP offers no password entry and says the app needs HTTPS ([HTTPS only](plain-http.md#what-the-screens-learn)). `looksLikeTemporaryPassword` lets a screen refuse to send a value it recognises as a temporary password from any page, with copy such as "If this is your password, sign in on `https://<host>`." and no way to send it anyway.

The recogniser catches the displayed form anywhere in the value, a 16-character run whose check passes, and any value one edit from a temporary password. Measured on random passwords, it also takes about one 15- or 16-character password in 200 for a temporary one, and about one in 1,000 at 128 characters. It takes one diceware passphrase in 500 at four words and one in 150 at seven. Those hold two four-letter words in a row between two words of four letters or more, such as "tree bird fish wolf".

It does not catch a value two or more edits away, such as a dashed secret with two characters dropped from different groups, or one typo in the undashed secret inside other text. A client that is not a browser can also send the secret anyway. Type a temporary password only on the HTTPS address.

One request at a time verifies a name's temporary password, so two correct entries get one sign-in. If somebody else used a temporary password and set a credential with it, issue a new one with `ResetSecondFactor` set, which removes the password, the passkeys and the authenticator app they set up. Three things stay, so look at each and take away what the person does not know: the link to the login service, the API keys and the open invitations. For a link that is not theirs use `relink-oidc` in place of the temporary password. Switching the account off and on ends all API keys and invitations at once.

## Changing the key

`sealed.RunRotateKey` is the command that gives your app a new key. It runs on the server while the app is stopped, and each part of the app that keeps sealed values takes part with a hook. `account.ResealHook` is the one of access:

```go
code := sealed.RunRotateKey(ctx, sealed.RotateInput{
	KeyFile: keys,
	Hooks:   map[string]sealed.ResealHook{"access": account.ResealHook(store)}, // and one for each other part
}, args, os.Stdout, os.Stderr)
```

- **It seals each authenticator app's secret again** under the new key, each in a write of its own. Nobody has to set up anything anew, and a code that was used stays used.
- **It names what no key opens** by its user, such as `access/totp/7`. That person recovers with their recovery code, an admin's reset, or a temporary password issued with `ResetSecondFactor`.
- **It can stop and run again.** What is under the new key already is left alone.
- **The old key goes a day later or more,** with `sealed.RetireKey` in the running app. `account.PendingCount` is the count of access for it.
- **Leave no part out.** What a part without a hook has sealed no longer opens once the old key is gone. The settings of `sqlitestore` have no hook yet, so an app that keeps secrets there offers neither command until they do.

The lasting keys of the login service are not in the hook. access seals one again when it asks about its person next, within the hour while they use the app. Where the login service could not be reached when your app started, it can ask only once it is back, so let the old key go after that. Somebody who was away in between signs in there once more. [sealed, Rotating keys](https://github.com/cplieger/go/blob/dev/core/sealed/docs/rotation.md) has the exit codes and what happens when the command breaks off.

## When the key file is gone

This is about an app that started without its key. While it still runs with its key, put the file back before you stop it ([The key file is gone while the app runs](server-commands.md#the-key-file-is-gone-while-the-app-runs)).

A disk can be late at one start, so an app makes no new key while something is sealed. `accessdb` names what only the key opens, the secrets of the authenticator apps and the lasting keys of the login service, so [`Set.CheckKey`](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/key.md) of `sqlitestore` counts them with everything else that your app has sealed. It also knows the key file of another installation (`Foreign`) and, from v1.0.0-dev.52 on, one from before the last change of the key (`Newer`). While something is sealed, start without the key file, and tell the owner its path. They stop the app, put the app's own key file there and start it again. A file moved into its place while the app opens another one there can be lost. For that time set `Away` in `Config.TOTP` in place of its `Sealer`, and give `oidc.Config.LastingKeys` a sealer of `sealed.NewEphemeral`:

```go
TOTP: account.TOTPConfig{Away: true, Issuer: "Notes"},
```

Leave neither out. Without `LastingKeys` the API keys of people whom the login service has let go would work again. An empty `Config.TOTP` does not let whoever has an authenticator app in by the password alone either, but access then takes authenticator apps for something your app does not offer. Under `RequireSecondFactor` it refuses to start when passkeys are not wired, and logs that no owner has a way in when they are.

**Until the key is back:**

- Passkeys, API keys and passwords without a second factor work as before. The API keys of people whom the login service manages alone go on for a week.
- Whoever has an authenticator app signs in with a passkey. A code of the app answers `auth_second_factor_unavailable`, and nothing counts against the person.
- Nobody can set up an authenticator app, since the next start could not open it. So the recovery code is offered only where a passkey can be set up after it, and that gives the old app up for good. Unless your app requires a second factor, the password alone then opens the account until the person sets up a new app. So wait if the file may come back.
- An owner who has no passkey and cannot set one up with their recovery code, as in an app opened by its IP address, needs the server: put the file back, or make a new key there with [`new-key`](server-commands.md).
- A temporary password is refused with `ErrSecondFactorUnusable` or `ErrNoUsableMethod` for somebody it would lead nowhere. With `ResetSecondFactor` it helps where a password alone may sign in.
- Single sign-on needs its client's secret, which most apps keep sealed too. Where it still works, a person signs in there once more within a week, since access lets a lasting key go that does not open.

**When the owner gives the old key up,** make a new one, tell the store with `Set.NewKey`, and start with it. Nothing has to be deleted. Each person with an authenticator app signs in with a passkey and removes the app before they set up a new one, or signs in once with their recovery code and sets it up there. `Service.ResetSecondFactor` helps whoever has neither, and leaves their password, passkeys and API keys. Where it answers `ErrResetLeavesEnrolment` or `ErrOwnerNeedsBreakGlass`, give them a temporary password with `ResetSecondFactor` instead, which takes their passkeys too.

**When the old file turns up later,** keep it. A version of `core/sealed` that has `KeyFile.TakeBack` takes its key in beside the new one. The command of [Changing the key](#changing-the-key) then seals what the hooks hold under the new key, and every authenticator app that nobody has replaced works again.

## Notifications

NIST SP 800-63B-4 section 4.6 requires telling the account's holder when an authenticator is bound, when an account is recovered and when a recovery code is replaced, and the security standard's [rule 6.8](app-security-standard.md#recovery) adds a single sign-on link or unlink, a key's creation or rotation, and an end of the person's sessions or account by someone else; ASVS 5.0 V6.3.7 adds a change of the username. With [mail](mail.md#a-note-after-a-change), access sends a note to the confirmed address (`User.ConfirmedAt`). Without it access sends nothing: the security log is the local record, and `Config.OnEvent` is where an app with another channel, such as a push service, sends the notice. These are the kinds:

- `password_set`, `password_changed`, `password_removed`
- `totp_added`, `totp_replaced`, `totp_removed`
- `passkey_added`, `passkey_removed`
- `recovery_code_issued`, `recovery_code_used`, `recovery_code_replaced`
- `second_factor_reset`
- `temporary_password_set`, `temporary_password_used`, `temporary_password_withdrawn`
- `password_link_used`
- `user_renamed`, to the address from before, also when the person changed it
- `oidc_linked`, `oidc_unlinked`
- `key_minted`, `key_rotated`
- `password_attacked`: somebody tries passwords on the account. Nothing was changed by it, so say that, and which ways in stay open
- `user_sessions_revoked`, `session_revoked`, `user_disabled` and `rights_changed` when someone other than the person caused them: the entry's `Actor.UserID` is another user's, or `Actor.OutOfBand` names the admin channel, or the entry is the `user_sessions_revoked` whose `Detail` is `second_factor_rule`, which an owner's change of the rule caused. A change that gives or takes `users` ends every session of the person and names them in its own entry, with no `user_sessions_revoked` beside it. Compare the actor with the entry's `UserID`: an entry whose actor is the person needs no notice, and neither does one with no actor that the person's own sign-in journals, such as the end of a session past `Rules.MaxSessionsPerUser`, or `rights_synced`, whose sessions the person's own single sign-on sign-in ends.

A webhook that a person has set up for these notices stops at `user_disabled`, `user_deleted`, `temporary_password_used` and `password_link_used`, until they switch it on again ([rule 6.11](app-security-standard.md#recovery)).

An app with no channel does not meet NIST SP 800-63B-4 section 4.6.
