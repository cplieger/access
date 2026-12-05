# Second factors and temporary passwords

This page explains authenticator-app codes, the recovery code, `RequireSecondFactor`, the admin's reset and the temporary password. Read it before you wire TOTP or choose how users recover an account.

A second factor is a passkey, or a time-based one-time password from an authenticator app: TOTP, [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238). A password sign-in asks for one when the user holds an authenticator app. Under `RequireSecondFactor`, every password sign-in proves a held code or passkey, or binds one first. Passkey sign-ins and single sign-on never ask, since a passkey is already two factors and the identity provider owns the second factor of a single sign-on.

## Setting up TOTP

TOTP is optional. Set `account.Config.TOTP` to wire it, and leave it zero to offer no authenticator apps:

```go
totpSealer, err := access.NewSealer(loadKey("totp.key")) // its own persisted key, shared with no other Sealer
if err != nil {
	log.Fatal(err)
}
cfg.TOTP = account.TOTPConfig{Sealer: totpSealer, Issuer: "My App"}
```

- `Sealer` seals each user's TOTP secret before your store sees it. Keep its key ring for the life of your store, because a secret no key opens cannot check a code.
- `Issuer` is the app's name in the authenticator app. `account.New` refuses an issuer that holds a colon, a sealer with no key, and a value with only one of the two fields set.
- `Rules.DisableTOTP` turns enrolment and the code step off at run time. A stored record is kept and counts as absent until the switch is off again.

The `totp` package does the arithmetic on Go's standard library. A code is six digits from HMAC-SHA-1 over a 30-second step, and a 20-byte secret is drawn for each enrolment. A code from the step before or after the current one is accepted, so one code works for up to 90 seconds. Each accepted code moves the record's `LastStep`, so the same code, or an older one, never works twice.

## Enrolling from a session

The Account screen enrols an authenticator app in two calls, because the person scans a QR code between them.

1. `BeginTOTP` (`authTOTPBegin`) draws a secret and answers it as an `otpauth://` URI for the QR code, as base32 text to type in, and a ticket. A user holds one enrolment ticket at a time, so a new `BeginTOTP` replaces the earlier one ([In-flight entries](configuration.md#in-flight-entries)).
2. `FinishTOTP` (`authTOTPFinish`) takes the ticket and a code from the app, and stores the record.

Enrolling needs a full session signed in within `Rules.RecentAuth`, a secure request and a password on the account. A user with no password gets `ErrPasswordRequired`, answered 403 `auth_forbidden` with reason `totp_needs_password`, because the code is the second factor of a password sign-in. Replacing an existing authenticator app also needs a current code of the old one, sent as `current_code`.

`RemoveTOTP` (`authTOTPRemove`) needs a proof of a current second factor: a code, or a passkey assertion. A user cannot remove their last usable second factor while `RequireSecondFactor` is on. A record that is dormant, because TOTP is unwired or turned off, is removed under recent auth alone. `MethodsView.totp` tells the screen whether the record is `usable` and `removable`.

A user whose password sign-in asks for a second factor steps up with a code or a passkey, never with the password alone. `StepUpCode` (`authStepUpCode`) takes a code, and `MethodsView.password_step_up` tells `withStepUp` whether to offer the password.

## Signing in with a second factor

A correct password from a user who holds a usable TOTP answers a pending sign-in, not a session ([Pending sign-ins](configuration.md#pending-sign-ins) gives the ticket's rules). The ticket's `methods` list the second steps the user may take:

- `totp`: `SignInWithCode` (`authLoginCode`) takes a code.
- `passkey`: `SecondFactorPasskeyBegin` and `SecondFactorPasskeyFinish` (`authLoginSecondPasskeyBegin` and `authLoginSecondPasskeyFinish`) take a passkey assertion.
- `recovery_code`: `SignInWithRecoveryCode` (`authLoginRecoveryCode`) takes the recovery code, described below.

Turning `Rules.DisablePasswordLogin` on ends such a pending sign-in: its next step answers 401 `auth_token_invalid`, and the person signs in another way.

Each wrong code counts against the account in the code's own failure record, before the code is compared. After 100 consecutive failures the authenticator app is locked for that account in that trust context, as a password is. A correct code clears the count of its own trust context only. The person signed in another way re-enables it with `ReenableMethod`. The first refused second step of a ticket appends `second_factor_failed` to the [security log](security-log.md), because someone holding the right password failed it.

A record whose sealer key is gone cannot check any code. It answers 503 `auth_second_factor_unavailable`, is logged at ERROR and counts as no failure. The user's way back is the recovery code or an admin's reset.

## The recovery code

A user whose password sign-in asks for a second factor holds one recovery code, the saved recovery code of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) section 4.2.1.1. That is a password user with a usable TOTP, or, under `RequireSecondFactor`, with a usable passkey. The code holds 80 random bits, shown as `XXXX-XXXX-XXXX-XXXX` in [Crockford's base32](https://www.crockford.com/base32.html), and is stored only as a salted hash from the password hasher.

- A change that leaves such a user with no recovery code issues one. That is a `FinishTOTP`, the enrolment that ends a pending sign-in, and, under `RequireSecondFactor`, a passkey added from Account or a first password. The answer of that change carries it once, in `recovery_code`.
- At a pending sign-in, `SignInWithRecoveryCode` accepts it in place of the lost factor and answers a new pending step that enrols a new authenticator app or passkey. Only that enrolment spends the code, deletes the lost TOTP, binds the new factor and shows a new recovery code in `SignedInResponse.recovery_code`. An abandoned recovery leaves the old code and the old TOTP in place.
- `RegenerateRecoveryCode` (`authRecoveryCodeRegenerate`) replaces it, with a proof of a current second factor.
- Each wrong code counts against the account in the recovery code's own failure record, before the code is compared, and 100 consecutive failures lock it in that trust context. A correct code clears that context's count, even when the enrolment after it is abandoned.
- On input, dashes, spaces and letter case do not matter, `O` reads as `0`, and `I` and `L` read as `1`. A value holding any other character is refused as malformed and is not counted.

A passkey-only user gets no recovery code, since no step accepts one without a password. That user's recovery is an admin's temporary password, described below. NIST section 4.2.1 allows such a method when the service documents its risk analysis. Here an admin hands the secret over by hand, and it lives 24 hours by default. It is spent when a correct entry opens the next step, and its issue is logged and can be notified. Ask passkey-only users to register a second passkey, as the FIDO Alliance advises.

## Requiring a second factor

`Rules.RequireSecondFactor` makes every password sign-in prove a second factor, or bind one first. It needs `Config.TOTP` or `Config.Passkeys` set, and `Rules.HTTPSOrigin`, your app's HTTPS address. `Rules.Validate` refuses it with no HTTPS address; `account.New`, every operation and `Service.CheckRules` also refuse it with neither factor wired. Each refusal is a `*RulesError` for `RequireSecondFactor` whose reason names what is missing. A settings screen that offers the rule says it needs the HTTPS address first.

- A user who holds no second factor reaches the enrolment step at their next password sign-in, from a known device only: a browser whose device cookie a secure sign-in sealed. From a new browser, step 1 answers 403 `auth_second_factor_required` with reason `enrol_needs_known_device`. A stolen password then cannot bind the thief's own authenticator, and the person asks an admin for a temporary password.
- Setup, invite acceptance and registration by password create the account only when the second factor is bound, so an abandoned enrolment leaves nothing behind.
- Before your settings screen saves the rule on, call `Service.CheckSecondFactorReady`. It refuses with reason `enable_without_second_factor` unless the admin making the change holds a usable second factor.
- Sessions that exist when the rule turns on keep their life.

A deployment reached only over plain HTTP cannot use the rule, because enrolment needs HTTPS. Every way back, a reset or a temporary password included, ends at an enrolment that plain HTTP refuses. That is why the rule needs an HTTPS address: the check is only that one is declared, never that it answers. Each `auth_https_required` the rule causes logs a WARN that names it.

## Over plain HTTP

Under `PosturePerRequest`, the code step is allowed over plain HTTP, so a TOTP user on a plain-only network can still sign in. There the code stops a password reused from elsewhere or stuffed from a breach. It does not stop a reader on the network, who sees the session token in the very response the code earns. It is not the protected channel NIST SP 800-63B-4 section 3.1.4.2 requires, so treat a plain network as one whose observers you trust. Enrolment, the passkey step and the recovery-code step need HTTPS ([Plain HTTP](plain-http.md)).

## The admin's reset

`ResetSecondFactor` (`authAdminSecondFactorReset`) is for a lost phone whose passkeys are still the user's. It deletes the user's TOTP record and recovery code, ends their sessions and pending sign-ins, clears both locks and appends `second_factor_reset`. The password, passkeys and API keys stay.

- An admin, an API key with `ManageUsersScope` on a regular user, or an out-of-band caller such as an admin socket may reset. A key presenting the secret a rotation superseded is refused with `key_retiring`. Only another owner or an out-of-band caller resets an owner, and `SingleOwnerPolicy` allows the out-of-band caller only.
- Nobody resets their own second factor this way. They remove it from Account with a current factor, or a single owner uses the admin socket.
- A user holding neither record answers `ErrNotFound`, and nothing is written.

For a lost device that held passkeys, issue a temporary password with `RevokePasskeys` set.

## The temporary password

An admin makes a user, or lets one back in, with a temporary password. `SetTemporaryPassword` (`authAdminTemporaryPassword`) issues one and answers it once. The person enters it on the ordinary sign-in form, and the sign-in answers a pending step that sets their own credential, never a session.

The secret is 16 characters of Crockford's base32, shown as `XXXX-XXXX-XXXX-XXXX`: 64 random bits and the low 16 bits of their CRC-32. The check protects nothing. It lets the sign-in screen recognise a temporary password without asking the server. It lives 24 hours by default and 7 days at most, and one an API key issued expires no later than the key.

### Issuing

- An admin, an API key with `ManageUsersScope` on a regular user, or an out-of-band caller may issue one. Owners are issued one only by another owner or an out-of-band caller, and `SingleOwnerPolicy` allows the out-of-band caller only.
- Nobody issues one for themselves. The refusal's reason is `self_recovery`.
- Issuing is refused over plain HTTP, because the answer is a new secret. A plain-only network's way is the admin socket, as an out-of-band caller.
- Issuing replaces any earlier temporary password, clears the user's password, TOTP and recovery code, deletes their API keys and the links those keys issued, and ends their sessions, pending sign-ins and locks. `KeepKeys` keeps the keys, and `RevokePasskeys` also deletes the passkeys.
- Under `account.SSOOnly`, an unlinked account other than an owner's keeps its password, TOTP and recovery code, which are dormant. So does a disabled owner, which the mode does not count as an owner. Such a temporary password is marked dormant, and its one use is the admin link ([Identity and single sign-on](identity.md#linking-with-an-admins-consent)): password sign-in answers it as a wrong password, and over plain HTTP also cancels it. A change that brings the account's local methods back withdraws it in the same transaction and logs `temporary_password_withdrawn`: re-enabling the account, `SetOwner` making it an owner, and `ApplySSO` or `MigrateSSO` loosening the mode.
- Under `SSOForLinked` and `SSOOnly`, a linked account other than an owner's is refused with 403 `auth_sso_only` and reason `linked`, because it signs in only by single sign-on. For an identity that changed hands, use `AdminRelinkOIDC` ([Unlinking](identity.md#unlinking)).

The answer's `https_only` is true when the app also serves plain HTTP and `RequireSecondFactor` is on, password sign-in is off, or the SSO mode is `SSOOnly`. The secret then works only on the HTTPS address, except an owner's under `SSOOnly` alone, which also works over plain HTTP. It is one answer for the install, true for an owner's secret too, so it never tells which account is an owner's. Show the HTTPS address with the secret when it is. An app's admin socket reads the same fact from `Service.TemporaryPasswordHTTPSOnly`.

### Using it

- The sign-in form checks a live temporary password first, normalised as a recovery code is. A correct one is spent when it opens the pending step that follows, so it opens that step only once.
- The pending step that follows offers `password` and `passkey`. `SetCredentialPassword` (`authLoginSetPassword`) checks the chosen password as every password write does, and refuses the temporary password itself with reason `is_temporary_password`. Every check reads the chosen password NFC-normalised, as it is hashed, so a spelling with other code points for the same characters, such as U+212A KELVIN SIGN for `K`, is refused as the temporary password too. `SetCredentialPasskeyBegin` and `SetCredentialPasskeyFinish` register a passkey instead.
- The pending step is one grant. Its finish, a new issue, `SetPassword`, and a role, owner or enabled-state change each end every copy of its ticket, a request already under way included: such a copy answers 401 `auth_token_invalid` and sets nothing. A user promoted after the issue therefore finishes no recovery under the new role.
- Under `RequireSecondFactor`, the chosen password is written only with the second factor the next step enrols. An abandoned enrolment leaves the account with no password, and the person needs a new temporary password.
- Under `Rules.DisablePasswordLogin`, the form still accepts a live temporary password, and the next step offers only `passkey`. An app whose recovery verb issues a temporary password while password sign-in is off turns it back on with the issue, so the secret leads to a password.
- An issuer that is gone, disabled or no longer allowed to issue makes the secret fail as a wrong password, and the record is deleted. Over plain HTTP that deletion is a cancellation, logged as `temporary_password_used` with `plain` like the others below. One issued out of band has no issuer to check.

### A temporary password over plain HTTP

A plain sign-in that verifies a temporary password and cannot finish deletes it, because the secret has just crossed the network in clear. That happens for every account, an owner's included, under `RequireSecondFactor`, under `DisablePasswordLogin`, when your rules leave the next step no method, and while the pending sign-ins are full, so no place is free for the step that follows. It also happens for an account the SSO mode keeps dormant: every account but an owner's under `SSOOnly`, and a linked account other than an owner's under `SSOForLinked`. The answer is 403 `auth_https_required` with reason `temporary_password_exposed`, or a wrong-password answer for a dormant account. No SSO mode keeps an owner's local methods dormant, so under `SSOOnly` alone an owner's temporary password redeems over plain HTTP as it does on the default path. The log entry `temporary_password_used` carries `plain`, so an app with a notification channel can tell the account's holder. The deletion and that entry commit in the sign-in's own transaction. Over HTTPS a full list spends nothing: the sign-in answers 429 `auth_rate_limited` and the secret stays live, so filling the list cannot destroy issued secrets.

From the moment a plain sign-in finds the temporary password correct, `account` owes its cancellation, and it drops that debt only when a write that spends or cancels that exact secret commits. Every other end of the sign-in leaves the secret refused, on either transport: a store write that failed or rolled back, a write whose outcome is unknown (such as a file store whose directory sync failed after its rename), a failed reset of the failure count, a panic from the store, which still reaches your code, and a request context that ended. `account` then writes the cancellation again: at once in the same request, then at the account's next sign-in or admin link, at each sweep, and in `Shutdown`. The write that commits also appends the `temporary_password_used` entry with `plain`, with the time, address and user agent of the request that sent the secret, once per cancellation: a write that stored that entry and then reported an error is found again by its operation ID, never logged twice unless the log's cap removed that entry first. When nothing is left to cancel, because that entry is already stored, a new issue replaced the record or the account is gone, the write appends `temporary_password_reconciled` instead, and only its commit drops the debt, so a state the store published without confirming it durable is made durable before the secret stops being refused. A correct entry of the secret never signs in meanwhile: it writes the cancellation in its own transaction and answers `temporary_password_exposed`, the admin link included, or a backend error when that write fails too. Once the cancellation is written the secret answers as a wrong password, after a restart too.

The debt is held by the Service over your store, which is why `account.New` refuses a second live Service over the same store value: mount one Service on every listener. `Shutdown` first refuses new operations with `ErrServiceClosed`, then waits for the password sign-ins and admin links in flight, then writes every cancellation still owed. One account whose write keeps failing does not stop the others. Give its context the time an in-flight request and a store write need. One case is left: a store that accepts no write before the process stops, after which the restarted app finds the record live. When the request's write and its immediate retry both fail, the request logs one ERROR naming the account's user ID; a retry that succeeds logs nothing. A later retry that fails logs a WARN, naming the user ID at a sign-in of that name and no account in the sweep's; when `Shutdown`'s context ends first, it returns the context's error and logs one ERROR for each account still owed, saying its temporary password may remain live after a restart. Issue that account a new temporary password: the issue replaces any record, so the old secret is gone.

`StateResponse.temporary_password_https_only` tells a plain sign-in screen to keep the secret off the network. It is true on a plain request under `RequireSecondFactor`, under `DisablePasswordLogin` and under `SSOOnly`, the same three settings as the issue's `https_only`. It is one answer for the whole app, never for one account, so it does not tell a visitor which name is the owner's: it stays true under `SSOOnly`, though the server still honours an owner's entry over plain HTTP. The screen then offers no temporary-password entry, says the temporary password works only on the HTTPS address, and refuses to send a value `looksLikeTemporaryPassword` recognises. Its copy says "If this is your password, sign in on `https://<host>`." with `<host>` from `https_origin`, and offers no way to send it anyway. Under `RequireSecondFactor` the address is always set; under the other two settings `New` logs a WARN while `Rules.HTTPSOrigin` is empty, because the screen then has no address to link to.

The recogniser catches the displayed form anywhere in the value, a 16-character run whose check passes, and any value one edit from a temporary password. Measured on random passwords, it also takes about one 15- or 16-character password in 200 for a temporary one, and about one in 1,000 at 128 characters. It takes one diceware passphrase in 500 at four words and one in 150 at seven. Those hold two four-letter words in a row between two words of four letters or more, such as "tree bird fish wolf".

It does not catch a value two or more edits away, such as a dashed secret with two characters dropped from different groups, or one typo in the undashed secret inside other text. A client that is not a browser can also send the secret anyway. Type a temporary password only on the HTTPS address.

One request at a time verifies a name's temporary password, so two correct entries get one sign-in. A reader who replays a plain request at once on another connection can still win that race. If someone else redeemed a temporary password, issue a new one with `RevokePasskeys` set.

## Rotating the TOTP sealer key

1. Put the new key first in the sealer's ring, keep the old one after it, and restart.
2. Run `Service.ResealTOTP`. It re-seals each record under the first key, each in its own transaction, so a sign-in during the walk keeps its last step. Records the first key already opens are left alone.
3. Drop the old key and restart.

`ResealTOTP` stops at the first store error and returns it with the counts so far. A nil error means the walk reached the last record, and every record that existed then and opens is sealed under the first key. `unopenable` counts the records no key opens, each logged at ERROR with its user ID. A record written during the walk is sealed under the first key already, since every write seals under it. Those users recover with their recovery code or an admin's reset.

## Notifications

NIST SP 800-63B-4 section 4.6 requires telling the account's holder when an authenticator is bound, when an account is recovered and when a recovery code is replaced. access stores no address and sends nothing. The security log is the local record, and `Config.OnEvent` is where an app with a channel, such as email or a push service, sends the notice. Send one on each of these kinds:

- `password_set`, `password_changed`, `password_removed`
- `totp_added`, `totp_replaced`, `totp_removed`
- `passkey_added`, `passkey_removed`
- `recovery_code_issued`, `recovery_code_used`, `recovery_code_replaced`
- `second_factor_reset`
- `temporary_password_set`, `temporary_password_used`, `temporary_password_reconciled`, `temporary_password_withdrawn`

A `temporary_password_used` with `plain` set is the exposure notice. An app with no channel does not meet NIST SP 800-63B-4 section 4.6.
