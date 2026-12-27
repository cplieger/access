# Second factors and admin codes

This page explains authenticator-app codes, the recovery code, `RequireSecondFactor` and the admin code. Read it before you wire TOTP or choose how users recover an account.

A second factor is a passkey, or a time-based one-time password from an authenticator app: TOTP, [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238). A password sign-in asks for one when the user holds an authenticator app. Under `RequireSecondFactor`, every password sign-in proves a held code or passkey, or binds one first. Passkey sign-ins and single sign-on never ask, since a passkey is already two factors and the identity provider owns the second factor of a single sign-on; under `RequireSecondFactor` a single sign-on counts only on the provider's evidence of it ([Multi-factor evidence](identity.md#multi-factor-evidence)).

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

`RemoveTOTP` (`authTOTPRemove`) needs a proof of a current second factor: a code, or a passkey assertion. A user cannot remove their last usable second factor while `RequireSecondFactor` is on. A record that is dormant, because TOTP is unwired or turned off, is removed under recent auth alone. `MethodsView.totp` tells the screen whether the record is `usable` and `removable`. The screen can offer to remove and end all other sessions: `account.Removal.EndOtherSessions` (`end_other_sessions` in the body, `{ endOtherSessions: true }` in the client) ends every other session of the user in the removal's own write, so either both happen or neither does, and the session that removed it stays signed in.

A user whose password sign-in asks for a second factor steps up with a code or a passkey, never with the password alone. `StepUpCode` (`authStepUpCode`) takes a code, and `MethodsView.step_up` lists every method the request's client may step up with, by each step-up start's own admission, so the password only while no second factor is held and a code only while its record is unlocked for that device. A code is one factor, so its step-up sets the session's `StepUpTime` and keeps its `AuthTime`: it renews a recent sign-in and is never a full sign-in. Creating or rotating a key, applying a single sign-on mode, `CheckSecondFactorReady` and every app action guarded by `RequireRecentFullAuth` answer such a session `auth_recent_auth_required` with the reason `full_sign_in`, and `withStepUp` then offers the password, a passkey or single sign-on, never the code.

## Signing in with a second factor

A correct password from a user who holds a usable TOTP answers a pending sign-in, not a session ([Pending sign-ins](configuration.md#pending-sign-ins) gives the ticket's rules). The ticket's `methods` list the second steps the user may take:

- `totp`: `SignInWithCode` (`authLoginCode`) takes a code.
- `passkey`: `SecondFactorPasskeyBegin` and `SecondFactorPasskeyFinish` (`authLoginSecondPasskeyBegin` and `authLoginSecondPasskeyFinish`) take a passkey assertion.
- `recovery_code`: `SignInWithRecoveryCode` (`authLoginRecoveryCode`) takes the recovery code, described below.

Each wrong code counts against the account in the code's own failure record, before the code is compared. After 100 consecutive failures the authenticator app is locked for that account in that trust context, as a password is. A correct code clears the count of its own trust context only. A locked authenticator app comes back only bound again, which ends its lock in both trust contexts: a new enrolment through `FinishTOTP`, whose proof is a code of the old app and so comes from a browser where it is not locked, or the enrolment a recovery-code sign-in leads to. The first refused second step of a ticket appends `second_factor_failed` to the [security log](security-log.md), because someone holding the right password failed it.

A record whose sealer key is gone cannot check any code. It answers 503 `auth_second_factor_unavailable`, is logged at ERROR and counts as no failure. The user's way back is the recovery code or an admin code.

## The recovery code

A user whose password sign-in asks for a second factor holds one recovery code, the saved recovery code of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) section 4.2.1.1. That is a password user with a usable TOTP, or, under `RequireSecondFactor`, with a usable passkey. The code holds 80 random bits, shown as `XXXX-XXXX-XXXX-XXXX` in [Crockford's base32](https://www.crockford.com/base32.html), and is stored only as a salted hash from the password hasher.

- A change that leaves such a user with no recovery code issues one. That is a `FinishTOTP`, the enrolment that ends a pending sign-in, and, under `RequireSecondFactor`, a passkey added from Account or a first password. The answer of that change carries it once, in `recovery_code`.
- At a pending sign-in, `SignInWithRecoveryCode` accepts it in place of the lost factor and answers a new pending step that enrols a new authenticator app or passkey. Only that enrolment spends the code, deletes the lost TOTP, ends every other session of the user, binds the new factor and shows a new recovery code in `SignedInResponse.recovery_code`, all in one write. An abandoned recovery leaves the old code and the old TOTP in place.
- `RegenerateRecoveryCode` (`authRecoveryCodeRegenerate`) replaces it, with a proof of a current second factor.
- Each wrong code counts against the account in the recovery code's own failure record, before the code is compared, and 100 consecutive failures lock it in that trust context. A correct code clears that context's count, even when the enrolment after it is abandoned. A locked code comes back only as a new one, from `RegenerateRecoveryCode`, which ends the lock in both trust contexts.
- On input, dashes, spaces and letter case do not matter, `O` reads as `0`, and `I` and `L` read as `1`. A value holding any other character is refused as malformed and is not counted.

A passkey-only user gets no recovery code, since no step accepts one without a password. That user's recovery is an admin code, described below. An owner is never passkey-only: it keeps a password and, under `RequireSecondFactor`, an authenticator app or a recovery code ([Break-glass sign-in](identity.md#break-glass-sign-in)). NIST section 4.2.1 allows such a method when the service documents its risk analysis. Here an admin hands the code over by hand, and it lives 1 hour by default. It is spent when it is redeemed, and its issue and its redemption are logged and can be notified. Ask passkey-only users to set up another way to sign in that your rules allow, with any second factor it needs, so that losing the passkey leaves them a way in.

## Requiring a second factor

`Rules.RequireSecondFactor` makes every password sign-in prove a second factor, or bind one first. It needs `Config.TOTP` or `Config.Passkeys` set: `account.New`, every operation and `Service.CheckRules` refuse it with neither factor wired, as a `*RulesError` for `RequireSecondFactor` whose reason names what is missing.

- A user who holds no second factor reaches the enrolment step at their next password sign-in, from a known browser only (`Reservation.Trusted`, [Rate limiter](configuration.md#rate-limiter)). A known browser is one whose device cookie step 1 admitted and counted in its device bucket, and one past its account's `Trusted` window counts as new. Once the enrolment offer holds a method, step 1 from a new browser answers `account.ErrEnrolNeedsKnownDevice`, which matches `ErrSecondFactorRequired`: 403 `auth_second_factor_required` with reason `enrol_needs_known_device`. A stolen password then cannot bind the thief's own authenticator, and the person asks an admin for an admin code.
- A user who holds a recovery code and no authenticator app or passkey is asked for the code at the second step instead, from any device (`Methods` `["recovery_code"]`), and the code leads to the enrolment, as a recovery does ([The recovery code](#the-recovery-code)).
- Setup, invite acceptance and registration by password create the account only when the second factor is bound, so an abandoned enrolment leaves nothing behind.
- A single sign-on, an owner's included, needs the provider's multi-factor evidence that `Rules.OIDCMultiFactor` names, and with single sign-on wired and no claim named, single sign-on is off until you name one ([Multi-factor evidence](identity.md#multi-factor-evidence)).
- Before your settings screen saves the rule on, call `Service.CheckSecondFactorReady`. It refuses with `auth_recent_auth_required`, reason `full_sign_in`, unless the admin's last full sign-in is within `Rules.RecentAuth`, and then with reason `enable_without_second_factor` unless the admin making the change holds a usable second factor.
- The first session verification, sign-in or sweep after `Config.Rules` answers the rule on applies it in one store write that records it, and that write deletes every session whose sign-in proved no second factor: a password sign-in with no second step, or a single sign-on without `OIDCMultiFactor`'s evidence (`access.Session.MultiFactor` false). Each user's ended sessions get one `user_sessions_revoked` entry whose `Detail` is `second_factor_rule`, and turning the rule off again restores none. While an enabled owner lacks the break-glass path, that write keeps the rule off and logs an ERROR naming the owner, and the next sweep retries ([Break-glass sign-in](identity.md#break-glass-sign-in)). A passkey sign-in, a password sign-in finished by a code, a passkey or an enrolment, and a single sign-on with the evidence keep their sessions. A sign-in begun before the change meets the rule in force when it finishes, and one that proved a single factor stores no session once the rule is applied and is refused `auth_second_factor_required`; a step-up keeps its session's record.
- With the rule off, a password sign-in still asks for a usable TOTP the user holds, offering a passkey or recovery code it holds beside it.

## The admin code

An admin lets a person back in with an admin code, on the admin channel only. `IssueAdminCode` issues one and answers it once, for the admin to hand to the person alone, outside the app. The person types it on the app's code page, never in a password field, and needs no username.

The code is 24 characters of Crockford's base32, shown as `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`: 112 random bits and their CRC-8. access keeps only a SHA-256 digest of it under a fixed label, in memory, so a restart voids every live code. A typed code is checked by looking that digest up in the table, with no store read and no password hash. What an issue cleared stays cleared. A code lives 1 hour by default and 24 hours at most.

### Issuing

- It runs only for an `account.OutOfBand` caller, such as your admin socket, which crosses no network. Any other actor, an admin session or a key with `ManageUsersScope` included, is refused with a `*PolicyError` whose reason is `out_of_band_only` before any store call, whatever your `Policy`: an admin over HTTP never chooses, issues or receives another user's credential. No HTTP route serves it.
- Your `Policy` still decides `OpIssueAdminCode` for the out-of-band caller, and the user that caller names may be an owner.
- `AdminCodeOptions.Lost` is the admin's answer to what the person lost. The issue clears by that answer in one write, before the code is shown, whatever the stored SSO mode:

| `Lost` | Clears | Keeps |
| --- | --- | --- |
| `account.LostNothing` (`nothing`) | nothing, and no session ends | everything, and known browsers stay known |
| `account.LostSecondFactor` (`second_factor`) | the user's one TOTP and one recovery code, and every passkey, with their locks, every session and pending sign-in, and every browser's trust | the password, the API keys and the invites the account issued |
| `account.LostEverything` (`everything`) | what `second_factor` clears, the password, the API keys and the tokens they issued, the invites the account issued, and every earlier set-credential step | the API keys, the tokens they issued and the account's invites, with `KeepKeys` |

- Any other answer is refused with `account.ErrUnknownLost` before anything is read. A `TTL` below zero is `ErrTTLNegative`, and one above 24 hours is `ErrTTLTooLong`.
- The issue refuses a code whose answer would not be possible with `account.ErrAdminCodeUnredeemable`, and the refusal writes nothing. The issue clears inside its one write, then judges the answer on the account as that clearing leaves it and as an activation would leave it, at the page it prints the code for: `HTTPSOrigin`, or the relying party's pages while it is unset. The check is local: a link code's provider and proof are its recovery's ([Linking with an admin's consent](identity.md#linking-with-an-admins-consent)). A refusal rolls the clearing back. An answer is not possible in these cases:
  - a `nothing` code, or a `second_factor` code for an account that keeps its password, opens a password sign-in that cannot happen: the account holds no password, or your rules refuse it one (`Rules.DisablePasswordLogin`, or your `Rules.MethodUsable`).
  - that sign-in runs on the browser the redemption leaves a device cookie, which makes that browser eligible for the sign-in's known-browser admission (see [Rate limiter](configuration.md#rate-limiter) for known-browser admission). So a password locked for trusted browsers refuses it too, as does a second step whose every offered factor is an authenticator app or a recovery code locked for trusted browsers.
  - under `Rules.RequireSecondFactor` that sign-in must offer a second factor to give or enrol at the code's page. The break-glass check counts no passkey, so with TOTP off no answer gives an owner its path.
  - an `everything` code, or a `second_factor` code for an account with no password, opens a set-credential step that could offer no method. That happens while your rules refuse the account a password and no passkey can be set: for an owner, which sets no passkey there, while passkeys are off or `MethodUsable` refuses them, or when `HTTPSOrigin` is not a page of the relying party. Under `Rules.RequireSecondFactor`, a password also needs a method to enrol.
  - an owner that is disabled or waits for approval is enabled only while it keeps the break-glass path, so its code is refused when neither its credentials nor the code would give that path.
- The error's text gives the reason, then the answers whose step is possible, each judged on its own clearing, or says to change your rules first when none is. Match it with `errors.Is`.
- A link code is never refused as unredeemable, so it needs no password. While single sign-on is off, the issue still answers a link code, a relink still unlinks the account and ends its sessions, and the code's recovery start answers `auth_oidc_unavailable` until single sign-on is back.
- An account that is disabled or waits for approval still gets its clearing and a code, with a warning that the code redeems once the account is enabled with no other change. The code's kind and answer are judged on the account as enabled, so a disabled owner gets an owner's code. Clear a compromised account this way before you enable it. See [Redeeming](#redeeming) for the checks made when the code is used.
- A user holds one live code. A new issue replaces the older code once it commits, and one whose write may have committed without its code leaves the user none ([storage rule 10](storage.md#the-contract-rules)). The table holds 1,024 places, each a live code or an issue in flight, and a full table first drops its expired codes. With every place taken, an issue is refused with `account.ErrAdminCodesFull` and clears nothing.
- The code a user gets depends on the stored mode. An account whose local methods sign in gets a sign-in code. An unlinked account other than an owner's under `account.SSOOnly` keeps its local methods dormant, so it gets a link code, whose one use is to link a single sign-on identity ([Linking with an admin's consent](identity.md#linking-with-an-admins-consent)). A linked account other than an owner's under `SSOForLinked` and `SSOOnly` is refused with `account.ErrSSOLinked`, which matches `ErrSSOOnly`, because it signs in only by single sign-on. For an identity that changed hands, use `AdminRelinkOIDC` ([Unlinking](identity.md#unlinking)).
- A live `second_factor` or `everything` code counts as an owner's break-glass path while its answer is still possible ([Break-glass sign-in](identity.md#break-glass-sign-in)). A `nothing` code does not.

`IssuedAdminCode` holds what to show the admin once: the `Code`, its `ExpiresAt`, `HTTPSOrigin`, the `Lost` answer, whether it is a `Link` code, and the `Cleared`, `Kept` and `Warnings` lines to print after it. `HTTPSOrigin` is `Rules.HTTPSOrigin` as the issue read it: show it with the code, so the holder redeems it on the HTTPS address. The warnings name an account that is disabled or waits for approval, then either a sign-in code whose password sign-in would ask for no second factor under your rules, so a factor they do not offer counts as none, or API keys kept under `everything`. At most two print.

### Admin list code and locks

The admin user list shows a user's live code, its expiry and its `Lost` answer (`ListedUser.AdminCode`, the `admin_code` member) while all of these hold, each on the account as an activation would leave it:

- the code is unexpired and still current, under the user's recovery generation;
- its kind is still the one the stored mode gives the account, so a link code stops showing once its account is linked another way;
- its answer is possible under the current rules, at the page it was printed for, as [Issuing](#issuing) judges it;
- for an owner that is disabled or waits for approval, the enable would keep the break-glass path with the code ([Break-glass sign-in](identity.md#break-glass-sign-in)).

When any of them fails, the list shows no code, and a store failure while it judges fails the list read. A code the list shows is no promise that it redeems: a link code still shows while single sign-on is off, and a redemption reads the account again ([Redeeming](#redeeming)).

Beside the code, the list shows the account's locked methods (`ListedUser.Locks`), each with the trust contexts it is locked in ([Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks)).

### Redeeming

`RedeemAdminCode` (`authLoginAdminCode`, `POST /login/admin-code` with the body `{"code"}`) takes the code alone, over HTTPS only.

- On input, ASCII hyphens and spaces are dropped, ASCII letters read in either case, `O` reads as `0`, and `I` and `L` read as `1`. A value that is not a code, by its length, its characters or its CRC-8, is refused as `invalid_body` before the code is looked up, and is not counted. The body is read as every JSON body is ([HTTP handlers](configuration.md#http-handlers)): a body that is not one JSON value every reader sees alike is refused as `bad_body`, and a value that is not an object of the route's members as `invalid_body`.
- A wrong, expired or spent code answers 401 `auth_token_invalid`, the same refusal for each, as does a code its write refuses as a wrong one (below). Each such miss counts against the client's IP key, and past the limit it answers 429 `rate_limited`, while a code its use accepts never draws on the limit. See [Rate limiter](configuration.md#rate-limiter) for the admin-code miss limit.
- The route takes no name, so a flood of wrong passwords on the person's name never blocks it.
- A link code answers `{"sso": true}` and spends nothing, while single sign-on is off too, and counts as no miss. The page then posts the same code to the recovery start ([Linking with an admin's consent](identity.md#linking-with-an-admins-consent)). Once its account is linked another way, its recovery can no longer link. The code stays in the table until an issue replaces or voids it, a recovery's refusal for its kind deletes it, or a full table drops it once it has expired.
- A `second_factor` or `everything` code first takes a place in the table of pending sign-ins. A full table answers 429 with its retry time and spends nothing.
- Any other code is redeemed by one write, which reads the account again: it must be stored, enabled and not waiting for approval, with the code unexpired, the code's kind still the one the stored mode gives it, and its answer still possible. A change that ends a set-credential step, listed below, also ends a code issued before it. A code that fails there is answered as a wrong one and kept, so a try before an admin enables the account does not use it up. A code whose kind no longer fits is deleted there instead, so changing the mode back does not revive it. The write that redeems the code spends it, so of two requests with it at most one wins. Every other refusal, and a store failure before that write could commit, keeps the code. A store failure answers 503 `accounts_unavailable`, and once that write may have committed it spends the code too: the holder then needs a new code from the admin.
- A `nothing` code, or a `second_factor` code while the password stays, answers `{"sign_in": ...}` with the account's username. The person signs in with their password on this browser, which the redemption's device cookie makes eligible as a known browser. Under `RequireSecondFactor`, an account with no second factor goes on to enrolment. When your rules no longer let that account sign in with its password (`Rules.DisablePasswordLogin`, or your `Rules.MethodUsable`), the code is a miss: issue a new one, and the issue's refusal names the answers that still work.
- An `everything` code, or a `second_factor` code with no password left, answers the pending set-credential step below.
- A redeemed code leaves the browser a device cookie, which supplies no factor. See [Rate limiter](configuration.md#rate-limiter) for the device cookie a redemption leaves, and for the binding the set-credential step's later requests keep.
- An issue and a redemption of one user run one at a time. An issue that comes first makes the older code a miss, and a redemption that came first commits, and spends its code, before the issue clears anything. So of one code at most one grant commits, and a new issue's code always stays. The admin list and the break-glass check read the codes in memory, which follow each write right after it commits: in that moment they still show the older code after an issue, and still count a spent code after a redemption, also when its holder got an error.

### The set-credential step

- It offers `password` and `passkey`, each while your rules allow it: no password under `Rules.DisablePasswordLogin`, and an owner gets no passkey here, which would not keep its break-glass path. `SetCredentialPassword` (`authLoginSetPassword`) checks the chosen password as every password write does, and refuses the admin code itself, in any spelling the code page accepts, with reason `is_admin_code`. Every check reads the chosen password NFC-normalised, as it is hashed, so a spelling with other code points for the same characters, such as U+212A KELVIN SIGN for `K`, is refused as the code too. `SetCredentialPasskeyBegin` and `SetCredentialPasskeyFinish` register a passkey instead.
- The step ends signed in, as an invite's finish does: the code already proved the person. With `RequireSecondFactor` off, the password it sets signs in. A passkey set there counts as both factors and signs in.
- Under `RequireSecondFactor`, the chosen password is written only with the second factor the next step enrols, and that enrolment's finish answers `signed_in` with the recovery code it issued. An abandoned enrolment leaves the account with no password, and the person needs a new code.
- The pending step is one grant. Its finish, a `second_factor` or `everything` issue, `SetPassword`, a change of the user's role (by an admin, or by single sign-on's role sync), username or owner flag, and a disable each end every copy of its ticket, a request already under way included: such a copy answers 401 `auth_token_invalid` and sets nothing. A user promoted after the issue therefore finishes no recovery under the new role.

## Rotating the TOTP sealer key

1. Put the new key first in the sealer's ring, keep the old one after it, and restart.
2. Run `Service.ResealTOTP`. It re-seals each record under the first key, each in its own transaction, so a sign-in during the walk keeps its last step. Records the first key already opens are left alone.
3. Drop the old key and restart.

`ResealTOTP` stops at the first store error and returns it with the counts so far. A nil error means the walk reached the last record, and every record that existed then and opens is sealed under the first key. `unopenable` counts the records no key opens, each logged at ERROR with its user ID. A record written during the walk is sealed under the first key already, since every write seals under it. Those users recover with their recovery code or an admin code.

## Notifications

NIST SP 800-63B-4 section 4.6 requires telling the account's holder when an authenticator is bound, when an account is recovered and when a recovery code is replaced, and the security standard's [rule 6.8](app-security-standard.md#recovery) adds a single sign-on link or unlink, a key's creation or rotation, and an end of the person's sessions or account by someone else; ASVS 5.0 V6.3.7 adds a change of the username. access stores no address and sends nothing. The security log is the local record. An app with a channel, such as email or a push service, sends each notice from the log and retries it until it is sent, as rule 6.8 requires. `Config.OnEvent` only wakes that sender. Send one on each of these kinds:

- `password_set`, `password_changed`, `password_removed`
- `totp_added`, `totp_replaced`, `totp_removed`
- `passkey_added`, `passkey_removed`
- `recovery_code_issued`, `recovery_code_used`, `recovery_code_replaced`
- `admin_code_issued`, `admin_code_redeemed`
- `oidc_linked`, `oidc_unlinked`
- `key_minted`, `key_rotated`
- `user_sessions_revoked`, `session_revoked`, `user_disabled`, `role_changed` and `user_renamed` when someone other than the person caused them: the entry's `Actor.UserID` is another user's, or `Actor.OutOfBand` names the admin channel, or the entry is the `user_sessions_revoked` whose `Detail` is `second_factor_rule`, which an owner's change of the rule caused. A role change ends every session of the person and names them in its own entry, with no `user_sessions_revoked` beside it. Compare the actor with the entry's `UserID`: an entry whose actor is the person needs no notice, and neither does one with no actor that the person's own sign-in journals, such as the end of a session past `Rules.MaxSessionsPerUser`, or `role_synced`, whose sessions the person's own single sign-on sign-in ends.

An app with no channel does not meet NIST SP 800-63B-4 section 4.6.
