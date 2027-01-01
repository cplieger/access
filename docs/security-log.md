# The security log

`account` keeps an append-only log of the security changes it makes: sign-ins, credential and key changes, changes to accounts, and locks. Each entry is appended through the same transaction as the change it records, inside that operation's `Store.Update`, so the change and its entry commit together or not at all. A crash cannot keep one without the other, and an entry still names its actor after that session or key is deleted. Your store keeps the log through the `account.LogStore` role ([Implementing the store](storage.md#the-security-log)). The lines in your app's own log are another thing ([The lines in your app's log](log-lines.md)). The log is a local record, not a notification: [Notifications](totp.md#notifications) lists the kinds to send to an account's holder through `Config.OnEvent`.

## What an entry holds

An `account.LogEntry` holds:

- `Event`, the same `account.Event` that `Config.OnEvent` receives: its kind, the account it is about (`UserID`), the actor's IDs, the kind's own fields (method, the rights added and removed, session IDs, key or passkey ID), and `Seq`, the entry's position in the log.
- `Event.BrowserID` and `Event.NewBrowser`, at `signed_in` and `stepped_up`, and at a `password_set` or `passkey_added` in place of a temporary password or by a link, where it is always new, since the link has ended all from before: which of the [known browsers](configuration.md#known-browsers) it was, and whether the account did not know it before. So a page can say "a new browser", or since when the person has used this one. A `browser_forgotten` about one browser names it too.
- `At`, when the entry was appended, from the service clock at millisecond precision. `Event.At` is when the change happened. They come from separate clock reads, so they can differ slightly for any entry. Only a lock and `password_attacked` name an earlier moment in `Event.At`, the time of the lock or of the last try, as [failed sign-ins](#failed-sign-ins-and-locks) explains.
- `Class`, `change` or `session`, which retention counts separately.
- `ActorLabel`, `ActorUserAgent` and `ActorKeySuffix`: the acting session's label and user agent, or the acting key's label and suffix, read from the store in the same transaction. A sign-in's entries take the session it created. Renaming or deleting that session or key later leaves the entry unchanged.
- `IP`, the client address of the request that made the change. It is zero when the change has no request address: the background sweep, out-of-band calls, `Logout`, which takes only the token hash, an `AppendLog` entry with the zero `Actor`, and a principal your code built rather than `Authenticate`, for an operation that takes no `Client`.
- `Detail`, the text of an app's own entry. A library entry leaves it empty, except a `session_revoked` for a session a fresh sign-in replaced, which carries `signed_in_again`, one for a session that ended because a cookie from before its last change came back, which carries `old_cookie`, a `user_sessions_revoked` for the sessions the write applying the second-factor rule ended, which carries `second_factor_rule`, a `provider_withdrew`, which carries why, and a `browser_forgotten` for a browser that failed tries ended, which carries `failures`.

No entry holds a password, token, cookie, key or hash: no field of `LogEntry`, `Event` or `EventActor` has the type `masked.Secret` or `access.Hash`. `Username` and `ActorUsername` are what the subject and the actor were called when the entry was written, so an entry still names somebody who was renamed or deleted since. `FormerName` stands at `user_renamed` alone: the username until then. A program goes by the user IDs beside them. A store never reuses an ID, while a username can belong to somebody else later. The label is the one the user gave the session or key, as stored when the change ran, and the user agent is the value the session stored when it was created. Nothing else a caller sends enters a library entry: no name a failed attempt typed and no request header. Client IP addresses are stored, as `Session.LastIP` stores them, and [retention](#retention) bounds how long they stay.

## What is logged

Each operation appends its entries in the order it reports its events to `OnEvent`.

| Kind | Class | Appended by |
| --- | --- | --- |
| `user_created` | change | first-user setup (the owner), `CreateUser`, `AcceptInvitePassword`, `AcceptInvitePasskeyFinish`, a registration (`RegisterPassword`, `RegisterPasskeyFinish`, or the enrolment finish of a registration's pending sign-in), with no session when the account waits for approval, and an OIDC sign-in, an invite accepted by OIDC or `CreatePendingOIDC` that creates the account, which is linked from the start and gets no `oidc_linked` |
| `signed_in` | session | every full sign-in: password, the second step of a pending password sign-in (with `Method` password), passkey, OIDC (an invite accepted by OIDC included), `CreatePendingOIDC`, `LinkPendingOIDCByAdmin` (with `Method` oidc), first-user setup, `AcceptInvitePassword`, and a registration under `RegistrationOpen` (`RegisterPassword`, `AcceptInvitePasskeyFinish`, `RegisterPasskeyFinish`). A temporary password's replacement signs nobody in and journals none |
| `stepped_up` | session | `StepUpPassword`, `StepUpCode`, a passkey step-up and an OIDC step-up |
| `second_factor_failed` | session | the first refused proof of a pending sign-in's second step, a code (`SignInWithCode`), a passkey (`SecondFactorPasskeyFinish`) or a recovery code (`SignInWithRecoveryCode`), with `Method` the factor and, for a code or a recovery code, `Detail` the refusal's reason (`code_invalid`, `code_reused`, `method_locked`). Later refusals on the same ticket add nothing: the failure record counts them. A refusal after a correct password means someone else may hold it |
| `session_revoked` | session | `RevokeSession`, `Logout` when it ended a session, a request with a session cookie from before its last change (`Detail` `old_cookie`, and no actor, since nobody knows whether it was the person),  a sign-in that ends sessions past `Rules.MaxSessionsPerUser`, with one entry naming every session it ended, and a full sign-in that replaced the session its request presented, whatever account that session belongs to, in an entry of its own under that account ahead of any `MaxSessionsPerUser` entry, whose `Detail` is `signed_in_again` (`account.LogDetailSignedInAgain`), except when that session is the signing-in user's and the sign-in ended it with the others: a sync of rights that ended it names it in `rights_synced`, and the enrolment that completes a recovery-code sign-in in `user_sessions_revoked` |
| `browser_forgotten` | session | `ForgetBrowser`, or an admin's `ForgetUserBrowsers`, naming the sessions it ended with the browser; the latter for all browsers as `ForgetOtherBrowsers` does; `ForgetOtherBrowsers`, one for all the browsers it ended, after the `user_sessions_revoked` of their sessions; the sweep, for a [known browser](configuration.md#known-browsers) that ten failed tries in a row ended (`Detail` `failures`), which ends no session |
| `provider_withdrew` | change | an answer of the single sign-on provider, or a week without one, when it lets somebody in no more ([Is somebody still there](identity.md#is-somebody-still-there)). `Detail` is `refused`, `not_admitted` or `unreachable`, the entry names the sessions it ended, and nobody is its actor. The API keys and invitations of an account that the provider manages alone rest from then on, until its next sign-in through the provider, which has an entry of its own |
| `user_sessions_revoked` | change | `RevokeOtherSessions`, an admin's `ForgetUserBrowsers` of all browsers, `SetPassword`, an OIDC link that leaves the user's local methods dormant, `ApplySSO` for each account whose local sessions the new mode ends, and `SetOwner` removing an owner whose local methods the mode keeps dormant, and `AdminUnlinkOIDC`, `AdminRelinkOIDC`, `GiveTemporaryPassword`, `SetTemporaryPassword` and `ResetSecondFactor`, which end every session of the user, the enrolment finish after `SignInWithRecoveryCode`, which ends every session of the user but the one it creates, the step that writes the new credential after a temporary password, which ends every session made since the issue, and the write that applies `Rules.RequireSecondFactor` turned on, which ends every session whose sign-in proved no second factor, with `Detail` `second_factor_rule` (`account.LogDetailSecondFactorRule`) and no actor, each when it ended at least one session of the user. A change of rights that gives or takes `users`, a disable and a delete name the sessions they end in their own entry instead |
| `password_set`, `password_changed` | change | `SetPassword`: `password_set` when the user held no password, `password_changed` when one was replaced. `SetCredentialPassword`, and the enrolment finish that writes the password it staged, journal `password_set` by the user with no session |
| `password_removed` | change | `RemovePassword` |
| `totp_added`, `totp_replaced` | change | `FinishTOTP`: `totp_added` when the user held no TOTP, `totp_replaced` when the current code replaced one; `PendingTOTPFinish`'s `totp_added`, by the user in the session it creates, or with no session when it completes a temporary password's replacement |
| `totp_removed` | change | `RemoveTOTP`, `RemovePassword`, which deletes the TOTP the password had, and the enrolment finish of a recovery, which deletes the lost one |
| `recovery_code_issued` | change | a change that adds a password or a second factor and leaves the user with a password, a usable second factor and no recovery code: `FinishTOTP`, `PasskeyRegisterFinish`, `SetPassword`'s first password, and the pending enrolment finishes `PendingTOTPFinish` and `PendingPasskeyFinish` |
| `recovery_code_used` | change | the enrolment finish after `SignInWithRecoveryCode`, which spends the code, deletes the lost TOTP, ends the user's other sessions and binds the new factor in one change, by the user in the session it creates, before the `user_sessions_revoked` entry of the sessions it ended. The recovery-code step itself writes only its failure count, which a matching code clears |
| `recovery_code_replaced` | change | `RegenerateRecoveryCode` |
| `passkey_added` | change | `PasskeyRegisterFinish`, `PendingPasskeyFinish` and `SetCredentialPasskeyFinish`; a temporary password's replacement journals it by the user with no session. The passkey of a first-user setup gets no entry of its own: the setup appends `user_created` and `signed_in` |
| `passkey_removed` | change | `RemovePasskey`, and one per passkey `SetTemporaryPassword` or `AdminRelinkOIDC` deletes under `ResetSecondFactor` |
| `oidc_linked`, `oidc_unlinked` | change | `LinkPendingOIDC` and `LinkPendingOIDCByAdmin`; `UnlinkOIDC`, `AdminUnlinkOIDC`, and `AdminRelinkOIDC` before its `temporary_password_set` |
| `oidc_not_admitted` | session | `OIDCFinish` refusing a token `Rules.OIDCAdmission` does not admit, at a sign-in, link, invite acceptance, step-up or confirm, and `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` refusing the claims the pending link carries; `UserID` names the account it was for: the signed-in account at `LinkPendingOIDC`, zero at an invite acceptance, a confirm, a pending creation or admin link, and the sign-in of an identity no account is linked to |
| `rights_synced` | change | an OIDC sign-in, admin link's sign-in or step-up under `Rules.Provisioning.SyncRights` that changed the user's rights, with what it `Added` and `Removed`, and the user's other sessions when that is `users`; a claim that is absent or unreadable gives `Provisioning.Rights` alone |
| `key_minted` | change | `CreateAPIKey` |
| `key_rotated` | change | `RotateAPIKey`, naming the key and its user. The end of the overlap appends nothing: it happens when a route admits a request carrying the new secret, and the key list shows it |
| `key_rights_changed` | change | `SetAPIKeyRights`, one per key whose rights changed, with what it `Added` and `Removed`: the key itself, and each key below it that lost what it lost |
| `key_paused`, `key_resumed` | change | `PauseAPIKey` and `ResumeAPIKey`, one per key that changed: the key itself and each key below it |
| `key_revoked` | change | one per key: `RevokeAPIKey` and `RevokeAnyAPIKey`, with the keys minted below the revoked key. A `RevokeAnyAPIKey` by `account.OutOfBand(channel)` names that channel in `Event.Actor.OutOfBand`; a disable through `UpdateUser`; `DeleteUsers`; `GiveTemporaryPassword`, `SetTemporaryPassword` and `AdminRelinkOIDC` unless their keys are kept; and `SetPassword`, unless the person keeps them. Removing a password and adding or removing a passkey revoke no key |
| `rights_changed`, `user_disabled`, `user_enabled` | change | `UpdateUser` |
| `user_renamed` | change | `UpdateUser` changing the username, or its user changing it by `FinishAddress`, or by `BeginAddress` while no mail can be sent. `FormerName` is the one it had until then |
| `address_confirmed` | change | `FinishAddress` with the right digits, after the `user_renamed` of a new address |
| `user_approved` | change | `UpdateUser` enabling an account that waits for approval, in place of `user_enabled` |
| `registration_expired` | change | the sweep, for each account that waited for approval longer than 30 days (`account.WaitingRegistrationLifetime`), which it deletes with everything `DeleteUsers` deletes, freeing its name |
| `accounts_restored` | change | the store, when an older state of the accounts takes the place of a newer one: a backup in a new app, or the version before an update whose accounts cannot be read. It is about nobody, and its `Event.Actor.OutOfBand` is `restore`. What was signed out, revoked or switched off since that state is not in the log. `OnEvent` does not hear of it: it is written while the app is stopped. Code that follows the log reads `LogHead` instead ([The security log](storage.md#the-security-log)) |
| `user_deleted` | change | `DeleteUsers`, one per user |
| `invite_issued` | change | `CreateInvite` |
| `invite_revoked` | change | `RevokeInvite`, with the invite's rights in `Removed`; and one per open invite of theirs withdrawn when somebody is disabled, deleted or loses that right, by `UpdateUser`, `DeleteUsers` or a `rights_synced`, loses the owner flag by `SetOwner` or at a start that repairs it, is unlinked by `AdminUnlinkOIDC`, or is reset by `ResetSecondFactor`; by `GiveTemporaryPassword`, `SetTemporaryPassword` and `AdminRelinkOIDC` unless their keys are kept; and by `SetPassword`, unless the person keeps them |
| `setup_token_issued` | change | `IssueSetupToken`, and `AccountsReset` after its own entry |
| `accounts_reset` | change | `AccountsReset`, for the command of your server that resets the accounts, or an update that empties them. It is the first entry of the new store, about nobody, and its `Event.Actor.OutOfBand` names the command |
| `password_attacked` | session | the failure-record sweep reporting ten wrong passwords in a row by browsers the account does not know, when [the wait](configuration.md#the-wait-on-a-name-under-attack) began. `Event.At` is the time of the last try. There is one entry for each row of them that a sweep finds, which a right password on such a browser or a new password ends. A new password that comes before the sweep takes the entry with it |
| `method_locked` | change | the failure-record sweep reporting a lock, or a binding of the method ending a lock the sweep has not reported yet, before that change's `method_reenabled` entries |
| `method_reenabled` | change | a binding of the method that ends its lock, before the binding's own entry: a password set or changed by `SetPassword`, or chosen in place of a temporary password; an authenticator app enrolled by `FinishTOTP` or a pending sign-in's enrolment; a recovery code issued or replaced by `RegenerateRecoveryCode`. Also a correct secret that clears its own attempt's lock after the sweep reported it: a password at sign-in, `StepUpPassword`, `SetPassword` or `RemovePassword`, a TOTP code at `SignInWithCode`, `StepUpCode` or as a change's proof, and a recovery code at `SignInWithRecoveryCode` |
| `owner_set` | change | `SetOwner` making an owner |
| `owner_removed` | change | `SetOwner` removing an owner |
| `sso_mode_changed` | change | `ApplySSO`, with `Event.SSOMode` the new mode and `Event.PreviousSSOMode` the old one |
| `second_factor_reset` | change | `ResetSecondFactor`, before the `user_sessions_revoked` entry of the sessions it ended |
| `temporary_password_set` | change | `GiveTemporaryPassword`, `SetTemporaryPassword` and `AdminRelinkOIDC`, before the `passkey_removed`, `key_revoked`, `invite_revoked` and `user_sessions_revoked` entries of what the issue deleted and ended |
| `temporary_password_used` | session | `PasswordLogin` matching a live temporary password and deleting it, spent into a pending sign-in. `LinkPendingOIDCByAdmin` spending one appends `oidc_linked` instead |
| `temporary_password_withdrawn` | change | `ApplySSO` bringing an account's local methods back, `SetOwner` making an owner, and `UpdateUser` re-enabling an owner, each deleting the account's dormant temporary password; and `UpdateUser` disabling an account, deleting one that an admin gave |
| `password_link_sent` | session | `ForgotPassword` making a link for an account. Whoever asked is not known, so there is no actor |
| `password_link_used` | change | The last step after `OpenLink` writing the new credential, before the `key_revoked`, `invite_revoked`, `user_sessions_revoked` and `password_set` or `password_removed` entries of the same write |
| `signin.address_changed`, `signin.factors_changed`, `signin.stay_changed`, `signin.mail_changed`, `signin.mail_tested`, `signin.provider_changed`, `signin.provider_tested`, and `signin.<section>_changed` for a section of your own | change | the settings of the sign-in, in an app that uses `accesswire/signin` ([What the log says](signin-settings.md#what-the-log-says)) |
| your app's kinds | change | `Service.AppendLog` ([App entries](#app-entries)) |

These are left out, each for its reason:

- Reads, such as the user, session and key lists, `SecurityLog` itself, `UsableMethods` and the pending-link read `PendingOIDC`. They change nothing.
- Admission checks and accessors such as `RequireRecentAuth`, `RequireKeyRight` and `RequireRecentOrKeyRight`. None of them writes the store.
- The begin step of a passkey ceremony, which writes nothing or only the in-memory pending cache.
- Renaming a passkey, a session or an API key, and changing a display name. They change display text only, and an entry keeps the label it was written with.
- Failed sign-in attempts, as the next section explains.
- Expired sessions. The sweep still sends `EventSessionsExpired` to `OnEvent`, with `Seq` 0, and logs nothing: expiry is nobody's act, and each session's deadlines were fixed when it was created.
- The expiry of tokens and passkey ceremonies, which is housekeeping.
- The log's own pruning, which is counted instead ([Retention](#retention)).
- Changes to your `Rules` or `Policy`. `Rules` is a function and `Policy` is your code, so the library sees no change to either. Log such a change yourself with `AppendLog`, in the write that makes it.

`EventKind.EndsStreams` reports whether a committed event of a kind ends the [held requests](primitives.md#held-requests) of the sessions, key or user it is about. Every kind does but `signed_in`, `setup_token_issued`, `key_resumed`, `user_enabled`, `user_approved`, `user_created`, `user_renamed`, `address_confirmed`, `invite_issued`, `invite_revoked`, `password_attacked`, `method_locked`, `method_reenabled`, `sso_mode_changed`, `temporary_password_used`, `password_link_sent`, `oidc_not_admitted`, `second_factor_failed`, `accounts_restored` and `accounts_reset`, which change no session, key, right or deadline a request was held on. A mode change ends the sessions it forbids through their own `user_sessions_revoked`. A kind `account` does not declare, such as one of your app's own, counts as ending them.

## Failed sign-ins and locks

A failed attempt writes no entry. Each attempt's failure count is committed before the password is verified, successful attempts included, so an entry written there would record every success as a failure first, and the log cannot correct an entry. An entry written after verification would be a second write after the change, and would make a failed attempt cost more than a successful one.

What the log records is the beginning of an attack (`password_attacked`) and the lock. The password, a TOTP code and a recovery code each lock for an account, a user or a typed name no user holds, after 100 consecutive failures (`account.FailureCap`) from browsers the account does not know. From the tenth on a password waits longer after each failure ([The wait on a name under attack](configuration.md#the-wait-on-a-name-under-attack)), so its lock comes after weeks. A lock is for those browsers alone. A [known browser](configuration.md#known-browsers) counts its own tries, up to ten, so its success never resets the count of the new ones. The failure-record sweep then appends `method_locked` in the same transaction that marks the lock reported. It runs in `account.New`, each `CleanupInterval`, and early once `account.MaxUntrustedCounts` counted attempts (a password's, a recovery code's or an admin link's) from new browsers have been counted since its last run. It reports only the locks of a user and the attacks on one. `Event.At` is the time of the lock and `At` the time of the report, which comes up to one `CleanupInterval` later, plus the time of any sweep that failed and was retried.

A locked method comes back only bound again ([rule 1.17](app-security-standard.md)): a new password, authenticator app or recovery code ends the method's lock. A lock that a binding ends before the sweep reports it gets its `method_locked` entry in that binding's change, before the change's `method_reenabled` entries. `RemoveTOTP`, `ResetSecondFactor`, a recovery's spent code and a temporary password's issue delete the records of the methods they remove, with their own entries and none for the lock. A correct password, TOTP code or recovery code clears only the lock its own attempt set: each attempt is counted before it is compared, so the attempt that reaches the cap locks the method, and its success then removes that lock. A lock another attempt set stays, at a count of 0. A lock that a success clears before it is reported gets no entry, as it gets no event.

To see failed attempts, and bursts that lock nothing, set `accesshttp.Config.Audit`. It reports each refusal made once a credential was read, on every route, with its IP address and reason, under the kinds `accesshttp.AuditKinds()` lists ([HTTP handlers](configuration.md#http-handlers)), and you keep those records as long as you choose. A refusal made before any credential is read, such as a cross-origin request, is your request log's.

`gate.Config.Audit` does the same for your own routes. It reports `gate.failure` (`gate.KindFailure`), a refused credential, and `gate.forbidden` (`gate.KindForbidden`), a principal a route's class refuses, each with its reason ([Guarding your own routes](gate.md#the-audit)). They are request-level kinds, like the auth routes' audit events: neither is written to the security log.

## App entries

`Service.AppendLog(ctx, tx, account.AppEntry{...})` appends your app's own entry inside your own `Store.Update` callback, through that callback's `tx`, so the entry commits and rolls back with your change. Return its error from the callback. An entry that records no change, such as a connection test under the security standard's [rule 7.3](app-security-standard.md#secrets), takes a `Store.Update` of its own.

- `Kind` is `<app>.<name>`: lowercase letters, digits and underscores, each segment starting with a letter, at least one dot and at most 64 bytes, such as `myapp.password_login_off`. No library kind has a dot, so an app entry never passes as one of the library's.
- `Method` is optional: empty, or a lowercase token of at most 64 bytes that starts with a letter, one of the `auth` methods or your own.
- `Actor` is `account.As(p)` for a principal, `account.OutOfBand(channel)` for an out-of-band channel, or the zero `Actor` for none. A principal's display data and `Principal.IP` are copied as for the library's entries.
- `Detail` is valid UTF-8 of at most 256 bytes on one line, with no control character, bidi control, or line or paragraph separator.

The library sets `At` from its own clock and the class to `change`, and trims the change class in the same transaction. `AppendLog` sends nothing to `OnEvent`: the commit is your app's, so react after it. It reads no `Rules` value, so an invalid `Rules` never fails your own change.

A refused entry is an `*account.AppEntryError` whose `Reason` is `app_kind`, `app_detail` or `app_method` (`account.AppEntryReasons()`), and nothing is appended. After `Shutdown` it returns `account.ErrServiceClosed`, and a store error matches `access.ErrAuthBackend`. Append only through `AppendLog`: calling `tx.AppendLog` yourself skips the checks and the trim.

## Retention

The log has two classes, counted separately so that sign-in churn never removes an account change:

- `session`: `signed_in`, `stepped_up`, `session_revoked`, `oidc_not_admitted`, `second_factor_failed`, `temporary_password_used` and `password_link_sent`;
- `change`: every other kind, your app's included.

| `account.Config` field | What it sets | Default |
| --- | --- | --- |
| `LogMaxChanges` | The most entries the change class holds | `account.DefaultLogMaxChanges`, 10000 |
| `LogMaxSessions` | The most entries the session class holds | `account.DefaultLogMaxSessions`, 10000 |
| `LogMaxAge` | How long an entry is kept | `account.DefaultLogMaxAge`, 365 days |

- Every logged change trims its class to the cap in the same transaction, removing the class's oldest entries beyond it, so the cap holds at any time.
- The background sweep removes entries older than `LogMaxAge` each `CleanupInterval`, so an entry can stay up to one interval longer, plus the time of any sweep that failed and was retried.
- `account.New` drains a log already past its caps or its age before it returns, so a cap you lowered applies at start and never inside a request.
- A deleted user's entries are kept until the age or the cap removes them, because that user's own `user_deleted` entry is the one an investigation needs.
- Removals by the cap are counted. Each class keeps how many entries its cap has removed, durably and never lowered, and `SecurityLog` returns it as `LogClassStats.Evicted`. Removals by age are the stated retention and are not counted.

## Trust model

No unauthenticated request can append an entry. Every entry needs a verified credential, a valid token or an identity provider's verified claims, or is written by the sweep or by your own code: an out-of-band call or `AppendLog`.

A credential holder can append without bound, and that holder is who the log exists to record: someone with a stolen password or session cookie, or a rogue user of a multi-user app. Creating and revoking keys, registering and removing passkeys, or signing in again and again appends an entry each time, and once a class is at its cap each new entry removes the oldest one. The caps are shared by every user, so this can remove the entries that recorded the intrusion, or other users' history.

The library keeps the bound on the log's size and makes the loss visible: `SecurityLog` returns each class's `Evicted` count with every page, so a reader can see that older history was removed, even though the removed entries are gone. For a longer guaranteed history, raise the caps, or copy the log out of the process, as [Copying the log](#copying-the-log) describes.

## Reading the log

`Service.SecurityLog(ctx, p, account.LogFilter{...})` returns an `account.LogPage`: the matching `Entries` and one `Classes` row per class.

- It admits what `Service.Users` admits: a full session, or an API key with the right `users`, of a user whom the `Policy` allows `OpListUsers`. In an app of one person the right is `api_keys`, since nobody has `users` there. `Service.AdmitsSecurityLog(ctx, p)` is that admission on its own, the check `SecurityLog` runs first, answering nil or the refusal `SecurityLog` would give. It asks the `Policy` and reads no store, so an app that relays `accounts` events calls it for each recipient and sends an event only where it answers nil. Under `RightsPolicy` that is an admin, and under `SingleOwnerPolicy` the owner. A refused principal never learns whether its filter was valid.
- Every field set in `LogFilter` must match. `Kinds` takes library and app kinds, and nil is every kind. `UserID` is the account the entry is about, `ActorUserID` and `ActorKeyID` the actor's user and key, and zero matches any.
- Entries come newest first, or oldest first when `OldestFirst` is set. `AfterSeq` and `BeforeSeq` are exclusive bounds and never change the order. To page back, pass the smallest `Seq` of the page as `BeforeSeq`. To catch up, set `OldestFirst` and pass the largest `Seq` you hold as `AfterSeq`, as a page that shows new entries from `OnEvent` does after it reconnects.
- `Limit` is the most entries returned: zero means `account.DefaultLogPage`, 50, and the largest is `account.MaxLogPage`, 500. A filtered page reads the store 500 entries at a time until it holds `Limit` matches or the range ends, so the log's size bounds its cost.
- Over HTTP each entry has `username`, and so has its `actor`, unless it is about nobody or nobody acted. A name goes with its entry ([retention](#retention)), not with the user: with the defaults an admin can read the email address of somebody deleted for about a year. If you tell your users how long you keep their data, tell them this too.
- `Classes` holds one row per `account.LogClasses()` value, in that order, with the class's `Count` and `Evicted`. A class never written reads zero. The rows are not filtered, because a removal by the cap removes entries of every user.
- `SecurityLog` reads one page and the class counts in one `Store.View`, so they come from one committed state, and it never waits on a commit.

An invalid filter is refused before any store read with `account.ErrLogFilterInvalid`, matched by an `*account.LogFilterError` whose `Reason` is one of `account.LogFilterReasons()`:

| Reason | Refused filter |
| --- | --- |
| `log_limit` | `Limit` negative or above 500 |
| `log_range` | a `Seq` bound above 2^53 − 1, or `AfterSeq` and `BeforeSeq` both set with no `Seq` between them |
| `log_kind` | a kind that is neither a library kind nor an app kind; `Index` is the first such kind's index in `Kinds` |
| `log_id` | a negative user or key ID |

Its other errors are those of the admin lists: `account.ErrRulesInvalid`, `ErrSessionRequired`, `ErrRightRequired`, `ErrPolicyRefused`, `ErrServiceClosed`, and a store error matching `access.ErrAuthBackend`.

### A person's own log

`Service.Activity(ctx, p, account.ActivityFilter{...})` returns the entries about `p`'s own account to their full session, whatever rights they have, in the same order and page sizes. Over HTTP it is `authActivity`, `GET {Prefix}/activity`, with the query keys `kind`, `sort`, `seq_from`, `seq_to` and `limit` of the admin's route ([The HTTP route](#the-http-route)) and none that names a person. It answers `entries`, each with `by`, and `failed_tries`. Show it below the list of [known browsers](configuration.md#known-browsers).

- `By` says who made an entry: `self`, `key` for an API key of theirs, `admin` for another user or a key of one, `server` for a command on the server. It is empty where nobody was signed in yet, as at a sign-in or when somebody chose a password with a temporary one, and for what access did by itself. Never word an empty one as "you": it can be somebody who had the password.
- An entry by `admin` or `server` says what changed and when, and nothing more of who did it: its address, browser, label, key and `Detail` are left out ([rule 4.7](app-security-standard.md)).
- What the person did to others is not in it, and neither are your app's own entries ([App entries](#app-entries)), which are about no account. An admin finds both in `SecurityLog`.
- `FailedTries` counts, for each method, the tries that failed in a row from browsers the account does not know. No entry holds them ([Failed sign-ins and locks](#failed-sign-ins-and-locks)), so this is how you say "at least 14 wrong passwords in a row". It is at least that many, since a try that the [rate limit](configuration.md#rate-limiter) answered is not counted. A right password from such a browser ends the count, also when the sign-in stops at the second factor. A locked method can stand at 0: show the lock then, and no number.

### Copying the log

To keep history past the caps, copy the entries to storage the process cannot rewrite:

1. An empty copy reads `LogFilter{OldestFirst: true, Limit: account.MaxLogPage}`, with no bound, which returns the oldest entries the log still holds.
2. It then reads again with the same filter and `AfterSeq` set to the largest `Seq` it holds, and repeats until a page holds fewer than `Limit` entries, which happens only at the newest entry.
3. Each later run starts at step 2 from the largest `Seq` the copy holds.

Entries never change after they are written, so a copy never needs to read an entry twice. Over HTTP the same reads are `?sort=seq&limit=500`, then `?sort=seq&limit=500&seq_from=<largest seq + 1>`.

## The HTTP route

`accesshttp` serves the log as `GET {Prefix}/security-log`, the route `authAdminSecurityLog`. It is guarded like the other admin lists: a session, or an API key, of somebody with the right `users`, or `api_keys` in an app of one person.

| Query key | `LogFilter` field |
| --- | --- |
| `user` | `UserID` |
| `actor` | `ActorUserID` |
| `actor_key` | `ActorKeyID` |
| `seq_from` | `AfterSeq`, one more: the first `Seq` that may come |
| `seq_to` | `BeforeSeq`, one less: the last `Seq` that may come |
| `limit` | `Limit` |
| `kind` | `Kinds`, one key per kind |
| `sort` | `OldestFirst`: `-seq`, the newest first, which is the order without it, or `seq` |

Every key but `kind` and `sort` is a positive decimal. A zero, negative or malformed one, and an empty `sort`, is answered 400 `bad_query` with a `malformed` field at the key, and a repeated one with a `duplicate` field. A key the log does not take, such as `kinds`, is refused with an `unknown` field at it, and another order with an `enum` field at `sort`. To page back, send the smallest `seq` you have less one as `seq_to`, and stop at the entry 1. `kind` is the one key that repeats: `?kind=signed_in&kind=myapp.x` filters to both kinds, and no `kind` key is every kind. A malformed `kind` pair is refused with a `malformed` field at `kind`, an empty value with a `malformed` field at its index (`kind[1]` for the second), and a kind that is neither an `EventKinds()` value nor a well-formed app kind, such as `signed_in,myapp.x`, with reason `log_kind` and an `enum` field at its index. An invalid filter is answered 400 `bad_query` with the filter's reason, and a `limit` above 500 with a `range` field at `limit`.

The response is a `SecurityLogView`. `entries` is always an array, `[]` for an empty page, and `classes` holds one object per class with `class`, `count` and `evicted`. Each entry has `seq`, `at`, `occurred_at` (`Event.At`), `class`, `kind`, `actor`, and when set `user_id`, `ip`, `session_ids`, `key_id`, `passkey_id`, `method`, `added`, `removed`, `browser_id`, `new_browser` and `detail`; an `sso_mode_changed` entry also has `sso_mode` and `previous_sso_mode`. The `actor` object has `user_id`, `session_id`, `key_id`, `out_of_band`, `label`, `user_agent` and `key_suffix`, each left out when empty. The browser client calls the route as `adminSecurityLog({ user, actor, actorKey, seqFrom, seqTo, kind, limit, sort })`, with `kind` an array it sends as one `kind` key per element.
