# The security log

`account` keeps an append-only log of the security changes it makes: sign-ins, credential and key changes, changes to accounts, and locks, beside the refusals an HTTP layer records. Each entry is appended through the same transaction as the change it records, inside that operation's `Store.Update`, so the change and its entry commit together or not at all. A crash cannot keep one without the other, and an entry still names its actor after that session or key is deleted. Your store keeps the log through the `account.LogStore` role ([Implementing the store](storage.md#the-security-log)). The log is a local record, not a notification: [Notifications](totp.md#notifications) lists the kinds to send to an account's holder through `Config.OnEvent`.

## What an entry holds

An `account.LogEntry` holds:

- `Event`, the same `account.Event` that `Config.OnEvent` receives: its kind, the account it is about (`UserID`), the actor's IDs, the kind's own fields (method, role, session IDs, key or passkey ID, a key's label as it was, for a sign-in, a lock or a re-enable its trust context, for a sign-in whether it came from outside, and for an end of sessions whether it was account-wide and the session it kept), `Seq`, the entry's position in the log, and `Change`, the `Seq` of the first entry of the change that wrote it ([Changes](#changes)).
- `At`, when the entry was appended, from the service clock at millisecond precision. `Event.At` is when the change happened. They come from separate clock reads, so they can differ slightly for any entry. Only for a lock does `Event.At` name an earlier moment, the lock time, as [failed sign-ins](#failed-sign-ins-and-locks) explains.
- `Class`, `change`, `session` or `refusal`, which retention counts separately.
- `ActorLabel`, `ActorUserAgent` and `ActorKeySuffix`: the acting session's label and user agent, or the acting key's label and suffix, read from the store in the same transaction. A sign-in's entries take the session it created. Renaming or deleting that session or key later leaves the entry unchanged.
- `IP`, the client address of the request that made the change. It is zero when the change has no request address: the background sweep, out-of-band calls, `Logout`, which takes only the token hash, an `AppendLog` entry with the zero `Actor`, and a principal your code built rather than `Authenticate`, for an operation that takes no `Client`.
- `Detail`, the text of an app's own entry. A library entry leaves it empty, except a `session_revoked` for a session a fresh sign-in replaced, which carries `signed_in_again`, a `user_sessions_revoked` for the sessions the write applying the second-factor rule ended, which carries `second_factor_rule`, a `second_factor_failed` for a code, which carries the refusal's reason, and a `refused` entry, which carries the audited reason, or `refusals_limited` past its address's recording window.
- `Tag`, the change's tag, on its first entry only ([Tagging a change](#tagging-a-change)); empty elsewhere and on an untagged change.

No entry holds a password, token, cookie, key or hash: no field of `LogEntry`, `Event` or `EventActor` has the type `access.Secret` or `access.Hash`. No entry holds a username either. The subject and the actor are user IDs, which a store never reuses, so an entry is never mistaken for a later user's. The label is the one the user gave the session or key, as stored when the change ran, and the user agent is the value the session stored when it was created. Nothing else a caller sends enters a library entry: no name a failed attempt typed and no request header. Client IP addresses are stored, as `Session.LastIP` stores them, and [retention](#retention) bounds how long they stay.

## Changes

A change is the entries one committed `Store.Update` of an operation appends. Its first entry is the operation's own kind, and the side effects follow it: locks found or ended, sessions ended, keys revoked, factors removed. A sign-in that creates the account leads with `user_created`, and the enrolment that completes a recovery-code sign-in with `recovery_code_used`, each followed by the `signed_in`. Every entry's `Event.Change` is the `Seq` of its change's first entry, so `Change == Seq` marks that entry, and a reader folds a change by `Change`. An app entry from `AppendLog` is alone in its change.

`Seq` is gapless at commit: each committed entry's `Seq` is one above the previous committed entry's, so a rolled-back change consumes none.

### Ends of sessions

Every end of sessions but a single revoke (`session_revoked`) is one `user_sessions_revoked` entry, whose `SessionIDs` are the sessions it ended. An expiry, idle or absolute and including a lowered timeout a policy change applies, ends a session with no entry and leaves `EndHead` where it was, because a notification grant outlives its session's limits (the standard's rule 6.8): `EventSessionsExpired` reaches `OnEvent` only. An operation that ends every session of the account but at most one writes it with `Event.AccountWide` set and `Event.KeptSessionID` naming the session it kept, and writes it even when no other session was live, with `SessionIDs` empty:

- `RevokeOtherSessions` keeps the acting session, and `SetPassword` the session it rotated;
- an OIDC sign-in, an admin link's sign-in or a step-up whose role sync changed the role keeps the session the sign-in created or the step-up rotated, none for a sign-in held at a second step;
- the enrolment finish of a recovery, `ResetSecondFactor`, `SetTemporaryPassword`, `AdminUnlinkOIDC`, `AdminRelinkOIDC`, a role change or disable through `UpdateUser`, and `DeleteUser` keep none.

A partial end lists only the sessions it ended, carries no `AccountWide` and is written only when it ended one: `ApplySSO` and `MigrateSSO` for each account whose local sessions the new mode ends, an OIDC link that leaves the user's local methods dormant, `SetOwner` removing an owner the stored mode keeps dormant, and the write applying the second-factor rule, with `Detail` `second_factor_rule`. The holder's own `UnlinkOIDC` ends no session.

`role_changed`, `user_disabled`, `role_synced` and `user_deleted` carry no `SessionIDs`: their change's `user_sessions_revoked` names the sessions. A rotation keeps the session ID, so only `signed_in` (the session created) and `stepped_up` (the session rotated) name a live session; every other kind's `SessionIDs` were ended.

### Tagging a change

`account.TrackChange(ctx, tag)` returns a context under which each change an operation commits writes `tag` on its first entry (`LogEntry.Tag`), and a `*account.ChangeRecord` whose `ID()` answers, once the operation returns, the `Change` of the last change it committed, 0 for none. A refused operation and one that logs nothing commit none. An `AppendLog` entry made under the context carries the tag too, and is not recorded: its returned entry carries its `Change`. A recorded refusal and the write that applies a changed session policy, which the first verification after the change commits, are no change of the operation's: they take no tag and are not recorded. A tag is at most 64 bytes of `[a-z0-9_]`, an empty one writes none, and a malformed one is an `*account.ChangeTagError` with the context returned as it was. access stores the tag and never reads, shows or checks it beyond its shape: it is a hint a notification sender reads, such as which browser made the change. `accesshttp.Config.ChangeTag` calls `TrackChange` once per request ([HTTP handlers](configuration.md#http-handlers)).

## What is logged

Each operation appends its own entry first, then its other entries in the order it reports its events to `OnEvent`.

| Kind | Class | Appended by |
| --- | --- | --- |
| `user_created` | change | first-user setup (with the admin role), `CreateUser`, `AcceptInvitePassword`, a registration (`RegisterPassword`, `RegisterPasskeyFinish`, or the enrolment finish of a registration's pending sign-in), with no session when the account waits for approval, and an OIDC sign-in, an invite accepted by OIDC or `CreatePendingOIDC` that creates the account, which is linked from the start and gets no `oidc_linked` |
| `signed_in` | session | every full sign-in: password, the second step of a pending password sign-in (with `Method` password), passkey, OIDC (an invite accepted by OIDC included), `CreatePendingOIDC`, `LinkPendingOIDCByAdmin` (with `Method` oidc), first-user setup, `AcceptInvitePassword`, and a registration under `RegistrationOpen` (`RegisterPassword`, `RegisterPasskeyFinish`). A temporary password's replacement signs nobody in and journals none. `Trusted` is set when the sign-in presented a valid device cookie for the account. `Outside` is set when `Rules.SecondFactorOptional` was set and the client address is neither private nor loopback (`netip.Addr.IsPrivate`, `IsLoopback`), so the shared range 100.64.0.0/10 is outside |
| `stepped_up` | session | `StepUpPassword`, `StepUpCode`, a passkey step-up and an OIDC step-up |
| `second_factor_failed` | refusal | the first refused proof of a pending sign-in's second step, a code (`SignInWithCode`), a passkey (`SecondFactorPasskeyFinish`) or a recovery code (`SignInWithRecoveryCode`), with `Method` the factor and, for a code or a recovery code, `Detail` the refusal's reason (`code_invalid`, `code_reused`, `method_locked`). Later refusals on the same ticket add nothing: the failure record counts them. A refusal after a correct password means someone else may hold it |
| `session_revoked` | session | `RevokeSession`, `Logout` when it ended a session, a sign-in that ends sessions past `Rules.MaxSessionsPerUser`, with one entry naming every session it ended, and a full sign-in that replaced the session its request presented, whatever account that session belongs to, in an entry of its own under that account ahead of any `MaxSessionsPerUser` entry, whose `Detail` is `signed_in_again` (`account.LogDetailSignedInAgain`), except when that session is the signing-in user's and the sign-in ended it with the others, in the `user_sessions_revoked` of a role sync that changed the role or of the enrolment that completes a recovery-code sign-in |
| `user_sessions_revoked` | change | every end of sessions but a single revoke ([Ends of sessions](#ends-of-sessions)): account-wide, always written, from `RevokeOtherSessions`, `SetPassword`, a role sync that changed the role, the enrolment finish after `SignInWithRecoveryCode`, `ResetSecondFactor`, `SetTemporaryPassword`, `AdminUnlinkOIDC`, `AdminRelinkOIDC`, a role change or disable through `UpdateUser` and `DeleteUser`; partial, when it ended a session, from `ApplySSO` and `MigrateSSO`, an OIDC link under a dormant mode, `SetOwner` removing a dormant owner, and the write that applies the second-factor rule turned on, which ends every session whose sign-in proved no second factor, with `Detail` `second_factor_rule` (`account.LogDetailSecondFactorRule`) and no actor |
| `password_set`, `password_changed` | change | `SetPassword`: `password_set` when the user held no password, `password_changed` when one was replaced. `SetCredentialPassword`, and the enrolment finish that writes the password it staged, journal `password_set` by the user with no session |
| `password_removed` | change | `RemovePassword` |
| `totp_added`, `totp_replaced` | change | `FinishTOTP`: `totp_added` when the user held no TOTP, `totp_replaced` when the current code replaced one; `PendingTOTPFinish`'s `totp_added`, by the user in the session it creates, or with no session when it completes a temporary password's replacement |
| `totp_removed` | change | `RemoveTOTP`, `RemovePassword`, which deletes the TOTP the password had, and the enrolment finish of a recovery, which deletes the lost one |
| `recovery_code_issued` | change | a change that adds a password or a second factor and leaves the user with a password, a usable second factor and no recovery code: `FinishTOTP`, `PasskeyRegisterFinish`, `SetPassword`'s first password, and the pending enrolment finishes `PendingTOTPFinish` and `PendingPasskeyFinish` |
| `recovery_code_used` | change | the enrolment finish after `SignInWithRecoveryCode`, which spends the code, deletes the lost TOTP, ends the user's other sessions and binds the new factor in one change, by the user in the session it creates, before the `user_sessions_revoked` entry of the sessions it ended. The recovery-code step itself writes only its failure count, which a matching code clears |
| `recovery_code_replaced` | change | `RegenerateRecoveryCode` |
| `passkey_added` | change | `PasskeyRegisterFinish`, `PendingPasskeyFinish` and `SetCredentialPasskeyFinish`; a temporary password's replacement journals it by the user with no session. The passkey of a first-user setup gets no entry of its own: the setup appends `user_created` and `signed_in` |
| `passkey_removed` | change | `RemovePasskey`, and one per passkey `SetTemporaryPassword` or `AdminRelinkOIDC` deletes under `RevokePasskeys` |
| `oidc_linked`, `oidc_unlinked` | change | `OIDCFinish` completing a link, `LinkPendingOIDC`, and `LinkPendingOIDCByAdmin`; `UnlinkOIDC`, `AdminUnlinkOIDC`, and `AdminRelinkOIDC` before its `temporary_password_set` |
| `oidc_not_admitted` | refusal | `OIDCFinish` refusing a token `Rules.OIDCAdmission` does not admit, at a sign-in, link, invite acceptance, step-up or confirm, and `CreatePendingOIDC`, `LinkPendingOIDC` and `LinkPendingOIDCByAdmin` refusing the claims the pending link carries; `UserID` names the account it was for: the signed-in account at `LinkPendingOIDC`, zero at an invite acceptance, a confirm, a pending creation or admin link, and the sign-in of an identity no account is linked to |
| `role_synced` | change | an OIDC sign-in, admin link's sign-in or step-up under `Rules.Provisioning.SyncRole` that changed the role, after the `signed_in`, `oidc_linked` or `stepped_up` it follows, with the new `Role`, then the account-wide `user_sessions_revoked` of the sessions it ended; a claim that is absent or unreadable maps to `Provisioning.Role` |
| `key_minted` | change | `CreateAPIKey`. Every key entry carries the key's label as it was in `Event.KeyLabel` |
| `key_rotated` | change | `RotateAPIKey`, naming the key and its user. The end of the overlap appends nothing: it happens when a route admits a request carrying the new secret, and the key list shows it |
| `key_revoked` | change | one per key: `RevokeAPIKey` and `RevokeAnyAPIKey`, with the keys minted below the revoked key. A `RevokeAnyAPIKey` by `account.OutOfBand(channel)` names that channel in `Event.Actor.OutOfBand`; a disable through `UpdateUser`; `DeleteUser`; `SetTemporaryPassword` and `AdminRelinkOIDC` unless `KeepKeys`; and, only when `Rules.RevokeKeysOnCredentialChange` is set, `SetPassword`. Removing a password and adding or removing a passkey revoke no key |
| `role_changed`, `user_disabled`, `user_enabled` | change | `UpdateUser`; a role change or a disable is followed by the account-wide `user_sessions_revoked`, and a disable by one `key_revoked` per key |
| `user_approved` | change | `UpdateUser` enabling an account that waits for approval, in place of `user_enabled` |
| `registration_expired` | change | the sweep, for each account that waited for approval longer than 30 days (`account.WaitingRegistrationLifetime`), which it deletes with everything `DeleteUser` deletes, freeing its name |
| `user_deleted` | change | `DeleteUser`, carrying the actor, then the account-wide `user_sessions_revoked` keeping no session and one `key_revoked` per key |
| `invite_issued` | change | `CreateInvite` |
| `setup_token_issued` | change | `IssueSetupToken` |
| `method_locked` | change | the failure-record sweep reporting a lock, or a binding of the method ending a lock the sweep has not reported yet, after the binding's own entry and before that change's `method_reenabled` entries |
| `method_reenabled` | change | a binding of the method, one per lock it ends in either trust context, after the binding's own entry: a password set or changed by `SetPassword`, or chosen in place of a temporary password; an authenticator app enrolled by `FinishTOTP` or a pending sign-in's enrolment; a recovery code issued or replaced by `RegenerateRecoveryCode`. Also a correct secret that clears its own attempt's lock after the sweep reported it: a password at sign-in, `StepUpPassword`, `SetPassword` or `RemovePassword`, a TOTP code at `SignInWithCode`, `StepUpCode` or as a change's proof, and a recovery code at `SignInWithRecoveryCode`, each after the sign-in's, step-up's or change's own entry. `Trusted` names the trust context whose lock ended |
| `owner_set` | change | `SetOwner` making an owner |
| `owner_removed` | change | `SetOwner` removing an owner |
| `sso_mode_changed` | change | `ApplySSO` and `MigrateSSO`, with `Event.SSOMode` the new mode and `Event.PreviousSSOMode` the old one |
| `second_factor_reset` | change | `ResetSecondFactor`, before the `user_sessions_revoked` entry of the sessions it ended |
| `temporary_password_set` | change | `SetTemporaryPassword` and `AdminRelinkOIDC`, before the `passkey_removed`, `key_revoked` and `user_sessions_revoked` entries of what the issue deleted and ended |
| `temporary_password_used` | session | `PasswordLogin` matching a live temporary password and deleting it, spent into a pending sign-in. `LinkPendingOIDCByAdmin` spending one appends `oidc_linked` instead |
| `temporary_password_withdrawn` | change | `ApplySSO` and `MigrateSSO` bringing an account's local methods back, `SetOwner` making an owner, and `UpdateUser` re-enabling an owner, each deleting the account's dormant temporary password |
| `refused` | refusal | `Service.RecordRefusal`: a refusal an HTTP layer audited, such as a wrong password or a rate limit, with `Event.Refusal` the audit kind (`login.failure`, `login.rate_limited`), `Detail` its reason, and the attempted `Method`, the subject, the key and the acting session when known ([Recorded refusals](#recorded-refusals)) |
| your app's kinds | change | `Service.AppendLog` ([App entries](#app-entries)) |

These are left out, each for its reason:

- Reads, such as the user, session and key lists, `SecurityLog` itself, `UsableMethods` and the pending-link read `PendingOIDC`. They change nothing.
- Admission checks and accessors such as `RequireRecentAuth`, `RequireKeyScope` and `RequireKeyPermission`. None of them writes the store.
- The begin step of a passkey ceremony, which writes only the in-memory pending cache.
- Renaming a passkey or a session, and changing a display name. They change display text only, and an entry keeps the label it was written with.
- An operation's own failed attempts, as the next section explains; an HTTP layer records them through `RecordRefusal`.
- Expired sessions. The sweep still sends `EventSessionsExpired` to `OnEvent`, with `Seq` 0, and logs nothing: expiry is nobody's act, and each session's deadlines were fixed when it was created.
- The expiry of tokens and passkey ceremonies, which is housekeeping.
- The log's own pruning, which is counted instead ([Retention](#retention)).
- Changes to your `Rules` or `Policy`. `Rules` is a function and `Policy` is your code, so the library sees no change to either. Log such a change yourself with `AppendLog`, in the write that makes it.

## Failed sign-ins and locks

An account operation writes no entry for a failed attempt. Each attempt's failure count is committed before the password is verified, successful attempts included, so an entry written there would record every success as a failure first, and the log cannot correct an entry. An entry written after verification would be a second write after the change, and would make a failed attempt cost more than a successful one.

What the log records is the lock. The password, a TOTP code and a recovery code each lock for a name after 100 consecutive failures (`account.FailureCap`), counted separately per trust context: attempts with a valid device cookie for the account, and attempts without one. A success clears only its own context's count, so a sign-in with a device cookie never resets the count of attempts made without one. The entry's `Trusted` field says which context locked. The failure-record sweep then appends `method_locked` in the same transaction that marks the lock reported. It runs in `account.New`, each `CleanupInterval`, and early once `account.MaxUntrustedCounts` password sign-in attempts without a valid device cookie for the account have been counted since its last run. It reports only the locks of a name that is a user's. `Event.At` is the time of the lock and `At` the time of the report, which comes up to one `CleanupInterval` later, plus the time of any sweep that failed and was retried.

A locked method comes back only bound again ([rule 1.17](app-security-standard.md)): a new password, authenticator app or recovery code ends the method's locks in both trust contexts. A lock that a binding ends before the sweep reports it gets its `method_locked` entry in that binding's change, before the change's `method_reenabled` entries. `RemoveTOTP`, `ResetSecondFactor`, a recovery's spent code and a temporary password's issue delete the records of the methods they remove, with their own entries and none for the lock. A correct password, TOTP code or recovery code clears only the lock its own attempt set: each attempt is counted before it is compared, so the attempt that reaches the cap locks the method, and its success then removes that lock. A lock another attempt set stays, at a count of 0. A lock that a success clears before it is reported gets no entry, as it gets no event.

Failed attempts, and bursts that lock nothing, are recorded apart from the operation, as [Recorded refusals](#recorded-refusals) describes.

### Recorded refusals

`Service.RecordRefusal(ctx, access.AuditEvent)` appends one `refused` entry of the `refusal` class, in its own change, for a refusal an HTTP layer audited. `accesshttp` calls it for each refusal its `Config.Audit` receives, a refusal made once a credential was read, on every route, and for a rate-limited burst only on its first refusal (`ratelimit.RefusedError.First`), so a burst writes one entry. It records the refusal whether or not `Config.Audit` is set. A refusal made before any credential is read, such as a cross-origin request, is your request log's.

- The entry carries the event's address, method, user, key and acting session. With no user ID, a `Username` an account holds names the subject; the acting session's label and user agent are snapshotted like any actor's.
- Each call counts against its address's window of the `ratelimit.Config.Refusal` rate, 60 a minute by default. Past it, the window's first refusal is recorded with `Detail` `refusals_limited` (`account.LogDetailRefusalsLimited`) and the rest of that window are dropped, so a flood from one address costs a bounded number of writes.
- The entry takes no change tag, and `TrackChange`'s record keeps naming the request's own last change.
- A record that fails is logged at WARN by `accesshttp` and never changes the request's answer.

`gate.Config.Audit` reports `gate.failure`, a refused credential, and `gate.forbidden`, a principal a route's class refuses, for your own routes, each with its reason ([Guarding your own routes](gate.md#the-audit)). `gate` writes no entry: your audit hook calls `RecordRefusal` with the event to keep it.

## App entries

`Service.AppendLog(ctx, tx, account.AppEntry{...})` appends your app's own entry inside your own `Store.Update` callback, through that callback's `tx`, so the entry commits and rolls back with your change. Return its error from the callback.

- `Kind` is `<app>.<name>`: lowercase letters, digits and underscores, each segment starting with a letter, at least one dot and at most 64 bytes, such as `myapp.password_login_off`. No library kind has a dot, so an app entry never passes as one of the library's.
- `Method` is optional: empty, or a lowercase token of at most 64 bytes that starts with a letter, one of the `auth` methods or your own.
- `Actor` is `account.As(p)` for a principal, `account.OutOfBand(channel)` for an out-of-band channel, or the zero `Actor` for none. A principal's display data and `Principal.IP` are copied as for the library's entries.
- `Detail` is valid UTF-8 of at most 256 bytes on one line, with no control character, bidi control, or line or paragraph separator.

The library sets `At` from its own clock and the class to `change`, and trims the change class in the same transaction. `AppendLog` sends nothing to `OnEvent`: the commit is your app's, so react after it. It reads no `Rules` value, so an invalid `Rules` never fails your own change.

A refused entry is an `*account.AppEntryError` whose `Reason` is `app_kind`, `app_detail` or `app_method` (`account.AppEntryReasons()`), and nothing is appended. After `Shutdown` it returns `account.ErrServiceClosed`, and a store error matches `access.ErrAuthBackend`. Append only through `AppendLog`: calling `tx.AppendLog` yourself skips the checks and the trim.

## Retention

The log has three classes, counted separately so that sign-in churn never removes an account change and a flood of refusals never removes either:

- `session`: `signed_in`, `stepped_up`, `session_revoked` and `temporary_password_used`;
- `refusal`: `refused`, `oidc_not_admitted` and `second_factor_failed`;
- `change`: every other kind, your app's included.

| `account.Config` field | What it sets | Default |
| --- | --- | --- |
| `LogMaxChanges` | The most entries the change class holds | `account.DefaultLogMaxChanges`, 10000 |
| `LogMaxSessions` | The most entries the session class holds | `account.DefaultLogMaxSessions`, 10000 |
| `LogMaxRefusals` | The most entries the refusal class holds | `account.DefaultLogMaxRefusals`, 10000 |
| `LogMaxAge` | How long an entry is kept | `account.DefaultLogMaxAge`, 365 days |

- Every logged change trims its class to the cap in the same transaction, removing the class's oldest entries beyond it, so the cap holds at any time.
- The background sweep removes entries older than `LogMaxAge` each `CleanupInterval`, so an entry can stay up to one interval longer, plus the time of any sweep that failed and was retried.
- `account.New` drains a log already past its caps or its age before it returns, so a cap you lowered applies at start and never inside a request.
- A deleted user's entries are kept until the age or the cap removes them, because that user's own `user_deleted` entry is the one an investigation needs.
- Removals by the cap are counted. Each class keeps how many entries its cap has removed, durably and never lowered, and `SecurityLog` returns it as `LogClassStats.Evicted`. Removals by age are the stated retention and are not counted.
- Each class also keeps `LogClassStats.PrunedThrough`, the largest `Seq` any prune of it removed, by the cap or by age, durably and never lowered; 0 before any.

## Trust model

Only a refusal entry can come from an unauthenticated request. Every `change` and `session` entry needs a verified credential, a valid token or an identity provider's verified claims, or is written by the sweep or by your own code: an out-of-band call or `AppendLog`. A refused request's entry is bounded per address by the `ratelimit.Config.Refusal` rate and kept under the refusal class's own cap, which never removes an entry of another class.

A credential holder can append without bound, and that holder is who the log exists to record: someone with a stolen password or session cookie, or a rogue user of a multi-user app. Creating and revoking keys, registering and removing passkeys, or signing in again and again appends an entry each time, and once a class is at its cap each new entry removes the oldest one. The caps are shared by every user, so this can remove the entries that recorded the intrusion, or other users' history.

The library keeps the bound on the log's size and makes the loss visible: `SecurityLog` returns each class's `Evicted` count with every page, so a reader can see that older history was removed, even though the removed entries are gone. For a longer guaranteed history, raise the caps, or copy the log out of the process, as [Copying the log](#copying-the-log) describes.

## Reading the log

`Service.SecurityLog(ctx, p, account.LogFilter{...})` returns an `account.LogPage`: the matching `Entries` and one `Classes` row per class.

- It admits what `Service.Users` admits: a full session, or an API key with `Config.AdminScope` when that scope is set, of a user whose `Policy` allows `OpListUsers`. `Service.AdmitsSecurityLog(ctx, p)` is that admission on its own, the check `SecurityLog` runs first, answering nil or the refusal `SecurityLog` would give. It asks the `Policy` and reads no store, so an app that relays `accounts` events calls it for each recipient and sends an event only where it answers nil. Under `RolePolicy` that is an admin, and under `SingleOwnerPolicy` the owner. A refused principal never learns whether its filter was valid.
- Every field set in `LogFilter` must match. `Kinds` takes library and app kinds, and nil is every kind. `UserID` is the account the entry is about, `ActorUserID` and `ActorKeyID` the actor's user and key, and zero matches any.
- Entries come newest first, or oldest first when `OldestFirst` is set. `AfterSeq` and `BeforeSeq` are exclusive bounds and never change the order. To page back, pass the smallest `Seq` of the page as `BeforeSeq`. To catch up, set `OldestFirst` and pass the largest `Seq` you hold as `AfterSeq`, as a page that shows new entries from `OnEvent` does after it reconnects.
- `Limit` is the most entries returned: zero means `account.DefaultLogPage`, 50, and the largest is `account.MaxLogPage`, 500. A filtered page reads the store 500 entries at a time until it holds `Limit` matches or the range ends, so the log's size bounds its cost.
- `Classes` holds one row per `account.LogClasses()` value, in that order, with the class's `Count`, `Evicted` and `PrunedThrough`. A class never written reads zero. The rows are not filtered, because a removal by the cap removes entries of every user.
- `SecurityLog` reads one page and the class counts in one `Store.View`, so they come from one committed state, and it never waits on a commit.
- `Service.Epoch(ctx)` answers the accounts epoch, an opaque value `account.New` draws at the store's first open and never changes, so a new store, a host reset's included, has a new one. A reader that keys its own state to accounts or log positions (a copy, a notification cursor) stores the epoch beside it, and treats every account and `Seq` it holds as gone when the epoch changes, since user IDs and `Seq` values of another store mean other people and other events.

### Following the log

A reader that follows the log from a checkpoint `c`, the largest `Seq` it applied, such as a notification sender:

- reads on with `OldestFirst` and `AfterSeq: c`, as [Copying the log](#copying-the-log) does;
- has lost continuity only when the `change` or `session` class's `PrunedThrough` is above `c`: a prune removed an entry of a class it applies before it read it. A gap between two `Seq` values it reads is another class's entry its filter left out, since `Seq` is gapless;
- places a reset or a discontinuity at `Service.LogHead(ctx)`, the largest `Seq` committed, held or pruned since, 0 before any;
- gates a send on `Service.EndHead(ctx)`, the `Seq` of the last `session_revoked` or `user_sessions_revoked` committed, held or pruned since, 0 before any: only an end of sessions can end a delivery grant, so a sign-in or an app entry never holds a send back.

Neither head is lowered by a prune, and both survive a restart.

An invalid filter is refused before any store read with `account.ErrLogFilterInvalid`, matched by an `*account.LogFilterError` whose `Reason` is one of `account.LogFilterReasons()`:

| Reason | Refused filter |
| --- | --- |
| `log_limit` | `Limit` negative or above 500 |
| `log_range` | a `Seq` bound above 2^53 − 1, or `AfterSeq` and `BeforeSeq` both set with no `Seq` between them |
| `log_kind` | a kind that is neither a library kind nor an app kind |
| `log_id` | a negative user or key ID |

Its other errors are those of the admin lists: `account.ErrRulesInvalid`, `ErrSessionRequired`, `ErrScopeRequired`, `ErrPolicyRefused`, `ErrServiceClosed`, and a store error matching `access.ErrAuthBackend`.

### Copying the log

To keep history past the caps, copy the entries to storage the process cannot rewrite:

1. An empty copy reads `LogFilter{OldestFirst: true, Limit: account.MaxLogPage}`, with no bound, which returns the oldest entries the log still holds.
2. It then reads again with the same filter and `AfterSeq` set to the largest `Seq` it holds, and repeats until a page holds fewer than `Limit` entries, which happens only at the newest entry.
3. Each later run starts at step 2 from the largest `Seq` the copy holds.

Entries never change after they are written, so a copy never needs to read an entry twice. Over HTTP the same reads are `?oldest_first=true&limit=500`, then `?oldest_first=true&limit=500&after=<largest seq>`.

## The HTTP route

`accesshttp` serves the log as `GET {Prefix}/security-log`, the route `authAdminSecurityLog`. It is guarded like the other admin lists: a session, or an API key with `account.Config.AdminScope` when that scope is set.

| Query key | `LogFilter` field |
| --- | --- |
| `user` | `UserID` |
| `actor` | `ActorUserID` |
| `actor_key` | `ActorKeyID` |
| `after` | `AfterSeq` |
| `before` | `BeforeSeq` |
| `limit` | `Limit` |
| `kinds` | `Kinds`, comma-separated |
| `oldest_first` | `OldestFirst`, `true` or absent |

Every key but `kinds` and `oldest_first` is a positive decimal. A zero, negative, malformed or repeated one is answered 400 `auth_bad_request` with the key as its `Reason`. `oldest_first` takes only `true`, and `false`, any other value or a repeated key is refused the same way, with `oldest_first` as its `Reason`. A repeated or malformed `kinds` key is refused the same way, with `kinds` as its `Reason`. An absent or empty `kinds` is every kind, and an empty element, as in `kinds=myapp.x,`, is refused with `log_kind`. An invalid filter is answered 400 `auth_bad_request` with the filter's reason.

The response is a `SecurityLogView`. `entries` is always an array, `[]` for an empty page, and `classes` holds one object per class with `class`, `count`, `evicted` and `pruned_through`. Each entry has `seq`, `change` (`Event.Change`), `at`, `occurred_at` (`Event.At`), `class`, `kind`, `actor`, and when set `user_id`, `ip`, `session_ids`, `account_wide`, `kept_session_id`, `key_label`, `refusal`, `key_id`, `passkey_id`, `method`, `role`, `trusted`, `outside`, `detail` and `tag`; an `sso_mode_changed` entry also has `sso_mode` and `previous_sso_mode`. The `actor` object has `user_id`, `session_id`, `key_id`, `out_of_band`, `label`, `user_agent` and `key_suffix`, each left out when empty. The browser client calls the route as `adminSecurityLog({ user, actor, actorKey, after, before, kinds, limit, oldestFirst })`, with `kinds` an array; it sends `oldest_first` only when `oldestFirst` is `true`.
