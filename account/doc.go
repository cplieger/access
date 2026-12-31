// Package account defines the store SPI: the role interfaces a store
// implements, the [Tx] that groups them inside one [Store.Update] or
// [Store.View], the [Sweeper] the background sweep calls, and the contract
// every store keeps.
// accesstest.StoreContract tests each rule below.
//
// # Hashes
//
// Every hash the SPI carries, as a record field (User.PasswordHash,
// Session.TokenHash, Key.KeyHash, OneTimeToken.Hash, RecoveryCode.Hash,
// TemporaryPassword.Hash, Rotation.ExpectHash) or
// as a by-hash key, is an [access.Hash], and so are the by-hash parameters of
// the root roles ([access.SessionReader], [access.SessionActivityUpdater],
// [access.APIKeyReader]). A store persists and indexes h.Reveal() when it
// writes, rebuilds the field with access.NewHash(stored) when it reads, and
// treats two hashes as the same key exactly when their texts are equal,
// which is what [access.Hash.Equal] reports. An index held in memory keys on
// h.Key(), the comparable [access.HashKey], so no map key holds a hash text
// and no store defines a comparable form of its own. A store maps each
// field explicitly and never encodes a record through encoding/json: the
// record fields carry `json:"-"`, and Hash has no decoder.
//
// # Transactions
//
// Every account operation that changes more than one record runs wholly
// inside one Update, so a backend error or a crash leaves the whole old
// state or the whole new state. Slow steps (Argon2, the breach call, the
// identity provider exchange, WebAuthn verification) run before Update, and
// the callback re-reads what it decides on, so a check made before the slow
// step is never trusted.
//
// Two Updates never interleave, and a Sweeper write is ordered against
// them, so a read-check-write inside one callback (last admin, last
// method, user count) is race-free without an in-process lock.
// The callback resets, then fills, its local results and log entries on
// each run, so a re-run under a grouped commit appends and reports nothing
// twice, and no event is dispatched until Update returns nil.
//
// An Update commits every record set it touches as one unit. A store that
// spreads its records over several files must still publish one Update
// with one atomic step: every file written into a new generation directory
// and published by one rename of a pointer, or every record kept in one
// file. Two renames in sequence do not meet the rule, because a fault or a
// crash between them leaves half the writes durable.
//
// A read outside an Update runs in one [Store.View], so the records it
// reads together come from one committed state.
//
// The callback uses only its tx. Calling the Store from inside it can
// deadlock (SQLite has one writer), and account never does. A Tx is not
// retained.
//
// An app records its own change in the log by calling [Service.AppendLog]
// with its callback's tx. Tx.AppendLog is account's: a direct call skips
// AppendLog's validation and the class trim.
//
// # Contract rules
//
//  1. Absence. A by-key lookup reports absence through found with a nil
//     error, never through a nil value with a nil error, and never through
//     an error. A list is a search: an empty slice with a nil error is its
//     correct empty answer.
//  2. Ownership. A lookup returns values the caller owns: deep copies of
//     User.WebAuthnHandle, User.Rights, User.MadeBy, Key.Rights, Key.LineageIDs,
//     OneTimeToken.Rights, an Event's SessionIDs,
//     Added and Removed, PasskeyCredential's byte slices, and every other
//     reference field. A list of rights keeps its order. A write never retains a pointer or slice it was
//     given.
//  3. Canonical usernames. account passes [access.NormalizeUsername] output to
//     CreateUser, UpdateUser and UserByUsername. The store indexes and
//     compares those bytes exactly, and never normalises again.
//  4. Uniqueness. Username ([ErrUsernameTaken]); a non-zero OIDCIdentity
//     ([ErrOIDCIdentityTaken]); WebAuthnHandle; credential ID across all
//     users ([ErrDuplicateCredential]); key hash, a KeyHash and a non-zero
//     PreviousHash sharing one index (rule 23); session hash and session
//     ID; token hash and token ID. Two hashes are the same key exactly when
//     Hash.Equal holds, and a hash read back is Equal to the one written.
//  5. Atomicity. RotateSession and ConsumeOneTimeToken
//     are each linearisable: concurrent calls on the same key give exactly
//     one success. CreatePasskey's uniqueness holds under concurrent
//     inserts. DeleteUser's cascade (sessions, passkeys, keys, the user's
//     TOTP, recovery code and temporary password) is one
//     transaction. A failed Sweeper write leaves no partial state. In
//     Update, a callback returning an error, or panicking, leaves no write
//     visible; a nil return only stages its writes, and Update's nil return
//     makes them all visible at once and durably (an error after the final
//     run returned nil may come once they are published, rule 10);
//     concurrent Updates are serialisable, also when the store groups them
//     into one commit; a read inside the callback sees the callback's own
//     earlier writes. A callback the store re-runs leaves only its last
//     run's writes. A store may group concurrently pending Updates into one
//     durable commit.
//  6. Scoping. User-scoped operations affect nothing when the user does
//     not match, and they report [ErrNotFound] as for an absent row, so
//     there is no ownership oracle. The operations: DeletePasskey,
//     RenamePasskey, UpdatePasskeyAfterLogin, DeleteSession,
//     UpdateSessionLabel, DeleteAPIKey, UpdateAPIKeySecret,
//     UpdateAPIKeyLabel, UpdateAPIKeyUse and RotateSession. A zero or partial
//     ref ([access.PasskeyRef], [access.KeyRef], [access.SessionRef]) matches
//     nothing. DeleteOneTimeTokensIssuedBy removes exactly the tokens whose
//     IssuedByKey it lists, and an empty list or a 0 matches nothing.
//     DeleteOneTimeToken matches a token by its ID and its purpose both,
//     and an empty ID matches nothing.
//  7. Expiry at consume. ConsumeOneTimeToken refuses an expired token at
//     the call, not only in a sweep, and LiveOneTimeTokens never lists a
//     token whose ExpiresAt is not after now.
//  8. Flags. UpdatePasskeyAfterLogin writes the octet, the derived booleans
//     ([access.DecodePasskeyFlags]), the sign count, the clone warning and
//     LastUsedAt together. A stored credential always carries RawFlags.
//  9. Handle probing. UserByWebAuthnHandle answers an unknown handle and a
//     malformed one the same way.
//  10. Durability. A write or an Update returns nil only when its new state
//     is durable in the store's medium. On an error account answers
//     [access.ErrAuthBackend], fires no event and treats the operation as not
//     done, except a failed attempt's count, whose Update may have published
//     before it erred once the callback's final run returned nil: that
//     attempt stays counted, keeping its rate-limit and allowance charges.
//     account holds no state that could diverge, because every record it
//     decides on lives in the store. A medium that can publish before it
//     confirms durability (a file store whose directory sync fails after its
//     rename) therefore returns an error there; how that store then stays
//     consistent, for example by fencing writes until a durable rewrite, is
//     its own business.
//  11. Time. Stored time.Time values round-trip to at least millisecond
//     precision, and a zero Session.AuthTime or Session.StepUpTime reads
//     back zero.
//  12. Errors. Caller faults use only the sentinels of this package.
//     Everything else is a backend error. context.Canceled and
//     context.DeadlineExceeded pass through wrapped.
//  13. Concurrency. Safe for concurrent use by many goroutines. No goroutine
//     outlives a call.
//  14. Cleanup. CleanupExpiredSessions deletes exactly the sessions for
//     which access.ValidateSession(s, timeouts, now) fails: unused for its
//     time, or past its own IdleCap or AbsoluteCap. A store calls
//     [access.ValidateSession] (or [access.SessionDeadlines]) rather than
//     restating the rule. account
//     passes the timeouts the verifier enforces, and never a zero
//     SessionTimeouts; a store may refuse one. A call deletes at most limit
//     such sessions, in one atomic step (rule 5), and returns exactly the
//     access.SessionRef of each session it deleted, none twice and no other,
//     so across calls that return nil, a close and a reopen included, the
//     refs returned are exactly the rows those calls removed; a session
//     created, rotated or touched concurrently is named only if that call
//     deleted it. A store whose call can run more than once before it
//     returns (a grouped commit that re-runs its batch) builds the result afresh on each run and returns only the last
//     run's, so a re-run never names a session twice. A call returning
//     fewer than limit refs left no session ValidateSession refuses at now.
//     account never passes a limit below 1; a store may refuse one. A call
//     that returns an error is treated as having deleted nothing, and
//     account emits nothing for it (rules 5 and 10).
//  15. Failure records. AuthFailure reports absence through found (rule 1).
//     PutAuthFailure upserts one record, DeleteAuthFailure removes the one
//     record its ref names, and DeleteAuthFailures removes the listed
//     methods' records of one name in both trust contexts; both skip
//     absent ones. A Name is opaque: the store indexes it and derives
//     nothing from it. PruneAuthFailures(keep) leaves exactly the records
//     whose Name is in keep and reports how many it removed.
//     UnreportedFailures returns exactly the records with Unreported set. A
//     record's Revision changes on every count account writes, so no count
//     write equals the stored record; the store keeps it like every other
//     field (rule 20). The bound, which the store's prune and account's
//     admission make together: at any time the store holds at most
//     6 × len(users) records of user names (three counted methods, two
//     trust contexts), plus
//     2 × MaxUntrustedCounts (20,000) records of other names, plus the
//     records of users deleted since the last sweep, plus at most one
//     trusted record per counted method for each user deleted within the
//     device-cookie lifetime (180 days), whose old cookie can recreate it,
//     plus the attempts admitted before a sweep and written after it, at
//     most the verifications the hash budget runs at once. The bound is per
//     Service: two over one store each admit their own.
//  16. Reads never wait across a write's fsync or rename. A read sees the
//     last committed state and never blocks on an in-progress Update or
//     Sweeper write. SQLite in WAL mode gives this. A file store publishes snapshots
//     through an atomic pointer and holds its writer mutex only among
//     writers. Without the rule a cheap read stalls during a commit, and
//     whatever triggers a commit becomes observable.
//  17. IDs and lineage. A store assigns User.ID, Key.ID and
//     PasskeyCredential.ID as positive integers no
//     larger than 2^53 − 1, so every ID survives a JSON number in the
//     browser. A User.ID or Key.ID the store has assigned is never assigned
//     again, to a user or a key respectively, for the life of the store,
//     after that row's deletion and across restarts included. CreateAPIKey
//     appends the ID it assigns to the LineageIDs it was given, so a stored
//     key's path ends with its own ID. User.MadeBy, Key.LineageIDs and
//     OneTimeToken's issuers outlive the users and keys they name, and account
//     refuses an issuer it cannot find, so a
//     reused ID would let a later key stand in for a revoked one. An
//     allocator that takes the highest live ID plus one, or the lowest free
//     one, breaks the rule. A User.ID or Key.ID drawn at random from the
//     whole range keeps it, and also after a restore or in a new store; so
//     does a counter that commits with the row and that a delete never
//     lowers, such as SQLite's autoincrement. Session.ID is the 128-bit hex string account mints.
//  18. Context. Every store call, every read, Update and Tx call and the
//     Authenticator's included, receives the context of the caller it
//     serves, unchanged except for added values, and a store never detaches
//     or replaces it, so it may read a value the app put on a request's
//     context. A verified proof whose work failed first is settled alone,
//     in its own Update (a password's failure reset, a code's step and
//     failure reset, an assertion's custody update, its ceremony spent at
//     verification), on that context's values without its cancellation
//     and under a 5 s deadline; a settlement that fails counts the attempt
//     as a failure. The background sweep serves no caller and runs on the
//     service context.
//  19. Writes to an absent row. UpdateSessionActivity, TouchAPIKey and
//     UpdatePasskeyAfterLogin never create a row. For a hash or ID that
//     names nothing, UpdateSessionActivity and TouchAPIKey write nothing and
//     return nil; UpdatePasskeyAfterLogin returns ErrNotFound (rule 6). A
//     verification that read a session just before it was revoked or
//     rotated can therefore never bring it back.
//  20. Fidelity. Every exported field of every record a store keeps
//     (User, Session, PasskeyCredential, Key, OneTimeToken,
//     TOTP, RecoveryCode, TemporaryPassword, [FailureCount], [LogEntry],
//     and the structs they embed or hold,
//     [access.Maker], OIDCIdentity, [FailureRef], [Event] and [EventActor]) reads back as it
//     was written, by a create, an update or a rotation, apart from what the store
//     assigns (IDs, the LineageIDs
//     append of rule 17, Event.Seq of rule 22). The record fields
//     carry `json:"-"`, and Hash's MarshalJSON writes "[redacted]" ("" for
//     the zero Hash) with no UnmarshalJSON, so every store maps every field
//     by hand. A persistent store keeps the same fidelity across a close
//     and a reopen of its medium.
//  21. Activity never moves backwards. UpdateSessionActivity stores act.At
//     as LastActivity, and act.IP as LastIP, only when act.At is after the
//     stored LastActivity, comparing and writing in one atomic step; an
//     older or equal At writes nothing, LastIP included, and returns nil.
//     LastIP therefore always belongs to the newest LastActivity; UserAgent
//     is set at creation and no activity write touches it. TouchAPIKey does
//     the same for LastUsedAt, and writes only when the stored KeyHash is
//     the hash it carries, so a touch for a superseded secret writes
//     nothing. RotateSession keeps the stored LastActivity and LastIP when
//     the stored LastActivity is after Next's. No activity write lowers
//     either; UpdateAPIKeySecret alone sets LastUsedAt to zero, in the same
//     atomic write as the new KeyHash, because after a rotation LastUsedAt
//     records only the new secret's use. Two verified requests can reach the
//     store in the reverse order of their clocks: without the rule a late,
//     older write would move a session's idle deadline back. A store
//     implements it as a conditional update (UPDATE … WHERE last_activity <
//     ?, or a compare inside its write transaction or writer mutex), never
//     as a read followed by a separate write.
//  22. The security log. AppendLog assigns Event.Seq a positive integer
//     no larger than 2^53 − 1 (rule 17's JSON bound), in commit order: a
//     reader that sees an entry already sees every committed entry with a
//     smaller Seq, and no entry with a smaller Seq commits after one with a
//     larger Seq is visible. Rule 5 lets concurrent Updates be serialisable
//     rather than serial, so "larger than every entry committed before it"
//     is not enough: two writers could take 5 and 6 and commit 6 first, and
//     a reader catching up with AfterSeq = 6 would never see 5. A store
//     meets the rule by assigning Seq under the lock that orders its commits
//     (MemStore's writer lock, SQLite's one write transaction, a
//     single-writer file store's mutex); a store with concurrent writers
//     assigns it at commit, in commit order. A Seq is never assigned to two committed
//     entries, after any prune and across a close and a reopen included,
//     while a rolled-back or re-run Update may consume numbers no entry
//     keeps, so gaps are allowed. An appended entry commits and rolls back
//     with its Update (rule 5), and a re-run callback leaves only its last
//     run's entries. A stored entry reads back with every field as written
//     (rule 20), Event.SessionIDs and IP included, and reads return deep
//     copies (rule 2). ListLog returns exactly the committed entries in its
//     open range, with a UserID those whose Event.UserID it is, in the asked
//     order, at most Limit (a Limit below 1 may be refused). PruneLog removes exactly what its comment says, never an
//     entry of another class and never more than Limit (a Limit below 1 may
//     be refused), refuses a LogPrune with both Keep and Before set or
//     neither, and returns the count. A Keep prune adds the count to its
//     class's Evicted in the same Update; Evicted rolls back with that
//     Update, survives a close and a reopen, and nothing else changes it.
//     LogStats returns, per class that has ever held an entry, the committed
//     Count and Evicted, and never waits on a write (rule 16). LogHead
//     returns, as of one moment and without a wait, the highest Seq ever
//     assigned, which no prune lowers, and two texts drawn at random when the
//     accounts are made: the epoch never changes, and a store that puts an
//     older state of the accounts in place of a newer one keeps that state's
//     epoch, draws the history again and appends one EventAccountsRestored.
//     A Seq is compared only with others of its history. No other
//     SPI method removes or changes an entry: DeleteUser's cascade deletes
//     none.
//     A store keeps the log with the durability of its users and keys: a
//     store that resets derived data on a format change classifies its log
//     records as durable, never derived.
//  23. Key secrets. APIKeyByHash finds a key by its KeyHash or by its
//     non-zero PreviousHash, and a zero hash finds nothing. Either hash
//     reads the one current record, so a touch or a label write shows
//     through both, and so does APIKeyByID, which finds a key by its ID; an
//     ID no key has, zero included, finds nothing.
//     UpdateAPIKeySecret writes KeyHash, KeyPrefix, KeySuffix, PreviousHash
//     and PreviousUntil and zeroes LastUsedAt in one atomic write (rule
//     21); a stored hash the write keeps as neither KeyHash nor
//     PreviousHash leaves the index in that write, so after rotations A to
//     B to C only B and C find the key, and after a write keeping A as
//     PreviousHash over B only A and C do. A delete removes both hashes.
//     ClearRetiredAPIKeySecrets zeroes PreviousHash and PreviousUntil where
//     its predicate holds, evaluated inside its own atomic write and never
//     from a list read before it, so a rotation committed meanwhile keeps
//     its new previous secret. It clears at most limit keys, never writes
//     KeyHash, and a count below limit left no key to clear at now.
//  24. Per-user records. A user holds at most one TOTP, one RecoveryCode
//     and one TemporaryPassword, each keyed by its UserID, and a write or
//     delete for one user touches no other user's. A by-user lookup reports
//     absence through found (rule 1). SetTOTP, SetRecoveryCode and
//     SetTemporaryPassword write the whole record over any the user holds;
//     DeleteTOTP, DeleteRecoveryCode and DeleteTemporaryPassword remove it,
//     returning nil when there is none. ListTOTP pages in ascending UserID
//     strictly above afterUserID, at most limit records (a limit below 1
//     may be refused), so a walk that passes each page's last UserID meets
//     every record once. DeleteUser removes all three (rule 5).
//  25. Waiting users. UsersWaiting returns at most limit users whose
//     WaitingApproval is set, oldest CreatedAt first and equal times in
//     ascending ID; a limit below 1 may be refused. An UpdateUser that
//     clears the flag takes the user off the list.
//  26. The SSO mode. SSOMode answers the mode of the last committed
//     SetSSOMode with set true, and SSOAlongside with set false until one
//     commits. The set bit is stored beside the mode, never derived from
//     it, so an SSOAlongside written reads set. Both commit and roll back
//     with their Update (rule 5) and survive a close and a reopen (rule 20).
//  27. The session policy. SessionPolicy answers the policy of the last
//     committed SetSessionPolicy with set true, and the zero SessionPolicy
//     with set false until one commits. The set bit is stored beside the
//     value, never derived from it, so a zero policy written reads set. Both
//     commit and roll back with their Update (rule 5) and survive a close
//     and a reopen (rule 20).
//  28. View. View runs its callback on one snapshot of the last committed
//     state: every read in it sees an Update committed before its first
//     read and none of one that commits after that, and it never waits on
//     an Update (rule 16). Every write through its tx returns an error and
//     changes nothing, also when the callback then returns nil. View
//     returns the callback's error so errors.Is and errors.As match it.
//  29. The first use of a new cookie. SettleSession writes PreviousUntil once:
//     while the stored Renewal equals the one it is given, RenewedAt is set
//     and PreviousUntil is not. A second call, one with another Renewal or a
//     zero time, one for a session whose cookie never changed and one for a
//     hash no session has write nothing and return nil. It decides and writes
//     in one atomic step, so of two calls at once the first one's time stays.
//  30. Any passkey. AnyPasskey reports whether somebody can sign in with a
//     passkey for a relying party ID under an SSO mode: an enabled user who
//     holds one for it, and who is an owner, or has no OIDC link under
//     SSOForLinked, or anybody under SSOAlongside.
//  31. Browsers. BrowserByHash finds a browser by its TokenHash as it is now,
//     and a zero hash finds none. Every TokenHash and every ID is one
//     browser's alone: a write that would give one to a second is an error and
//     changes nothing. UpdateBrowser writes every field over the browser of
//     that user and ID, a new TokenHash included, from which on the old one
//     finds nothing. EndedBrowsers answers what access.Browser.Known refuses at
//     the time it is given, by failures and by age, at most limit of them.
//  32. The second factor that is off. FactorOff returns the stored FactorOff, which a
//     new store answers as the zero value. SetFactorOff writes its four fields as one
//     record, commits and rolls back with its Update, leaves the session policy as it
//     is, and survives a close and a reopen.
package account
