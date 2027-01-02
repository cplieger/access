# Security standard for apps built on access

This page is for anyone who builds an app on `cplieger/access`. Every such app meets every rule here. It settles one way to do each security task that access leaves to the app: how people sign in, what a key may do, what only a person or only the host may do, and how the first setup and the recovery work. Where access carries a rule out, the rule names the package and identifier, so the app wires the library and builds nothing of its own. access supports Linux only, and so does this page.

[The standard for our own apps](our-apps-standard.md) has the rules about certificates, backups, settings, logs and pages. They bind the apps of this account. Every other app SHOULD meet each of them as well, where it does what the rule is about. So it may depart from one, such as the two ports of rule 5.2, and writes the reason into its own security documentation. Both pages share one series of numbers, and [the list of all rules](#all-the-rules-in-one-list) says where each one stands. A number that you miss here is over there.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals. A MUST has no exception. A SHOULD may be broken only for a reason that the app writes in its own security documentation.

Each rule has its reason, the published standard it rests on, and the API that carries it out.

- The target is level 2 of ASVS, the [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en), and assurance level 2 (AAL2) of NIST, which is [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) here. Where a rule takes over a demand of ASVS level 3, it says so. [Section 13](#where-this-standard-departs-from-a-published-one) has every departure.
- "OWASP sheet" is one of the [Cheat Sheet Series](https://cheatsheetseries.owasp.org/). RFC 9700 is the current practice for OAuth 2.0, and RFC 6265bis the draft on cookies.
- A rule without an API is one the app meets by itself until access does.
- A rule that names access's gap is one only access can close. The app does what the rule says for the time until then, and MUST NOT work around it in another way.
- An admin is somebody with the right `users`. In an app for one person it is the owner.

## Contents

- Section 1: [Identity and sign-in methods](#identity-and-sign-in-methods)
- Section 2: [Sessions and cookies](#sessions-and-cookies)
- Section 3: [API keys and rights](#api-keys-and-rights)
- Section 4: [Who may do what](#who-may-do-what)
- Section 5: [HTTPS and first setup](#https-and-first-setup)
- Section 6: [Recovery](#recovery)
- Section 7: [Secrets](#secrets)
- Section 8: [Backup and restore](#backup-and-restore)
- Section 9: [The admin channel](#the-admin-channel)
- Section 10: [Logging and what errors carry](#logging-and-what-errors-carry)
- Section 11: [The browser](#the-browser)
- Section 12: [Outages and store failure](#outages-and-store-failure)
- Section 13: [Where this standard departs from a published one](#where-this-standard-departs-from-a-published-one)
- Section 14: [All the rules in one list](#all-the-rules-in-one-list)

## Identity and sign-in methods

**1.1. The app MUST NOT build its own sign-in, session, step-up, second factor or security log.** It configures access's. Its own are the policy, the values of the rules and how it finds the address of a client. With one implementation every way in is documented and enforced the same way ([ASVS 6.1.3 and 6.3.4][asvs-6], [11.2.1][asvs-11]). API: [`account.New`](configuration.md#account-service), served by [`accesshttp`](configuration.md#http-handlers) and guarded by [`access/gate`](gate.md).

**1.2. An app for one person MUST use `SingleOwnerPolicy`. An app for several MUST use `RightsPolicy`.** With a single owner the app refuses every other identity as invalid credentials, so nobody learns whether the owner exists ([ASVS 6.3.8][asvs-6], level 3, adopted here). API: [`account.SingleOwnerPolicy` and `account.RightsPolicy`](configuration.md#account-service).

**1.3. People sign in with a password, a passkey, TOTP as a second factor, or OpenID Connect. The app MUST NOT take a code from an SMS or a mail as a factor, MUST NOT sign anybody in by a link, and MUST NOT ask security questions.** NIST [restricts][nist-restricted] the phone network as an authenticator. [ASVS 6.3.6][asvs-6] (level 3, adopted here) forbids mail as a factor, and 6.4.2 forbids hints and secret questions. Mail serves two things: a link for a new password or an invitation (rule 6.1), and a code that confirms an address (rule 1.18).

- Password, TOTP and passkeys MUST stay wired and on: `Rules.DisableTOTP` stays false and `Rules.MethodUsable` allows passkeys. The break-glass sign-in of rule 5.2 needs a password, with the second factor that rule 1.4 asks for. NIST [AAL2][nist-aal2] requires an app to offer an option that resists phishing. Single sign-on is optional.
- An authenticator app and a passkey are offered side by side as equals. Either is enough, and a person may have both. The app MUST NOT urge anybody to a second passkey.
- An app for several people MUST offer its owner a setting that leaves passwords to the owners (`Rules.OwnerPasswordsOnly`), off at first.

API: [`webauthn.Method`](webauthn.md), [`oidc.Method`](oidc.md), [`account.Config.TOTP`](totp.md#setting-up-totp), [`Rules`](configuration.md#rules) and the [non-goals](non-goals.md).

**1.4. One setting MUST require a second factor of every account. Only an owner changes it, and it is on from the first start, so the first setup binds the owner's second factor before the account is usable.** [ASVS 6.3.3][asvs-6] requires multi-factor authentication, and NIST [AAL2][nist-aal2] an option that resists phishing, which passkeys are (rule 1.3). One setting for everybody means that nobody with more rights is exempt without the owner seeing it, and that a promotion to admin follows it too. Changing it needs a recent full sign-in or an API key with `sign_in` (rule 4.2), and stands in the security log (rule 10.4). The owner may switch it off in an app that nobody reaches from the internet (section 13).

While the setting is on:

- A session whose sign-in proved no second factor MUST be refused where it is verified. Turning the setting on MUST end every such session in the same save. A sign-in, enrolment or step-up that began before the save MUST meet the setting before it yields a usable session.
- The write that saves the setting on first calls [`Service.CheckSecondFactorReady`](configuration.md#pending-sign-ins) in its transaction. That checks only the owner who makes it or whose API key does, and counts a passkey. So the same transaction also calls `Service.CheckRules`, which checks every owner. So does every other save of a setting that says how people sign in.

While the setting is off:

- The app MUST show every admin a standing warning that the deployment should be LAN only, reachable from the home network and never from the internet.
- A sign-in or a use of a session from an address of the internet MUST raise a second standing condition beside it. It says that the second factor is off and names the account, while that exists. Every admin sees it. An address of the internet is one that is neither private, shared (100.64.0.0/10), link-local nor loopback, as rule 5.4 finds it. So the condition cannot see a stranger who comes under the address of a proxy that is not in the trusted set or of the app's default gateway (rule 4.5), and it takes a device at home with a public IPv6 address for one. It MAY end 30 days after the last such use.
- Nobody has to enrol a second factor. A password sign-in still asks an account for a TOTP it has enrolled, on the break-glass address too.

Every owner MUST keep the break-glass path: an enabled password that works, and while the setting is on also TOTP or a saved recovery code that works. TOTP whose record no key opens counts for nothing. A passkey does not count, because a browser refuses it on an IP address ([WebAuthn, RP ID][webauthn-rpid]).

- The app MUST check this for every owner inside the change that commits it: at the first setup, a migration, a restore, when the setting is turned on, and at every change of a credential or of an owner. It MUST refuse a change that would take the path away, and one that would turn the setting on while an owner lacks it.
- An install whose owner lacks the path MUST show how to repair it on the host, and MUST NOT report itself ready for break-glass sign-in.
- An admin who is no owner MAY have single sign-on alone, under a mode that leaves the local methods of non-owners unused.

Of somebody who comes through single sign-on the app MUST NOT ask a second factor of its own, nor proof of the one they have. The provider takes the place of the app's own sign-in, so whoever runs it sets the second factor and the recovery there (section 13). A sign-in or step-up through single sign-on meets the setting as it is.

API: [`Rules.RequireSecondFactor`](configuration.md#rules), set from the setting in the `Rules` function. TOTP MUST be wired in every app. access does the rest: [Requiring a second factor](totp.md#requiring-a-second-factor), [Break-glass sign-in](identity.md#break-glass-sign-in) with `Service.BreakGlass` for the readiness condition and the restore hook, [A second factor that is off](configuration.md#a-second-factor-that-is-off) with `accesswire.Conditions` or `Service.SecondFactorOff`, and [The provider's second factor](identity.md#the-providers-second-factor).

**1.5. Passwords MUST be hashed with access's hasher at its defaults or a stronger row, and checked against the username, the app's own name and common passwords.** NIST [sets][nist-password] at least 15 characters for a password used alone, forbids composition rules, and requires a blocklist that knows words such as the service's name. The [OWASP sheet][owasp-password] sets the floor for Argon2id.

- A refusal MUST tell the person why, privately and with guidance.
- An ordinary change MUST verify the current password first ([ASVS 6.2.3][asvs-6]).
- The whole proposed password MUST be checked against a list of common passwords held locally, so the check also runs while an online lookup is down ([ASVS 6.2.4 and 6.2.12][asvs-6]). The online check for breached passwords MAY be turned on as well.
- The app MUST NOT add a pepper around access's hasher (section 13).

API: [`access.Hasher`](configuration.md#password-hasher), [`Rules.ForbiddenWords` and `Rules.Breach`](configuration.md#rules), [`access.PasswordRejection`](primitives.md#passwords), `access.ValidatePasswordCommon`, and `SetPassword`, which answers `ErrCurrentPasswordRequired`. `accesswire/signin` puts the app's name into `ForbiddenWords`.

**1.6. The app MUST bound the memory that password hashing holds at once, with one budget for each process, and a host with several apps MUST size the sum of their budgets.** Sign-ins side by side would use the memory up. A busy hasher answers `503 auth_busy` and counts no failure. Work that no proof backs MUST take the budget's anonymous share: a sign-in from a browser that is not a known one within its `Known` window, a public registration, a setup without a setup token. That share never waits and cannot take the reserve, so a flood makes only such work busy. ASVS 6.1.1 asks that these controls are documented. API: [`access.NewHashBudget`](configuration.md#password-hasher) with room for at least two verifications, `Hasher.ReserveAnonymous` and `Hasher.HashAnonymous`.

**1.7. A failed sign-in MUST NOT reveal whether an account exists, by its answer, its status or its timing.** [ASVS 6.3.8][asvs-6] (level 3, adopted here) and the [OWASP sheet][owasp-authentication] ask for it. Registration, invitations and recovery MUST answer the same way for a taken name and a free one, in status, body, timing and what follows.

- Registration MUST stay off at this release (`RegistrationOff`, the default of [`Rules.Registration`](configuration.md#rules)). No public enrolment MUST open before the first owner is set up.
- An invitation names its account when it is made. `authAdminInvite` tells the admin that a name is taken, who can list the accounts anyway. Whoever accepts it types no name, and one whose name was taken since answers as a spent one ([Invites](identity.md#invites)).

access does the same work for an unknown name, a refused try and every stored hash ([Password hasher](configuration.md#password-hasher)). It answers a name under attack as a wrong password, with no `Retry-After` ([Rate limiter](configuration.md#rate-limiter)).

**1.8. A person's username MUST be their mail address, in one field: at the first setup, at the sign-in, in an invitation and in the commands on the server. The app MUST NOT ask for a second name or a second address.** `me@home` will do in an app without mail. Names MUST be compared as access compares them, so two spellings never become two accounts. A name with a control character, an invisible (default-ignorable) character or a mix of directions that [RFC 5893](https://www.rfc-editor.org/rfc/rfc5893) refuses MUST be refused, never rewritten in silence, and the person is told why. Names that only look alike still pass, as RFC 8265 permits, so an admin who approves or invites people checks for them. API: [Usernames](primitives.md#usernames) and [Display names](primitives.md#display-names).

**1.9. Passkeys MUST use a domain as the relying-party ID, never an IP address, with exact `https` origins, user verification and a discoverable credential.**

- The ID MUST be the host of the app's own address (rule 4.5), not the domain above it. Otherwise each app under that domain is offered the passkeys of all, and one that does not know the passkey a person picks may have the device delete it ([WebAuthn][webauthn-unknown]).
- Every allowed origin MUST be an HTTPS origin that serves only the app's own trusted code, since a wider list lets another host relay a sign-in. The app MUST NOT set `AllowSubdomains` unless every host under the ID is its own and serves only trusted code.
- A ceremony MUST be bound to the session that began it, or without one to the anonymous transaction of that very browser, and to the intended account when that is known. access checks everything that [WebAuthn requires][webauthn-verify] and takes a sign count that does not rise, when either of the two is not zero, as a sign of risk.
- Before an app moves to another address, it says how many passkeys stop working.

A passkey MUST NOT be offered where it cannot work: over plain HTTP, on a host that is neither the ID nor a name under it, an IP address included, or under a certificate the browser does not trust ([WebAuthn, the API][webauthn-api]). The app offers none over plain HTTP on `localhost` and none across related origins either, though WebAuthn allows both.

- The server MUST leave `passkey` out of every list of methods it answers to a request whose origin the relying party would refuse at the start of a ceremony, and the screens read that list. Whether the browser trusts the certificate only the browser knows, and its client reports it. The sign-in and setup screens there offer the password path of rule 1.4 alone.
- The sign-in page MUST show the button for a passkey only while somebody has one that works there (`passkey_login` of `authState`).
- A name under the ID that reaches the app's own HTTPS port meets the local root, which no browser trusts. The app's documentation tells the operator to serve it through the proxy, under a certificate that browsers trust.

API: [`webauthn.RelyingParty`](webauthn.md#the-relying-party), [the origin policy](webauthn.md#the-origin-policy), `account.State.Passkeys` and `account.Pending.Methods`. `@cplieger/access` answers Chromium's refusal at a page with a certificate error as `{ kind: "failed", error: "SecurityError" }`, never as a dismissal.

**1.10. OpenID Connect MUST run the code flow with PKCE, state and nonce. An account MUST be linked by `iss` and `sub` only, never by mail address or username.** Those two are the only [stable identifier][oidc-stability]: a provider may give a mail address to somebody else. [RFC 9700][rfc9700-211] requires PKCE of public clients and recommends it for every other. This standard requires it of all, and the nonce.

- An app with more than one issuer MUST give each its own callback ([RFC 9700, 4.4][rfc9700-44]).
- The app MUST work with any provider that speaks OpenID Connect, first those that people run themselves, and MUST NOT need one maker's own extension.

access validates the ID token as [OIDC Core 3.1.3.7][oidc-validation] says and refuses a link that conflicts. API: [`oidc.NewProvider`](oidc.md#build-the-provider), [The callback](oidc-checks.md#the-callback), [The ID-token claims](oidc-checks.md#the-id-token-claims), [Linking an account](identity.md#linking-an-account).

**1.11. A link, a step-up or an invitation through single sign-on MUST prove a fresh sign-in at the provider. A step-up MUST match the identity that is linked to the account.** The provider session that somebody left open in a shared browser must not bind or confirm the wrong person ([OIDC Core, `max_age`][oidc-auth]). Turning a pending identity into an account MUST meet the same bar: a fresh sign-in at the provider, admission under the rules as they are when it is saved, and the intended account. Each write on it names the attempt that the page read, so a page left open cannot act on a newer one. API: [Linking, step-up and invites](oidc-checks.md#the-proof-of-a-new-sign-in) and [The attempt a write names](oidc-checks.md#the-attempt-a-write-names).

**1.12. Whom single sign-on lets in MUST be decided by a claim the provider asserts, at every sign-in, link, invitation and step-up, owners included.** A profile field that people edit is no proof.

- Where the provider decides about rights, a missing or unreadable claim MUST refuse what it would give, and end what it no longer supports. With `SyncRights` such a sign-in keeps only the rights everybody gets, and access refuses `users` among those.
- A provider that does not answer has said nothing: the sign-in fails, and nobody loses a right.
- With `SyncRights`, a change that gives or takes `users` ends the person's other sessions in the same write.
- An app for several people MUST let an owner choose whether somebody the provider lets in gets an account at their first sign-in.

API: [`OIDCAdmission`](identity.md#who-may-sign-in) and [`Provisioning.SyncRights`](identity.md#provisioning-and-rights-from-the-provider).

**1.13. The app MUST keep at least one enabled owner. Where it allows more than one, the operator SHOULD keep two, one of them without a single sign-on link.** Owners keep their local methods under every single sign-on mode (rule 1.4), so a provider that is down or set up wrongly never locks everybody out. An app for one person relies on that owner's local methods and on the host commands of rule 6.3. API: [Owners](identity.md#owners), which refuses to remove the last one.

**1.14. The single sign-on mode MUST be declared. Only an owner's secure session within a recent sign-in, or the host, changes it, and a change MUST end the sessions it forbids in the same write.** A mode that nobody set must never read as permissive ([ASVS 16.5.3][asvs-16]). access reads it as `SSOAlongside` today, which is access's gap. API: [The SSO mode](identity.md#the-sso-mode) and [Turning single sign-on off](identity.md#turning-single-sign-on-off).

**1.15. Open registration MUST stay off (rule 1.7). The last usable sign-in method of an account MUST NOT be removable, by its holder or by an admin.** NIST asks services to [keep two][nist-bind].

- A save of a setting that leaves an owner without their way in at home MUST be refused.
- A save that leaves somebody else without a way in MUST say so first, with the number of people. It MAY then go through: the owner may mean it, and helps them with a temporary password (rule 6.4).
- Taking the owner flag from an owner, while passwords are left to the owners, rests that person's password. The page says so first.

Each is decided inside its transaction. API: `Service.CheckRules` for the refusal, `Service.RulesImpact` for the number, [`access.CanDisableMethod`](primitives.md#guards) inside [the save's transaction](storage.md#your-own-rules-inside-the-transaction).

**1.16. A TOTP code MUST be accepted only once, and only within its own 30-second step and the one before and after it, on a clock kept by NTP.** NIST [accepts][nist-otp] a code once. [RFC 6238, 5.2][rfc6238-52] allows one older step for the time a code is on its way, and [section 6][rfc6238-6] a look forward for a phone whose clock is ahead. [ASVS 6.5.5][asvs-6] caps the life of a code at 30 seconds, and this standard departs from it there. The app MUST NOT add a TOTP check of its own. The operator keeps the host's clock on NTP. API: [TOTP codes](primitives.md#totp-codes).

**1.17. Failures in a row MUST be counted for each authenticator and account, before the comparison, and MUST lock that authenticator at no more than 100.** NIST [sets the limit][nist-throttle], and wants a locked one enabled again only by binding it again, which MUST hold here too. The count MUST outlive a restart and a new key file.

- That count is of the browsers the account does not know. A browser that its person completed a sign-in on, or set a new password on in place of a temporary one, counts its own failures, at most ten in a row, and is a new one after them ([Known browsers](configuration.md#known-browsers)). So a stranger never locks the person out of it (section 13).
- An attack on one name MUST hurt nobody else, so limits count for each account by itself.
- For unknown browsers the wait after ten failures doubles up to 12 hours, which leaves about two tries a day. From the fourth try on such a browser first works out a puzzle in the background. A known browser, a passkey and a temporary password wait for nothing.
- The app MUST NOT build a counter, a wait or a puzzle of its own. It MUST set `account.Config.Puzzle` once its sign-in page solves the task.
- The app SHOULD also bound tries by client address at its HTTP edge (rule 3.10). It MUST NOT set one limit on the tries of all clients together, since one name under attack would use that up for everybody. What bounds the load of them all is the budget of rule 1.6.

API: [`ratelimit`](configuration.md#rate-limiter), [Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks), [The wait on a name under attack](configuration.md#the-wait-on-a-name-under-attack), [A task after three wrong passwords](configuration.md#a-task-after-three-wrong-passwords).

**1.18. A link for a new password, and any note about an account, MUST go only to an address that its person has confirmed. They confirm it by a code of six digits that is sent there and typed in while they are signed in, or by opening an invitation that was mailed to it. An address that an admin types or changes MUST count as not confirmed.** Whoever types an address can be wrong, and the link would go to a stranger. A code works where the mail is read on another device, needs no public address, and no mail scanner can use it up. It is no factor and signs nobody in (rule 1.3). It lasts ten minutes and five tries, and the old address is told of a change. The app MUST NOT build its own. API: `authAddressBegin` and `authAddressFinish` ([The address](mail.md#the-address)).

## Sessions and cookies

**2.1. The session cookie MUST be access's: a random token of 256 bits, of which the store keeps only the SHA-256, `HttpOnly`, `Secure`, `Path=/`, no `Domain`, under a `__Host-` name.** [ASVS 3.3.1, 3.3.3 and 3.3.4][asvs-3] require `Secure`, the prefix and `HttpOnly`, [7.2.3][asvs-7] at least 128 bits, and NIST [a cookie for HTTPS only][nist-cookies]. API: [`access.CookieConfig`](configuration.md#session-cookie) and [Sessions](primitives.md#sessions).

**2.2. The cookie MUST carry a name of the app's own, and the app MUST NOT keep the default `auth_session`. Every app MUST be served on a host name of its own behind its proxy.** Browsers do not keep cookies apart by port ([RFC 6265bis, 8.5][rfc6265-85]), so two apps on one host would overwrite each other's session. [ASVS 3.5.4][asvs-3] requires separate host names. On the break-glass address of rule 5.2 apps share an IP address, and each receives the session cookies of the others. Every HTTPS service on that address is trusted with what is sent to any of them. So:

- An app MUST NOT log or relay a `Cookie` header.
- An admin SHOULD sign out of the break-glass address when done.
- Apps that do not trust each other MUST have separate IP addresses for it ([RFC 6265bis, 8.6][rfc6265-86]).

API: `CookieConfig.Name`.

**2.3. The cookie MUST be `SameSite=Lax`.** Lax meets [ASVS 3.3.2][asvs-3] and [NIST][nist-cookies], and rule 11.3 guards every write that a cookie carries. `Strict` would add nothing either of them asks for, and it breaks the return from a single sign-on provider. API: `CookieConfig.SameSite`, Lax by default.

**2.4. A session MUST end once nobody has used it for a time the app sets: by default 7 days on a device the person called trusted at the sign-in, and 30 minutes on any other. Both times MUST be a setting that only an owner changes, or an API key with `sign_in` (rule 4.2).** A session in use has no fixed end (section 13). [ASVS 7.1.1][asvs-7] asks for times that are documented and have a reason. There is no longest time: the owner picks one from a list or types a number of days or minutes.

- The tick "This is a trusted device" stands at every way to sign in. It MUST be off at first and MUST spare neither the second factor nor a recent sign-in (rule 4.4). The help beside it says that whoever picks up the device unlocked is signed in too.
- A raised time MUST NOT revive an expired session, and reaches only the sessions that are made after it. A lowered time MUST apply to every live session from the next verification.

API: [`Config.IdleTimeout` and `Config.TrustedIdleTimeout`](configuration.md#a-trusted-device), `Config.TimeoutSource`, which reads the setting on every verification, and [`Rules.SessionCaps`](configuration.md#rules) to lower them for one way of signing in.

**2.5. While somebody who came through single sign-on uses the app, it MUST ask the provider whether they are still there once its last answer is an hour old, and after no answer again in some minutes.** The app's session does not depend on the provider's ([NIST][nist-reauth]), so without the question somebody who was removed there keeps their session. [ASVS 7.6.1][asvs-7] asks that the two are coordinated.

- A no MUST end the sessions that came through the provider. The app MUST then also pause the API keys and invitations of a person whom the provider manages alone (rule 3.12), until it lets them in again. Somebody who is taken off the provider meanwhile has them back with their next sign-in by another way. A provider that answers and names nobody has said no after an hour of it.
- When the provider has given no answer for a week, the same MUST happen. The app MUST NOT put anybody out because the provider is down for less than that. An owner is never asked about, and the app MUST NOT end an owner's sessions or pause their keys for a no or a silence. It shows an admin after three days that the provider does not answer.
- Where the provider cannot be asked, or the app names no claim that lets people in (rule 1.12), a new sign-in through the provider MUST be needed at least once a week. The provider may answer that from a sign-in of its own that is still open, so the operator SHOULD keep that one short.
- Use sets the question off: a request, an API key, a use the app reports (rule 2.10). So no clock runs for people who are away.

API: [`oidc.Config.LastingKeys`](identity.md#is-somebody-still-there), and `accesswire.Conditions` for the admin. access ends a sign-in after 7 days by itself wherever it cannot ask.

**2.6. Each user MUST have a cap of 50 sessions. A successful sign-in past it ends the session that was used least recently, in the same write.** [ASVS 7.1.2][asvs-7] requires a documented limit, and what happens at it. An app may set a lower one. API: [`Rules.MaxSessionsPerUser`](configuration.md#rules), 50 by default.

**2.7. Every sign-in, step-up and fresh sign-in MUST issue a new session token and end the one the request presented, also when that belongs to another account.** [ASVS 7.2.4][asvs-7] and the [OWASP sheet][owasp-session-renew]. The change MUST be one write, and MUST end the streams the old token held before it answers (rule 2.10). access does it on every route of `accesshttp` ([Recent auth and the fresh sign-in](plain-http.md#recent-auth-and-the-fresh-sign-in)).

**2.8. A person MUST be able to list their sessions, and the browsers the account knows, and to end or forget any one of them with only a session. Ending all the others at once MUST need a recent sign-in.** Ending one grants nothing. Ending all could lock the real person out, so it needs proof ([ASVS 7.4.3 and 7.5.2][asvs-7], section 13).

- A recovery, a reset and a suspected compromise MUST end every other session by themselves. A new password ends them too. After any other change or removal of a password or second factor the person MUST be offered to end the others.
- The person's own page MUST show the browsers they signed in on, each with a button that signs it out and forgets it, one button that does so everywhere, and below them what happened on the account lately (rule 4.7).
- A sign-in in the log MUST say which known browser it came from, or that it was a new one (`Event.BrowserID`, `Event.NewBrowser`).

API: `authSessions`, `authSessionRevoke`, `authLogout`, `authSessionsRevokeOthers`, `authBrowsers`, `authBrowserForget` and `authBrowsersForgetOthers` of [`accesshttp`](configuration.md#http-handlers) ([Known browsers](configuration.md#known-browsers)). `authTOTPRemove` and `authPasskeyRemove` take `end_other_sessions` ([Enrolling from a session](totp.md#enrolling-from-a-session)).

**2.9. Disabling an account MUST end its sessions and delete its keys in the same write.** [ASVS 7.4.2][asvs-7]. API: [Offboarding and deletion](identity.md#offboarding-and-deletion).

**2.10. The app MUST report each use that no request shows: a page that is open in front of the person, a film that plays, a task or an agent they started that still runs. It MUST NOT sign anybody out for idleness while one of these goes on.** The limit is there to confirm that the person is [still there][nist-reauth], and only the app knows what its people do while they send no request. A page in the background that does nothing does not count, and a request that only polls or streams counts for nothing by itself. A page left open in front stays signed in, so the help of rule 2.4 says what an unlocked device gives away.

A stream MUST end when its session or key is revoked, expires or loses its user, and when its credential stops verifying for any other reason, such as a changed secret or session cookie past its overlap. That holds also when nothing is sent on it ([ASVS 7.4.1][asvs-7]). It MUST throw away waiting data its principal may no longer read. A change of how somebody signs in ends the streams of their sessions and none of their API keys. So the app:

- mounts [`authSessionPresent`](configuration.md#a-page-in-front-keeps-its-person-signed-in), which the browser client calls for a page in front, and marks a request that only polls with the `Passive` field of its [`gate.Route`](gate.md#the-classes),
- passes every held request (a long wait, a stream, a WebSocket) through [`Authenticator.Hold`](primitives.md#held-requests) with the route's own admission check, and serves it as the principal `Hold` returns,
- sets `Config.HoldRecheck` at or below the shortest keepalive interval of its streams, and at most 15 seconds,
- calls `Authenticator.EndHolds` after its own authorization of a user narrows,
- calls [`Authenticator.Recheck`](primitives.md#guards) before each event and on every replay, resync and stream command.

[`Authenticator.KeepAlive`](primitives.md#a-use-without-a-request) reports any other use.

**2.11. While somebody uses the app, their session cookie MUST change about once an hour. A cookie from before a change that comes back after the new one was in use MUST end the session, be logged and be told to the person.** A session in use has no fixed end (rule 2.4), so a copied cookie would live as long as the session and nobody would see it. The [OWASP sheet][owasp-session-renewal] describes such a renewal. The app mounts `authSessionRenew`, and its page reads `me()` through the browser client, which then calls the route [by itself](configuration.md#the-cookie-changes-once-an-hour). The sign-in page shows the reason `old_cookie` in words.

## API keys and rights

**3.1. An API key MUST be access's: a prefix of the app and 256 random bits, of which the store keeps only the SHA-256, shown once, compared in constant time.** [ASVS 11.5.1][asvs-11] asks for at least 128 random bits, and 6.5.2 allows a plain hash from 112 bits on. API: [API keys](primitives.md#api-keys).

**3.2. An API key MUST travel only in `Authorization: Bearer`, and MUST NOT be accepted in a URL.** A key in a URL ends up in logs and in the history ([RFC 6750, 2.3][rfc6750-23], [ASVS 14.2.1][asvs-14]). API: the `Authenticator` reads keys from the header only ([The classes](gate.md#the-classes)).

There is one exception, for a surface whose sign-in and error format a third party's protocol fixes, and whose clients the app does not control, such as a Torznab feed that indexer clients read.

- It is mounted on the app's product ports, behind the same controls as every other route, from the proxy in front onward: the transport of rule 5.1, the `Host` check of rule 5.4, the limits of rule 3.10 and the redaction of rule 10.2. It owns that protocol's sign-in and errors.
- Its credential MUST be the protocol's own: revocable on its own, never an access key and never exchangeable for one, and good for the read routes of that surface alone. Where the protocol has no other place for it, the app MAY accept it in the URL.
- It takes the credential over HTTPS, or on the HTTP port straight from a loopback or private address. That has to be the client's own, as the app sees it, and a default gateway of the app is never one (rule 5.2). The credential is left out of every log line and metric, from the proxy in front onward. The surface answers with `Referrer-Policy: no-referrer` and `Cache-Control: private, no-store`.
- The app's tests cover the protocol's recorded requests, its format for a refusal, that the HTTP port refuses on its routes what rule 5.2 refuses, a revoked credential and one of the wrong kind, the limits, and that the credential is left out of logs and metrics. The app's contract fixes the answer to a bad credential.
- Every action of the app's own pages goes through a documented product row of its API, never through this surface.

A link with a narrow scope, for a short time and for reading only, such as a preview, MAY carry its credential in the path under the same conditions, over HTTPS only. An OAuth access token MUST NOT use either of these two ([RFC 9700, 4.3.2][rfc9700-432]). The app's security documentation MUST list each URL credential it accepts or sends, those for an upstream's protocol included (rule 7.8), with what it opens, how long it lives, how it is revoked and how it is kept out of whatever could show it. Section 13 states the departures.

**3.3. An app MUST name what people and API keys may do in it in one short list, MUST ask each route for a right of that list or say why it needs none, and MUST NOT let a key do what its user may not.** The names are the app's own, because "delete a subtitle" tells a person more than "operate" ([ASVS 8.1.1 and 8.2.1 to 8.2.3][asvs-8]).

- What is gone for good is a right of its own. So is what costs money, reaches outside or shows private things.
- A save that deletes something at once, such as a shorter time for a history, asks for what the deletion itself asks for.
- Nobody but an owner starts with a right. One that an update brings is given to nobody else.
- A key acts with a right only while its user has it, so a right taken from a person is gone from their keys at the next request (ASVS 8.3.2, level 3, adopted here).
- A handler asks for a second right where only the content of a request shows that it needs one.

An app with nothing to tell apart MAY have no list. Then an API key opens the app as its user does, but for the actions of rule 4.2, and the app says so where a person makes one. API: [`Config.Rights`](configuration.md#rights), the `Right` of a [`gate.Route`](gate.md#the-classes) and `Principal.May`.

**3.4. An API key MUST NOT rotate a key, change its own rights, issue a password, reset a factor, make somebody an admin or an owner, or give a right it does not have. Every other right MAY be ticked on a key, and which ones is for its person to say.** A stolen key that could do any of the first would turn itself into a lasting way in ([ASVS 7.5.1][asvs-7], [8.2.1 to 8.3.2][asvs-8]).

- The form for a key ticks `view` at first and has one button for every right the person has. It says of each right that opens a lot what it opens. The person chooses when the key ends, or never.
- What a key makes has at most its rights and expires no later than it does. A key that it makes ends with it.

A credential of the app's own that a key creates under itself is made by a product row, is no key, and MUST stay within that key. Only the key's current secret MAY issue or renew it. It is bound to that secret and to the deadline of the principal that made it, each use checks the key's rights as they are now, and it ends when the secret expires or is revoked. Moving it to another key is person-only (rule 4.2). `Principal.PreviousSecret()` says that a request came with the old secret of rule 3.6: refuse to issue or renew then. A held request asks `Authenticator.Recheck` first, since it keeps the answer of its first check.

API: access holds all of this on its own routes ([Keys that manage people or keys](configuration.md#keys-that-manage-people-or-keys), [Rights for API keys alone](configuration.md#rights-for-api-keys-alone)).

**3.5. An admin MUST NOT make an API key for somebody else. The server's own command MAY make one for an owner.** A lasting credential in another person's name takes it out of their hands, and the log names the wrong person ([ASVS 16.2.1][asvs-16], and by analogy 6.4.6, level 3, adopted here). Each person makes their own, and one for each program that works for them. Programs have no accounts.

- `create-key` on the server makes one for an owner, since whoever runs the server could become that owner with a temporary password anyway. It has the rights that are named with it, is shown once, and the log says that the server made it ([Commands on the server](server-commands.md)).
- An app that calls another app MUST use an ordinary API key of that app, which a person makes there, and keeps it as rule 7.1 says. The two share no file with a secret and no key pair.

API: `account` refuses it on every HTTP route (`ReasonOtherUser`).

**3.6. A person MUST be able to change what an API key may do, to switch it off and on, and to give it a new secret, each without a new key. The old secret MAY go on working for at most 24 hours. A key that may be in wrong hands MUST be revoked, never rotated.** The overlap lets programs move to the new secret ([OWASP sheet][owasp-secrets]), and on a stolen key it would keep the thief in. The old secret MUST NOT issue or renew a credential under the key (rule 3.4).

A new password MUST leave the person's API keys and open invitations as they are, whoever sets it and by whatever way. Replacing an API key means changing every program that uses it, which is a task of its own. The password and the API keys MAY stand on one page, with nothing that ties them together ([What a new password leaves alone](configuration.md#what-a-new-password-leaves-alone)).

API: `authKeyRights`, `authKeyPause`, `authKeyResume`, `authKeyRotate`, `authKeyRevoke` and [`Rules.KeyRotationOverlap`](configuration.md#rules).

**3.7. A request with both a session cookie and a key, or with two `Authorization` lines, MUST be refused on every route that admits a credential. A public route that reads neither ignores them.** With two credentials nobody can say who asks, and the browser adds the cookie to whatever a script sends ([RFC 6750, 2][rfc6750-2]). A page that tries a key out sends `credentials: "omit"`. API: `access.ErrMixedCredentials`, 400 `auth_mixed_credentials`, before either is read, also on the public routes of `accesshttp` ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)).

**3.8. Whether a request is allowed MUST be decided when it is admitted, by the credential as it is then. The app's handler MUST authorize the target object, its owner and its fields itself.** The gate sees who asks and the row's right, but no object ([ASVS 8.2.2][asvs-8]). A request that was admitted before a revocation MAY finish. A held request ends as rule 2.10 says, and a long operation checks again with `Authenticator.Recheck`. access reads the key and its user again inside each of its own writes, and the session and its user inside each write that an admin makes.

**3.9. A refused key MUST get the same answer whether it is unknown, expired or retired, with `WWW-Authenticate: Bearer` on every 401.** A refusal tells nobody which keys exist ([RFC 6750, 3][rfc6750-3]). API: [The challenge](gate.md#the-challenge).

**3.10. The gate MUST NOT lock a key or an account on refused keys, and every refused key MUST reach the audit sink.** Nobody guesses a key of 256 bits, and a lock that a stranger can set off shuts the owner out. [ASVS 16.3.1][asvs-16] wants failed tries in the log. The app SHOULD bound refused requests by client address at its HTTP edge. API: [`gate.Config.Audit`](gate.md#the-audit), and `NewFailureLimiter` in `cplieger/go/httpserver`.

**3.11. On an event stream a key MUST receive exactly the events it could read over the API with the rights it has now, checked for each event.** Stream and API are one surface ([ASVS 4.4.1 and 4.4.2][asvs-4], [8.2.2][asvs-8]). An app that relays access's `accounts` events MUST send each only to a principal that [`SecurityLog`](security-log.md#reading-the-log) admits: a session or a key with the right `users`, whose policy allows to list people. That an event is about somebody's own account opens it to nobody. Until access filters them itself, the app does this with `Service.AdmitsSecurityLog` at delivery, replay and resync. A WebSocket of a browser MUST use `wss` and an exact allowed `Origin`.

**3.12. Somebody who came through single sign-on alone is managed at the provider: the app MUST offer them no password, passkey or authenticator app of its own. An account that had a sign-in of its own before it was linked MUST keep it.**

- Whoever has a sign-in of the app's own can still use it after they were disabled at the provider. So their account MUST be disabled in the app too when they leave. The same MUST be done for everybody who is linked, as long as the app does not ask the provider (rule 2.5).
- The disabled account is kept. A deleted one is made anew while the provider still lets the person in.
- The user list MUST show each person's keys. Only an owner's session or the admin socket MUST be able to revoke the key of an owner or of another admin.

API: `authAdminUserUpdate` with `enabled` false (rule 2.9), `authAdminKeys`, `authAdminKeyRevoke`, and `sso_only` of `authMe` ([Accounts managed at the provider](identity.md#accounts-managed-at-the-provider)).

**3.13. An app that lets a machine in by a join token, such as a runner that dials in, MUST treat that token as rule 5.3 treats the setup token. It MUST also hold at least 128 random bits, be stored only as a hash, and be valid for at most 10 minutes and for one use.** NIST [makes a binding code][nist-endpoints] single use and valid for at most 10 minutes. [ASVS 11.5.1][asvs-11] asks for 128 bits, at which 6.5.2 allows a plain hash.

- As the setup token, it is made by an owner within a recent full sign-in, by a host command, or by an owner's API key with a right of its own for it. It is never written to a log and is spent in the write that admits the machine, and a new one voids the earlier ones. That right is on no key until a person ticks it, since the machine stays when the key has gone.
- Admitting a machine without a token, for the first time or again, and resetting the trust root MUST be person-only under an owner's recent full sign-in, or host-only. Admission and every renewal MUST prove that the machine holds its own key.
- The machine's own credential, such as a certificate under the app's sealed authority or a pin, MUST have a limited life with renewal and MUST be revocable through the trust reset. It is the only credential a machine route takes, never a session or an access key. access builds nothing for it. A refused handshake MUST reach the audit sink (rule 10.5).
- A restore in a running app MUST leave the trust root and the machines of today as they are (rule 8.7). A backup holds no such credential, so a new app that is restored draws a new root, and each machine is admitted again with a new token. Where an older state of them comes back (rule 8.8), the app MUST replace its root and void every join token. A short-lived certificate that is renewed against today's list MAY be used as well, never instead.

A Unix socket on which local machines dial in is a machine route, not an admin channel (rule 9.1).

**3.14. A child process that the app starts for its own work SHOULD have a principal of its own, which access makes at each start, holds only as a hash and ends with the process. Its rights are fixed and never reach a person-only or host-only route, and it has an actor kind of its own, which the log shows as the app's agent.** Then the child never holds a person's credential, and nothing it does is put down to a person. access offers none today, which is access's gap. Until it does, an app for one person MAY give its child a key that the owner made (rule 3.5), with the fewest rights that do the work. A `Config.Verifier` that the app writes for such a principal implements `HoldLifetimer`, so its held requests end with the process ([Held requests](primitives.md#held-requests)).

**3.15. An answer that is kept for an idempotency key MUST be given only to a retry that passes authentication, the row's class and right, and where the client names the account it expects to act as, that check too. The retry MUST come from the same credential, of the same kind and identity, for the same operation and target and with the same fingerprint.** Somebody who learns or guesses the key of another caller must not get that caller's answer ([the draft, section 5][idem-5]). A session and a key of the same person are different callers.

- The kept answer MUST be a receipt (what was made or changed, by its identifiers, status and revision) or a kept refusal, never the object's data. Everything that is kept, its headers included, is safe to send again.
- A request that uses a key again with another fingerprint is [refused][idem-24].
- A second request that arrives while the first still runs waits for it or is [refused][idem-27], and never issues twice.
- A route whose answer shows a secret once MUST NOT keep answers (rule 7.1). A client that lost one revokes what was issued and issues it again.
- A replay does not check the object again. An app whose access to an object must end within the time a receipt is kept revokes the credential or its scope.

API: a `Keyed` row of [`cplieger/go/httpwire`](https://github.com/cplieger/go/blob/dev/httpwire/docs/binder.md) keeps all of this. An app that keeps answers in another way meets the rule in its own code.

## Who may do what

**4.1. Every route MUST declare its kind: public, any session, key-reachable, person-only, setup-only or host-only.**

| Kind | Whom it takes | API |
| --- | --- | --- |
| public | everybody, and it reads no credential. Only access's own sign-in, setup and logout routes read the session cookie, over HTTPS, to end it (rules 2.7 and 5.1) | a `gate.Public` row |
| any session | a person's session of any age, no key | a `gate.Session` row |
| key-reachable | an API key, and with `gate.Either` a session too, each with the right of the row | a `gate.Key` or `gate.Either` row |
| person-only | a person's session within the recent-sign-in window, no key | a `gate.Session` row with [`RequireRecentAuth`](primitives.md#guards) in the handler |
| setup-only | the live setup token alone, over HTTPS, until somebody has set the app up (rule 5.3) | access's setup routes |
| host-only | the admin channel (section 9) | a row of the table on its socket, never on a port |

- No key counts as a recent sign-in. Where rule 4.2 lets a key act, the recent sign-in is asked of people alone. That a token is there is no sign that [the person is][nist-tokens].
- What the product does MUST be key-reachable. What manages the app or its security MAY be person-only or host-only, and its route says why.
- Rights, ownership, action and target MUST be checked apart from the age of the session, since a recent sign-in proves only that the person is there.

An execution route starts code that the caller chooses: a command, a prompt that an agent runs, a workflow, or a job whose work is code or input of the caller. A route that creates, changes, schedules or retries such a job, or supplies its input, is one too. It declares itself as one. A key reaches it only with the right `commands` ([`access.RightCommands`](configuration.md#rights)) or a right of the app's own with the same warning. An app MAY offer no such right, and its route says why. A start of work that the app defines itself, such as a rescan or a backup, is an ordinary row with the right of its own rule, also when the caller picks its target or its time. A route of lower privilege, such as a file editor, MUST NOT change code that runs with more.

A third party's return to the app, such as the registration of an app at a forge, arrives as a GET from another site. Its route MUST write nothing and render only a fixed page, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. The page finishes by a same-origin POST (rule 11.3). That POST checks that it comes with the live session that began the flow, that its person is still an owner, the provider and the target. It exchanges the code on the server, and spends the flow's `state` in the write that saves the installation. The `state` is good for one use and a short time, and nobody can guess it ([RFC 9700, 4.2 and 4.7][rfc9700-47]).

**4.2. These actions MUST be for certain people, and for an API key on which one of them ticked the right that is named here. A key without that right MUST be refused.**

_With `sign_in`, for an owner within a recent full sign-in, or an owner's API key:_

- changing how anyone signs in or recovers: the sign-in methods, the single sign-on mode and provider, the rule for the second factor, the limits of a session, and the host of every public URL the app is configured with (a passkey origin, an OIDC redirect URL, a public address),
- changing who the app believes a client is: the trusted proxies and the host allowlist,
- changing the mail server, which carries the links for a new password (rule 6.1),
- moving a stored secret to a new destination, changing the app's own setting for the proxy of outbound calls or whom the app accepts at a stored secret's destination (rule 7.3), or replacing a secret the app verifies others with (a webhook secret, a signing key).

_With `backups`, for an admin within a recent full sign-in, or their API key:_

- in an app that has been set up, bringing back a backup or an earlier state, deleting a backup, switching the nightly backups off and keeping fewer of them (rule 8.4).

_With the right the app names for it, for a person within a recent sign-in, or an API key:_

- connecting another service or changing its address (`connections`, rule 4.6), creating an API key (`api_keys`, rule 3.4), and erasing the history of the app's jobs (a right of the app's own). Nobody erases the security log or another record of who did what.

_For people alone, whatever a key has:_

- adding, replacing or showing one's own credential (a password, a second factor, a passkey, the secret of a key), rotating an API key or changing what one may do, and any action on the account of an owner or an admin. Ending one session, revoking one's own key and renaming a credential need only a session. Ending all other sessions at once needs a recent sign-in (rule 2.8). Removing one's own second factor needs a session and a proof of a second factor that works now (`authTOTPRemove`),
- giving somebody a temporary password, and taking a lost factor away (rule 6.4),
- binding, handing over or confirming who holds one of the app's own account authenticators, or an account at another service that is connected by a sign-in in the browser there. A person who renews the same account at the same destination needs only a session, and it is logged.

Where another rule leaves one of the actions listed above to an owner or an admin, a key with the right named here MAY do it as well. A change of the app's own settings for the sign-in is one action, also where it ends sessions or takes a method from the accounts of admins.

What a key may do is for its person to decide, as it is theirs to hand the key out. So no such key needs a second confirmation, and none ends by force. The form says in one sentence what a right opens, and the security log names the key. A key without the right could otherwise forge client addresses, send a secret to its own URL or erase the backups that would undo its damage ([ASVS 8.2.1][asvs-8], [7.5.1][asvs-7]).

A write that waited MUST ask again, in its own transaction, whether the session or the key still has the right, and for `sign_in` and `backups` whether the key came with its current secret.

A person's recent full sign-in is one with both factors while the setting of rule 1.4 is on. A step-up by the code of an authenticator app alone renews a recent sign-in and is never a full one ([NIST AAL2][nist-aal2], Reauthentication). For a new authenticator, NIST [asks][nist-bind] for a sign-in at the lower of two levels: the highest the account can reach, and that of the new authenticator.

API: [`access.RightSignIn` and `access.RightBackups`](configuration.md#rights-for-api-keys-alone), with `accesswire.SignInAccess()` and `accesswire.BackupsAccess()` for a row, or [`RequireRecentFullAuth`](primitives.md#guards) in the handler for a session. [`RequireRightIn`](configuration.md#saving-rules-from-a-settings-page) asks inside the write. `authKeyCreate`, `authKeyRotate`, `authAdminSSOApply` and `CheckSecondFactorReady` ask a session for a recent full sign-in by themselves.

**4.3. A key on a person-only route MUST be refused with 403 `person_required` before any effect ([RFC 9110, 15.5.4][rfc9110-403]). A session past the window MUST get `auth_recent_auth_required`, so the screen asks for a step-up.** Where a full sign-in is needed, the refusal has the reason `full_sign_in`, and the screen offers a password, a passkey or single sign-on, never a code (`withStepUp` does). API: [The classes](gate.md#the-classes), [`RequireRecentAuth`](primitives.md#guards). The use of a key is recorded only once its route admits it, so a refused one leaves the overlap of rule 3.6 open ([`RecordUse`](primitives.md#api-keys)).

**4.4. The recent-sign-in window MUST be 10 minutes or shorter.** [ASVS 7.5.1][asvs-7] asks for a full sign-in before a sensitive change. One confirmation counts for the whole session until the window ends, in every tab. A rule that asks for more still does: a full sign-in after a code alone (rule 4.2), the current password (rule 1.5), the proof before a second factor goes. API: [`Rules.RecentAuth`](configuration.md#rules), 10 minutes by default.

**4.5. Trusted proxies and the host allowlist MUST be settings in the app, changed over HTTPS only by an owner within a recent full sign-in or by an API key with `sign_in` (rule 4.2). The environment never sets them, not at the first start either (rule 7.7), and they are repaired on the host alone.** A wrong entry lets any client forge the address that the limits and the setup read, or opens the app to DNS rebinding ([ASVS 4.1.3][asvs-4]). A new app is opened by its IP address on its HTTPS port, and its first owner saves its name and its proxy there. Where that port cannot be reached, a command on the server saves the name.

**What a trusted proxy may be.** An entry is one address or a network. A setting that trusts every proxy MUST be refused.

- It SHOULD be one address that nothing but the proxy can send from. That is one fixed address on a network the proxy and the app share (in Compose `ipv4_address` or `ipv6_address`). It is loopback only where the app shares its network namespace with the proxy and nothing else (`network_mode: "service:<proxy>"`), and never in an app that runs jobs or commands for a person (rule 4.8), since those connect from loopback too. With host networking it may be loopback only where no other process of the host can reach the app from there.
- An owner MAY name a network, because a proxy's address on a Docker network can change with every start. Every machine in it can then claim to be any visitor. The app MUST say so where the setting is made and in its documentation, with the advice to keep its own port closed to the internet.
- The app MUST read the addresses of its own default gateways, IPv4 and IPv6, at every start, on each save and whenever its network interfaces change. It MUST refuse an entry equal to one, and a network MUST NOT cover one. Docker can show a client from any network as that gateway ([port publishing][docker-ports], [moby#45629][moby]).
- A stored entry that the app would refuse, or that a change of the interfaces turns into a gateway, makes the setting broken. Rule 12.1 then trusts no proxy and shows its condition, and the app still starts.
- Every comparison, also those of rule 5.2, reads an IPv4-mapped IPv6 address as the IPv4 address it holds ([RFC 4291][rfc4291]).
- A restore keeps the list of today. Where there is none, the restored one rests until the owner confirms it (rule 8.7), since an old address can belong to another container now.

**The host allowlist** is the one list of names for the serving certificate (rule 5.2), for the `Host` check (rule 5.4) and for the redirect of the HTTP port, which is built from the entry that a request matched, so the three never drift. It admits by itself `localhost`, the host of every public URL the app is configured with, every well-formed IP address and `<app>.internal`, the name that every certificate of the app carries. An owner adds only further names. The certificate covers an IP address only when the list names it.

**What the proxy in front MUST do,** whichever it is:

- pass the public `Host` through, which rule 5.4 reads,
- never pass on a client's own forwarding fields (`Forwarded` and `X-Forwarded-*`), and set `X-Forwarded-Proto` as one field from the scheme the client used,
- refuse a credential sent to it over plain HTTP, since its own connection to the app does not show what the client used (rule 5.4).

**There are two setups, and the app's documentation gives both.** That an entry is a proxy on the app's own host is the operator's duty, and the documentation says so: no library can tell such an address from one on another machine.

- **A proxy on the app's host** MAY reach the HTTP port from its address in the trusted set, and the app takes its `X-Forwarded-Proto: https` as the client's HTTPS (rule 5.1). That hop stays on the host, but it is plain. On a network shared with other containers, a compromised one can read the passwords and cookies on it ([bridge networks][docker-bridge], [raw sockets][docker-caps]). The documentation says so. An owner closes that with a network for the proxy and the app alone, or lets the proxy use the HTTPS port. A proxy that runs on the host outside a container reaches an app on a bridge from the gateway's address, so it uses the HTTPS port. So does every proxy that cannot have an address of its own. Each of these MUST have the settings for the HTTPS port that the next item lists.
- **A proxy on another machine** MUST reach the HTTPS port, since its hop crosses the network. It MUST trust only the app's root certificate file for that upstream. It MUST verify the app's certificate under the fixed name the app documents for it, which it sends as the TLS server name where it sends one, and MUST turn that verification on where it is off by default. Its address stays outside the trusted set. So all its clients share one address in the limits and in the log.

The root does not change when the app issues a new serving certificate, so the proxy's settings stay. These are they in four common proxies, each from its own documentation:

| Proxy | Trust the root | Verify the name | Verification on |
| --- | --- | --- | --- |
| [Caddy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#the-http-transport) | `tls_trust_pool file <root file>` | `tls_server_name <name>` | on by default, never set `tls_insecure_skip_verify` |
| [nginx](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify) | `proxy_ssl_trusted_certificate <root file>` | `proxy_ssl_name <name>` and `proxy_ssl_server_name on` | `proxy_ssl_verify on`, since the default is off |
| [Traefik](https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/serverstransport/) | `rootCAs: [<root file>]` in a `serversTransport` | `serverName: <name>` in the same `serversTransport` | on by default, keep `insecureSkipVerify: false` |
| [HAProxy](https://docs.haproxy.org/3.2/configuration.html#5.2-verifyhost) | `ca-file <root file>` on the `server` line | `verifyhost <name>` on the `server` line | `verify required`, the default unless the global `ssl-server-verify none` is set |

Caddy since 2.11.0 and nginx by default send the upstream's host as `Host`, so the proxy sets it back: `header_up Host {hostport}` in Caddy ([reverse_proxy, HTTPS](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#https)) and `proxy_set_header Host $host` in nginx ([proxy_set_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header)).

API: `NewTrustedProxies` in `cplieger/go/httpserver` refuses an entry that names everybody and leaves the gateways and the host's own addresses out of every network. Of a gateway entered by itself it only warns, so the app refuses that entry. `ResolveClient` reads the client by the set that `Live` answers, and walks `X-Forwarded-For` from the right past the proxies it trusts, so a chain of them works. Caddy, for example, adds the client to it and ignores what an untrusted sender put there ([defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults)).

**4.6. An API key with the right `connections` MAY connect another service, MAY add, replace or clear the credential of one, and MAY change its address in a call that brings every secret that goes there. It MUST NOT read a stored secret, and without `sign_in` it MUST NOT have one sent anywhere else.** So a program sets the app up by the same calls as the page ([ASVS 13.3.2][asvs-13]). All of this holds for an import of settings too.

- **Sending a stored secret elsewhere** is changing its address, the proxy of the app's outbound calls, or whom the app accepts at that address: a certificate check switched off, another root certificate, pin, name or host key. A call that brings every secret for the address MAY set the last for its own connection.
- **It gives no other right.** Where the other side of a connection decides what runs in the app, the call MUST need the right of rule 4.1 for that as well, and where it decides who may sign in or what somebody may do, `sign_in`.
- **A test** tells a key without `sign_in` whether the connection works and what kind of failure it met, never what the other side answered, or the app would read the home network to it.
- **Who it was.** The app MUST write each change into the security log, a key's with its name, and the address as scheme, host and port alone (rule 7.3). The page of a connection names who changed it last, a key beside its person.

A person with the right `connections` MUST confirm with a recent sign-in when they connect something new or change an address, since a stolen session has every right of its person and nobody handed it out.

**4.7. The security log, the records of refused sign-ins, and every client address, user agent or label of somebody else MUST be readable only by an admin. Everybody else MUST see the entries about their own account and nothing more.** In an app for one person the admin is its owner, and an API key they gave `api_keys`.

- Of somebody else who acted, such an entry MUST say only what they were: an admin, a key or a command on the server, without address, agent or label.
- Every entry MUST be shown under its own kind (`Event.Kind`), such as a failed second factor (`second_factor_failed`), a sign-in (`signed_in`) or a lock (`method_locked`). A try MUST NOT be shown as the person's own sign-in.

API: [A person's own log](security-log.md#a-persons-own-log) (`authActivity`), and [Reading the log](security-log.md#reading-the-log) for admins, a session or a key with the right `users`.

## HTTPS and first setup

**5.1. A credential MUST NOT travel between machines over plain HTTP. There are two exceptions, both on the HTTP port: a protocol surface's own credential (rules 3.2 and 5.2), and an API key of a program in the home network.** A password or a key that is caught in clear can be used over HTTPS, and a fresh code can be passed on ([ASVS 12.2.1][asvs-12], [NIST][nist-bindings], [RFC 6750, 5.2][rfc6750-52]). So every other client MUST use HTTPS from its first request, the first setup included.

- **What counts as HTTPS.** From anybody outside the trusted set (rule 4.5), a request whose TLS ended at the app's own HTTPS port. From a trusted proxy that passes a request on, one that carries exactly one `X-Forwarded-Proto: https`. Only that field counts for a proxy, on either port, never the TLS of its own connection to the app, since it may have taken plain HTTP from its client. A missing or conflicting field counts as plain. No header of anybody else makes a plain request count.
- **What a plain request gets.** It reads no session, is no recent sign-in, and its key counts for nothing but the second exception. Every route that takes, shows or issues a credential, logout included, MUST refuse it with 403 `auth_https_required` before it reads a cookie or a body, and before the check of the origin (rule 11.3). On the HTTP port the answers of rule 5.2 come first. The transport MUST be decided before any credential is read.
- **An API key at home.** A script or a widget often cannot trust the app's own certificate, and the owner decides about their network. The app has to see the program's own loopback or private address, and a default gateway of the app is never one (rule 5.2). An API key that may manage people, API keys or backups, or set up the sign-in, MUST NOT work over plain HTTP, and the refusal MUST say why.
- **What is stored.** A stored credential MUST NOT be changed over plain HTTP, by an API key at home neither. On the HTTP port a protocol surface's credential opens only that surface's reads.

API: the app MUST NOT take a key over plain HTTP by itself. [`access.Config.PlainKeys`](plain-http.md#an-api-key-at-home) does, from the home network alone and beside no cookie, and answers `key_manages` to such a key. `accesswire`'s guard refuses such a key with `secret_in_clear` on every row that takes a secret, and without a reason on every row that asks people for a recent sign-in. The app sets `httpwire.Access.TakesSecret` on a row whose types do not show the secret, or whose answer shows a new credential. On every route but `authState`, access refuses every other plain request under [its only posture](configuration.md#session-cookie) ([HTTPS only](plain-http.md)).

**5.3. The first setup MUST take a setup token of everybody but a person who reaches the app straight from the home network, by an address in numbers or `localhost`. It MUST take one of that person too while the app is empty and has found a copy of an older one, when its accounts come from a backup, and after its accounts were reset, by a command on the server or by an update.** Otherwise a stranger who finds the app on the internet before its owner has finished can claim it. At home it is nearly always the owner who comes, and an empty app that a neighbour took is deleted and started again. Behind a copy, a backup or a reset stand people and their data. A name does not do at home, since a hostile page can point its own name at the app. Nor does an address that a forwarder passes on, since every stranger behind it has the same one.

- The token is printed by a host command, never written to a log, valid for one day, and spent in the write that creates the first owner. A new token MUST make every earlier one invalid. A restore before there is a first owner ends it too, with the store that holds it (rule 8.7). The 10 minutes of rule 3.13 do not hold for it, since the operator makes it when they are ready.
- When it asks for the token, the setup screen MUST show the exact host command that prints it, such as `docker exec <container> <app> setup-token`.
- An app beside which programs of other people run MUST answer true in `Forwarder` for loopback and for their networks. An app that cannot tell leaves the rule nil, which asks everybody.

API: [`Locality.TokenRequired`](configuration.md#local-clients) as `Rules.SetupTokenRequired`, with `Forwarder` and `Copy` for what only the app knows. The page reads `setup_token_required` of `authState`. [`Service.IssueSetupToken`](https://pkg.go.dev/github.com/cplieger/access/account#Service.IssueSetupToken), called from the admin channel alone, makes the token, with a life of 24 hours for 0 and 7 days at most. Whatever resets the accounts calls [`Service.AccountsReset`](https://pkg.go.dev/github.com/cplieger/access/account#Service.AccountsReset) on the new store. A command does so before it publishes that store (rule 8.6), and prints the token that it answered. An update does so before the app listens, and drops the token.

**5.4. Every listener MUST check `Host` (or `:authority`) against an allowlist before any other check, read forwarding headers only from a proxy it trusts, and build its public URLs from configuration, never from a request.** The check is the one defence against DNS rebinding, since the attacker's page and the request then share an origin ([RFC 9110, 7.2][rfc9110-72]). Forwarding headers count only from a proxy that cleans them ([RFC 9700, 4.13][rfc9700-413]).

- The owner has nothing to configure. The list admits by itself every IP address, `localhost`, the host of every public URL of the app and `<app>.internal`. A further name, such as a second one at home, is the only entry an owner adds, and names match exactly. An IP address is no risk here, since rebinding needs a name, and behind port publishing the app cannot know by which address it is called. Nobody can register a name below `.internal` ([ICANN, resolution 2024.07.29.06][icann-internal]), and a program that trusts the app's certificate reaches the app by that name over HTTPS. On the HTTP port the name MUST pass for the redirect alone, since a protocol surface answers there, and whoever rules the DNS at home can turn the name onto the app. It is never an address that the app gives out: links, passkeys and the login service go by the saved one.
- A name without a dot, such as the one a container has for its neighbours in `http://notes:8080`, passes on the product ports in an app that asks for a sign-in. On the HTTP port it opens a protocol surface's reads and the redirect to the saved address, and no more: an API key or a write there MUST be refused with the advice to enter the name. It is no entry of the list: no link and no origin of the app is built from it, and behind a trusted proxy it does not count. Somebody can make such a name lead to the app, such as whoever runs the network or any device in it ([RFC 4795](https://www.rfc-editor.org/rfc/rfc4795)). A page that comes that way has no session, no certificate carries its name, and on the HTTP port each read asks for a credential. But the browser takes the app for the page's own, so the page could send wrong API keys from the person's address, until that address is shut out (rule 1.17). By an IP address it cannot, since the browser asks the app first and is refused. An app that runs without a sign-in has no such lock behind the check, so it MUST refuse the name. So MUST the listener of `/metrics`, which asks nobody.
- The list is the one of rule 4.5, so each name on it is one the certificate covers and the redirect can name.
- The app's own address MUST be saved only from a page that was opened by it, where `Origin` and `Host` are both that address, by a command on the server, or by an API key with `sign_in`, which has no page. A save of these names MUST be refused when the app would then no longer answer the request that makes it. So no typing mistake becomes the name that passkeys and links go by.
- The check on the product ports MUST always be active. It MUST first refuse an authority that is not well formed, an IPv6 address without brackets included ([RFC 3986, 3.2.2][rfc3986]). On every port an ambiguous one MUST be refused. While the configuration of the names is broken, only IP addresses, `localhost`, `<app>.internal` and a name without a dot pass on the product ports, the last one as above (rule 12.1).
- The listener of `/metrics` admits IP addresses, `localhost` and the names the operator lists for its scraper, so a rebinding page cannot read it.

API: `NewAuthorities` in `cplieger/go/httpserver` builds the list, and `HTTPSGate` and `HTTPGate` check it first. [`accesswire/signin`](signin-settings.md) saves the address. `ResolveClient` is the one resolver for proxies, and `Ports.Visitor` of an app that opens its ports with `OpenPorts` has its answer in the form that [`Config.ClientAddr`](configuration.md#authenticator-configuration) asks for. An app that maps it by itself MUST set `Secure` from the connection's TLS for a client outside the trusted set, and from `ForwardedHTTPS` alone for a proxy inside it that writes a header of a proxy, whatever the proxy's own connection used. `ForwardedHTTPS` is one `X-Forwarded-Proto` with `https` or `wss`, and a missing or conflicting one reads as plain. A machine inside it that writes none calls for itself, and its own connection counts, so the app MUST trust only a proxy that writes one on every request.

**5.6. The app SHOULD show admins when a public client reaches it over plain HTTP or with no trusted proxy configured.** Nobody can close a hole they do not see.

## Recovery

**6.1. In an app with a mail server set up, a person MUST be able to ask for a new password themselves. They get a link that goes to their confirmed address alone (rule 1.18) and works once and for at most 24 hours.** The [OWASP sheet][owasp-forgot] describes such a link, and [ASVS 6.4.2][asvs-6] forbids secret questions.

- Their second factor MUST stay and MUST be asked before the new password. Every session and every known browser MUST end.
- The answer MUST be the same for every name, in words and in time.
- The link changes nothing until the person presses the button on its page, since mail scanners open links, and it signs nobody in. Its address comes from the app's own setting, never from the request.
- An account without a password gets a mail that says so and no link, unless an admin has taken its lost passkey away (rule 6.4).
- Where an owner has switched the second factor off (rule 1.4), whoever reads the mailbox has the account. The page says so beside that switch.
- An invitation MUST go out by mail the same way.
- The app MUST NOT do any of this for people whom a provider manages (rule 3.12), MUST NOT ask security questions, and MUST NOT build such a link or mail of its own.

Without a mail server rule 6.4 is the way. API: `authPasswordForgot` and `authLoginLink` ([Mail](mail.md)), sent by `mailsend`.

**6.2. Over HTTPS, a person MUST get back into an account in one of these ways: with the password and their saved recovery code when the second factor is lost, with the link of rule 6.1 and the second factor when the password is lost, or with an admin's help (rule 6.4).** The first two take something that only the person has. An admin's help may take nothing but the password that is handed over, so the log names who gave it. NIST [asks][nist-recovery] for a recovery code together with a bound authenticator, and a saved code [is one itself][nist-saved]. API: [The recovery code](totp.md#the-recovery-code).

**6.3. The last way in, for an owner who has lost everything, MUST be a command on the server, where custody of the host is the proof. It removes every second factor and prints a temporary password.** NIST knows no such way (section 13). The temporary password works as rule 6.5 says. API: `temporary-password <user> --reset-second-factor` ([Commands on the server](server-commands.md)), with [`account.OutOfBand`](primitives.md#guards) as the actor.

**6.4. An admin MUST NOT choose another user's credential over HTTP. They help in two ways, each from a session with a recent full sign-in.** [ASVS 6.4.6][asvs-6] (level 3, adopted here) lets an admin start a reset but never choose the password.

- **A lost factor.** When somebody has lost their second factor and their recovery code, an admin MUST be able to take the lost authenticator app or passkey away, one by one. They take it from another admin only as an owner, and from an owner never. Whoever had only a passkey then gets a link by mail to set a new sign-in, not a temporary password, so that the admin alone cannot take the account over.
- **A forgotten password.** An admin MAY give a temporary password. Never to an owner. Only an owner gives one to somebody who manages users. Never to somebody whom the provider manages alone (rule 3.12) or whom the single sign-on mode keeps from a password.

For both:

- A second factor that the person still holds stays and is asked, a passkey too, so whoever gives the password cannot use it alone. Where the person has none they can, and the log names them. Without mail this is the only help an app at home has, and a person with `users` could make an account of their own anyway. The page asks for the recovery code first.
- Nobody helps a person with a right they do not have themselves. The password works only while whoever gave it may still give it. It ends when they are disabled or deleted, change how they sign in, end another session of theirs or lose a right it takes, and when the person gets a right they do not have.
- A temporary password ends the person's sessions, and the security log names who gave it. The log names who took a factor away, too (rule 6.8).

The admin channel also opens an account that a provider manages (rule 6.3). Everything else is for that channel alone: a temporary password for an owner or with the second factor removed, a reset of the second factor, and a new single sign-on link in place of one to a lost or reassigned account. access refuses these over HTTP with the reason `out_of_band_only`, whatever the `Policy` says.

- The server MUST refuse a `password` when an account is made over HTTP. A new account comes from an invitation, which makes an account and never wakes one that exists, or is made without a way to sign in and then gets a temporary password.
- An admin's removal of a single sign-on link that would leave an account with no way in MUST be refused, on the admin channel too. `AdminRelinkOIDC` there replaces the link and leaves a temporary password.

API: `authAdminFactorsRemove` ([A lost phone](totp.md#a-lost-phone)), `authAdminTemporaryPassword`, `authAdminUserCreate`, `authAdminInvite`, [The admin's reset](totp.md#the-admins-reset) and [Unlinking](identity.md#unlinking), which also says how somebody links a new identity where single sign-on is the only way in. That flow (`authOIDCStartRecover`, then `authOIDCLinkByAdmin` with the temporary password) makes no account and signs nobody in. In the other modes the temporary password signs them in.

**6.5. What an admin gives somebody to get back in MUST pass to its holder alone, by a path outside the app. It MUST allow one credential to be replaced and then require a normal sign-in. A remembered browser MUST NOT stand in for a factor.** [ASVS 6.4.3 and 6.4.4][asvs-6]. It is a temporary password. The admin reads it once and hands it over in person or by phone, never through another person or where others read along. The person types it into the ordinary password field and then passes the second factor they kept. Setting the new credential ends every session of the account and starts none. API: [Using it](totp.md#using-it), [Which way for which loss](totp.md#which-way-for-which-loss), and the `credential_set` answer. The cookie of a [known browser](configuration.md#known-browsers) only separates the counts of failures and says [where a first second factor may be bound](totp.md#requiring-a-second-factor).

**6.6. A person with a password and a second factor MUST have one recovery code, not a list, and MUST confirm that they saved it before they go on. An account with a passkey alone has none.** A recovery code MUST hold at least 64 random bits, be stored as a password hash, be throttled, work once, and be replaced after use ([NIST, saved codes][nist-saved], [look-up secrets][nist-lookup]). API: [The recovery code](totp.md#the-recovery-code), with 80 bits.

**6.7. A temporary password MUST be stored as a password hash, be used once and expire.** [NIST][nist-password] and [ASVS 6.4.1][asvs-6]. API: [The temporary password](totp.md#the-temporary-password), 24 hours by default and 7 days at most.

**6.8. An app that has a way to send notices MUST send one of every change of this list to the addresses the person had before the change. Every app MUST show these events to the person at their next sign-in and record them in the security log.** [NIST][nist-notify] requires the notice, and a person who is locked out cannot read a log. One sent only to a newly changed address misses them.

- The list: a credential that is added, removed, recovered or reset, a recovery code that is replaced, a single sign-on link added or removed, an API key made or rotated, and an end of the person's sessions or a disabling of their account by anybody else. The person cannot mute any of it. A stolen session keeps its hold by making a key or by ending the real person's sessions.
- Somebody whose name is under attack MUST be told of it in the same ways, once for each row of ten wrong passwords and not for each try (`password_attacked`).
- Notices MUST be sent from the durable record of the security log and tried again, since an event of `Config.OnEvent` is lost when the app crashes. Each MUST say how to report a change the person did not make. It carries no secret, no client address and nothing about somebody else.
- An app that has no way to send notices, or departs on addresses or delivery, says so in its documentation (section 13).

A subscription for notices, such as browser push, belongs to one account and one browser.

- Only a live session of that account over HTTPS makes or renews it, never an API key. It does not end when that session runs out.
- It ends at the entry of the log that ended the session which last renewed it, after it has received the entries up to and including that one. So the notice of a change that ends sessions still reaches the devices that held them.
- It also ends when every session of the account ends, but for the one that was kept, when the person signs out or switches it off in that browser, when the account is disabled or deleted, when the accounts store is replaced, and when the push service says that it is gone.
- It reads nothing: opening a notice needs a live session, and each send checks again that the receiver may read it. The account page lists each one with its last renewal and a way to stop it.

API: [`Config.OnEvent`](totp.md#notifications) and the [security log](security-log.md). The log does not yet mark an end of every session of an account, or which entries one change wrote, and it has no identity that changes when the accounts store is replaced. These are access's gaps.

**6.9. A secret MUST NOT travel into the admin channel.** A temporary password, a setup token or a key travels out only, and is shown once. The two fingerprints of rule 5.2 are printed whenever they are asked for. A command whose arguments hold no secret, such as a list of trusted proxies, MAY take them in. No command creates a user. An app that is set up goes back to the first setup only by a reset on the host or an update that empties its accounts. Its first owner is then made over HTTPS with a setup token (rule 5.3).

**6.10. User and key IDs MUST NOT be used twice. Each MUST be drawn at random and checked to be free when it is inserted.** A key's origin and the way an account came (`User.MadeBy`) outlive the users and keys they name, so a second use lets a new one stand in for an old one. A counter does not do, since a restore turns it back. API: `accessdb` does it ([IDs and key lineage](storage.md#ids-and-key-lineage)). The app keeps no record of IDs of its own.

**6.11. Adding a webhook that carries the notices of one person, changing what it sends or where, and testing it with a stored secret MUST be person-only and need a recent sign-in.** Whoever adds one with a stolen session reads from then on what happens on the account, so it is guarded like a new credential. Its secret follows rules 7.1 to 7.4.

- The person MUST be told of a new one and of a new address, in every other way they have (rule 6.8).
- Unlike a subscription of a browser, which ends as rule 6.8 says, it is bound to no session and goes on when its person signs out. It MUST stop when their account is switched off or deleted, and when their password was replaced while they were not signed in, by a temporary one or by a link in a mail. Then they may be taking the account back from whoever added it. After each of these it goes on only once they switch it on again.
- What lets somebody in MUST NOT go through it: no link for a new password, invitation, password, code or API key. A message about another person MUST NOT name them.

API: `RecentAuth` of the row in an httpwire table, and [`Config.OnEvent`](totp.md#notifications), which names each case.

## Secrets

**7.5. The key file MUST be created with mode 0600 in a directory the app creates with mode 0700. It MUST NOT be an environment value and MUST NOT be inside any backup.** A store that is copied without its key gives no secret away ([OWASP sheet][owasp-secrets]). The file SHOULD sit in a 0700 folder of its own inside the app's data directory. A copy of that whole directory then carries the key with the values, so the owner's tool leaves the key's folder out or encrypts the copy.

- **What is refused.** The app MUST refuse a link or a path that leads out of the key's directory. On the opened handles it MUST refuse a key file that is no regular file, a key directory that is no directory, and either when another user owns it.
- **What is a warning.** When everybody can read the key file, or its reach cannot be shown, the app MUST report it with the repair as the warning condition of rule 7.11, and keep running. A group or a user that the operator lets in is the operator's choice and raises nothing.
- **Untrusted code.** An app that runs such code under another OS user (rule 4.8) MUST refuse to start while that code can open the key. The refusal names the repair, and a setting MAY turn it into the warning.
- **Which keys come from it.** Every sealer that access asks the app for MUST be one of the key file (`KeyFile.Sealer`): the TOTP sealer (`TOTPConfig.Sealer`), and any `oidc.Config.FlowSealer` or `account.Config.PendingSealer` that the app sets instead of leaving it to the run. Its key MUST NOT be stored in a store file. An app that sets one of the last two MUST derive it for a sealing generation. That is a random value kept with the accounts and drawn anew whenever an older state of them comes back (rules 8.7 and 8.8).
- **Copies.** A backup needs no key file, since it holds no secret (rule 8.2). A copy of a store file does, and so does the file an update leaves beside the new one (rule 8.8). The operator keeps a protected copy of the key of then, apart from them, for as long as they are kept.

_A rotation of the key file_ MUST be a host command, run while the app is stopped, so nothing is sealed with the old key meanwhile. It holds the app's lock (rule 8.6), makes the new key and seals every value again before it lets go of the lock: access's TOTP records and the secrets of the settings.

- It MUST end with zero errors and zero values it could not open. When values do not open, it stops before it publishes, names each of them and leaves the key file as it was. The operator starts the app, clears each named value, stops the app and runs the command again. A TOTP record is cleared with `ResetSecondFactor` on the admin channel, a secret of the settings by its path in `clear` (rule 7.2).
- It copies the key file before `Rotate` and again after it, and checks each copy against `KeyIDs` ([Backup and restore](https://github.com/cplieger/go/blob/dev/core/sealed/docs/durability.md#backup-and-restore)). A run that broke off MUST go on with the key file as it is, by the same command. The copy from before is there to compare with, never to go back to.
- The command MUST NOT seal a cookie or another value with a life of its own again. The lasting keys of a login service are left alone too: access seals one again with the next question about its person, and one that no longer opens costs them one more sign-in there.
- The old key goes by a host command too. `Retire` MUST run only after a completed rotation, when the longest life with which the app seals an expiring value has passed since `Rotate`, and the copy made after it holds both key IDs. The app MUST NOT start a `Rotate` or `Retire` until the copy of the change before is taken and checked against `KeyIDs` ([Rotating keys](https://github.com/cplieger/go/blob/dev/core/sealed/docs/rotation.md)).

API, in `cplieger/go/core/sealed`: `OpenKeyFile`, `KeyFile.Sealer`, `Sealer.Derive`, whose `Label` takes the generation, and `sealed.RunRotateKey`. access's part in the command is [`account.ResealHook`](totp.md#changing-the-key).

**7.6. A secret in memory MUST be a type whose formatting, logging and ordinary serialization hide its text. It is opened only by the operation that seals, hashes or sends it.** So no secret reaches a log by accident. What such a type prints differs, so a test checks that the text is absent, never for one marker. API: `masked.Secret` in `cplieger/go/core/masked` for the app's secrets and for [those of access](primitives.md#secrets-and-hashes), and `access.Hash`.

**7.9. A new secret MUST be shown once. It MUST be cleared from the page when its dialog closes and when the page is hidden.** It MUST never come back from the browser's back-forward cache ([ASVS 14.3.1][asvs-14]).

## Backup and restore

**8.1. An app MUST keep its accounts and its own security settings in an accounts store of their own, apart from its product data, behind access's store contract.** Then a reset of the product data, or its loss, never locks the owner out or takes the security settings along. In an app on SQLite that is a file of its own. In another database it is one that a reset or a loss of the product data does not touch. No rows of the app lie in it, with one exception. Those that belong to a person and go when that person is deleted MAY, since only there the database deletes them in the same write. API: `accessdb`, or a store of your own ([Implementing the store](storage.md)).

**8.7. A restore MUST let nobody in and MUST change nobody's access.** Otherwise a changed backup could bring an admin along, and one from last year a colleague who has left.

- **In an app that has been set up,** today's people, rights, credentials, sessions and API keys stay as they are, and nobody comes back who is only in the backup. What belonged to them keeps their ID in the product data, and nobody else ever gets that ID (rule 6.10).
- **In an app nobody has set up yet,** the app MUST ask for the setup token before it lists or restores any backup, at home too (rule 5.3). Everybody in the backup comes back switched off, with no right and no credential. The person who sets the app up under an address of the backup gets what belongs to it, and in an app for one person under any address. An admin then lets each other person in, one by one. They switch them on, give them their rights and hand over a temporary password, or let them sign in at the single sign-on provider again. The restore replaces the store that holds the setup token, so the page says before the button is pressed that the host command has to print a new one.
- **Where today's accounts cannot be read,** a restore MUST NOT go on without them before a person has agreed to that. As long as nobody can sign in, that is at the host command (rule 12.2). The app is then one that nobody has set up.
- **The installation's own settings** are those that rule 4.2 leaves to an owner, the mail server and the settings of the backups. A restore MUST NOT change them: they stay as they are, and in a new app they are unset. A mail server from a backup would carry the next link for a new password, and the address of a proxy that is gone may belong to another container now. The app MAY show what the backup has in their place. Only an owner within a recent full sign-in takes that over, after they have seen both. The first setup MAY offer to take over the product settings alone, as one save through their usual checks, with every secret to be given again and nothing switched on that starts work by itself.
- **A secret of today** stays only where the backup names the same destination for it (rule 7.3). The others have to be given again.
- **Only a host command** MUST be able to reset the accounts.

API: `accessdb` does this for the accounts in every restore ([Backups](../accessdb/README.md#backups)). `accesswire.SetupAccess` is the access of a call of the first setup ([A call of the first setup](accesswire.md#a-call-of-the-first-setup)). `Local` marks a section of `sqlitestore/settings` that belongs to the installation, and `For` the destination of a secret.

**8.8. An update that changes the form of a store file MUST keep the whole file of before beside the new one. The security log MUST NOT be treated as data that can be rebuilt.** No rebuild brings accounts or their log back.

An older state of the accounts comes back by a return to the version before an update, or to the state before a reset. Then:

- Every session, known browser, invitation, open link, setup token and temporary password MUST end. Flows and pending links MUST get fresh sealing generations (rule 7.5).
- What was ended since is valid again: an API key that was revoked, an old password, passkey, authenticator app and recovery code. The app MUST say so before the person agrees. It MUST say after its start which accounts these are, and that this is to be looked at first. Its documentation MUST list what to end once more.

API: `sqlitestore.Earlier` and `sqlitestore.Back`. `accessdb` keeps the accounts of today wherever it can still read them and somebody uses them, lists what to do again where it does not ([Backups](../accessdb/README.md#backups)), and writes `accounts_restored` ([The security log](security-log.md)).

## The admin channel

**9.1. The app MUST have exactly one admin channel: a Unix socket inside its container, at `admin/admin.sock` below its data folder, which no HTTP route reaches. An app with a runner MAY add one broker socket for the credentials it lends (rule 4.9).** The channel must work when no sign-in does, and a leaked key or a stolen session must not reach it. The place is the same in every app, so the command finds it by itself.

- Its commands are rows of a second route table, served on this socket alone, with the same error envelope and codes as the HTTP API.
- Whom it takes is decided by the check of rule 9.2. Each account command runs with [`account.OutOfBand`](primitives.md#guards) as its actor, so it passes access's checks, events and security log.
- A socket on which local machines dial in is a machine route (rule 3.13), not an admin channel.

_The broker socket_ is for the runner's OS user ID, not for the runner's code. Its directory MUST be owned by the app's OS user, with the runner's group and mode 0710. The socket file MUST have mode 0660, with its group set to the runner's and checked, since a mode does not set the group. The server MUST admit a connection only from the runner's user ID, or from that of each isolated job (rule 4.9), by the kernel's check of the peer. It serves only lent credentials, under the conditions of rule 4.9, has no command for accounts or stores, writes no setting, and logs each answer without the secret.

API: `Listen` in `cplieger/go/ownersock`. It admits only the server's own user ID, so a listener for the runner's is the library's gap.

**9.2. The socket MUST sit in a directory of the app's OS user, which the app makes with mode 0700. The socket file MUST be 0600. The server MUST check each connection's user ID with the kernel, admit only its own, and close any other before it reads a byte.** A wrong directory lets others in, and this check does not ([ASVS 13.2.2][asvs-13]).

- A directory that others can write gets a warning at the start, and the app goes on. Who may write into a folder of the machine is its owner's affair. A socket that somebody else puts there learns nothing, since the command checks the server's user before it sends a byte.
- A directory of another user, and a link in its place, MUST be refused.
- The server MUST install `ownersock.ConnContext` as its `ConnContext`, and a command MUST be refused when `Peer` reports no verified peer.

API: `Listen` in `cplieger/go/ownersock` does the rest, and `Peer` gives the user ID for the log (rule 9.5).

**9.3. access owns what each account command does, who may run it and what it records. `cplieger/go/ownersock` owns the transport. The app's own code owns the commands for its certificate and its stores.**

- _For accounts,_ from [`access/accessadmin`](server-commands.md): print the setup token, give a temporary password, reset a second factor, replace a single sign-on link, and make an owner's API key (rule 3.5). The three in the middle run for nobody but this channel. access has no switch that turns passwords off for owners, so no command turns them on again.
- _Of the app:_ print the fingerprints of the root and of the serving certificate, prepare a new root and later activate it (rule 5.2), repair the trusted proxies and the host allowlist (rule 4.5). Also retire an old key of the key file (rule 7.5), and what the app has for its store, such as its state, a check and a repair.
- _Never over the socket,_ but with the app stopped: a new key file, the reset of a store and the restore of rule 8.6 (rules 7.5, 8.6 and 8.7).

Each refusal MUST come before the first write and name its repair. An app adds its own commands under its own prefix.

**9.4. The app MUST NOT offer a setting, flag or environment value that turns authentication off.** [ASVS 13.4.2][asvs-13] forbids debug modes in production. The `Config.Bypass` hook MUST be left unset in every build that is not a test ([Authenticator configuration](configuration.md#authenticator-configuration)).

**9.5. A command MUST log its name, the peer's user ID and its target's ID where it has one, never a password or token. It MUST answer an unexpected failure with a fixed message that points at the server log.**

## Logging and what errors carry

**10.1. A stored secret MUST NOT reach a log, an error, a summary at the start, a metric, a trace, a crash report or an HTTP answer. What was just issued MUST leave only in its own response, once (rule 7.1). An answer with configuration MUST carry `Cache-Control: no-store`.** [ASVS 16.2.5][asvs-16] and the [OWASP sheet][owasp-logging]. API: [`masked.Secret`](primitives.md#secrets-and-hashes).

**10.4. Security events MUST go to access's security log, in the same transaction as the change. The app's own security settings MUST be logged the same way.** Then a change and its record are saved together ([ASVS 16.2.1][asvs-16]). An entry MUST be kept for a year unless an owner sets another time. It MUST go on naming people as they were called then, also once they are deleted, since a log that forgets who did something is of no use. API: the [security log](security-log.md), [`Service.AppendLog`](security-log.md#app-entries) and `Config.LogMaxAge`, 365 days by default. `Config.LogMaxChanges` and `Config.LogMaxSessions` bound the number of entries too, so an app with many sign-ins sets them high enough for its year.

**10.5. Every outcome of an authentication (a sign-in, a step-up, a session, an API key) and every refused authorization, whatever the reason and a handler's own included, MUST be recorded so that it lasts, on every way in.** [ASVS 16.3.1 and 16.3.2][asvs-16].

- The record MUST have the method that was tried and every internal ID that is known, and mark an unknown actor as unknown. A typed name that is no account's MUST NOT be written out.
- A lost record MUST be counted and raise an alert.
- A refusal made before any credential is read, such as a write from another site or a malformed request, MUST be recorded in the request log with its status and code, not in the security log.

access does not keep this record in the accounts store yet, and ships nothing that takes the events of the hooks. This is access's gap. Until it does, the app sends them, each field encoded by itself, to a place apart from its own storage, tries a failed send again, and counts what it drops. The hooks also give a line in the log and a metric, which alone are no lasting record. API: `accesshttp`'s [`Config.Audit`](configuration.md#http-handlers) for its routes (`accesshttp.AuditKinds()`), [`gate.Config.Audit`](gate.md#the-audit) for the app's, and [`gate.Refuse`](gate.md#the-classes), through which a handler answers its own refusal, so that it gets there. The record will be a class of its own in the accounts store, with a limit of its own.

## The browser

**11.3. Sign-in, setup, the start of every flow, every change of a cookie and every write that a cookie carries MUST prove that it came from the app's own origin. It MUST be refused when it does not.** The proof is `Sec-Fetch-Site: same-origin`, or, where that header is missing, one `Origin` that equals a configured one in scheme, host and port. For the app's own calls the address that a direct request was sent to counts too, when the check of rule 5.4 admits it. It MUST NOT where a trusted proxy or a header that a proxy writes stands in between, since a proxy can leave the port out of `Host` or write another name, and the page can then be that of another service. A proxy that nobody has entered and that writes no such header looks like a browser, so the documentation tells the operator to enter each one. The [OWASP sheet][owasp-csrf] names it as a primary defence.

- A safe method MUST NOT change anything.
- The single sign-on callback is the one request accepted from another site, and only for the flow that its sealed cookie names (rule 1.10). The `Lax` cookie of rule 2.3 lets it arrive.
- A request with neither header passes only with an `Authorization: Bearer` key on a route that takes one, since a browser never adds that header by itself.

API: every unsafe route of `accesshttp` and every `gate.Session` and `gate.Either` row but GET does this, once rule 5.1 has refused a plain request, and answers `auth_cross_origin` ([The classes](gate.md#the-classes), [The flow cookie](oidc-checks.md#the-flow-cookie)). The origins are `Rules.HTTPSOrigin` and `Rules.Origins`, which `gate.Config.Origins` takes from `Service.Origins`. Go's `http.CrossOriginProtection` lets a request with neither header through and compares hosts without the scheme, so it does not meet this rule.

**11.6. Every API and auth answer MUST carry `Cache-Control: no-store`.** API: `NoStore` in `cplieger/go/httpserver`.

**11.7. A string from the server MUST NOT be assigned to `location`. A return path MUST go through the app's own route parser, and the `next` of a sign-in through access's check.** The [OWASP sheet][owasp-redirects]. API: [`access.ValidateRedirectURI`](primitives.md#guards), which answers `/` for anything but a safe relative path.

**11.9. A return from a step-up through single sign-on MUST open the form or the question again that the person had before them, empty, and MUST NOT carry out the action by itself. The URL MUST NOT carry anything the person typed, nor the name of an action.** [ASVS 14.2.1][asvs-14]. The step-up MUST go only to the URL that access's own start route answered to the app's API client, and return to a fixed path of the app. The start route builds that URL from the configured provider, so the page takes no address of its own. API: `withStepUp` in [`@cplieger/access`](../web/README.md), which returns to the current path and query unless the app passes a fixed `redirect`, so the app passes one.

## Outages and store failure

**12.2. While the accounts store cannot open, every route MUST answer 503 with a positive `Retry-After` and name the host commands that repair it. Authentication MUST NOT succeed, and the first setup MUST NOT open again.** An outage never weakens the sign-in. An app with pages shows the repair there.

- Only an installation that was never set up MUST enter the first setup. In one that was, a missing or empty accounts file MUST NOT open it again. Such an app goes back to it in three ways alone: a reset of the accounts on the host, an update that empties them (rule 5.3), or a restore without accounts nobody can read (rule 8.7). Rule 5.3 says who needs the setup token then.
- access takes a store with no user for one that needs setup. So the app MUST NOT make a new accounts file where it had one before, and answers as this rule says instead.

API: access answers `503 accounts_unavailable` with `Retry-After: 5` in the gate and on every route of `accesshttp` ([The classes](gate.md#the-classes), [HTTP handlers](configuration.md#http-handlers)).

**12.5. When no usable provider is wired, a start of single sign-on MUST answer `auth_oidc_unavailable`. A later failure MUST fail closed at the step where it shows, the authorization or the exchange of the code. A failed discovery MUST NOT be cached, and is tried again after growing waits that have a limit. Owners MUST still sign in locally.** API: [An identity-provider outage](identity.md#an-identity-provider-outage).

**12.6. When the key of the TOTP sealer is gone, the code step MUST answer `503 auth_second_factor_unavailable` and count no failure. The way back is the recovery code or a reset on the admin channel.** API: [When the key file is gone](totp.md#when-the-key-file-is-gone).

## Where this standard departs from a published one

Each of these is a decision, with its reason and what stands in its place.

- **Recovery when everything is lost.** NIST knows no way that rests on who runs the host. Rule 6.3 uses it, because an app at home often has no other channel, and whoever runs the host has the app's data anyway.
- **A second factor the owner can turn off.** [ASVS 6.3.3][asvs-6] and [NIST AAL2][nist-aal2] require two factors, and ASVS asks that a relaxation has a written reason and controls. Rule 1.4 lets an owner turn it off for every account at once, for an app that nobody reaches from the internet. These apps hold no critical data, run in homes and cannot be in charge of the network. Only the sessions of accounts without a second factor are then at AAL1. The controls are those of rule 1.4. One setting holds for every account, so no admin is exempt unseen. It is on from the first start. A change needs an owner's recent full sign-in, or an API key they gave `sign_in`, and stands in the log. While it is off, a standing warning says that the app should be LAN only, and a condition names the account once somebody comes from the internet. A password used alone still holds at least 15 characters, NIST's minimum for one, passes the check of rule 1.5 and locks under rule 1.17. Whoever enrolled TOTP is still asked for it.
- **The second factor of people from a login service.** [NIST AAL2][nist-aal2] and [ASVS 6.8.4][asvs-6] ask an app to check how strongly the provider signed somebody in. Rule 1.4 does not. Whoever sets up a provider replaces the app's own sign-in with it, and decides there, once for all apps, how strong it is. Providers also say it in different ways or not at all.
- **Programs that share the app's user.** [ASVS 8.4.2][asvs-8] (level 3) and [13.2.2][asvs-13] ask for several layers in front of an administrative interface, and for the least privilege between parts. Rule 4.8 lets a terminal and an agent run as the app itself. The container belongs to the person who starts them, and a wall inside it would guard them against themselves. The right `commands` and the sign-in keep others out.
- **An API key for everything.** [ASVS 7.5.1][asvs-7] asks for a full sign-in before a change of how somebody signs in, and [8.4.2][asvs-8] for several layers in front of an administrative interface. By rule 4.2 a person MAY tick every right on an API key, those for the sign-in and the backups too, so that a program sets the whole app up. Whoever has such a key can let themselves in for good. The controls: nothing but `view` is ticked at first. A right that opens that much says so in the form. Only an owner can tick it, it works over HTTPS alone, and the security log names the key at each change.
- **The CSRF token.** [NIST][nist-bindings] asks for a token of the session in the body of each POST and PUT. Rule 11.3 refuses a write without Fetch Metadata or an exact origin instead, which the [OWASP sheet][owasp-csrf] accepts as a primary defence.
- **Notices.** [NIST][nist-notify] requires a notice outside the session. Rule 6.8 requires it only of an app that has such a channel, because bringing mail or push to every app is beyond them. NIST also asks for two addresses of each account. access keeps one, the name the person signs in with. Its mails wait in memory, so a restart loses those that have not gone out ([A note after a change](mail.md#a-note-after-a-change)). The security log and the notice at the next sign-in hold them all. An app without such a channel, or one that departs on addresses or delivery, MUST say so in its docs.
- **The TOTP window.** Rule 1.16 accepts the step before and after the current one, as RFC 6238 allows for the time a code is on its way and for a clock that drifts, and ASVS 6.5.5 caps the life of a code at 30 seconds. A code works once either way. So a guess has three codes to hit in place of one, and the lock after failed tries bounds the guesses.
- **The pepper.** [NIST][nist-password] asks verifiers to key password hashes with a secret stored apart from them. access uses none. It would help where the store is stolen without the key file beside it, and what leaves the machine, a backup, holds no password hash (rule 8.2). Against that, a lost or replaced key file would lock out everybody at once, the owner included. Rule 1.5 forbids an app to add one of its own.
- **The lock count.** [NIST][nist-throttle] caps the failures in a row of one authenticator at 100. access holds that cap for all browsers together that the account does not know, and lets each known one have ten of its own. Only somebody who completed a sign-in there, or who took its cookie, has those ten. In return nobody can lock a person out of the browsers they use by failing on their name.
- **Longer sessions.** [NIST][nist-reauth2] requires an overall limit, which should be 24 hours at most, and recommends 1 hour without use. [ASVS 7.3.2][asvs-7] asks for an overall limit too. Rule 2.4 sets none, and gives 7 days without use on a device the person called trusted. People open these apps once a day at home on a device of their own, and a daily sign-in teaches them to type their password without looking. The controls: the tick is off at first. Any other device gets half the recommended time and a cookie that the browser drops when it closes (one that restores its last session keeps it for those 30 minutes). The list of sign-ins shows which are trusted and ends each of them. Every sensitive change needs a recent sign-in (rule 4.4).
- **Ending one session.** ASVS 7.5.2 asks for a fresh proof before a person ends their sessions. Rule 2.8 asks for it only to end all the others at once. A stolen session that ends itself ends its own access.
- **A credential in a URL.** ASVS 14.2.1 forbids sensitive data in a URL. Rule 3.2 allows a protocol surface's own credential, read-only and revocable, where its protocol has no other place for one, and a short-lived link that opens one preview for reading. Rule 7.8 lets the app send the credential that another service wants in the query. Each has the controls that those rules list, and the app's security documentation lists each one with what it opens, how long it lives, how it is revoked and how it is left out of the log.
- **HSTS on subdomains.** ASVS 3.4.1 asks for `includeSubDomains`. Rule 11.5 leaves it to the operator. An app cannot know that every host under its name serves HTTPS, and a wrong one locks those hosts out for the whole `max-age`.
- **The break-glass certificate.** [ASVS 12.2.2][asvs-12] asks for a publicly trusted certificate. No public authority signs for an address at home, so rule 5.2's HTTPS port has one of the app's own root, which the owner accepts once at the browser's warning. Comparing the fingerprint of the serving certificate with the one that the host command prints keeps anybody from standing between. The proxy's public name keeps a publicly trusted one.
- **Plain HTTP on the host and at home.** [ASVS 12.3.1 and 12.3.3][asvs-12] ask for encryption on every connection, those of monitoring and between internal services included. Rule 5.2 keeps four plain paths. They are accepted risks, because these apps hold no critical data, run in homes and cannot be in charge of the network. Every other credential stays on HTTPS from the browser onward.
  - _A proxy on the app's host_ sends to the HTTP port. That hop never leaves the host. On a network shared with other containers a compromised one can read it, which an owner closes as rule 4.5 says.
  - _A protocol surface_ takes its own credential, never an access key (rule 3.2), and only from the addresses that rule 5.2 names, because its clients cannot trust a local root and would otherwise turn certificate checks off. Whoever listens between the client and the app reads that credential and the contents, and can use it or change the answer. It opens only the surface's reads and is revocable on its own. The app's documentation tells an owner whose client comes across a network they do not trust to use the HTTPS port or a tunnel.
  - _An API key of a program at home_ crosses in clear for the same reason, and whoever listens there can use it until it is deleted. So one that may manage people, API keys or backups, or set up the sign-in, never works there. The app's documentation tells people to give such a key few rights and an end.
  - _The listener for `/metrics`_ carries no credential.
- **Backups not encrypted.** The OWASP sheets on [secrets][owasp-backup] and on [databases][owasp-database] ask for it. Rule 8.2 keeps every secret and every credential out of a backup, and leaves the encryption of the rest to the owner's own tools. Without a key of the app's own, a backup comes back on a new machine when the old one is lost with everything on it. What remains readable is what people made and who they are, and who may read that is the owner's to decide (rule 8.10).

## All the rules in one list

Tick a rule only when the app meets every MUST of it, also in who may do something, to what, how fresh their sign-in is and what happens when it fails. What you cannot tick is a finding. Where a rule names access's gap, tick it when the app meets the rest and does not work around the gap. The line here helps to find a rule and never stands in for it.

| Rule | In short | Where |
| --- | --- | --- |
| 1.1 | No sign-in, session, step-up, second factor or security log of the app's own. | here |
| 1.2 | `SingleOwnerPolicy` for one person, `RightsPolicy` for several. | here |
| 1.3 | Password, TOTP and passkeys on, no code by SMS or mail as a factor, no sign-in by a link, no secret questions. | here |
| 1.4 | One setting asks everybody for a second factor, on from the start. While it is off, admins see two warnings. Every owner keeps a password that works by IP address. | here |
| 1.5 | access's hasher, a local list of common passwords, the app's name forbidden, and a reason for each refusal. | here |
| 1.6 | One budget of memory for hashing in each process, sized with the other apps of the host. | here |
| 1.7 | No answer tells whether an account exists. Registration is off. | here |
| 1.8 | The username is the mail address, in one field. | here |
| 1.9 | Passkeys only for the app's own host over HTTPS, and shown only where they work. | here |
| 1.10 | Any OpenID Connect provider, by code flow with PKCE, state and nonce, linked by `iss` and `sub`. | here |
| 1.11 | A link, a step-up and an invitation need a fresh sign-in at the provider. | here |
| 1.12 | A claim of the provider decides who comes in, and a missing one leaves only the rights everybody gets. | here |
| 1.13 | At least one enabled owner. | here |
| 1.14 | The single sign-on mode is declared, and a change ends what it forbids. | here |
| 1.15 | Nobody can remove the last way into an account, and a save says how many people it shuts out. | here |
| 1.16 | A TOTP code works once, one step early or late at most. | here |
| 1.17 | Failures counted before the comparison, for each account by itself, with no counter, wait or puzzle of the app's own. | here |
| 1.18 | Mail goes only to an address its person has confirmed. | here |
| 2.1 | access's cookie, with every attribute it sets. | here |
| 2.2 | A cookie name and a host name of the app's own, and no `Cookie` header in a log. | here |
| 2.3 | `SameSite=Lax`. | here |
| 2.4 | 7 days without use on a trusted device, 30 minutes on any other, both an owner's setting. | here |
| 2.5 | While somebody uses the app, their provider is asked once an hour, and a no ends what came through it. | here |
| 2.6 | At most 50 sessions for each user. | here |
| 2.7 | A new token at every sign-in and step-up, and the old one ends. | here |
| 2.8 | People see and end their sessions and browsers. Recovery ends all others. | here |
| 2.9 | Disabling an account ends its sessions and keys. | here |
| 2.10 | What counts as being there is reported, and every held request goes through `Hold`. | here |
| 2.11 | The cookie changes once an hour, and an old one that comes back after the new one was used ends the session. | here |
| 3.1 | access's API keys, shown once. | here |
| 3.2 | Keys in the header only. A protocol surface has a credential of its own, listed in the docs. | here |
| 3.3 | One short list of rights, and every route asks for one or says why not. | here |
| 3.4 | No key raises itself. Everything else is for its person to tick, and only `view` is ticked at first. | here |
| 3.5 | Nobody makes a key for somebody else, but the server for an owner. | here |
| 3.6 | A key's rights, pause and secret change without a new key. A new password leaves the keys as they are. | here |
| 3.7 | A cookie and a key together are refused. | here |
| 3.8 | The handler checks the object and its fields. | here |
| 3.9 | Every refused key gets the same answer. | here |
| 3.10 | No lock on refused keys, and each one reaches the audit. | here |
| 3.11 | A stream sends a key only what it could read. | here |
| 3.12 | Whoever the provider manages gets no sign-in of the app's own. Leaving disables the account. | here |
| 3.13 | A join token is treated like the setup token, for 10 minutes and one use. | here |
| 3.14 | A child process has as few rights as it can, never a person's session. | here |
| 3.15 | A kept answer goes only to the same caller, and is a receipt or a refusal, without secrets. | here |
| 4.1 | Every route declares its kind, and execution routes are marked. | here |
| 4.2 | The listed actions are for an owner, an admin or a key they ticked it on, and a few for people alone. | here |
| 4.3 | A key gets 403 `person_required` where only people may act, before any effect. | here |
| 4.4 | A recent sign-in is at most 10 minutes old. | here |
| 4.5 | Trusted proxies and host names are an owner's settings, or a key's with `sign_in`, no gateway among them, and the docs give both setups. | here |
| 4.6 | A key with `connections` connects services, and without `sign_in` brings every secret for an address that it chooses. | here |
| 4.7 | The log is for admins. Everybody else sees their own entries. | here |
| 4.8 | A terminal needs the right `commands`, and the docs say what that opens. | [our own apps](our-apps-standard.md#who-may-do-what) |
| 4.9 | Lent credentials are listed, brokered, recorded and revocable. | [our own apps](our-apps-standard.md#who-may-do-what) |
| 4.10 | File features stay inside a root without the app's own data, or run as the runner's user. | [our own apps](our-apps-standard.md#who-may-do-what) |
| 5.1 | No credential over plain HTTP but the two exceptions, decided before anything is read. | here |
| 5.2 | Two ports, a root of the app's own, fingerprints on demand, and four things on the HTTP port. | [our own apps](our-apps-standard.md#https-and-first-setup) |
| 5.3 | The first setup asks strangers for a token that a host command prints. | here |
| 5.4 | `Host` is checked first on every port, and public URLs come from the settings. | here |
| 5.6 | Admins see when the app is open to the internet without HTTPS or a named proxy. | here |
| 6.1 | With a mail server, people get a new password by a link, with their second factor asked. | here |
| 6.2 | Three ways back into an account over HTTPS. | here |
| 6.3 | A command on the server for an owner who has lost everything. | here |
| 6.4 | An admin helps over HTTP without choosing a credential, and never an owner. | here |
| 6.5 | A temporary password goes to its holder alone and allows one new credential. | here |
| 6.6 | One recovery code for each person, confirmed as saved. | here |
| 6.7 | Temporary passwords are hashed, used once and expire. | here |
| 6.8 | People hear of every change to their credentials, at the addresses of before. | here |
| 6.9 | No secret goes into the admin channel, and no command makes a user. | here |
| 6.10 | IDs are random and never used twice. | here |
| 6.11 | A webhook of a person is guarded like a credential, and stops with their account or a password replaced from outside. | here |
| 7.1 | A stored secret is reported as `set`, `not_set` or `unreadable`, and a new one is shown once. | [our own apps](our-apps-standard.md#secrets) |
| 7.2 | A save keeps what it leaves out, and clears only what `clear` names. | [our own apps](our-apps-standard.md#secrets) |
| 7.3 | A secret goes only where it was approved for, through proxies, tests and redirects too. | [our own apps](our-apps-standard.md#secrets) |
| 7.4 | Secrets at rest are sealed and bound to their place and destination. | [our own apps](our-apps-standard.md#secrets) |
| 7.5 | The key file is private, checked and in no backup, and a new key comes by a host command. | here |
| 7.6 | Secrets in memory have a type that hides them. | here |
| 7.7 | No product setting from the environment or a file. | [our own apps](our-apps-standard.md#secrets) |
| 7.8 | No credential in a URL's user information or in arguments. | [our own apps](our-apps-standard.md#secrets) |
| 7.9 | A new secret is shown once and cleared from the page. | here |
| 7.10 | Go's default key exchange, and ML-DSA for a signed format. | [our own apps](our-apps-standard.md#secrets) |
| 7.11 | Every written path is the app's own data or a delivery path, named in the docs and checked. | [our own apps](our-apps-standard.md#secrets) |
| 8.1 | Accounts and security settings in a store of their own. | here |
| 8.2 | A backup opens nothing. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.3 | A restore takes a name from the list, and refuses what is damaged or foreign. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.4 | Restoring, deleting and fewer backups need an admin or a key with `backups`, and the log comes first. `settings` sets the backups up. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.5 | A backup every night, read back, with a standing condition when one fails. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.6 | No store is replaced while it is open. All files come back, or none. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.7 | A restore lets nobody in and changes nobody's access. | here |
| 8.8 | The file of before stays beside the new one. An older state ends sessions and links, but revoked keys and old passwords work again, and the app says so. | here |
| 8.9 | The docs say what a backup holds, and to copy it off the host. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 8.10 | The app asks for a private backup folder, chosen from a list, and outside every served root. | [our own apps](our-apps-standard.md#backup-and-restore) |
| 9.1 | One admin socket, always at the same place, and at most one broker socket. | here |
| 9.2 | The socket is private, and only the app's own user gets in, by the kernel's check. | here |
| 9.3 | Account commands run through access, and a refusal comes before the first write. | here |
| 9.4 | Nothing turns authentication off. | here |
| 9.5 | A command is logged without secrets. | here |
| 10.1 | No stored secret in a log, an error or an answer. | here |
| 10.2 | A rejected value is named by its place, never by its text. | [our own apps](our-apps-standard.md#logging-and-what-errors-carry) |
| 10.3 | Clients read `code` and `reason`, and people see only text written for them. | [our own apps](our-apps-standard.md#logging-and-what-errors-carry) |
| 10.4 | A change and its entry in the security log are one write, kept for a year. | here |
| 10.5 | Every authentication and every refusal is recorded, and lost records raise an alert. | here |
| 10.6 | Metrics and `/healthz` carry no content of users. | [our own apps](our-apps-standard.md#logging-and-what-errors-carry) |
| 10.7 | Text from elsewhere is cleaned before it is shown. | [our own apps](our-apps-standard.md#logging-and-what-errors-carry) |
| 11.1 | The two policies for pages and the API, with no inline script or style. | [our own apps](our-apps-standard.md#the-browser) |
| 11.2 | Untrusted HTML is sandboxed by its own answer. | [our own apps](our-apps-standard.md#the-browser) |
| 11.3 | Every write with a cookie proves that it came from the app's own page. | here |
| 11.4 | Other origins only from a list, and none embeds a private read. | [our own apps](our-apps-standard.md#the-browser) |
| 11.5 | HSTS on HTTPS alone, `nosniff` and a strict `Referrer-Policy`. | [our own apps](our-apps-standard.md#the-browser) |
| 11.6 | `no-store` on every API and auth answer. | here |
| 11.7 | No string from the server becomes an address to go to. | here |
| 11.8 | Calls with a credential follow no redirect in the browser, and elsewhere only inside their destination. | [our own apps](our-apps-standard.md#the-browser) |
| 11.9 | After a step-up the form comes back empty. | here |
| 11.10 | Supplied destinations pass an SSRF guard, and bodies are capped. | [our own apps](our-apps-standard.md#the-browser) |
| 12.1 | The app starts with any configuration, and a broken one fails closed. | [our own apps](our-apps-standard.md#outages-and-store-failure) |
| 12.2 | Without the accounts nobody signs in, and the setup stays shut. | here |
| 12.3 | Without the product's store the sign-in still works. | [our own apps](our-apps-standard.md#outages-and-store-failure) |
| 12.4 | No error looks like an empty list. | [our own apps](our-apps-standard.md#outages-and-store-failure) |
| 12.5 | Without the provider owners still sign in. | here |
| 12.6 | Without the key of TOTP no failure is counted. | here |

[asvs-11]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
[asvs-12]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
[asvs-13]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
[asvs-14]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
[asvs-16]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
[asvs-3]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md
[asvs-4]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
[asvs-6]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md
[asvs-7]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
[asvs-8]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
[docker-bridge]: https://docs.docker.com/engine/network/drivers/bridge/
[docker-caps]: https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities
[docker-ports]: https://docs.docker.com/engine/network/port-publishing/
[icann-internal]: https://www.icann.org/en/board-activities-and-meetings/materials/approved-resolutions-special-meeting-of-the-icann-board-29-07-2024-en
[idem-24]: https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header#section-2.4
[idem-27]: https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header#section-2.7
[idem-5]: https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header#section-5
[moby]: https://github.com/moby/moby/issues/45629
[nist-aal2]: https://pages.nist.gov/800-63-4/sp800-63b.html#aal2req
[nist-bind]: https://pages.nist.gov/800-63-4/sp800-63b.html#bindexisting
[nist-bindings]: https://pages.nist.gov/800-63-4/sp800-63b.html#bindings
[nist-cookies]: https://pages.nist.gov/800-63-4/sp800-63b.html#sesscookies
[nist-endpoints]: https://pages.nist.gov/800-63-4/sp800-63b.html#binding-across-endpoints
[nist-lookup]: https://pages.nist.gov/800-63-4/sp800-63b.html#lookupver
[nist-notify]: https://pages.nist.gov/800-63-4/sp800-63b.html#notification
[nist-otp]: https://pages.nist.gov/800-63-4/sp800-63b.html#single-factor-otp-verifiers
[nist-password]: https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver
[nist-reauth]: https://pages.nist.gov/800-63-4/sp800-63b.html#sessionreauthn
[nist-reauth2]: https://pages.nist.gov/800-63-4/sp800-63b.html#aal2reauth
[nist-recovery]: https://pages.nist.gov/800-63-4/sp800-63b.html#recovery-at-aal2
[nist-restricted]: https://pages.nist.gov/800-63-4/sp800-63b.html#restricted
[nist-saved]: https://pages.nist.gov/800-63-4/sp800-63b.html#savedrecovery
[nist-throttle]: https://pages.nist.gov/800-63-4/sp800-63b.html#throttle
[nist-tokens]: https://pages.nist.gov/800-63-4/sp800-63b.html#access-tokens
[oidc-auth]: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
[oidc-stability]: https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability
[oidc-validation]: https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
[owasp-authentication]: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages
[owasp-backup]: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html#29-downtime-break-glass-backup-and-restore
[owasp-csrf]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
[owasp-database]: https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html#database-configuration-and-hardening
[owasp-forgot]: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
[owasp-logging]: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
[owasp-password]: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
[owasp-redirects]: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
[owasp-secrets]: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
[owasp-session-renew]: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change
[owasp-session-renewal]: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renewal-timeout
[rfc3986]: https://www.rfc-editor.org/rfc/rfc3986#section-3.2.2
[rfc4291]: https://www.rfc-editor.org/rfc/rfc4291#section-2.5.5.2
[rfc6238-52]: https://www.rfc-editor.org/rfc/rfc6238#section-5.2
[rfc6238-6]: https://www.rfc-editor.org/rfc/rfc6238#section-6
[rfc6265-85]: https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-8.5
[rfc6265-86]: https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-8.6
[rfc6750-2]: https://www.rfc-editor.org/rfc/rfc6750#section-2
[rfc6750-23]: https://www.rfc-editor.org/rfc/rfc6750#section-2.3
[rfc6750-3]: https://www.rfc-editor.org/rfc/rfc6750#section-3
[rfc6750-52]: https://www.rfc-editor.org/rfc/rfc6750#section-5.2
[rfc9110-403]: https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4
[rfc9110-72]: https://www.rfc-editor.org/rfc/rfc9110#section-7.2
[rfc9700-211]: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
[rfc9700-413]: https://www.rfc-editor.org/rfc/rfc9700#section-4.13
[rfc9700-432]: https://www.rfc-editor.org/rfc/rfc9700#section-4.3.2
[rfc9700-44]: https://www.rfc-editor.org/rfc/rfc9700#section-4.4
[rfc9700-47]: https://www.rfc-editor.org/rfc/rfc9700#section-4.7
[webauthn-api]: https://www.w3.org/TR/webauthn-3/#sctn-api
[webauthn-rpid]: https://www.w3.org/TR/webauthn-3/#rp-id
[webauthn-unknown]: https://www.w3.org/TR/webauthn-3/#sctn-signalUnknownCredential
[webauthn-verify]: https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion
