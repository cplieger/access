# Security standard for apps built on access

This page is for anyone building an app on `cplieger/access`, whether the app is one of ours or not. Every app built on access meets every rule here. It settles one way to do each security task that access leaves to the app: how people sign in, how keys are scoped, which actions only a person or only the host may take, how first setup and recovery work, how secrets and archives are kept, and how the app fails. Where access already implements a rule, the rule names the package and identifier that does it, so the app wires the library and builds no mechanism of its own.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals. A MUST has no exception. A SHOULD may be broken only for a reason the app writes in its own security documentation.

Each rule gives its reason, the published standard it rests on where one exists, and the access API that implements it. A citation of an ASVS level 3 requirement says so: this standard adopts it above its level 2 target. A rule that says the app follows it with no API named is one access does not yet implement: the app meets it itself until access does, and this page names the API in the release that adds it. A rule that names access's gap is one only access can meet: the app MUST NOT work around it, and its checklist line says so. The target is [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en) level 2 and authenticator assurance level 2 of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html). Where a rule departs from one of them, it says so and why. The checklist at the end has one line per rule or group of rules, covering each MUST.

The standards are cited by short names: ASVS for [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en), NIST for [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) by sheet, [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (OAuth 2.0 security best current practice), [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), [RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22) (cookies, still a draft), [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) (HTTP semantics) and [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) (bearer tokens).

## Contents

1. [Identity and sign-in methods](#identity-and-sign-in-methods)
2. [Sessions and cookies](#sessions-and-cookies)
3. [API keys and scopes](#api-keys-and-scopes)
4. [Who may do what](#who-may-do-what)
5. [HTTPS and first setup](#https-and-first-setup)
6. [Recovery](#recovery)
7. [Secrets](#secrets)
8. [Archives, backup and restore](#archives-backup-and-restore)
9. [The admin channel](#the-admin-channel)
10. [Logging and what errors carry](#logging-and-what-errors-carry)
11. [The browser](#the-browser)
12. [Outages and store failure](#outages-and-store-failure)
13. [Where this standard departs from a published one](#where-this-standard-departs-from-a-published-one)
14. [Reviewer checklist](#reviewer-checklist)

## Identity and sign-in methods

**1.1. The app MUST NOT build its own sign-in, session, step-up, second factor or security log.** It configures access's and owns only its policy, its rule values and its client-address resolver. One audited implementation keeps every pathway documented and enforced the same way, which ASVS 6.1.3 and [6.3.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) (level 2) require, and ASVS [11.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md) asks for industry-validated implementations. API: [`account.New`](configuration.md#account-service) with an `account.Config`, served by [`accesshttp`](configuration.md#http-handlers) and guarded by [`access/gate`](gate.md).

**1.2. A one-person app MUST use `SingleOwnerPolicy`; a multi-user app MUST use `RolePolicy`.** A single-owner app refuses every other identity as invalid credentials, so nothing reveals whether the owner exists (ASVS [6.3.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md), level 3, adopted here). API: [`account.SingleOwnerPolicy` and `account.RolePolicy`](configuration.md#account-service).

**1.3. The sign-in methods are password, passkey, TOTP as a second factor, and OpenID Connect. The app MUST NOT add SMS codes, email codes, emailed links or security questions.** NIST [restricts](https://pages.nist.gov/800-63-4/sp800-63b.html#restricted) the phone network as an authenticator, ASVS 6.3.6 (level 3, adopted here) forbids email as a factor and ASVS 6.4.2 forbids hints and secret questions. Each method but TOTP is optional, and the operator may turn it off. `Rules.DisableTOTP` MUST stay false, since rule 5.2's break-glass sign-in and every recovery on that address need TOTP. API: [`webauthn.Method`](webauthn.md), [`oidc.Method`](oidc.md) and [`account.Config.TOTP`](totp.md#setting-up-totp), with [`Rules.DisableTOTP`, `Rules.DisablePasswordLogin`](configuration.md#rules) and the [non-goals](non-goals.md).

**1.4. A second factor MUST be required of every account from first start, the first owner included; first setup enrols one before the owner's account is usable.** ASVS [6.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) (level 2) requires multi-factor authentication, and NIST [AAL2](https://pages.nist.gov/800-63-4/sp800-63b.html#aal2req) requires a phishing-resistant option, which passkeys are. API: [`Rules.RequireSecondFactor`](configuration.md#rules) set to true, under which setup, invite acceptance and registration by password create the account only once its second factor is bound ([Requiring a second factor](totp.md#requiring-a-second-factor)). TOTP MUST be wired in every app, so a password user always has a second factor to enrol. An existing app that turns the rule on later calls [`Service.CheckSecondFactorReady`](configuration.md#pending-sign-ins) before it saves the change. Every admin MUST keep TOTP or a saved recovery code, not only passkeys: a passkey is bound to the app's domain, and WebAuthn refuses an IP address as a relying-party ID ([WebAuthn Level 3, RP ID](https://www.w3.org/TR/webauthn-3/#rp-id)), so on the break-glass address of rule 5.2 only a password with TOTP, or a saved recovery code followed by enrolling TOTP, signs an admin in.

**1.5. Passwords MUST be hashed with access's hasher at its defaults or a stronger row, and checked against the username, the app's own name and common passwords.** NIST [password verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) set a 15-character minimum for a password used alone, forbid composition rules and require a blocklist with context words such as the service's name; the [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) sheet sets the Argon2id floor. A refusal MUST tell the person why, as NIST requires. The app MAY turn on the breached-password check. API: [`access.Hasher`](configuration.md#password-hasher), [`Rules.ForbiddenWords` and `Rules.Breach`](configuration.md#rules), [`access.PasswordRejection`](primitives.md#passwords). [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) says the verifier SHOULD key password hashes with a pepper stored apart from them; access does not yet, and the app MUST NOT add its own around access's hasher.

**1.6. The app MUST bound the memory password hashing holds at once, and a host running several apps MUST size the sum of their budgets.** Parallel sign-ins would otherwise exhaust memory; a busy hasher answers `503 auth_busy` and counts no failure. ASVS 6.1.1 asks that anti-automation controls be documented. API: [`access.HashBudget`](configuration.md#password-hasher) from `access.NewHashBudget`.

**1.7. Failed sign-ins MUST NOT reveal whether an account exists, through the answer, its status or its timing.** ASVS [6.3.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) (level 3, adopted here) and the [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages) sheet. access verifies an unknown username against a dummy hash at full cost ([Passwords](primitives.md#passwords)). Registration, invites and recovery MUST answer the same way for a taken name and a free one; until access equalises its registration answer, an app keeps [`Rules.Registration`](configuration.md#rules) at `RegistrationOff`, its default.

**1.8. Usernames MUST be compared as access compares them, and a name holding a control, bidirectional or invisible character MUST be refused, never silently rewritten.** One comparison on every side closes look-alike accounts, and a refusal shows the person what happened. API: [Usernames](primitives.md#usernames) (RFC 8265) and [Display names](primitives.md#display-names) (RFC 8266).

**1.9. Passkeys MUST use a domain as the relying-party ID, never an IP address, with exact `https` origins, user verification and a discoverable credential.** An origin list wider than the app's own hosts lets a sibling host relay an assertion. access binds each ceremony's one-use challenge, checks the type, origin, relying-party hash, user presence and verification, the backup flags and the signature, and warns on a sign count that does not rise when either count is non-zero, as [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) requires. API: [`webauthn.RelyingParty`](webauthn.md#the-relying-party) and [the origin policy](webauthn.md#the-origin-policy). An app MUST NOT set `AllowSubdomains` unless every host under the ID is its own.

**1.10. OpenID Connect MUST run the code flow with PKCE, state and nonce, and an account MUST be linked by `iss` and `sub` only, never by email or username.** [OIDC Core 5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) makes `iss` and `sub` the only stable identifier, and an issuer may reuse an email. [RFC 9700 section 2.1.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1) requires PKCE of public clients and recommends it for every client; this standard requires both PKCE and the nonce, so a code injected into either check fails. access validates the ID token as [OIDC Core 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) requires and refuses a conflicting link. API: [`oidc.NewProvider`](oidc.md#the-provider), [The callback](oidc.md#the-callback), [Linking an account](identity.md#linking-an-account).

**1.11. A link, step-up or invite through single sign-on MUST prove a fresh sign-in at the identity provider, and a step-up MUST match the identity already linked to the account.** A shared browser's open provider session must not bind or confirm the wrong person ([OIDC Core 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) `max_age`). access sends `max_age=0` and `prompt=login` and requires a recent `auth_time`. API: [Linking, step-up and invites](oidc.md#linking-step-up-and-invites).

**1.12. Admission to single sign-on MUST be a claim the provider asserts, checked at every sign-in, link, invite and step-up, owners included.** A user-editable profile field is not proof. API: [`OIDCAdmission`](identity.md#who-may-sign-in).

**1.13. The app MUST keep at least one enabled owner, and the operator SHOULD keep two, one with no single sign-on link.** Owners keep their local methods under every single sign-on mode, so a provider outage or misconfiguration never locks everyone out. API: [Owners](identity.md#owners), which refuses removing the last owner.

**1.14. The single sign-on mode MUST be declared, changed only by an owner's secure session within a recent sign-in or by the host, and a change MUST end the sessions it forbids in the same write.** An unset mode must never read as permissive (ASVS [16.5.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)). API: [The SSO mode](identity.md#the-sso-mode) and [Turning single sign-on off](identity.md#turning-single-sign-on-off).

**1.15. Open registration MUST stay off unless the product needs it, and the last usable sign-in method of an account MUST NOT be removable.** A removal or settings save that leaves an enabled account with no way in is refused inside its transaction (NIST [binding](https://pages.nist.gov/800-63-4/sp800-63b.html#bindexisting) asks services to keep two means of authentication). API: [`Rules.Registration`](configuration.md#rules), [`access.CanDisableMethod`](primitives.md#guards) inside the save's transaction ([Your own rules inside the transaction](storage.md#your-own-rules-inside-the-transaction)).

**1.16. A TOTP code MUST be accepted only once, and only within its own 30-second step on a clock kept by NTP.** ASVS [6.5.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) caps a time-based code's life at 30 seconds, and NIST [single-factor OTP verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#single-factor-otp-verifiers) accept a code once. access refuses a replayed step ([TOTP codes](primitives.md#totp-codes)) and today also accepts one step either side; this is access's gap against ASVS 6.5.5, and the app MUST NOT add its own TOTP check around access's. The operator keeps the host's clock on NTP.

**1.17. Consecutive failures MUST be counted per authenticator and account, before the comparison, and MUST lock that authenticator at no more than 100.** NIST [throttling](https://pages.nist.gov/800-63-4/sp800-63b.html#throttle) sets the limit of 100. API: [`ratelimit`](configuration.md#rate-limiter) and [Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks). The count MUST hold across trust contexts and restarts. access locks at 100 but counts per trust context today, so up to 200 failures reach one authenticator; this is access's gap, and the app MUST NOT add its own counter.

## Sessions and cookies

**2.1. The session cookie MUST be access's: a 256-bit random token, of which the store keeps only the SHA-256, `HttpOnly`, `Secure`, `Path=/`, no `Domain`, under a `__Host-` name.** ASVS [3.3.1, 3.3.3 and 3.3.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) require `Secure`, the `__Host-` prefix and `HttpOnly`, ASVS [7.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) at least 128 bits, and NIST [session cookies](https://pages.nist.gov/800-63-4/sp800-63b.html#sesscookies) an HTTPS-only cookie. API: [`access.CookieConfig`](configuration.md#session-cookie) under `PostureSecure`, and [Sessions](primitives.md#sessions).

**2.2. The cookie MUST carry a name of the app's own, and the app MUST NOT keep the default `auth_session`. Every app MUST be served on a host name of its own behind its proxy.** Browsers do not keep cookies apart by port ([RFC 6265bis section 8.5](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-8.5)), so two apps on one host would read and overwrite each other's session; ASVS [3.5.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) (level 2) requires separate host names. On the break-glass address of rule 5.2, where apps share an IP address at different ports, a distinct name stops one app overwriting another's session, but each app still receives the others' session cookies. So an app MUST NOT log or relay a `Cookie` header, and an admin SHOULD sign out of the break-glass address when done. API: `CookieConfig.Name`, which defaults to `auth_session`.

**2.3. The cookie MUST be `SameSite=Lax`.** Lax meets ASVS [3.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) and NIST [session cookies](https://pages.nist.gov/800-63-4/sp800-63b.html#sesscookies), and rule 11.3 guards every cookie-authenticated write, so `Strict` adds no protection either standard asks for while it breaks the return from a single sign-on provider. API: `CookieConfig.SameSite`, Lax by default.

**2.4. Sessions SHOULD end after 1 hour idle and 24 hours in all; a longer limit is documented with its reason, and a setting MUST NOT allow more than 30 days.** NIST [reauthentication at AAL2](https://pages.nist.gov/800-63-4/sp800-63b.html#aal2reauth) sets 1 hour idle and 24 hours, and its [AAL1](https://pages.nist.gov/800-63-4/sp800-63b.html#aal1reauth) limit is 30 days; ASVS [7.1.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) asks for documented, justified timeouts. API: [`Config.IdleTimeout` and `Config.AbsTimeout`](configuration.md#authenticator-configuration), and [`Rules.SessionCaps`](configuration.md#rules) to lower them per sign-in method. access does not cap these settings, so the app refuses a value over 30 days when it saves one.

**2.5. A session created through single sign-on MUST need a fresh sign-in at the identity provider at least every 24 hours, whatever longer limit the operator sets.** The app's session is independent of the provider's ([NIST reauthentication](https://pages.nist.gov/800-63-4/sp800-63b.html#sessionreauthn)), so without a bound a person removed at the provider keeps their session; ASVS [7.6.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) asks that federated lifetimes be coordinated. API: `Rules.SessionCaps` returning an absolute limit of 24 hours for `access.MethodOIDC`.

**2.6. Each user MUST have a cap of 50 sessions, past which a new sign-in ends the least recently active one.** ASVS [7.1.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) requires a documented limit on concurrent sessions and what happens at it. API: [`Rules.MaxSessionsPerUser`](configuration.md#rules) set to 50; its default is unlimited.

**2.7. Every sign-in, step-up and fresh sign-in MUST issue a new session token and end the one the request presented.** ASVS [7.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) and the [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change) sheet. API: done by `account` for every route `accesshttp` serves: a sign-in issues a new session, and [`StepUpPassword`](https://pkg.go.dev/github.com/cplieger/access/account#Service.StepUpPassword), [`StepUpCode`](https://pkg.go.dev/github.com/cplieger/access/account#Service.StepUpCode) and [`StepUpPasskeyFinish`](https://pkg.go.dev/github.com/cplieger/access/account#Service.StepUpPasskeyFinish) rotate the session they confirm.

**2.8. A person MUST be able to list their sessions and end the presented one with only that session; ending any other session, one or all, MUST need a recent sign-in. A person MUST be offered to end the others after any change or removal of a password or second factor, a reset or recovery included.** A stolen session that could end the others would lock the real person out without any proof (ASVS [7.4.3 and 7.5.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md), level 2). API: the `authSessions`, `authLogout` and `authSessionsRevokeOthers` routes of [`accesshttp`](configuration.md#http-handlers), the last under a recent sign-in. access serves `authSessionRevoke`, which ends any one of the person's sessions, with a session alone today; this is access's gap against ASVS 7.5.2 until its fix.

**2.9. Disabling an account MUST end its sessions and delete its keys in the same write.** ASVS [7.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md). API: [Offboarding and deletion](identity.md#offboarding-and-deletion).

**2.10. A request that only polls or streams MUST NOT count as activity, and a stream MUST end when its session or key is revoked, expires or loses its user.** The idle limit exists to confirm the person is still there ([NIST](https://pages.nist.gov/800-63-4/sp800-63b.html#sessionreauthn)), and after termination no further use is allowed (ASVS [7.4.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)). API: the `Passive` field of a [`gate.Route`](gate.md#the-classes) and `access.Passive`. Ending a held stream with its credential is the app's to do until access provides it; the app rechecks the credential before each event it sends.

## API keys and scopes

**3.1. A key MUST be access's: an app prefix and 256 random bits, of which the store keeps only the SHA-256, shown once, compared in constant time.** ASVS [11.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md) asks for at least 128 random bits and ASVS 6.5.2 allows a plain hash for a secret of 112 bits or more. API: [API keys](primitives.md#api-keys).

**3.2. A key MUST travel only in `Authorization: Bearer` and MUST NOT be accepted in a URL.** A key in a query string ends up in logs and history ([RFC 6750 section 2.3](https://www.rfc-editor.org/rfc/rfc6750#section-2.3), ASVS [14.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)). API: the `Authenticator` reads keys from the header only ([The classes](gate.md#the-classes)). An app whose interoperability protocol puts a credential in the URL MAY accept one as a separate credential of that protocol, never an access key and never exchangeable for one, opening only that protocol's read routes, stripped from every log line and metric, and answered with `Cache-Control: private, no-store`.

**3.3. Key authorization MUST use one lattice, `read` < `operate` < `admin`, and a key MUST act at the lowest of its scope, its owner's current role, and the route's and object's own rules.** A demoted owner's keys then drop at once (ASVS [8.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md), level 3, adopted here), and one lattice gives every app one vocabulary (ASVS 8.1.1 and 8.2.1 to 8.2.3). Moving an existing key onto the lattice MUST grant it no right it did not have. API: [`gate.Config.Allow`](gate.md#the-classes), which is the app's lattice; the gate never compares scopes itself.

**3.4. A key MUST NOT mint or rotate a key, issue a password, reset a factor, or create an account it could sign in as.** A stolen key that could do any of these would turn itself into a lasting way in (ASVS [7.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md), [8.2.1 to 8.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md), 8.3.2 at level 3, adopted here). Minting and rotation need a person's full sign-in within the recent-sign-in window. API: leave [`Config.CreateKeysScope` and `Config.ManageUsersScope`](configuration.md#key-permissions) empty, so `authKeyCreate`, the user-management routes and `authKeyRotate` admit only a session under a recent sign-in.

**3.5. An admin MUST NOT mint a key for another user, on any channel, the admin channel included.** Issuing a reusable credential in someone else's name moves its custody away from them and breaks attribution (ASVS [16.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md); ASVS 6.4.6, level 3, adopted here, by analogy). A user mints their own key; automation gets an account of its own. API: `account` refuses another user's key on every HTTP route (`ReasonOtherUser`); the app's admin channel offers no such verb.

**3.6. A rotated key's old secret MAY keep working for a bounded overlap, at most 24 hours; a key believed compromised MUST be revoked, never rotated.** A bounded overlap lets consumers move ([OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)), and an overlap on a stolen key keeps the attacker in. API: [`Rules.KeyRotationOverlap`](configuration.md#rules), `authKeyRevoke`.

**3.7. A request carrying both a session cookie and a key MUST be refused.** Two credentials on one request leave the principal ambiguous, and the browser adds the cookie to any request a script makes. access reads such a request as the session's today ([A cookie and a key on one request](gate.md#a-cookie-and-a-key-on-one-request)), so the app refuses it before the gate until access does, and a tool that tests a key sends `credentials: "omit"`.

**3.8. Every key-authorized write MUST re-check the key, its user, the target and the scope inside the transaction that commits it.** A key revoked a moment earlier must authorise nothing that commits after the revocation (ASVS [8.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md), level 3, adopted here). API: `account` re-reads the key and its user in each write ([Key permissions](configuration.md#key-permissions)); the app's own writes do the same through [Your own rules inside the transaction](storage.md#your-own-rules-inside-the-transaction).

**3.9. A refused key MUST get the same answer whether it is unknown, expired or retired, with `WWW-Authenticate: Bearer` on every 401.** A refusal must not tell a key holder which keys exist ([RFC 6750 section 3](https://www.rfc-editor.org/rfc/rfc6750#section-3)). API: [The challenge](gate.md#the-challenge).

**3.10. The gate MUST NOT lock a key or an account on refused keys, and every refused key MUST reach the audit sink.** A 256-bit key cannot be guessed, and a lockout a stranger can trigger is a denial of service; ASVS [16.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md) requires refused attempts to be logged. The app SHOULD bound refused requests per client address at its HTTP edge. API: [`gate.Config.Audit`](gate.md#the-audit), and `FailedAuthRateLimit` in `cplieger/go/httpserver`.

**3.11. A key MUST receive on an event stream exactly the events it could read over the API at its effective scope, checked per event against its current principal.** Stream and API are one surface (ASVS [4.4.1, 4.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md) and [8.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)). An app that relays access's `accounts` events on its stream MUST filter each one by access's read rules: a user's own account events, other accounts' only to a principal that may list users, and client addresses and failures only at the admin scope. Until access filters them itself, the app does this before sending each event. A browser WebSocket MUST use `wss` and an exact allowed `Origin`.

**3.12. Offboarding a person linked through single sign-on MUST include revoking their keys in the app, and the user list MUST show each person's keys.** A key is not tied to the identity provider, so disabling the person there leaves it working. API: `authAdminKeys` and `authKeyRevoke`, or disabling the account (rule 2.9).

## Who may do what

**4.1. Every action MUST be one of three kinds, declared on its route: key-reachable at one scope, person-only, or host-only.** A person-only action needs a person's session within the recent-sign-in window and refuses every key; a host-only action runs only on the admin channel (section 9). No key satisfies a recent-sign-in requirement, so no action is "a key, or a recent session". A product feature MUST be key-reachable; an administration or security action MAY be person-only or host-only, and its route says why. NIST [access tokens](https://pages.nist.gov/800-63-4/sp800-63b.html#access-tokens): a token's presence is no sign that the person is there. API: a `gate.Session` row with [`RequireRecentAuth`](primitives.md#guards) for person-only; a `gate.Key` or `gate.Scoped` row with a scope for key-reachable.

**4.2. These actions MUST be person-only:**

- changing how anyone signs in or recovers: sign-in methods, the single sign-on mode and provider, the second-factor rule, session limits, the public address that sets the passkey relying party and the OIDC redirect, and passkey origins;
- changing who the app believes a client is: trusted proxies and the host allowlist;
- moving a stored secret to a new destination, or replacing a secret the app uses to verify others (a webhook secret, a signing key);
- binding, transferring or confirming a credential's custody;
- creating or rotating a key;
- adding, replacing or revealing one's own credential (a password, a second factor, a passkey or a key's secret), or any action on an owner's or admin's account; ending the presented session, revoking one's own key and renaming a credential need only a session, ending any other session needs a recent sign-in (rule 2.8), and removing one's own second factor needs a session and a proof of that factor (`authTOTPRemove`);
- downloading an archive part that carries accounts data or sealed secrets, and deleting an archive;
- erasing history the app keeps as a record;
- restoring a product file online.

A leaked key could otherwise mint accounts, forge client addresses, send a secret to its own URL or erase the backups that would undo its damage (ASVS [8.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md), [7.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)). Credential custody follows NIST [binding](https://pages.nist.gov/800-63-4/sp800-63b.html#bindexisting), which asks for authentication at the account's highest available level. API: as rule 4.1.

**4.3. A key on a person-only route MUST be refused with 403 before any effect, and a session past the window MUST get `auth_recent_auth_required` so the screen asks for a step-up.** [RFC 9110 section 15.5.4](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4). API: a `gate.Session` row answers a key `auth_session_required`, and [`RequireRecentAuth`](primitives.md#guards) answers `auth_recent_auth_required`.

**4.4. The recent-sign-in window MUST be 10 minutes or shorter.** ASVS [7.5.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md) asks for full reauthentication before a sensitive change. API: [`Rules.RecentAuth`](configuration.md#rules), 10 minutes by default.

**4.5. Trusted proxies and the host allowlist MUST be in-app settings, changed only by an owner over HTTPS within a recent full sign-in; the environment MAY seed them once at first start, through the same validation, and repair is host-only.** A wrong entry lets any client forge the address the limiter and the setup rule read, or opens the app to DNS rebinding (ASVS [4.1.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)). A setting that trusts every proxy MUST be refused, and the app adds by itself its own public address's host and the IP literals of its own HTTPS listener (rule 5.4).

**4.6. An `admin` key MAY replace or clear a stored secret and MUST NOT read one.** Automation can rotate a credential it is handed without being able to take the old one away. Only named outbound credentials toward approved destinations are key-replaceable; a secret the app uses to verify others is person-only (rule 4.2). ASVS [13.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md).

**4.7. The security log, sign-in failures and client addresses MUST be readable only by an admin, and a regular user MUST see only their own entries.** API: [Reading the log](security-log.md#reading-the-log), with [`Config.AdminScope`](configuration.md#account-service) for an admin's key.

**4.8. An app that runs commands on its host for a person MUST run untrusted jobs as a separate OS user with no access to the admin channel, the stores or the key file, and MUST require a fresh full sign-in with a second factor before opening a shell.** A command runner sharing the app's OS user passes every check the admin channel makes (ASVS [8.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md), level 3, adopted here, and [13.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)). API: [`RequireRecentAuth`](primitives.md#guards) with a short age, under [`Rules.RequireSecondFactor`](configuration.md#rules).

## HTTPS and first setup

**5.1. A credential MUST NOT cross plain HTTP.** Every credential entry, presentation and issuance uses HTTPS, first setup included, and a plain request reads no session, accepts no key and satisfies no recent sign-in. A password or key captured in clear can be replayed over HTTPS, and a fresh code can be relayed (ASVS [12.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md), NIST [password verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) and [session bindings](https://pages.nist.gov/800-63-4/sp800-63b.html#bindings), [RFC 6750 section 5.2](https://www.rfc-editor.org/rfc/rfc6750#section-5.2)). API: [`PostureSecure`](configuration.md#session-cookie), the default, under which `Authenticate` refuses every plain request with 403 `auth_https_required` before reading anything. An app MUST NOT use `PosturePerRequest`.

**5.2. The app's own port MUST always serve HTTPS, with a self-signed certificate the app generates at first start and keeps, so its fingerprint stays the same across restarts, and a host command MUST print that fingerprint.** When the reverse proxy is down, or before one exists, an admin opens `https://<address>:<port>`, compares the fingerprint with the one the browser shows, and signs in normally with a password and a second factor. A passkey cannot sign in on that address, because WebAuthn refuses an IP address as a relying-party ID, so the admin uses a password with TOTP, or a saved recovery code followed by enrolling TOTP, which rule 1.4 makes every admin keep. That is the only break-glass path. An admin who accepts the certificate warning without comparing the fingerprint can be intercepted by an attacker on the same network; comparing it closes that gap.

**5.3. First setup MUST take a setup token: printed by a host command, never written to a log, expiring, and spent in the same write that creates the first owner.** A neighbour on the same network can otherwise claim a fresh instance from a legitimate address. API: leave [`Rules.SetupTokenRequired`](configuration.md#rules) nil, which asks every client for a token, and mint the token with [`Service.IssueSetupToken`](https://pkg.go.dev/github.com/cplieger/access/account#Service.IssueSetupToken), which takes its lifetime, from the admin channel. An app MUST NOT pass `Locality.TokenRequired` as `SetupTokenRequired`.

**5.4. Every listener MUST check `Host` (or `:authority`) against an allowlist before any other check, read forwarding headers only from a proxy it trusts, and build its public URLs from configuration, never from a request.** The `Host` check is the one defence against DNS rebinding, since the attacker's page and the request then share an origin ([RFC 9110 section 7.2](https://www.rfc-editor.org/rfc/rfc9110#section-7.2), [RFC 9700 section 4.13](https://www.rfc-editor.org/rfc/rfc9700#section-4.13)). The allowlist always admits, by itself, the IP literals of the app's own HTTPS listener on its own port, so the break-glass address of rule 5.2 is never refused; an IP literal is no DNS-rebinding risk, since rebinding needs a name the attacker controls. API: [`Config.ClientAddr`](configuration.md#authenticator-configuration) for access, and `HostPolicy` with `WithIPLiteralHosts(true)`, which admits an IP-literal `Host`, and `ResolveClient` in `cplieger/go/httpserver`.

**5.5. A route of the app's own that issues a secret or accepts one MUST set `HTTPS` on its gate row.** A pasted token, a connection credential or an archive carrying secrets must not cross in clear on a deployment that still serves a plain listener for something else (ASVS [12.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)). API: the `HTTPS` field of a [`gate.Route`](gate.md#the-classes).

**5.6. The app SHOULD show admins when a public client reaches it over plain HTTP or with no trusted proxy configured.** An exposure the operator cannot see is one they cannot fix.

## Recovery

**6.1. The app MUST NOT offer recovery links, emailed resets or security questions.** The [OWASP Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) sheet's links need a mail channel the app may not have, and ASVS [6.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) forbids secret questions. API: [non-goals](non-goals.md).

**6.2. Over HTTP, an account MUST be recovered only with a saved recovery code plus one authenticator still bound to it: the password when the second factor is lost, or a passkey or TOTP when the password is lost.** NIST [recovery at AAL2](https://pages.nist.gov/800-63-4/sp800-63b.html#recovery-at-aal2) asks for a recovery code with a bound authenticator, and a saved code is itself an authenticator ([saved recovery codes](https://pages.nist.gov/800-63-4/sp800-63b.html#savedrecovery)). API: [The recovery code](totp.md#the-recovery-code), where `SignInWithRecoveryCode` follows a correct password and opens the enrolment of a new second factor. Recovering a lost password with a code and a bound second factor is the app's to offer until access provides it.

**6.3. A person who has lost everything MUST be recovered only through the admin channel, where custody of the host is the proof.** No NIST recovery method covers host custody; section 13 states the deviation. API: the temporary password issued with [`account.OutOfBand`](primitives.md#guards) as the actor ([The temporary password](totp.md#the-temporary-password)).

**6.4. An admin action over HTTP MUST NOT choose, issue or receive another user's credential, or erase their second factor.** Issuing a reset in someone's name lets the issuer spend it first, and erasing a factor removes the holder's protection without their proof; ASVS [6.4.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md) (level 3, adopted here) lets an administrator start a reset but never choose the user's password. The app MUST NOT mount `authAdminTemporaryPassword`, `authAdminSecondFactorReset` or `authAdminOIDCRelink` (which issues a temporary password), and MUST NOT send a `password` in `authAdminUserCreate`'s body. An account created over HTTP starts with no sign-in method and gets its first credential from an invite (`authAdminInvite`) or from the admin channel's temporary password, which offers the other three actions too.

**6.5. A reset grant MUST reach the holder by a path that does not pass through the person who issued it, allow one credential replacement, and then require a normal sign-in; a remembered browser MUST NOT supply a factor.** ASVS [6.4.3 and 6.4.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md). access's temporary password opens one set-credential step and never a session ([Using it](totp.md#using-it)), and its trusted-device cookie only separates failure counts ([Failed sign-ins and locks](security-log.md#failed-sign-ins-and-locks)).

**6.6. Recovery codes MUST hold at least 64 random bits, be stored as a password hash, be throttled, and be replaced after use.** NIST [saved recovery codes](https://pages.nist.gov/800-63-4/sp800-63b.html#savedrecovery) and [look-up secret verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#lookupver). API: access's code holds 80 bits, is hashed by the `Hasher`, counts each wrong code before comparing, and is replaced by the enrolment it opens ([The recovery code](totp.md#the-recovery-code)).

**6.7. A temporary password MUST be stored as a password hash, used once and expire.** NIST [password verifiers](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) and ASVS [6.4.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md). API: [The temporary password](totp.md#the-temporary-password), 24 hours by default and 7 days at most.

**6.8. An app with a way to reach a person MUST send them a notice of every credential binding, removal, recovery and reset. Every app MUST show these events to the person at their next sign-in and record them in the security log.** NIST [notification](https://pages.nist.gov/800-63-4/sp800-63b.html#notification) requires the notice, and a person locked out cannot read a log. An app with no outbound channel says so in its documentation (section 13). API: [`Config.OnEvent`](totp.md#notifications), with the event kinds it lists, and the [security log](security-log.md).

**6.9. A secret MUST NOT travel into the admin channel.** A verb that creates a user returns a temporary password for the user to spend; a temporary password, setup token or certificate fingerprint travels out only, shown once.

**6.10. User, key and identity IDs MUST never be issued twice for the life of the store, across restores included.** Lineage and attribution records outlive the rows they name, so a reused ID lets a new key or user stand in for an old one. API: [IDs and key lineage](storage.md#ids-and-key-lineage); across a restore, the app keeps an off-host record of the highest ID issued and resumes above it.

## Secrets

**7.1. A stored secret MUST NOT reach the browser or an API answer. A read reports its state as `set`, `not_set` or `unreadable` (stored, but its seal will not open), in a `secrets` object keyed by field path.** A key may then replace a secret without ever reading one. A save answers whether it kept, replaced or cleared each one.

**7.2. A save MUST keep a secret its body omits, replace it with a non-empty string, and clear it only when its path is listed in `clear`.** An empty string, an unknown or required path in `clear`, and a field both set and cleared MUST be refused, and the whole save with them ([ASVS 16.5.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)).

**7.3. A secret MUST be bound to where it is sent: keeping it while changing its destination is person-only, and the destination MUST be checked again when the app connects.** A key that could redirect a credential could steal it (ASVS [13.2.4 and 13.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)). Credentialed requests MUST NOT follow a redirect to another host, and a connection test MUST use the stored destination, never one the caller supplies.

**7.4. Secrets at rest MUST be sealed with authenticated encryption under a key derived for their purpose, bound to the app, store, field and row, so a value copied elsewhere does not open.** ASVS [11.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md). API: [`access.Sealer.SealAtRest`](primitives.md#sealed-cookies) with a purpose that names the field and row; `cplieger/go/sealed` for the app's own values.

**7.5. The key file MUST be mode 0600 in a directory only the app's OS user can enter, MUST NOT be an environment value, and MUST NOT be inside any archive; the operator MUST back it up to a separate place.** A store copied without its key reveals no secret, and an archive is useless without it ([OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)). The key file is the app's one secret to keep: it opens the sealed values and, through its own purpose, the archives (section 8). Losing every copy of it loses every archive.

**7.6. A secret in memory MUST be a type that prints as `[redacted]` everywhere and is revealed only where it leaves the process.** A secret then cannot reach a log by accident. API: [`access.Secret` and `access.Hash`](primitives.md#secrets-and-hashes).

**7.7. Product configuration MUST NOT be read from the environment.** The environment holds only what the app needs before it is reachable: listen addresses, data paths, the key path and the socket path. A file or environment value MAY seed a setting once, through the save's own validation, and is never read again; the app MUST NOT expand environment references inside settings.

**7.8. A credential MUST NOT go in a URL's user information or a command's arguments.** Arguments are visible to every process on the host, and URLs reach logs (ASVS [14.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)). A URL setting MUST refuse user information and a credential-named query parameter.

**7.9. A new secret MUST be shown once and cleared from the page when its dialog closes and when the page is hidden.** It must never come back from the browser's back-forward cache (ASVS [14.3.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)).

**7.10. TLS SHOULD keep Go's default hybrid post-quantum key exchange, and a signed format the app defines SHOULD use ML-DSA.** Traffic recorded today can be decrypted once a large quantum computer exists.

## Archives, backup and restore

**8.1. An app MUST keep its accounts in access's own store file, apart from its product file.** A product reset then never locks the owner out.

**8.2. Every archive part MUST be encrypted at rest with authenticated encryption, under an archive key derived from the app's key file through its own purpose.** A MAC alone leaves an archive readable, and one derived key means the operator keeps one secret ([OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)). API: the key file's derived keys in `cplieger/go/sealed`.

**8.3. A restore MUST authenticate the manifest and the contents before staging anything, and MUST refuse an unexpected entry, a link, a repeat, trailing bytes, or contents larger than the sizes the archive declares.** An archive is untrusted input until its MAC checks out (ASVS [16.5.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)).

**8.4. Downloading an archive part that carries accounts data or sealed secrets MUST be person-only: an owner, a recent sign-in, over HTTPS.** It holds every credential hash and every sealed secret, so access to it follows least privilege (ASVS [13.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md) and [8.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)). A part with neither MAY be fetched by an `admin` key. An app MAY keep every download host-only.

**8.5. Backup now, verify and list MAY be `admin` key jobs. One backup or verify job MUST run at a time, a second request answering `409` naming the running job; retention MUST NOT delete the newest copy that passed verify; verify MUST only report, and repair MUST be host-only.** Repeated jobs must not fill storage or evict the good copy, and a key must not be able to change what verify found.

**8.6. Replacing the product file MUST be person-only or host-only. An online restore MUST stage and validate in full, drain writers, jobs and streams, swap atomically across a crash, and roll back on any failure until its restore hooks complete; an app that cannot do all of this MUST restore offline, with the server stopped.** Either mode is allowed; a half-done swap must never serve traffic.

**8.7. Installing accounts data MUST be host-only, and only while the accounts file will not open.** Replacing accounts is recovering identity itself, and a genuine old backup can bring back revoked keys, old passwords and spent codes. Before serving traffic after it, the app MUST end every session, trusted device and pending flow, and re-apply revocations and ID floors recorded outside the restored file.

**8.8. A format change MUST keep the whole old file as a copy before it resets anything, and the security log MUST NOT be treated as data that can be rebuilt.** API: [The security log](storage.md#the-security-log).

**8.9. The app's documentation MUST say that an archive taken before a removal still holds what was removed, and that a leaked secret is rotated first.** Removal never un-leaks a secret.

## The admin channel

**9.1. The app MUST have exactly one host-proven channel: a Unix socket inside its container, which no HTTP route reaches.** It must work when no sign-in does, and a leaked key or stolen session must not reach it. API: `cplieger/go/ownersock` for the transport, and [`account.OutOfBand`](primitives.md#guards) as the actor of every account action it runs, so each goes through access's validation, events and security log.

**9.2. The socket MUST sit in a directory of mode 0700 owned by the app's OS user, the socket file MUST be 0600, and the server MUST check each connection's kernel peer UID and close any other.** A directory check alone fails open when the directory is misconfigured; the peer check fails closed, and only the app's own OS user, its least privilege, reaches the channel (ASVS [13.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md), level 2). API: `ownersock` checks `SO_PEERCRED` on every accepted connection before reading a byte.

**9.3. access owns what each recovery verb does, who may run it and what it records; the app owns only the transport.** The verbs are: print the setup token, print the certificate fingerprint, issue a temporary password, reset a second factor, turn password sign-in back on, and the store verbs (status, verify, repair, restore, reset). Each refusal MUST run before the first write and name its fix. An app adds its own verbs under its own prefix.

**9.4. The app MUST NOT offer a setting, flag or environment value that turns authentication off.** ASVS [13.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md) forbids debug modes in production. access's `Config.Bypass` hook MUST be left unset in every build that is not a test ([Authenticator configuration](configuration.md#authenticator-configuration)).

**9.5. A verb MUST log its command and the account's ID, never a password or token, and answer an unexpected failure with a fixed message that points at the server log.**

## Logging and what errors carry

**10.1. A secret MUST NOT reach a log, an error, a startup summary, a metric, a trace or an HTTP answer, and an answer that returns configuration MUST carry `Cache-Control: no-store`.** ASVS [16.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md) and the [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) sheet. API: [`access.Secret`](primitives.md#secrets-and-hashes) prints `[redacted]`.

**10.2. An error, log line or status MUST name a rejected setting by its name and position, never its value; logs MUST NOT hold raw URLs, query strings, request bodies, stored bytes or the text of an error over stored bytes.** A driver fills its error text with connection strings and record data, and a valid one-line URL can still carry a secret. A security-log entry for a sign-in setting MAY carry the new value of a public identifier (an issuer, a client ID, a redirect URL, a relying-party ID), validated first and on one line.

**10.3. Clients MUST branch on an answer's `code` and `reason`, never its message; the answer to an unexpected failure MUST read "internal error", and the browser MUST NOT show raw server text.** API: `access.Error`, whose `Detail` is safe to show and whose cause is for the log only ([HTTP handlers](configuration.md#http-handlers)).

**10.4. Security events MUST go to access's security log, in the same transaction as the change, and the app's own security settings MUST be logged the same way.** A change and its record then commit together (ASVS [16.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)). API: the [security log](security-log.md) and [`Service.AppendLog`](security-log.md#app-entries).

**10.5. Every authentication outcome and every refused authorization MUST be recorded, with the method and the account's ID, across every pathway, and a lost record MUST be counted and alerted on.** ASVS [16.3.1 and 16.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md). API: `accesshttp`'s [`Config.Audit`](configuration.md#http-handlers) for its routes and [`gate.Config.Audit`](gate.md#the-audit) for the app's, each receiving an `access.AuditEvent`. The app sends them to a sink apart from the app's own storage and counts what it drops.

**10.6. `/metrics` MUST carry no user content, and its labels MUST come from fixed lists or operator-set names; `/healthz` MUST report a fixed reason and class per store, never a path or error text.** A free-form label or error text can carry a secret or a person's data to every scraper (ASVS [16.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)).

**10.7. Text from upstreams and child processes MUST be cleaned and rendered as text, never relayed raw to the browser or the info log.** `cplieger/go/textsafe` does the cleaning.

## The browser

**11.1. Every HTML answer MUST send `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'`, adding only what a screen needs, named in the app's docs. Every API answer MUST send `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.** No inline script or style. ASVS [3.4.3 and 3.4.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) and the [OWASP Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) sheet. API: `SecurityHeaders` with `WithCSP` in `cplieger/go/httpserver`.

**11.2. Untrusted HTML shown on the app's own origin MUST sit in a sandboxed iframe without `allow-same-origin`, under a per-route `Content-Security-Policy: sandbox`.** ASVS [3.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) names the CSP `sandbox` directive as a control against rendering content in the wrong context.

**11.3. Sign-in, setup and every cookie-authenticated write MUST prove it came from the app's own origin, by `Sec-Fetch-Site: same-origin` or an `Origin` that exactly matches a configured origin, and MUST be refused when it has neither.** The [OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) sheet names Fetch Metadata as a primary defence. A safe method MUST NOT change anything. Go's `http.CrossOriginProtection` lets through a request that carries neither header, and its `Origin` fallback compares hosts without the scheme, so the app adds the exact-origin check in front of it until access does. API: access runs `CrossOriginProtection` on every unsafe auth route and on every non-GET `gate.Session` and `gate.Scoped` row, refusing with `auth_cross_origin` ([The classes](gate.md#the-classes)).

**11.4. Credentialed cross-origin requests MUST be allowed only from an explicit list of trusted origins, and a private read MUST NOT be embeddable by another origin.** ASVS [3.4.2 and 3.5.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) (3.5.8 is level 3, adopted here).

**11.5. Every HTTPS answer MUST carry `Strict-Transport-Security` with a `max-age` of at least one year; every answer MUST carry `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` or stricter; every HTML answer SHOULD carry `Cross-Origin-Opener-Policy: same-origin`.** ASVS [3.4.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) except its subdomain clause (see section 13), ASVS [3.4.4 and 3.4.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md) and the [OWASP HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) sheet. `includeSubDomains` is the operator's to add, since only they know every subdomain is theirs. API: `SecurityHeaders` with `WithHSTS` in `cplieger/go/httpserver`, which sends `nosniff` and `strict-origin-when-cross-origin` by default.

**11.6. Every API and auth answer MUST carry `Cache-Control: no-store`.** API: `NoStore` in `cplieger/go/httpserver`.

**11.7. A server-supplied string MUST NOT be assigned to `location`; a return path MUST go through the app's own route parser, and a sign-in `next` value through access's check.** The [OWASP Unvalidated Redirects](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) sheet. API: [`access.ValidateRedirectURI`](primitives.md#guards), which answers `/` for anything but a safe relative path.

**11.8. A browser call that carries a credential MUST refuse to follow a redirect, and outbound calls that carry one MUST follow none to another host.** A followed 307 or 308 resends the body, a password included. API: `cplieger/go/httpclient`, whose clients follow same-host redirects only, or none; on the browser side, the app sets `redirect: "error"` on its own credential calls until access's client does.

**11.9. A return from a single sign-on step-up MUST reopen the form or confirmation the person started, empty, and MUST NOT run the action by itself; the URL MUST NOT carry anything the person typed or an action name.** ASVS [14.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md). API: the continuation in [`@cplieger/access`](../web/README.md), a nonce kept in `sessionStorage` and spent on read.

**11.10. Outbound requests MUST pass an SSRF guard, and every response body the app reads MUST be capped.** ASVS [1.3.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md) and the [OWASP SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) sheet. `cplieger/go/ssrf` and `io.LimitReader`.

## Outages and store failure

**12.1. The app MUST start whatever its configuration holds, and a broken setting MUST fail closed: no trusted proxy, only the valid allowlist entries, every host refused when none is valid.** A typo must never turn an allowlist into allow-all (ASVS [16.5.2 and 16.5.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)). The UI shows the bad value as a condition.

**12.2. While the accounts store cannot open, every route that needs a sign-in MUST answer 503 with a positive `Retry-After` and the host commands that repair it, the root MUST serve one static page saying the same, authentication MUST NOT succeed, and first setup MUST NOT reopen.** An outage must never weaken sign-in. API: access answers an accounts store failure in the gate as `503 auth_unavailable` with `Retry-After: 5` and counts no failed sign-in ([The classes](gate.md#the-classes)).

**12.3. While a product store cannot open, sign-in MUST keep working, the routes that read that store MUST answer `503 store_unavailable`, and a signed-in owner MAY restore it through the person-only path.**

**12.4. A read MUST NOT turn an error into absence: an empty list, a missing row or a clean report.**

**12.5. When the identity provider is down, an OIDC start MUST answer `auth_oidc_unavailable`, a failed discovery MUST NOT be cached, and owners MUST still sign in locally.** API: [An identity-provider outage](identity.md#an-identity-provider-outage).

**12.6. When the TOTP sealer key is gone, the code step MUST answer `503 auth_second_factor_unavailable` and count no failure; the way back is the recovery code or a reset on the admin channel.** API: [Rotating the TOTP sealer key](totp.md#rotating-the-totp-sealer-key).

## Where this standard departs from a published one

- **Recovery when everything is lost.** NIST lists no recovery method based on custody of the host. Rule 6.3 uses it because a self-hosted app often has no other independent channel, and whoever controls the host controls the app's data anyway.
- **The CSRF token.** NIST [session bindings](https://pages.nist.gov/800-63-4/sp800-63b.html#bindings) asks for a session-bound token in the body of each write. Rule 11.3 refuses any write without Fetch Metadata or an exact origin instead, which the [OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) sheet accepts as a primary defence, and adds no token to every form.
- **Notifications.** NIST [notification](https://pages.nist.gov/800-63-4/sp800-63b.html#notification) requires a notice outside the session. Rule 6.8 requires it only of an app that has an outbound channel, because adding a mail or push service to every app is outside their scope. An app without one MUST say in its docs that it does not meet that section.
- **The TOTP window.** access accepts one step either side of the current one today. Rule 1.16 asks for the current step only, which ASVS 6.5.5 requires.
- **The pepper.** NIST asks verifiers to key password hashes with a secret stored apart from them. access does not yet, and rule 1.5 forbids an app's own around access's hasher; the key file of rule 7.5 is the planned key.
- **The lock count.** access counts failures per trust context today, so one authenticator can take up to 200 failures before both contexts lock; rule 1.17 asks for no more than 100.
- **Ending another session.** ASVS 7.5.2 asks for a fresh proof before ending a session. access ends any one session with a session alone today; rule 2.8 asks for a recent sign-in for any session but the presented one.
- **HSTS on subdomains.** ASVS 3.4.1 asks a level 2 app to send `includeSubDomains`. Rule 11.5 leaves it to the operator, because an app cannot know that every host under its name serves HTTPS, and a wrong `includeSubDomains` locks those hosts out for the whole `max-age`.
- **The break-glass certificate.** Rule 5.2's self-signed certificate is trusted by comparing its fingerprint, not by a certificate authority. Its residual risk is stated in the rule.

## Reviewer checklist

Tick each line for the app under review. A line that cannot be ticked is a finding.

- [ ] 1.1 No sign-in, session, step-up, second factor or security log of the app's own.
- [ ] 1.2 `SingleOwnerPolicy` for one person, `RolePolicy` for many.
- [ ] 1.3 No SMS, email codes, emailed links or security questions.
- [ ] 1.4 Second factor required of every account from first start; TOTP wired; every admin keeps TOTP or a saved recovery code beside any passkey; `DisableTOTP` false.
- [ ] 1.5 access's hasher at its defaults or stronger; app name in `ForbiddenWords`.
- [ ] 1.6 One hash budget per process, sized with the host's other apps.
- [ ] 1.7 No account-existence oracle; registration off unless needed.
- [ ] 1.8 Names compared and refused as access does.
- [ ] 1.9 Passkey RP ID is a domain, exact `https` origins.
- [ ] 1.10 to 1.12 OIDC by code flow with PKCE; link by `iss` and `sub`; fresh sign-in for link and step-up; admission by a provider claim.
- [ ] 1.13 At least one enabled owner.
- [ ] 1.14 Single sign-on mode declared, changed by an owner or the host only.
- [ ] 1.15 Last usable method cannot be removed.
- [ ] 1.16 TOTP code accepted once, current step only (access's gap until its fix); host clock on NTP.
- [ ] 1.17 Failures counted before compare; lock at no more than 100 across trust contexts (access's gap until its fix); no counter of the app's own.
- [ ] 2.1 to 2.3 access's cookie under `PostureSecure`, a name of the app's own (never `auth_session`), a host name of the app's own behind its proxy, `SameSite=Lax`; no `Cookie` header logged or relayed.
- [ ] 2.4 1 hour idle and 24 hours, or a documented longer limit; a value above 30 days refused at save.
- [ ] 2.5 Single sign-on sessions re-sign in at the provider within 24 hours.
- [ ] 2.6 `MaxSessionsPerUser` set to 50.
- [ ] 2.7 New token on every sign-in and step-up.
- [ ] 2.8 Sessions listable by their owner; ending any but the presented one needs a recent sign-in (access's gap until its fix for one session); ending the others offered after any factor change, reset or recovery.
- [ ] 2.9 Disabling an account ends its sessions and keys.
- [ ] 2.10 Polling is passive; streams end with their credential.
- [ ] 3.1 and 3.2 access's keys, Bearer header only.
- [ ] 3.3 One `read` < `operate` < `admin` lattice in `gate.Config.Allow`.
- [ ] 3.4 `CreateKeysScope` and `ManageUsersScope` empty.
- [ ] 3.5 No key minted for another user, on any channel.
- [ ] 3.6 Compromised keys revoked, never rotated.
- [ ] 3.7 Cookie and key on one request refused.
- [ ] 3.8 Key-authorized writes re-checked in their transaction.
- [ ] 3.9 and 3.10 Uniform key refusals; no key lockout; every refusal audited.
- [ ] 3.11 Streams deliver per event at the key's scope; relayed `accounts` events filtered by access's read rules.
- [ ] 3.12 Offboarding revokes the person's keys; user list shows keys.
- [ ] 4.1 to 4.3 Every route declared key, person-only or host-only; the person-only list covered; keys refused with 403 before any effect.
- [ ] 4.4 Recent-sign-in window at most 10 minutes.
- [ ] 4.5 Trusted proxies and host allowlist are owner-only in-app settings; trust-all refused.
- [ ] 4.6 Keys replace secrets, never read them.
- [ ] 4.7 Security log readable by admins only, own entries for users.
- [ ] 4.8 Untrusted jobs under a separate OS user; shell behind a fresh full sign-in.
- [ ] 5.1 `PostureSecure` only; no credential over plain HTTP.
- [ ] 5.2 Own port serves HTTPS with a kept self-signed certificate; fingerprint printed by a host command; break-glass sign-in by password with TOTP or a saved recovery code; its IP literals admitted by the `Host` check.
- [ ] 5.3 First setup always takes the setup token.
- [ ] 5.4 `Host` checked on every listener, the listener's own IP literals admitted; forwarding headers from trusted proxies only; public URLs from configuration.
- [ ] 5.5 `HTTPS` set on every route that carries a secret.
- [ ] 6.1 No recovery links or security questions.
- [ ] 6.2 Recovery over HTTP takes a recovery code plus a bound authenticator.
- [ ] 6.3 and 6.4 Total loss recovered only on the admin channel; no admin temporary password, relink, factor reset or chosen password over HTTP.
- [ ] 6.5 to 6.7 Reset grants independent and single-use; recovery codes and temporary passwords hashed, throttled, expiring.
- [ ] 6.8 Credential events notified where a channel exists, shown at next sign-in, logged.
- [ ] 6.9 No secret travels into the admin channel.
- [ ] 6.10 IDs never reissued, across restores.
- [ ] 7.1 and 7.2 Secrets reported as `set`, `not_set`, `unreadable`; cleared only through `clear`.
- [ ] 7.3 Retargeting a secret is person-only; destination checked at connect.
- [ ] 7.4 and 7.5 Secrets sealed per purpose and row; key file 0600 in 0700, never in the environment or an archive, backed up apart.
- [ ] 7.6 Secrets held as redacting types.
- [ ] 7.7 and 7.8 No product configuration from the environment; no credential in a URL or argv.
- [ ] 7.9 New secrets shown once and cleared.
- [ ] 8.1 Accounts in their own store file.
- [ ] 8.2 and 8.3 Every archive part encrypted under the derived archive key; manifest and contents authenticated before staging.
- [ ] 8.4 Accounts and sealed-secret parts downloaded by an owner only.
- [ ] 8.5 One job at a time; newest verified copy kept; repair host-only.
- [ ] 8.6 Online restore staged, drained, atomic and rolled back, or offline.
- [ ] 8.7 Accounts installed by the host only; sessions and flows ended after.
- [ ] 8.8 and 8.9 Old file kept on format change; docs say archives keep removed content.
- [ ] 9.1 and 9.2 One admin socket, 0700 and 0600, peer UID checked.
- [ ] 9.3 Recovery verbs run through access; refusals before any write.
- [ ] 9.4 `Bypass` unset outside tests; no switch that turns authentication off.
- [ ] 9.5 Verbs log no secret.
- [ ] 10.1 and 10.2 No secret, setting value, raw URL or stored bytes in logs, errors or answers.
- [ ] 10.3 Clients branch on `code` and `reason`.
- [ ] 10.4 and 10.5 Security events in the security log; every outcome audited; drops counted.
- [ ] 10.6 and 10.7 Metrics and health carry no user content; upstream text cleaned.
- [ ] 11.1 and 11.2 The CSP above; untrusted HTML sandboxed.
- [ ] 11.3 Cookie-authenticated writes need Fetch Metadata or an exact origin.
- [ ] 11.4 Credentialed CORS only from listed origins.
- [ ] 11.5 and 11.6 HSTS of a year or more, `nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` or stricter, `no-store`.
- [ ] 11.7 and 11.8 No server string in `location`; credential calls follow no redirect.
- [ ] 11.9 Step-up returns reopen the form empty.
- [ ] 11.10 SSRF guard and capped bodies.
- [ ] 12.1 Boot never fails on configuration; broken settings fail closed.
- [ ] 12.2 and 12.3 Accounts outage blocks sign-in and setup; product outage keeps sign-in.
- [ ] 12.4 No error read as absence.
- [ ] 12.5 and 12.6 Provider and sealer outages answered with their codes; owners sign in locally.
