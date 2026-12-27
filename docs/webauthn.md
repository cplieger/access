# Passkeys

The `webauthn` package is a [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) relying party written on Go's standard library, its CBOR decoder and COSE key parser included. You configure it and wire it into `account`, whose operations run passkey registration, sign-in and step-up. This page explains how a ceremony checks the browser's origin, what registration and sign-in check, where access departs from the specification, and which errors you can branch on. Read it before you wire passkeys.

## The relying party

`webauthn.New` takes an `RPConfig` with an `ID`, a `DisplayName`, and optionally `Origins` or `AllowSubdomains`, and returns a `*RelyingParty`. `ID()` reports the relying-party ID it was built with. `webauthn.Method(current)` wires it into `account.Config.Passkeys`, where `current` answers the relying party each operation runs on ([Configuration](configuration.md)).

`ValidateRPID` decides whether a value can be a relying-party ID, a valid domain in the [WHATWG URL](https://url.spec.whatwg.org/#valid-domain) sense spelled in lowercase:

- at most 253 bytes, with no scheme, port, path, query or fragment, and not an IP address;
- labels of 1 to 63 lowercase letters, digits and hyphens, none starting or ending with a hyphen, and none with hyphens in both its third and fourth places unless it starts with `xn--`, so `ab--cd.example` and `exa_mple.com` are refused;
- a last label that is not a number, so `example.123`, `example.0x1` and `example.0x` are refused, since a browser reads each as an IPv4 address;
- a single label only as `localhost`.

An `xn--` label is accepted as written and not decoded, the one place access admits more than WHATWG's strict rule; a wrong one fails at the browser. Every refusal matches `ErrIllegalRPID` and states its reason. `New` refuses an empty ID, and an illegal one with the same `ErrIllegalRPID` error.

## The origin a ceremony expects

A ceremony expects the origin it was begun at: the request's page origin, `account.Client.Origin`, which the `account` begin operation reads from the `Client` you pass, the same origin a passkey offer reads. `accesshttp` builds it from the request's Host and transport: `https://` and the Host, or `http://` for a loopback page served over plain HTTP that your resolver marks secure. The `origin` member of the response's client data must then equal that origin's serialization, `access.Origin.String()`, byte for byte, so you never list the expected origins in advance. A response made at another origin is refused, even one your origin policy also admits.

A reverse proxy must therefore pass the browser's Host unchanged, its port included. A proxy that rewrites the Host or drops a non-default port gives the request another page origin than the browser's: no passkey is offered there, and `accesshttp`'s passkey begins refuse the browser's request with 403 `auth_cross_origin`, since a begin whose `Origin` header names another page than the request's page origin is refused before `account` runs. A client that sends no `Origin` header begins at the page origin, and its finish fails when its client data names another origin. A begin needs no `Origin` header.

`access.ParseOrigin` refuses rather than repairs. It folds ASCII case and drops a default port, as a browser does when it serializes an origin, so `String()` is the form the client data carries. It refuses a trailing dot, an empty label and a non-ASCII host, each with its own `access.OriginRejection`.

It refuses as malformed a host that is neither a hostname nor an IP address. A hostname is dot-separated labels of letters, digits, `-` and `_`, and its last label is not a number, because a browser reads such a host as an IPv4 address. An IP address has no zone and is spelled as a browser serializes it, so `[::ffff:102:304]` is accepted and `[::ffff:1.2.3.4]` is refused. An invalid port, a path other than `/`, a query, a fragment, user information and any scheme other than `http` or `https` are malformed too. The error is an `*access.OriginError`.

## The origin policy

`CheckOrigin` runs at every begin, and again at every finish on the origin the ceremony began at, so an origin the policy no longer accepts fails the finish. It applies the host rule first, then the origin set.

The host rule:

- The scheme must be `https`, or `http` for `localhost`, the specification's exception.
- The host must be a domain, never an IP address, equal to the relying-party ID or a subdomain of it. The subdomain test requires the separating dot, so `evilexample.com` is not under `example.com`.
- The port is carried into the bound origin, so a response declaring another port fails at the finish step.

The origin set, which an origin that passes the host rule must also be in:

- By default, with `Origins` empty and `AllowSubdomains` false, only the relying party's exact origin: `https://<ID>` on the default port, plus `http://localhost` when the ID is `localhost`. A sibling host under the ID, or the ID on another port, is refused with `access.OriginRejectNotAllowlisted`. The [WebAuthn specification](https://www.w3.org/TR/webauthn-3/#sctn-validating-origin) recommends restricting origins this way.
- `Origins` replaces that set with your exact list, described below.
- `AllowSubdomains` widens it to every subdomain and port of the ID. Use it only when every host under the ID is yours, because any of them that can run script can then start a ceremony for your accounts.

## Listing origins with Origins

Set `RPConfig.Origins` when your service answers on an origin other than `https://<ID>`, such as a subdomain, a non-default port behind a proxy, or several hosts. An origin must then pass the host rule and also equal one listed origin on scheme, host and port, compared in `access.ParseOrigin`'s form. A miss is `access.OriginRejectNotAllowlisted`.

`New` parses every entry. When an entry is not a usable origin, or the host rule would refuse it, `New` refuses the relying party with an `*OriginsError` that names the entry, its index and the reason, so a list never widens the host rule. `New` also refuses `Origins` and `AllowSubdomains` set together.

## Running a ceremony

`account` runs every ceremony through the operation set `Method` builds. An app holding a `*RelyingParty` configures it, passes `Method` the `current` func that returns it, and runs no ceremony with it. Each begin operation takes the request's `account.Client`, binds the ceremony to its page origin, and answers an `account.PendingCeremony`. The begins are `PasskeyLoginBegin` for a sign-in, `PasskeyRegisterBegin` to add a passkey, `StepUpPasskeyBegin` for a step-up, and the setup, registration, pending-enrolment, set-credential and second-factor begins.

Its `Options` are the WebAuthn dictionary of section 5.1 for the browser, and its `ID` names the ceremony for five minutes. A ceremony holds a 32-byte random challenge, the time it was issued, the origin and the relying-party ID. A ceremony for a known user also holds its user handle and, for a step-up, the user's credential IDs. A user handle outside 1 to 64 bytes is refused. A ceremony finishes only under the relying-party ID it was begun under: once `current` answers a relying party with another ID, its finish is `access.ErrCeremonyInvalid`, whatever the response hashed.

A sign-in's ceremony is sealed into its `ID` under a key only that process holds, with digests of its relying-party ID and origin, so the begin keeps nothing. A flood of begins cannot void a sign-in ceremony already handed out, and a restart voids every one begun before it. It finishes only at the page origin it began at.

A finish uses the `ID` once its assertion verifies inside the ceremony's five minutes and the user has a free use, before `account` records the passkey's new sign count and flags. A finish refused before that leaves the `ID` open for another try, and a failed write of that record after it does not. A key seals the ceremonies begun in its first five minutes. `account` keeps each use with that key and drops both five minutes later, so a used `ID` never opens unused again, whatever the clock does.

One user holds at most 100 uses at a time. Past that, the user's next finish answers a `*ratelimit.RefusedError` (`rate_limited`, 429) and leaves the ceremony open. Its `RetryAfter` is when the key holding that user's oldest uses goes, at most ten minutes away. That can be after the ceremony expires, so a retry may need a new begin. Every other ceremony is an in-memory entry `account` keeps ([In-flight entries](configuration.md#in-flight-entries)).

One sign-in begin serves the passkey dialog and the autofill form of sign-in (conditional mediation) alike, since the page chooses the mediation when it calls the browser.

A browser runs a ceremony only on a host that is the relying-party ID or a name under it (WebAuthn Level 3, RP ID), and the relying party accepts only the origins its `RPConfig` lists (by default its own exact origin). `account` offers a passkey only where both hold, by the same `CheckOrigin` every ceremony start makes on the same page origin: `State.Passkeys`, `Methods.PasskeysAvailable` and `Service.RelyingParty`'s ok are false, and a pending sign-in's `Methods` and `Methods.StepUp` leave out `passkey`, unless the request is secure and its page origin, `Client.Origin`, passes it: `https://` and the request's Host, or `http://` for a loopback page served over plain HTTP that your resolver marks secure. A forwarding header never makes a request secure by itself; only your `ClientAddr` resolver does. A host that is an IP address or ends in a dot never does. The step-up asks the signed-in user for one of their own passkeys, and refuses a user who holds none.

A ceremony begun to add a passkey or to step up, a step-up's ceremony sent as a second-factor proof included, finishes only on the session that began it, as a TOTP enrolment does. On any other session, even one of the same user, its finish is `access.ErrCeremonyInvalid` and spends the ceremony: no passkey is stored, no assertion is verified, so the credential's sign count stays as it was, and neither session is rotated. The session that began it begins again, and a ceremony begun on a session that is then revoked can no longer finish.

The user verified in answer to a ceremony no earlier than its challenge was issued, so that time, not the response's arrival, is the passkey's sign-in time (WebAuthn section 13.4.3). Every session a passkey ceremony signs in carries it as its `AuthTime`, a passkey step-up, a full sign-in, rotates the session's `AuthTime` and `StepUpTime` to it, and a sign-in is never refused for it: its session reads as not recent once the time leaves `Rules.RecentAuth`. A step-up, and a step-up's ceremony sent as a second-factor proof, whose challenge was issued longer than `Rules.RecentAuth` ago answers `access.ErrCeremonyInvalid` and spends the ceremony, storing and rotating nothing; the user begins again. Under the default 10-minute window a five-minute ceremony never reaches it.

A registration's finish stores the new passkey under a name that repeats none of the user's existing names. A known passkey provider is named from its AAGUID, such as `Chrome on Mac`, numbered from the second passkey of that provider (`Chrome on Mac 2`), and every other passkey is numbered, from `Passkey 1`.

The provider names come from the [passkey authenticator AAGUID list](https://github.com/passkeydeveloper/passkey-authenticator-aaguids), which the passkey developer community maintains. The package ships a copy, adds three authenticators the list lacks, and reads nothing over the network. A monthly job proposes a pull request when the list changes, and each copy names the commit of the list it came from.

A sign-in's or step-up's finish verifies the assertion with no store access of its own: `account` finds the credential for it, then records the custody in one transaction: it keeps the larger of the stored and the new sign count, sets the clone warning when the new count is not above the one stored at that moment, keeps a warning already stored, and stores the new flags and time, so two concurrent sign-ins never lower the count, clear a warning or hide a repeated count. The assertion names the credential record it verified against, and the transaction that writes the session, the rotated step-up session or a second step's session writes it only while that record is still stored for the user under the relying party's ID, with the same credential ID and public key. A passkey removed in between, by the user or by an administrator's recovery that also ends every session, answers `access.ErrUnknownCredential` and signs no one in. A step-up's assertion sent as a second-factor proof writes its custody in the transaction of the change it authorises, under the same check, so a refused change leaves the sign count as it was.

A change a session authorises to the user's authenticators commits only while the user is enabled and the session is still stored, with the token it presented, within its idle and absolute limits. Otherwise it answers `account.ErrSessionGone` and stores no change. A passkey add's finish has taken its ceremony by then ([Ceremony lifetime and retries](#ceremony-lifetime-and-retries)). These changes are adding or removing a passkey, removing TOTP, enrolling TOTP and replacing the recovery code.

A passkey add's finish checks again, in its own transaction, the second factor its begin proved, while the user holds one. A begin that took no proof, because the user then held none, answers `account.ErrSecondFactorProofRequired` when the user has bound a second factor since. So does a proof that no longer stands: the proving passkey removed, or the TOTP record the code matched removed or enrolled again. A proving passkey the rules no longer allow answers `account.ErrPasskeysUnavailable`. Each stores nothing, and the add begins again with a current proof ([Ceremony lifetime and retries](#ceremony-lifetime-and-retries)).

A user who holds no second factor any more needs no proof, as at a begin: whoever holds the live session is the user. Ending a stolen session is then the removal's opt-in `EndOtherSessions`, below.

Removing a passkey (`RemovePasskey`, `authPasskeyRemove`) can remove and end all other sessions: with `account.Removal.EndOtherSessions` (`end_other_sessions` in the body, `{ endOtherSessions: true }` in the client) the write that deletes the passkey also ends every other session of the user, so either both happen or neither does, and the session that removed it stays signed in. `RemoveTOTP` takes the same option.

### Ceremony lifetime and retries

Each ceremony ID is used once. The finish that takes a ceremony removes it, whatever the finish then answers, so after its refusal the user begins again. A finish takes only a ceremony begun for its own kind of finish: one begun for another kind stays in place, and the finish answers `access.ErrCeremonyInvalid`.

A refusal before the finish takes the ceremony leaves a live one usable. The HTTP routes check the body first ([JSON request bodies](configuration.md#json-request-bodies)). A passkey add's finish also checks the transport, the session's recent sign-in and that passkeys are wired before it takes the ceremony.

A store error after the finish's change was staged follows [storage rule 10](storage.md#the-contract-rules).

## The algorithms offered

Registration offers these COSE algorithms, in this order, so an authenticator that supports a post-quantum one creates a post-quantum credential and every other one still registers on a classical algorithm:

| Algorithm | COSE `alg` | Key |
| --- | --- | --- |
| ML-DSA-44 | -48 | AKP, RFC 9964 |
| ML-DSA-65 | -49 | AKP, RFC 9964 |
| ML-DSA-87 | -50 | AKP, RFC 9964 |
| EdDSA, Ed25519 only | -8 | OKP, RFC 9053 |
| ES256, P-256 | -7 | EC2, RFC 9053 |
| RS256, a modulus of 2048 to 4096 bits | -257 | RSA, RFC 8812 |

A credential key on any other algorithm or curve is refused. The fully specified identifiers of RFC 9864, -19 (Ed25519) and -9 (ESP256), are not offered: authenticators send -8 and -7. Each key must hold exactly its algorithm's COSE labels, as section 6.5.1 requires, so a key carrying a private member or any other extra label is refused. An EC2 key must be an uncompressed point on the curve.

## What registration checks

A registration's finish follows the registration steps of WebAuthn section 7.1:

- the ceremony was begun as a registration for the finishing user, under the finishing relying party's ID, and has not expired;
- the response is at most 64 KiB, its `rawId` is 1 to 1023 bytes of unpadded base64url, and its `id` is exactly that encoding of `rawId`;
- the client data has the type `webauthn.create`, the ceremony's challenge and its origin, and reports no cross-origin frame;
- the authenticator data names the relying-party ID's hash, reports the user present and verified, and attests a credential whose ID is `rawId` and whose key is one of the algorithms above. A backup state without backup eligibility is refused, here and at sign-in;
- the attestation is `none` or self attestation, `packed` with no certificate chain and a signature by the new credential's own key. Every other format, and `packed` with a certificate chain, is refused. No attestation is trusted and no metadata service is consulted: under the default conveyance the browser sends `none` or self attestation;
- a credential the client's `credProps` output reports as not discoverable is `access.ErrNotDiscoverable`.

Registration asks for a discoverable credential, sending `residentKey: "required"` and, for older clients that read only the earlier member, `requireResidentKey: true`, and it requires user verification. An authenticator that reports no `credProps` output is accepted, and the check reads the client extension results, so forward them from the browser for it to work.

The record keeps the credential ID, the key's bytes as received, the 16-byte AAGUID from the authenticator data, the sign count, the flags octet, the transports and the attachment. Up to 8 transports are kept, each 1 to 32 bytes with no comma; an attachment other than `platform` or `cross-platform` is stored empty. The passkey list (`PasskeyView`) answers them as `transports`, in the order the client reported them, and `attachment`, each left out when the client reported none. Under WebAuthn Level 3 the browser no longer zeroes the AAGUID under `none` conveyance, but nothing attests it. Your store's `CreatePasskey` refuses a credential ID already registered to any user.

## What sign-in checks

A sign-in's and a step-up's finish follow the assertion steps of WebAuthn section 7.2:

- the ceremony was begun as a sign-in or a step-up, under the finishing relying party's ID, and has not expired, and a step-up's ceremony was begun for the signed-in user;
- a sign-in's `userHandle` is required, names the account, and that account holds the credential `rawId` names; a step-up's credential is one the ceremony allowed and the user still holds. Anything else is `access.ErrUnknownCredential`. A step-up's `userHandle`, when sent, must be the user's;
- the client data has the type `webauthn.get`, the ceremony's challenge and its origin;
- the authenticator data names the relying-party ID's hash, reports the user present and verified, attests no new credential, and reports the same backup eligibility as the stored flags octet, so a store that dropped the octet fails here;
- the signature verifies under the stored key, parsed again by the rules above at every sign-in;
- a sign count that does not rise above the one stored when the custody is recorded, when either count is non-zero, sets the stored passkey's clone warning, which stays set. A sign-in's `account.SignedIn.CloneWarning`, a second step's included, reports the passkey's warning as recorded, so it stays true once set. The warning is advisory and the sign-in succeeds: an authenticator that keeps no count, or two sign-ins processed at once, also repeat a count (WebAuthn section 6.1.1).

## Strict response checks

Each response is read so that it has one meaning:

- JSON member names match exactly, case included, a duplicate member at any level is refused, and so is invalid UTF-8. Members access does not read are ignored, because the response forms grow. The client data is at most 4 KiB, and a leading byte order mark is dropped before it is parsed.
- The challenge must be the unpadded base64url of the ceremony's challenge, compared in constant time, so a padded or standard-alphabet copy is refused. `rawId`, `id` and `userHandle` must be unpadded too. The other binary members, the client data, the attestation object, the authenticator data and the signature, are accepted with trailing `=` padding, which some clients send.
- CBOR is read by a bounded decoder: a declared length past the input is refused before anything is allocated, and so are indefinite lengths, tags, integers outside the signed 64-bit range (`int64`), map keys other than integers and text, duplicate map keys, invalid UTF-8, more than 4 levels of nesting, more than 256 items, and more than 64 KiB. Anything left over after the attestation object, the authenticator data or the credential key is refused.

## Where access departs from the specification

- **CBOR's canonical form.** WebAuthn section 2.4 says a relying party SHOULD refuse CBOR not in the CTAP2 canonical form, shortest integers and lengths with map keys in length-first order. access refuses duplicate map keys, the other half of that rule, but does not check the encoding's form: it stores and verifies the bytes as received and compares decoded values, so a loose encoding still has one reading, and refusing it would refuse a working authenticator.
- **RSA's leading zero.** RFC 8230 section 4 forbids a leading zero byte in an RSA key's modulus or exponent. access reads each as the integer it encodes and accepts the zero, for the same reason.
- **Extension outputs.** WebAuthn sections 7.1 and 7.2 allow a relying party to ignore client extension outputs it did not request, or to refuse the response. access reads only `credProps.rk` at registration and ignores every other output, at registration and at sign-in. Authenticator extension outputs are checked to be well-formed CBOR and not read.

## Errors you can branch on

- `access.ErrUnknownCredential` reports a sign-in with a passkey you deleted on the server, or one the account does not hold, also when it was deleted after the assertion verified. Use it to tell the client to forget that passkey. It wraps nothing.
- `access.ErrNotDiscoverable` reports a registration that cannot be used to sign in.
- `access.ErrCeremonyInvalid` reports a ceremony that is unknown, past its five minutes, or begun for another kind of finish, for another user, on another session or under another relying-party ID, and a step-up or second-factor proof whose challenge was issued outside `Rules.RecentAuth`. [Ceremony lifetime and retries](#ceremony-lifetime-and-retries) says when a refusal spends the ceremony.
- `access.ErrPasskeyResponseTooLarge` reports a response over `access.MaxPasskeyResponseBytes`, 64 KiB.
- `*access.OriginError` reports a refused origin, and its `Reason` field names why.
- A store failure in the lookup or the custody write matches `access.ErrAuthBackend`.

## Keeping the credential manager in step

`account.Service.WebAuthnSignals` answers, as the passkey engine encodes them, the WebAuthn Signal API payloads a client sends to keep a password manager's passkey list in step with the server. An empty accepted-credential list tells the credential manager to remove every passkey for the account, so it always serializes as `[]` and never as `null`.
