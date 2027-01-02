# Security standard for our own apps

This page binds the apps of this account that are built on `cplieger/access`, on top of the [security standard for apps built on access](app-security-standard.md). It has the rules that are not about signing in: certificates and ports, secrets, backups, the channel on the server, logs, pages and outages. For an app of somebody else, each MUST of this page is a SHOULD and each MUST NOT a SHOULD NOT, where the app does what the rule is about. It may depart from one, and then writes the reason into its own security documentation.

Both pages share one series of numbers, so a number that you miss here is over there. So are the meaning of MUST, SHOULD and MAY, the short names of the published standards, section 13 with the departures, and [the list of all rules](app-security-standard.md#all-the-rules-in-one-list).

## Contents

- Section 4: [Who may do what](#who-may-do-what)
- Section 5: [HTTPS and first setup](#https-and-first-setup)
- Section 7: [Secrets](#secrets)
- Section 8: [Backup and restore](#backup-and-restore)
- Section 10: [Logging and what errors carry](#logging-and-what-errors-carry)
- Section 11: [The browser](#the-browser)
- Section 12: [Outages and store failure](#outages-and-store-failure)

## Who may do what

**4.8. An app that gives people a terminal or runs programs on its host MUST ask for the right `commands` before it opens one, starts one or passes input to it, and MUST NOT ask for a second sign-in there.** A right of the app's own with the same warning serves as well. The sign-in keeps strangers out. It is no wall between the owner and the programs they start, and asking again in the middle of the work would drive people to switch the sign-in off. [ASVS 8.4.2][asvs-8] and [13.2.2][asvs-13] ask for more (section 13).

- What such a program does to the app's own container is the owner's part. The app's documentation MUST say that whoever has this right can read and change everything the app can.
- Every route by which the caller decides what runs, or with what input, is an execution route (rule 4.1). A fixed operation of the app, such as checking a store, keeps the right of its own rule.
- An app MAY run such programs as an OS user of their own. That user MUST then not be able to open the key file (rule 7.5).

API: [`access.RightCommands`](configuration.md#rights).

**4.9. An app that lends credentials to its runner MUST list every one in its security documentation. Each MUST have the narrowest scope and the shortest life the upstream offers. Each MUST be handed out for one request, through a broker whose credentials the runner cannot find out, and an admin MUST be able to revoke it at any time.**

- The documentation MUST say that every job the runner starts can read a lent credential, since a job is code of the runner's OS user. So a raw credential MUST go only to a job that is trusted with all it can do.
- Where jobs differ in what they may use, one of three MUST hold: the broker does the operation itself, the jobs run apart, each under an OS user of its own with its own grant, or the credential is not lent.
- Each loan MUST be recorded with its job, the principal that started the job, the upstream account and the end of the loan.

The broker is the socket of rule 9.1.

**4.10. A feature that reads or writes files of the host for a person MUST be confined to a root, or run as the runner's OS user. A list of forbidden paths alone MUST NOT be the control, since it misses a link or a new path.** The root MUST NOT hold the app's own data (stores, caches, state, logs and locks, rule 7.11), its key material (rules 5.2 and 7.5), the socket directory, the backup folder (rule 8.10), the certificate of rule 5.2's authority, which the proxy trusts, `/proc`, or a mount of any of them. API: Go's [`os.Root`](https://pkg.go.dev/os#Root), which does not stop a bind mount or `/proc` inside the root, an `openat2` root with `RESOLVE_BENEATH` and `RESOLVE_NO_XDEV`, or a separate mount.

## HTTPS and first setup

**5.2. Every app MUST serve two ports, always: an HTTPS port and an HTTP port. The HTTPS port MUST serve from the first start, so the first setup is HTTPS. The HTTP port MUST serve only what this rule lists.** `OpenPorts` in `cplieger/go/httpserver` does most of it ([The two-port listener](https://github.com/cplieger/go/blob/dev/httpserver/docs/listener.md)). Section 13 states the departures.

**The way in when everything else is down.** While the proxy is down, or before there is one, an admin opens `https://<address>:<HTTPS port>`, accepts the browser's warning once and signs in with a password. TOTP is asked while the setting of rule 1.4 is on, and of whoever enrolled it. A saved recovery code does in its place, and a new TOTP is then enrolled. A passkey does not work there, since a browser takes none for an IP address, so every owner keeps a password (rule 1.4). That is the only break-glass path.

- A host command MUST print, whenever it is asked, the SHA-256 fingerprints of the root and of the serving certificate the app serves now.
- The app's documentation gives the URL in full. It tells the admin to compare the fingerprint of the serving certificate in the browser with the printed one before they type a password or a setup token, and again after each new certificate. Otherwise somebody in the same network can stand between. The root's fingerprint in the browser proves nothing, since the root's certificate is public and a stranger can send it too ([RFC 8446][rfc8446]).
- Apps that do not trust each other MUST NOT share this IP address (rule 2.2).

**The root and the serving certificate.** The serving certificate MUST be signed by a local root, a certificate authority of the app's own. The app makes the root, with a long life, only when there is none, and keeps it, so the root's fingerprint stays the same.

- The keys of both are key material. The app MUST create and check them as rule 7.5 says of the key file, and keep them beside it, the check at the start of an app that runs untrusted code included. `OpenCerts` only logs a key or a folder that others can reach, and uses it. So the app itself reports it as the warning condition of rule 7.11, and makes that check at the start. The root's key MUST be in no backup the app makes (rule 8.2). The documentation tells the operator to save it apart from the data. Losing it costs one rotation.
- The root MUST NOT be added to the trust store of a device or a browser, since it signs whatever names the app is configured with. A client trusts it only for its calls to this app.
- The app MUST write the root's certificate, its public part, to a delivery path (rule 7.11) that the proxy and local clients can read, and they verify against that file. The app refuses a link at that folder before it calls `OpenCerts`, which follows one.
- The serving certificate MUST carry a fixed name that the app documents, such as its own name, the loopback addresses, `localhost`, and every name and address of the host allowlist (rule 4.5). The proxy verifies the fixed name, so its check never depends on the address it dials. An address that is not listed meets a name mismatch ([RFC 9525, 6.4][rfc9525-64]), which the admin passes only after comparing the fingerprint.
- The app MUST issue a new serving certificate while it runs, whenever the list changes and before the old one ends, earlier than any clock of two hosts can differ, and MUST serve it from the next handshake without dropping a connection. Its life is short, so that this is routine.
- In the root's final window the app MUST warn with a log line and a metric, early enough to plan a change. It MUST NOT replace the root itself, since the proxy has to trust the new one first. Two host commands do it (rule 9.3): `<app> admin stage-root` makes a second root beside the live one and prints its fingerprint. The operator compares it and points the proxy's trust at the new one. Then `<app> admin activate-root <fingerprint>` makes the one with that fingerprint the live one. The fingerprint of a new root MUST be checked by another way than the connection it protects, before it is trusted. Each refusal is worded by the `Reason()` of its `*RootRefusalError`.

**A certificate from another program,** such as certbot, MAY be served as well. An owner alone MUST name its two files, after a recent sign-in, since the pair decides what every browser trusts and a refusal tells which files the machine has.

- The app follows each path through its links, because certbot hands out links, and judges the file at the end. What rules 7.5 and 7.11 say of links, owners and modes does not hold for these two files. The app warns when everybody on the machine can read the key.
- A pair that cannot be used MUST be shown as a condition and MUST NOT stop the start, and the last good one stays in use.
- The app's own certificate MUST stay the one for the bare address and for every name the pair does not hold, so the way in above never depends on a renewal.

API: `CertConfig.Files` and `Certs.UseFiles` ([A certificate from outside](https://github.com/cplieger/go/blob/dev/httpserver/docs/listener.md#a-certificate-from-outside)).

**The HTTP port serves four things, and nothing else:**

1. A request from a proxy in the trusted set that runs on the app's own host (rule 4.5), so the plain hop never leaves the host. With its one `X-Forwarded-Proto: https` it is served as on the HTTPS port.
2. A 308 redirect to the same path and query at the HTTPS port, for a GET or HEAD straight from a client that has no body, no `Authorization` header, no cookie of the app's own name and no query parameter a route declares as a credential. It is built from the entry of the allowlist that the `Host` matched (rule 5.4) and the configured HTTPS port, never from the `Host` itself, and a `Host` that matches none is refused. So an owner who types the HTTP address lands on the HTTPS port of the same address, and a page cannot send a browser to a name it picked. A cookie of any other name is neither read nor counted, since another service on the same host can have set it ([RFC 6265, 8.5][rfc6265]).
3. A protocol surface's own credential (rule 3.2) on that surface's read routes, straight from a loopback or private address ([RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193)). Such clients often cannot trust a local root, and would otherwise turn certificate checks off.
4. An API key of a program in the home network (rule 5.1), straight from the same addresses, never through a proxy, with any method: one `Authorization: Bearer` header, no cookie of the app's own name and no query parameter a route declares as a credential. Its `Host` and path are checked as on the HTTPS port. API: `HomeKeys` in `GateConfig`.

For 3 and 4 the address is all that tells home from elsewhere. A default gateway of the app, compared as rule 4.5 compares addresses, MUST NOT count as such an address, since behind Docker's port publishing it can stand for any client (rule 4.5). So both hold only where each client's address reaches the app: with host networking, or with published ports and Docker's userland proxy off (`"userland-proxy": false`), and under rootless Docker with a port driver that [passes the address on][docker-rootless]. The app's documentation says so, and sends every other client to the HTTPS port or the proxy. It also tells an owner whose client comes across a network they do not trust to use the HTTPS port or a tunnel.

Everything else is refused, before any route runs, and no refusal repeats a credential:

- A plain write straight from a client MUST get 403 `auth_https_required` before its body is read, never a redirect, since a 308 would make the client send the body again. Any other plain request from a client gets the same.
- On a protocol surface's read routes the refusal is that protocol's own error, at the status its specification fixes, which its clients take as a failure and never as an empty result. The request log and the metrics record it as `auth_https_required`.
- A plain request from a trusted proxy MUST NOT be redirected, since that would send the browser past the proxy. Without a credential it gets 400, and the answer names the repair for either port: the proxy replaces any `X-Forwarded-Proto` with the scheme its client used, as one field, and takes credentials over its client's HTTPS only. With a credential, or as a write, it gets 403 `auth_https_required`. Sending to the HTTPS port instead does not repair it.
- An answer to a plain request MUST NOT carry `Strict-Transport-Security` ([RFC 6797, 7.2][rfc6797-72]).

The documentation tells the operator to publish the HTTPS port under its own number, since the redirect names it. It also says that a browser with an HSTS policy for a name never reaches the redirect on an HTTP port other than 80, since it changes to `https` and keeps the port ([RFC 6797, 8.3][rfc6797-83]). An IP address never has such a policy.

**A caller that sends a credential MUST verify a certificate it trusts, whose subject alternative name matches the name or address it dials, or a pin for that one service that was checked by another way** ([RFC 9525](https://www.rfc-editor.org/rfc/rfc9525)). Turning certificate checks off is not supported. A client of a protocol surface has four ways in: the proxy's trusted certificate, the app's root for its calls to this app alone, by a name or an address of the allowlist, a certificate from the operator's own authority that names the address, or the HTTP port as above. The app's documentation MUST give a working URL for each.

**The listener for `/healthz` and `/metrics`** is a port of its own, MAY stay plain HTTP, reads no credential and serves no product route. It MUST bind to loopback or to a network that only authorized scrapers reach, since a name in `Host` proves nothing about the scraper. It MUST NOT be the proxy's target. Its `Host` check is always on, and with no name listed only an IP address and `localhost` pass. A probe from the host itself passes as well, also to the listener's own address, and the documentation says so. API: `ListenOps`.

## Secrets

**7.1. A stored secret MUST NOT reach the browser or an API answer. A read reports its state as `set`, `not_set` or `unreadable` (stored, but its seal will not open), in a `secrets` object keyed by the path of the field.** So a key can replace a secret and never read one. A save answers whether it kept, replaced or cleared each one. What was just issued, such as the secret of a new key, is returned once, in its own response with `Cache-Control: no-store`. A secret is opened only for the operation that needs it.

**7.2. A save MUST keep a secret that its body leaves out, replace it with a string that is not empty, and clear it only when its path is listed in `clear`.** An empty string, an unknown or required path in `clear`, and a field both set and cleared MUST be refused, and the whole save with them ([ASVS 16.5.3][asvs-16]).

**7.3. A secret MUST be bound to where it is sent. Its approved destination is a scheme, host, port and the beginning of a path. Saving another destination for a stored secret needs an owner's recent full sign-in, or an API key with `sign_in` (rule 4.2), and seals the secret again in the same write. That holds for every setting that changes it: scheme, host, port, path or proxy. The path alone MAY change without it where whoever saves can read the stored secret by another right they have, as in an app that runs commands for them. The app MUST check each request's target against it, through a proxy too.** A key that could turn a credential elsewhere could steal it ([ASVS 13.2.4 and 13.2.5][asvs-13]). A save or a test that brings the secret along with its destination is no such change, since it sends nothing stored. What is saved is sealed and each target checked all the same.

_A connection test_ MAY send a stored secret to a destination that the caller supplies.

- It needs what a save of that destination needs. Whoever has that could save the destination anyway.
- It MUST be a POST, from a page a same-origin one (rule 11.3). The destination passes every check of a save, and is approved for that test alone. The test writes no setting and seals nothing.
- Before the call the app MUST commit an entry in its security log, in a transaction of its own (rule 10.4), and MUST NOT send when that fails. The entry names the owner, or the key and its owner, and the destination's scheme, host and port. It never names the path, the secret or a raw URL, since a path can hold a credential. A host or port that holds one, or does not fit the 256 bytes of the entry, is named by a fixed marker.

_The target_ is the address the app dials, and with a proxy the one it asks the proxy to connect to. Where a person or a setting supplied it, the app resolves the name itself, checks every address, and dials the checked one or asks the proxy for it. So nobody can change the address of the name in between.

_A proxy_ is a destination of its own, and MUST NOT be the way around a check.

- A host on a fixed list that a library ships MAY be asked for by name.
- The password of a proxy URL is a secret (rule 7.6). It reaches only the proxy and is never logged. The app's documentation says that Docker's client configuration copies it into the environment of every container.

_A redirect_ of a call that carries a credential MUST be followed only when its resolved target is shown to stay inside the destination.

- A write MUST NOT follow one that changes its method, since a 301, 302 or 303 makes it a GET without a body, and the write is lost while the call can still succeed.
- A request whose URL carries a credential MUST send no `Referer` on a redirect.
- A client of an API that never redirects refuses every redirect.
- The app MUST take a 3xx that was not followed as a failure, since it comes back without an error, as `CheckStatus` in `cplieger/go/httpclient` does.

Go sends `Authorization` and `Cookie` on to the same host or a subdomain, and every other header with a key to any host ([net/http](https://pkg.go.dev/net/http#Client)). Some APIs rely on a redirect inside the destination, such as [GitHub's][github-redirects], for which the path begins at `/`.

API, in `cplieger/go`: `RedirectPolicy` of `httpclient` with `WithSameOrigin(true)`, and with `WithPreserveMethod(true)` for writes. It checks the origin only, so where the path is longer than `/` the app's own `CheckRedirect` checks that, and deletes the `Referer` where the URL carries a credential. `RefuseAllRedirects` is for an API that never redirects. `ProxyFunc` with `WithProxy`, and `envx.Proxy(httpclient.ProxyFunc)`, take the proxy. A call to a supplied target takes it through `WithProxy` of `ssrf` instead, which asks the proxy for the checked address, and a fixed list through `WithFixedHosts`. An app that sends through a gate of `callgate` lists the destinations in its `Config.Destinations` and leaves `WithPreserveMethod` off, since `Gate.Wrap` refuses such a hop as `write_redirect`, a write that may have run ([The rules per attempt](https://github.com/cplieger/go/blob/dev/callgate/docs/write-cap.md#the-rules-per-attempt)). access's own calls to a provider follow no redirect ([Outbound calls](oidc-checks.md#outbound-calls)).

**7.4. Secrets at rest MUST be sealed with authenticated encryption and bound to the app, store, row, field and destination.** Then a value that is copied to another row or pointed at another destination does not open ([ASVS 11.3.3][asvs-11]). API: `Sealer.SealAtRest` of `cplieger/go/core/sealed`, in whose `Purpose` the app names all five, the destination in its canonical form. access seals [its own values](primitives.md#what-access-seals) the same way.

**7.7. Product configuration MUST NOT be read from the environment or from a file, at the first start either.** It lives in the app's store and is set over its API, by a person on a page or by a script. The environment holds only what the app needs before anybody can reach it, such as listen addresses, data paths, the key path, the socket path, and the level and format of the log. A file holds settings only as an export or an import, which passes the checks of a save. The app MUST NOT expand references to the environment inside settings.

**7.8. A credential MUST NOT go in the user information of a URL or in the arguments of a command.** Every process on the host sees the arguments, and URLs reach logs ([ASVS 14.2.1][asvs-14]). A setting for a URL MUST refuse user information and a query parameter that is named like a credential. A credential that the URL of another service carries in its query, such as the passkey of an indexer, is a secret field of its own. The app joins it to the URL only when it calls, keeps it out of everything it writes, answers or shows (rule 10.2), and lists it in its security documentation as rule 3.2 says.

**7.10. TLS SHOULD keep Go's default hybrid post-quantum key exchange. A signed format that the app defines SHOULD use ML-DSA.** Traffic that is recorded today can be read once a large quantum computer exists, unless the hybrid exchange [was used](https://pkg.go.dev/crypto/tls). A signed file that must still prove itself in years needs a signature such a computer cannot forge ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).

**7.11. The app's key files and their directories follow rules 5.2 and 7.5, and a certificate and key that another program keeps follow rule 5.2. Every other path the app writes MUST be either its own data or a delivery path, and the app's documentation MUST name which for each.** No setting changes what a path is.

_The app's own data_ is a store, a cache, its state, a log or a lock. Another local user must not read a hash, a sealed value or a log line by a mode the app chose.

- It MUST be created as files of mode 0600 in directories of mode 0700, owned by the app's OS user.
- Before the app reads or adds to such a file, it MUST check that the opened handle is the intended regular file and owned by that user, and refuse a link, another file type or another owner.
- A wider mode, a grant by an access control list, or a reach the app cannot establish MUST be reported as a warning condition the owner sees, or as a line in the log at the start in an app with no API. The app keeps running, since a grant that the operator made is their call.

_A delivery path_ is one the app writes for other programs or people to read, such as the backup folder (rule 8.10) or the root's certificate (rule 5.2).

- It MUST hold none of the app's own data and none of its key files. A key that the app delivers to other programs, such as that of a converted certificate, is a delivered file.
- Who owns and who can reach its folder and those below is the owner's part, and no condition reports it. A file the app leaves to the defaults of its folder is the owner's part too.
- A file that the app delivers with access of its own choosing gets its mode with the inherited grants dropped where the filesystem allows, as `WithMode` does. It MUST be reported in the same way when it is found wider or of unproven reach, and a backup as rule 8.10 says.
- What the app reads from there is untrusted, names included. A read that takes it as the app's own state MUST first check that nobody but root and the app's OS user can change the file, its folder or one above it. A restore trusts nothing of a backup but what rule 8.3 has checked.

_Links._ Whatever the path is, a link or another file type at the folder the app writes into, at any folder below it, or at a path the app reads back as trusted MUST be refused. There is one exception. A root that the operator names in a setting or an environment value MAY itself be a link. The app follows it and judges the folder it leads to like any other. It warns when anybody but root and the app's OS user can change the link, a folder above it or a folder on the way, or when that cannot be shown. Nothing below that root may lead out of it. A key file, its folder and the folder of the admin socket stay as rules 7.5 and 9.2 say, and are never such a root.

API, in `cplieger/go/filesafe`: `EnsurePrivateDir` for a directory of the app's own data, and `WithMode` for a new write. On a directory that exists, `EnsurePrivateDir` answers `ErrModeTooOpen` only once it has proved the directory the app's own and no link, so the app reports that one as the condition and refuses on every other. Neither checks a file that already exists when the app opens it, so the app checks the handle itself until the library does.

## Backup and restore

**8.2. A backup MUST hold no secret and nothing anybody can sign in with, not as a hash either.** That is no password, second factor, recovery code, passkey, API key, session, invitation or known browser, no key to another service, and neither the key file (rule 7.5) nor the root's private key (rule 5.2). A backup that leaks then tells who uses the app and what is in it, and opens nothing. It also cannot bring back a password or a key that was replaced since.

- Of each person it MAY hold the ID, the address and whether it is confirmed, the display name, the rights, whether they are switched on, who invited them, and their number at the single sign-on provider.
- The app does not encrypt it (section 13).
- Whoever restores into a new installation gives the keys to other services again.

API: `NoBackup` and `Secret` of a part in `cplieger/go/sqlitestore` name what stays out, and `accessdb` names its own ([Backups](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/backups.md)).

**8.3. A restore MUST take a backup by its name in the app's own list, never by a path from a request and never as an upload. Before it changes anything, it MUST refuse one that is damaged, of another app, or of a form this version cannot carry over, and one with a table, a trigger or a view that the app's own steps do not make.** A trigger in a prepared file would act while it is restored. A check that fails refuses the restore, instead of taking what could be read ([ASVS 16.5.3][asvs-16]).

Keeping strangers out of the folder is the owner's part (rule 8.10). Whoever can write there can still change what a note in a backup says, or a person's number at the single sign-on provider. An owner who restores from such a folder replaces those links with `relink-oidc` before they switch the people on ([Commands on the server](server-commands.md)). Rules 8.2 and 8.7 keep a changed backup from letting anybody in by another way. API: `sqlitestore.ErrForeign`.

**8.4. In an app that has been set up, these MUST need an admin with a recent full sign-in, or an API key with the right `backups` (rule 4.2): bringing back a backup or an earlier state, deleting a backup, switching the nightly backups off, and keeping fewer of them.** A restore replaces everything people have made, and fewer backups or none can end what would undo an attacker's damage ([ASVS 8.2.1][asvs-8]).

- A person or an API key with the right `settings` MAY set the backups up: choose the folder and the hour, switch the nightly ones on, and keep more of them. That ends nothing, so a program may do it for its person.
- Before a restore the app MUST say which backup it is and from when, that everything made since will be gone, and what stays. It goes on only once the person has confirmed that. A key's call says which backup it means, and is asked for no more.
- Before each of these acts the app MUST write into the security log who does it and to which backup, and MUST NOT go on when it cannot. The line comes first, since the restore replaces the open store, while today's accounts stay and the line with them (rule 8.7). It says what was asked for. After its start the app shows how that went. The host command and the first setup write none, since nobody is signed in there.
- In an app that keeps its settings in another file than its accounts, a change of these settings goes into the app's own record of who changed what, in the same save, and rule 10.4 holds for that record too.
- A key MAY start a backup, with a right for it, and then the app MUST limit how often. That harms nothing, as long as it cannot fill the disk.
- The app MUST NOT offer a backup as a download, since that takes everybody's names and addresses to whatever device asked.

API: `backupapi` in `cplieger/go/storewire` ([Backups over the API](https://github.com/cplieger/go/blob/dev/storewire/docs/backups.md)). It refuses to start when its `Restore` asks people for no recent full sign-in or names no right. Give it `accesswire.BackupsAccess()`. It gives a key one backup in five minutes. In its `Before` the app calls [`Service.AppendLog`](security-log.md#app-entries).

**8.5. The app MUST make a backup every night by itself, unless somebody who may by rule 8.4 has switched that off. It MUST read each one back and compare it before it counts.** A backup nobody has read back may turn out empty on the day it is needed.

- A run that fails MUST NOT remove any backup. By itself the app MUST remove only backups it has made, and it MUST NOT write over a file it has not made. Those of another installation in the same folder, and those from before the store was lost, go only when a person deletes them.
- A failed run, a night that was missed and a chosen folder that is not there MUST each show as a standing condition until a good backup is made, since nobody reads a line in the log.
- A check of the live store MUST only report. Its repair MUST be a host command.
- The operator SHOULD test a restore from time to time ([OWASP sheet][owasp-backup]).

API: `Backups.Nights` and `Backups.State` in `sqlitestore/backup`, which keeps 7 nightly backups, 7 made by a person and 3 made by a key ([Nightly backups](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/nightly-backups.md)).

**8.6. A store MUST NOT be replaced while it is open, since it would go on writing into the file it replaced.** One of three ways MUST be taken. The app writes down what the person wants, starts again and carries it out before it opens the store. Or it closes the store for it. Or a host command does it while the app is stopped, for the day the app does not start, and that MUST hold the lock which the app's start honours.

- What was written down MUST lie apart from the backups, so nobody who can write there orders a restore. It MUST lapse when the app does not start again soon, so a server that was off for a week does not replace its data by surprise.
- All files that are to come back do so, or none, also after a power cut. What was there before MUST stay, so that the person can go back to it.
- The files of one run are made one after the other, so a record may name somebody the accounts do not have. The app shows it as that of a removed person.
- The app's documentation says that a raw copy of files into the data directory is no restore, since it skips all of these checks.

API: `Backups.Ask` and `Backups.CarryOut`, where a wish lapses after an hour and what was replaced stays for 30 days, and the command `store` of `sqlitestore/storecmd` ([Commands for the server](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/commands.md)).

**8.9. The app's documentation MUST say what a backup holds and what it leaves out, which folder to save and which one to leave out, and what a person gives again after a restore into a new installation.** It MUST tell the owner to copy the backup folder off the host with their own tool, since it lies on the same disk as the store at first. It MUST say that a backup from before a removal still holds what was removed. The folder of the live store is no backup: a copy of it, taken while the app writes, may not open, and it holds the hashes and sealed secrets that a backup leaves out.

**8.10. How the backups are stored, who can reach them and where copies go is the owner's part. The app MUST ask for mode 0700 on the folder it creates and 0600 on each backup.** An app cannot know how its owner's storage is protected, so it does its own part and says what it sees.

- Where others can read or change the backups all the same, the page of the backups SHOULD say so in one line. The app MUST NOT refuse a backup or a restore for it, ask about it or show a warning elsewhere.
- Another folder MUST be chosen from a list, never typed as a path. The list shows only the folders below one place that the operator has given to the app, so nobody writes elsewhere or finds out which folders the server has. Two installations may use one folder.
- When the chosen folder is not there, the app MUST NOT write a backup anywhere in its place. A share that did not mount leaves an empty directory ([mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)), so the app knows its share by a small file in it. A status names the setting and the failure, never the path (rule 10.2). The settings page shows the path to whoever may change it.
- The folder is a delivery path (rule 7.11). It MUST NOT hold any of the app's own data, a key file, a private key or the socket directory, by its real path. It MAY lie inside the app's data directory.
- It MUST lie outside every root that a feature serves, browses or lets a job read or write (rule 4.10), with no such root inside it, each checked by its real path. A file browser that runs as the app's OS user would otherwise serve a backup that its mode keeps from everybody else.

API: `Backups.MoveTo`, which writes that small file. `backupapi` lists the folders and says who else can read or change them.

## Logging and what errors carry

**10.2. An error, a log line or a status MUST name a rejected setting by its name and position, never by its value. Logs, traces and crash reports MUST NOT hold raw URLs, query strings, request bodies, stored bytes or the error text of an adapter.** Nor does an error or an answer carry any of these. The app puts a fixed message in place of such a text before it logs. A driver fills its errors with connection strings and data, and a URL can carry a secret. An error of a library can name what it was given, such as the refused `Host` in `ssrf.Error`, so the app logs its kind, never its text or fields.

An entry in the security log for a setting of the sign-in MAY carry the public parts of an identifier, checked first and on one line: the scheme, host and path of an issuer or a redirect URL, a client ID, a relying-party ID. access's warnings about the keys of a provider name it by its configured issuer ([The key cache](oidc-checks.md#the-key-cache)).

**10.3. Clients MUST branch on the `code` and `reason` of an answer, never on its message. The answer to an unexpected failure MUST read "internal error". The browser MUST NOT show a person text that the server did not write for them, such as that of another service, a driver or an error.** An answer's `message` and each `fields[].message` are written to be shown. API: `access.Error`. Its `Detail` is safe to show, and so are its `Fields` when they are written as `access.FieldViews` ([HTTP handlers](configuration.md#http-handlers)). Its cause `Err` is for `errors.Is` and `errors.As` alone, never sent and never logged as text.

**10.6. `/metrics` and `/healthz` MUST NOT carry content of users. The labels of metrics MUST come from fixed lists, from names the operator set, or be an opaque ID that the app gives to an item the operator configured. They MUST NOT be an ID, a name or an address of a user, nor an ID of a session or an API key. `/healthz` MUST report a fixed reason and class for each store, never a path or the text of an error.** Free text can carry a secret or a person's data to every scraper ([ASVS 16.2.5][asvs-16]).

**10.7. Text from other services and from child processes MUST be cleaned, and shown as text or through a sanitizer with an allowlist. It MUST NOT reach the browser or the info log raw.** Otherwise markup of another service runs on the app's origin. API: `cplieger/go/textsafe`.

## The browser

**11.1. Every HTML answer MUST send the first of these policies, with only what a screen needs added and named in the app's docs. Every API answer, and every other answer that is no page, MUST send the second.**

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'
Content-Security-Policy: default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'
```

There is no inline script or style. `'self'` admits every path of the app's origin, so script and style MUST come only from the app's own built assets. What people upload or supply in any other way MUST NOT be served as script or style. It goes out as a download, or under a media type the browser does not run. [ASVS 3.4.3 and 3.4.6][asvs-3] and the [OWASP sheet][owasp-csp]. API: `SecurityHeaders` with `WithCSP` in `cplieger/go/httpserver`.

**11.2. An answer on the app's own origin that shows untrusted HTML MUST itself send `Content-Security-Policy: sandbox` without `allow-same-origin`, also when a page normally shows it in a frame. Otherwise the HTML MUST come from an isolated origin or as a download.** The `sandbox` attribute of a frame does not follow a viewer that is opened in its own tab, and `frame-ancestors` only says who may embed it ([HTML][html-sandbox], [ASVS 3.2.1][asvs-3]). The `frame-ancestors` of such a viewer names only the page that embeds it. Every other answer keeps `'none'`.

**11.4. Requests from another origin that carry a credential MUST be allowed only from an explicit list of trusted origins. A private read MUST NOT be embeddable by another origin.** [ASVS 3.4.2 and 3.5.8][asvs-3] (3.5.8 is level 3, adopted here).

**11.5. Every answer to a request that counts as HTTPS (rule 5.1) MUST carry `Strict-Transport-Security` with a `max-age` of at least one year, and an answer to any other MUST NOT. Every answer MUST carry `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` or stricter. Every HTML answer SHOULD carry `Cross-Origin-Opener-Policy: same-origin`.** [ASVS 3.4.1, 3.4.4 and 3.4.5][asvs-3] and the [OWASP sheet][owasp-headers]. `includeSubDomains` is the operator's to add, since only they know that every subdomain is theirs (section 13). API: `HTTPSGate` and `HTTPGate` in `cplieger/go/httpserver`, with `GateConfig.HSTS` and `GateConfig.Security`.

**11.8. A call from the browser that carries a credential MUST refuse to follow a redirect. A call to another service that carries one MUST follow a redirect only inside the credential's approved destination, and on a write MUST NOT follow one that changes its method (rule 7.3).** Such a write is lost while the call can still succeed. API: [`@cplieger/access`](../web/README.md) does this on every call, and sends a credential only to the page's own origin, over HTTPS or at a loopback address. The app sets `redirect: "error"` on its own calls outside that client.

**11.10. A request to a destination that a caller or a setting supplies MUST pass an SSRF guard at every redirect, retry and connection it makes. Every response body that the app reads MUST be capped.** [ASVS 1.3.6][asvs-1] and the [OWASP sheet][owasp-ssrf].

- A destination that is fixed in the app's code needs no guard only when every one it can reach, its redirects included (rule 7.3), is fixed too.
- An outbound proxy is a setting of the operator that may be a private address, and its change is an owner's, or an API key's with `sign_in` (rule 4.2). Through such a proxy the app MUST refuse a destination that a caller picks, unless it asks the proxy for an address that it has checked itself (rule 7.3), or the proxy itself refuses what the guard would refuse, where it dials.

API: `cplieger/go/ssrf` and `io.LimitReader`.

## Outages and store failure

**12.1. The app MUST start whatever its configuration holds. A broken setting MUST fail closed: no trusted proxy, and only the valid names of the host allowlist. When none is valid, only IP addresses, `localhost`, `<app>.internal` and, in an app with a sign-in, a name without a dot pass on the product ports (rule 5.4).** The check stays active (rule 5.4), so a typing mistake never turns a list into "allow all" ([ASVS 16.5.2 and 16.5.3][asvs-16]). An entry for a trusted proxy that rule 4.5 refuses, at the start or after a change of the network interfaces, makes that setting broken. The page shows a condition that names the setting and the position of the entry, never its value (rule 10.2). API: `NewAuthorities` and `ParseHostSetting` in `cplieger/go/httpserver`.

**12.3. While a store of the product cannot open, the sign-in MUST keep working, and the routes that read that store MUST answer `503 store_unavailable`.** Where the app's own page cannot bring a backup back then, the host command does (rule 8.6).

**12.4. A read MUST NOT turn an error into absence: an empty list, a missing row or a clean report.**

[asvs-1]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
[asvs-11]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
[asvs-13]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
[asvs-14]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
[asvs-16]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
[asvs-3]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md
[asvs-8]: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
[docker-rootless]: https://docs.docker.com/engine/security/rootless/troubleshoot/#docker-run--p-does-not-propagate-source-ip-addresses
[github-redirects]: https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#follow-redirects
[html-sandbox]: https://html.spec.whatwg.org/multipage/iframe-embed-object.html#attr-iframe-sandbox
[owasp-backup]: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html#29-downtime-break-glass-backup-and-restore
[owasp-csp]: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
[owasp-headers]: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
[owasp-ssrf]: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
[rfc6265]: https://www.rfc-editor.org/rfc/rfc6265#section-8.5
[rfc6797-72]: https://www.rfc-editor.org/rfc/rfc6797#section-7.2
[rfc6797-83]: https://www.rfc-editor.org/rfc/rfc6797#section-8.3
[rfc8446]: https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2
[rfc9525-64]: https://www.rfc-editor.org/rfc/rfc9525#section-6.4
