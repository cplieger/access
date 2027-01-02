# Non-goals

These features are left out of access on purpose, and they are not planned. This page gives the reason for each and what to use instead, for a developer checking whether the library fits.

| Feature | Reason and alternative |
| --- | --- |
| A CSRF token | Every unsafe auth route, and every unsafe `gate.Session` and `gate.Either` row, refuses a request with any method other than GET, HEAD or OPTIONS unless it carries `Sec-Fetch-Site: same-origin` or an `Origin` equal to one of your configured origins, with no token ([Guarding your own routes](gate.md#the-classes)). Serve your own cookie-authenticated writes through `access/gate` |
| Several processes over one store | Every read-check-write decision runs inside one `Store.Update`, whose serialisability your store guarantees, but the rate limiter's windows, the pending passkey ceremonies and the pending sign-ins and enrolments live in the process. Run one process per store, as `access/accessdb` and a single-file store already require |
| The provider's tokens for your app | access refreshes for one purpose, to ask [whether somebody is still there](identity.md#is-somebody-still-there), and hands no token out. For calls to the provider's APIs use an `oauth2.TokenSource` from `golang.org/x/oauth2` |
| A registry of several OIDC providers | `account.Rules.OIDC` wires one `oidc.Provider`, so `account` and `accesshttp` sign in through one identity provider. To offer several, put one identity provider in front that brokers the others |
| OIDC back-channel logout | An enterprise single sign-on feature, outside the scope of a library of building blocks |
| WebAuthn metadata-service verification | `webauthn.New` owns the relying-party configuration. See the note below |
| WebAuthn attestation conveyance | The default `none` is correct for most relying parties, per FIDO Alliance guidance |
| Filtering authenticators by AAGUID | `webauthn.New` owns the relying-party configuration. See the note below |
| Roles, groups of rights and rights on single objects | A user and a key have a flat list of rights ([Rights](configuration.md#rights)). Use [Apache Casbin](https://github.com/apache/casbin) for ACL, RBAC with domains or ABAC, or [Ory Keto](https://github.com/ory/keto) for relationship-based permissions |
| Session cookie encryption and signing | The session cookie holds only a random token whose hash the store keeps, so it carries no sensitive data. So does the cookie of a known browser. The cookies that do carry state, the OIDC flow cookie and the pending-link cookie, are sealed with an `access.Sealer` |
| A code by SMS or email as a second factor, and a sign-in by an emailed link | NIST SP 800-63B-4 restricts SMS codes and takes no mail for a factor. Use an authenticator app or a passkey ([Second factors and temporary passwords](totp.md)). A [link by mail](mail.md#a-link-for-a-new-password) gives a new password and never a session, and the second factor is asked before it |

## The two authenticator-policy rows

Metadata-service verification and AAGUID filtering are both policies about which authenticators a deployment accepts. Each is enforceable only where this library is the relying party. A deployment that needs one runs an identity provider. The identity provider then becomes the relying party and applies the policy itself, with nothing needed from this library.

So `webauthn.New` owns the relying-party configuration and offers no way to inject such a policy.

The stored credential record already keeps the AAGUID, the 16 bytes from the authenticator data. Under WebAuthn Level 3 the browser no longer zeroes it under the default `none` conveyance ([section 18.1.1](https://www.w3.org/TR/webauthn-3/#changes-l3-substantive)), but nothing attests it: a filter on it would trust the authenticator's own word.
