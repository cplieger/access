# Upgrade fixture

`access-sealer-totp.json` is one user, `alice`, as a store written by a release before v1.0.0-dev.32 holds her: a password hash, a TOTP secret sealed at rest by that release's own sealer under the purpose `totp:1`, and a recovery code's hash. It also records the throwaway sealer key, the TOTP secret, the password and the recovery code it was made with. A later release has no reader for the sealed record, and `upgrade_test.go` checks both ways back for such a user.
