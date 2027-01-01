# The lines in your app's log

access writes to your app's own log, the one you read with `docker logs`. Each line has a name that never changes with the case, such as `auth.sign_in.refused`, and everything else stands in fields. So one search and one alert rule fit every app that uses access.

You wire nothing. The lines go to the `Logger` of each `Config`, or to `slog.Default()` without one. The [security log](security-log.md) is another thing: it lies in your store, it names people, and your pages show it.

## Fields

| Field | What it holds |
| --- | --- |
| `user_id`, `username` | The account the line is about, by its number and its name. The lines about faults, whose names begin with `access.`, have the number alone, but for those of the commands on the server |
| `by_user_id`, `by_username`, `by_api_key_id` | Who made the change, where that is somebody else, and the API key they used |
| `channel` | The way a command on the server came in |
| `api_key_id`, `session_id` | The API key or the session the line is about |
| `client_ip` | The visitor's address, as your `ClientAddr` answers it |
| `method` | How somebody signed in (`password`, `passkey`, `oidc`, `totp` or `recovery_code`), or `api_key` for an API key |
| `reason` | Why, as a fixed word. Where a hook or a handler of your app refused, it is the code of the refusal |
| `name_unknown` | True where a sign-in was refused and no account has the name that was typed |
| `log_seq` | The number of the entry in the security log |
| `route` | The name of the call |
| `error_type` | The Go type of an error, never its text |
| `error` | The text of an error that access wrote itself |
| `detail` | A sentence for whoever reads the line, where the name does not say it |

No line holds a password, a token or what a browser says of itself. A name that somebody typed and that belongs to nobody stands nowhere either, since it can be a password in the wrong field.

## Sign-ins

| Line | Level | When |
| --- | --- | --- |
| `auth.sign_in.succeeded` | INFO | Somebody is signed in. `new_browser` is true where the account did not know the browser |
| `auth.sign_in.pending` | INFO | The password was right, and the second factor comes next |
| `auth.sign_in.refused` | INFO | A sign-in was refused, with a password, a passkey, a second factor or the login service. `route` says which |
| `auth.second_factor.failed` | INFO | The first wrong second factor after a right password. Somebody else may know the password |
| `auth.step_up.succeeded` | INFO | Somebody confirmed that it is them |
| `auth.step_up.refused` | INFO | A confirmation was refused |
| `auth.setup.refused` | INFO | The first setup was refused, such as for a wrong setup token |
| `auth.credential.refused` | INFO | A session or an API key that is no good any more, or never was |
| `auth.request.forbidden` | INFO | Somebody known may not do this, or has to confirm first that it is them |
| `auth.request.refused` | INFO | Another call was refused, such as an invitation, a sign-up, or a call that no sign-in is needed for |
| `auth.request.abandoned` | INFO | The visitor went away before the answer. The try may count against an account all the same |
| `auth.password.attacked` | WARN | Ten wrong passwords in a row on an account, from browsers it does not know |
| `auth.method.locked` | WARN | Too many wrong tries locked one way in of an account |
| `auth.method.unlocked` | INFO | It works again |

A request with no credential at all writes none of these. Your request log has it.

## Changes of an account

All at INFO, once the change is saved. When the store reports an error after it saved, or your app stops in that moment, the security log has the entry and this log no line.

| Line | When |
| --- | --- |
| `auth.user.created` | An account was made |
| `auth.user.approved` | An account that waited for approval may sign in |
| `auth.user.disabled` | An account was turned off |
| `auth.user.enabled` | It was turned on again |
| `auth.user.renamed` | It has another name |
| `auth.user.rights_changed` | An admin changed what somebody may do |
| `auth.user.rights_synced` | The groups at the login service changed it |
| `auth.user.deleted` | An account was deleted |
| `auth.address.confirmed` | Mail to somebody's address reached them |
| `auth.owner.set` | Somebody became an owner |
| `auth.owner.removed` | Somebody is no owner any more |
| `auth.registration.expired` | An account waited 30 days for approval and was deleted |
| `auth.invite.issued` | An invitation was made |
| `auth.invite.revoked` | An invitation was taken back |
| `auth.password.set` | An account got its first password |
| `auth.password.changed` | Its password changed |
| `auth.password.removed` | Its password is gone |
| `auth.temporary_password.issued` | An admin or a command gave a temporary password |
| `auth.temporary_password.used` | Somebody signed in with it |
| `auth.temporary_password.withdrawn` | It stopped working before that |
| `auth.password_link.sent` | Somebody asked for a new password, and a link went to the account's address |
| `auth.password_link.used` | A link gave a new password or passkey |
| `auth.passkey.added` | A passkey was made |
| `auth.passkey.removed` | A passkey is gone |
| `auth.totp.added` | An authenticator app was set up |
| `auth.totp.replaced` | Another one took its place |
| `auth.totp.removed` | It is gone |
| `auth.recovery_code.issued` | An account got a recovery code |
| `auth.recovery_code.replaced` | It got another one |
| `auth.recovery_code.used` | Somebody signed in with it |
| `auth.second_factor.reset` | An admin or a command removed somebody's second factor |
| `auth.oidc.linked` | An account was linked to the login service |
| `auth.oidc.unlinked` | The link is gone |
| `auth.oidc.not_admitted` | Your rule let somebody from the login service not in |
| `auth.oidc.withdrawn` | The login service lets somebody in no more. `reason` says how |
| `auth.oidc.mode_changed` | An owner changed how people sign in. `mode` is the new one |
| `auth.api_key.created` | An API key was made |
| `auth.api_key.rotated` | It has a new secret |
| `auth.api_key.rights_changed` | It may do something else now |
| `auth.api_key.paused` | It rests |
| `auth.api_key.resumed` | It works again |
| `auth.api_key.revoked` | It is gone |
| `auth.session.revoked` | A session ended by hand, or by a newer sign-in |
| `auth.session.all_revoked` | Several sessions of one person ended. `sessions_ended` is how many |
| `auth.session.expired` | Sessions of one person ran out |
| `auth.browser.forgotten` | A known browser is not known any more |
| `auth.setup_token.issued` | A setup token was printed |
| `auth.accounts.reset` | The accounts were emptied, by a command or an update |

## Somebody is trying passwords

This rule for Loki tells you when more than 20 sign-ins with a password from one address are refused in 10 minutes. Replace `myapp` with the name your collector gives the app.

```yaml
- alert: MyAppPasswordGuessing
  expr: |
    sum by (client_ip) (
      count_over_time({service_name="myapp"} | json | msg="auth.sign_in.refused" | route="authLoginPassword" [10m])
    ) > 20
  annotations:
    summary: "{{ $labels.client_ip }} is trying passwords"
```

It reads a log that your app writes as JSON. For a log as text, take `logfmt` in place of `json`.

## What access says about itself

| Line | Level | When |
| --- | --- | --- |
| `access.bypass.installed` | INFO | Your app has a hook that can go around the sign-in |
| `access.bypass.active` | WARN | It does so now |
| `access.cookie.default_name` | WARN | The session cookie has no name of your app's own |
| `access.proxy.untrusted` | WARN | A request says that it came over HTTPS, from a peer that is not among your trusted proxies |
| `access.rate_limit.address_unknown` | WARN | A request has no client address, so it counts together with all others like it |
| `access.rate_limit.evicted` | WARN | More addresses or names are at their limit than fit into memory |
| `access.rules.invalid` | ERROR | Your rules were refused, and so was the call |
| `access.rules.unreadable` | ERROR | Your rules cannot be read |
| `access.rules.owner_shut_out` | ERROR | Your rules leave no owner a way in |
| `access.rules.right_unknown` | WARN | Your rules give a right that is not in your list |
| `access.settings.unreadable` | ERROR | The settings of the sign-in cannot be read |
| `access.second_factor.waits` | ERROR | The second factor for everybody waits for an owner who has none |
| `access.session.policy_waits` | WARN | New times for the sessions could not be saved yet |
| `access.session.touch_failed` | WARN | The last use of a session could not be saved |
| `access.session.old_cookie` | WARN | A session ended, since a cookie from before its last change came back |
| `access.session.kept_alive` | DEBUG | Your app said that somebody is still there |
| `access.session.user_gone` | DEBUG | A session belongs to an account that is off or gone |
| `access.api_key.touch_failed` | WARN | The last use of an API key could not be saved |
| `access.api_key.sent_in_clear` | WARN | An API key that may manage people, API keys or backups, or set up the sign-in, came over plain HTTP. `key_id` says which one to delete |
| `access.api_key.malformed` | DEBUG | What a program sent is no API key |
| `access.api_key.unknown` | DEBUG | No account has this API key |
| `access.api_key.expired` | DEBUG | The API key ran out |
| `access.api_key.paused` | DEBUG | The API key rests |
| `access.api_key.secret_retired` | DEBUG | The API key has a newer secret |
| `access.api_key.user_gone` | DEBUG | The API key belongs to an account that is off or gone |
| `access.password.hash_unknown` | ERROR | A stored password was made with settings that the hasher does not know |
| `access.temporary_password.hash_unknown` | ERROR | The same of a temporary password |
| `access.recovery_code.hash_unknown` | ERROR | The same of a recovery code |
| `access.password.rehash_skipped` | DEBUG | A password keeps its older hash until the next sign-in |
| `access.password.breach_unchecked` | WARN | The service that knows stolen passwords gave no answer, so the password was taken |
| `access.totp.unopenable` | ERROR, or WARN while the app runs with `TOTPConfig.Away` | No key opens the authenticator app of this person |
| `access.credential.unavailable` | WARN | Nobody can be checked, since the store fails |
| `access.credential.error_unknown` | ERROR | A verifier of your own failed in a way access does not know |
| `access.recent_sign_in.failed` | ERROR | Whether somebody signed in a moment ago cannot be said |
| `access.recent_sign_in.unavailable` | WARN | The same, since the store fails |
| `access.setup_token.unavailable` | WARN | A setup token cannot be checked, since the store fails |
| `access.hold.unavailable` | WARN | An open stream was refused, since the store fails |
| `access.request.ended` | DEBUG | The visitor went away before the answer |
| `access.request.unavailable` | WARN | A call could not be answered, since the store or the login service fails |
| `access.request.page_cut_off` | DEBUG | The page for plain HTTP was not sent whole |
| `access.request.error_unknown` | ERROR | A call failed in a way it does not know. Please report it |
| `access.hook.code_unknown` | ERROR | A hook of your app refused with a code it did not declare |
| `access.hook.panicked` | ERROR | Your `OnEvent` panicked. The change is saved |
| `access.sweep.started` | INFO | A pass of the clean-up began |
| `access.sweep.finished` | INFO | It ended, with what it deleted |
| `access.sweep.panicked` | ERROR | It was ended by a panic |
| `access.sweep.sessions_failed` | WARN | The sessions that ran out could not be deleted |
| `access.sweep.tokens_failed` | WARN | The same of tokens |
| `access.sweep.browsers_failed` | WARN | The same of known browsers |
| `access.sweep.registrations_failed` | WARN | The same of accounts that waited too long |
| `access.sweep.key_secrets_failed` | WARN | The same of older secrets of API keys |
| `access.sweep.log_failed` | WARN | The same of old entries of the security log |
| `access.sweep.failures_started` | INFO | Many strangers failed, so the clean-up runs early |
| `access.sweep.failures_finished` | INFO | It ended, and unknown browsers are taken again |
| `access.sweep.failures_failed` | ERROR | It failed, so unknown browsers are refused with a password until it works |

## The login service

| Line | Level | When |
| --- | --- | --- |
| `access.oidc.provider_unreachable` | WARN | It could not be reached, or cannot be used. `reason` says why. Said once, and again when the reason changes |
| `access.oidc.provider_reached` | INFO | It was reached again. `since` is when it was lost |
| `access.oidc.provider_tested` | INFO | An owner tried a login service. `outcome` says how it went |
| `access.oidc.keys_fetch_failed` | WARN | Its keys could not be fetched. The ones from before stay in use |
| `access.oidc.keys_old` | WARN | The ones in use are older than a day |
| `access.oidc.keys_expired` | WARN | They are older than 7 days, so nobody can sign in through it |
| `access.oidc.keys_ambiguous` | WARN | Two of its keys have the same name |
| `access.oidc.userinfo_unusable` | WARN | It gave no usable answer about somebody, so they have no name from it |
| `access.oidc.claim_missing` | WARN | It does not state a claim that a rule of yours reads |
| `access.oidc.pending_too_long` | WARN | What it said about somebody does not fit into a cookie |
| `access.oidc.scope_refused` | WARN | It refused `offline_access` |
| `access.oidc.key_too_long` | WARN | It gave a key that is too long to keep |
| `access.oidc.question_unanswered` | WARN | It did not say whether somebody is still there |
| `access.oidc.question_not_allowed` | WARN | It does not let the app ask |
| `access.oidc.question_failed` | WARN | The answer could not be saved |
| `access.oidc.question_panicked` | ERROR | The question was ended by a panic |

## Mail

| Line | Level | When |
| --- | --- | --- |
| `access.mail.tested` | INFO | An owner tried a mail server. `outcome` and `reply` say how it went |
| `access.mail.sent` | INFO | The mail server took a mail. `kind` says what for |
| `access.mail.failed` | WARN | It did not. `reason` and `reply` say why, and `again` whether there is another try |
| `access.mail.sign_in_refused` | ERROR | It refused the name or the password. `off` says whether sending stops |
| `access.mail.dropped` | WARN | A mail never went out. `detail` says why |
| `access.mail.hook_panicked` | ERROR | Code of the app that was told about a mail panicked |
| `access.mail.link_failed` | WARN | Somebody asked for a new password, and the accounts could not be read |
| `access.mail.link_refused` | WARN | Too many mails wait, so a link did not go out |
| `access.mail.note_refused` | WARN | The same for a note about a change. `kind` says which, and the security log has it |
| `access.mail.link_panicked` | ERROR | A request for a new password was ended by a panic |

## Commands on the server

| Line | Level | When |
| --- | --- | --- |
| `access.admin.done` | INFO | A command did its work. `command` says which, and `proxy_trusted` that a proxy was added |
| `access.admin.refused` | INFO | A command was refused. `code` says why |
| `access.admin.failed` | ERROR | A command failed |
| `access.admin.unchecked` | WARN | A request came to the commands over a connection that nobody checked |
| `access.setup.open` | INFO | Nobody has an account yet. `address` says where to open the app, and `command` prints the code for the first one |
