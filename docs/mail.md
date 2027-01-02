# Mail

With a mail server, people get their invitation by mail, confirm their address, and get back in by themselves when they forgot their password: they ask for a link, and the link gives them a new password. Without one, an admin gives a [temporary password](totp.md#using-it).

access sends only what signing in needs. Mails about your app's own work are not for it.

## Set it up

An app with [the settings of the sign-in](signin-settings.md) names its page for the link in `signin.Config.Pages`, gives `set.Mailer()` to `account.Config.Mailer`, and calls `set.Shutdown` when it stops. An owner sets the server up on the page then ([The mail server](signin-settings.md#the-mail-server)).

An app without them does it by hand:

1. Make a `mailsend.Sender` with `mailsend.New`. `Config.Server` answers the mail server as your app has it now, and whether mail is on. `Config.Pages` names the page of yours that a link opens, and `Config.App` your app's name.
2. Give it to `account.Config.Mailer`.
3. Set `Rules.Mail` while mail is on. The link begins with `Rules.HTTPSOrigin`, so without an address of the app no link goes out.
4. Stop it with `Sender.Shutdown` when your app stops. Mails that still wait are lost, and whoever waits for one asks again.

`Rules.Mail` without a `Mailer` is an invalid `Rules` value.

A mail is tried again after 1, 5 and 15 minutes where that can help: nobody answers, or the server asks to come back later. What it refuses for good, such as an address it does not have, ends at once. After a refused sign-in at the mail server the next try is after 5 minutes, then after 30, and then sending is off until somebody changes the server's settings, or a test of them passes and you call `Sender.Passed`. `Sender.Failing` says since when nothing went out and why, for a warning to an admin.

A sender of your own implements `account.Mailer`. `Hold` keeps room for one letter before anything is stored, so nobody loses their way in to a mail that never goes out.

## The address

The address is the name somebody signs in with. Everybody changes and confirms their own, on the page of their account:

1. `addressBegin` (`authAddressBegin`) with an address sends six digits there. With the address they have, it confirms that one.
2. `me().address_waiting` is there while the digits are on their way, also after a reload. Show the field for them, and offer new ones from `again_at` on. With `failed` the mail never arrived, so offer to correct the address.
3. `addressFinish` (`authAddressFinish`) with the digits makes the address the name, confirmed.

The digits work for ten minutes and five tries, in the session that asked for them. New ones end those from before. A person gets one such mail a minute and ten a day.

An address that somebody else has is said at step 3 alone, by `auth_username_taken`. Whoever has the digits has the mailbox, and nobody else learns who has an account.

Without mail, `addressBegin` gives the new address at once. It is not confirmed then, and `address_waiting` is absent.

An admin can still correct a name with `authAdminUserUpdate`. The person confirms it afterwards. Both calls need a recent sign-in, and people whose sign-in is at the identity provider have neither (`auth_sso_only`).

## A link for a new password

`state().password_link` says when the sign-in page can offer it.

1. The person types their address, and the page calls `passwordForgot` (`authPasswordForgot`). The answer is `202` for every mail address, before anything is looked up. Say that a link is on its way if this account can get mail. A browser that asks again and again gets `429`, which says nothing about an account either.
2. The mail brings a link to your page, with the secret behind the `#`. Take it out of the address bar, and load nothing from elsewhere on that page. Call `loginLink` (`authLoginLink`) only when the person presses a button, since mail scanners open links.
3. The answer is a pending sign-in with `by_link`. Whoever has a second factor passes it first, by the calls of every other sign-in.
4. The step `set_credential` takes the new password (`loginSetPassword`) or a passkey (`loginSetPasskeyBegin` and `loginSetPasskeyFinish`). `by_link.username` belongs beside the field, so that a password manager saves the right name.
5. The last answer is `credential_set`. It signs nobody in, and the person signs in with what they chose next. Where your app asks everybody for a second factor, whoever has none sets one up before this answer.

With `credential_set` every sign-in, every known browser and the old password end, and nothing before it. API keys and open invitations stay, as with every other new password ([What a new password leaves alone](configuration.md#what-a-new-password-leaves-alone)).

**A mailbox alone opens an account without a second factor.** With one, it changes nothing.

### Who gets a mail

- A link goes to the confirmed address of an enabled account that has a password here.
- Somebody who has only a passkey gets a mail that says so, without a link.
- Nobody else gets anything: an address no account has, one that is not confirmed, an account that waits for approval, and people whose sign-in is [at the identity provider](identity.md#accounts-managed-at-the-provider).

An account gets one mail in five minutes and five a day. A request over that is answered like every other.

### What ends a link

A link is good for 24 hours and gives one new password. Until then the person may open it again, on another device too, so a closed tab or a restart costs nothing. Each of these ends it before that, and the step it opened:

- a new password or a temporary password, by whatever way
- another link that was used
- another address, or one that is not confirmed any more
- an account that is switched off, or that the identity provider takes over
- mail that is switched off, for as long as it is

The last step asks all of it again in its own write. A link opened shortly before its 24 hours are over leaves the usual ten minutes for each step.

The admin's [button for a lost phone](totp.md#a-lost-phone) sends such a link too. That mail says that an admin opened the way back, and that the old password is gone.

## An invitation

With `deliver: "mail"`, `adminInvite` (`authAdminInvite`) sends the invitation to the address, and the answer's `token` is empty: nobody but its person sees the link. Whoever accepts it has that mailbox, so their address is confirmed from the start. Offer it, and choose it at first, while `me().mail` is true. Without `deliver` everything is as before: the answer has the link, whoever gives it hands it over, and the address is not confirmed by it.

The app needs a page for the link, in `Pages.Invitation` of the `mailsend.Sender`. It takes the secret from behind the `#` like the page for a new password. Without that page an invitation by mail is refused with `mail_off`.

In the list (`adminTokens`), `mail` says how the mail is doing: `waiting`, `sent`, `failed`, or `unknown` for one from before the app was last started. `adminSendInvite` (`authAdminInviteSend`) sends it once more. A new invitation takes the place of the old one then, for as long as that one was given, and the link from before ends. When the app has no room for the mail (`mail_busy`), the old invitation stays as it is.

Somebody gives at most 50 invitations by mail an hour, those of their API keys included.

## A note after a change

Whoever changes something about how a person signs in causes a short mail to that person: what changed, when, who did it, and what to do if it was not them. `account.NotedKinds` lists the changes, such as a new password, a passkey, an API key, or an admin who switched the account off. One act sends one mail, also where it writes several entries into the security log.

- It goes to the confirmed address the person had before the change, so a new address is told to the old one.
- A person gets ten such mails an hour, then one that says there were more.
- What somebody does to their own sign-ins, such as ending one, is no news to them and sends nothing.
- Mails that wait when your app stops are lost. The entry in the security log stays, and `Service.Activity` shows it to the person.

## In the log

`address_confirmed`, `password_link_sent` and `password_link_used` stand in the [security log](security-log.md). The lines about mail in your app's log are in [the list](log-lines.md#mail). None of them has an address or a link.
