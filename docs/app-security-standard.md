# Security rules for apps

These are the rules for a self-hosted app whose sign-in is [door](../door/README.md). One page, for whoever writes such an app or checks one. The libraries keep most of them for you; the second column says where the app itself has to do something.

## Who gets in

| Rule | The app's part |
| --- | --- |
| Every call names the permission it needs. A call without one does not start the app | Name a permission in `Needs`. `Public` only for what a stranger may see |
| Nothing is given by default, and nobody gives what they do not hold | Few permissions, each one sentence a person understands: `read`, `edit`, `run`, another word only where something leaves the app |
| What does harm is **grave**: a key has it only when it was named for it, and never sends it unencrypted | Mark what deletes, publishes, spends, runs programs, or sends a stored secret somewhere |
| What a stranger at an open browser must not do is **fresh**: a person signs in again | Mark changes of settings with secrets, restores, and managing people. Not what somebody does all day |
| Whoever does nothing is signed out: after half an hour, or longer on networks an admin names | Say `d.Alive` for what you know better than the page, such as a film that plays or a terminal somebody types in. Never on a timer alone |
| "Only my own" is a condition inside the call | Store `door.PersonOf(ctx)` with what belongs to somebody, and compare |
| A right that is taken away ends open connections too | Tie streams and long work to the call's context. Ask `d.Check` again before a grave step that comes late |
| Keys can manage people and make keys, if a person ticked that by name | Nothing. Only one's own password, second factor and passkeys are for people alone |

## Secrets

- A secret that somebody typed in can be set, replaced and removed, never read back. An answer says only that it is set.
- A stored secret goes only to the address it was saved for. A test of a connection obeys the same rule; whoever may change that setting may also decide to send it to a new address.
- No secret in a log, an error, an address or a page. An address is written down in many places.
- The key file lies apart from the data. Copies hold secrets open, so that a new machine can use them: keep the folder of the copies to yourself, and mark making and restoring copies as grave.
- A link that another service needs, such as a feed, gets a secret of its own that opens nothing else.

## What comes from outside

- Read input strictly: known names, known types, limits. Refuse the rest with the name of the faulty part.
- Text from outside is text. A page never puts it in as markup, a program never into a command line, a file name never into a path without the check for `..`.
- An address that somebody else wrote is fetched only through a client that refuses the home network, unless the owner of the app allowed it.
- A file from outside is served as a download, never as a page.
- What an agent reads is input too. It gives no permission, whatever it says.

## Running it

- Passwords and sign-ins only encrypted. Ordinary keys also over plain HTTP, from the home network only.
- Nothing listens beyond this machine unless somebody set it. Health and metrics have a port of their own and name no person and no title.
- A proxy in front is named in the settings and sends the caller's address; one that is not named is not believed.
- An app that runs other people's programs runs them as another user than its own, and opens no command socket.
- The container runs without root and without rights it does not need.
- An update carries over what people made. If it cannot, it stops and leaves everything as it was.

## Before others use it

1. The list "who may call what" is written down by hand and compared with the app by a test, with every kind of visitor: nobody, a person without rights, a key, a withdrawn key, a sign-in that has ended.
2. Somebody walks through an app's life: first start, an update, going back, a restore, a lost password, a lost phone, a new key.
3. An agent that knows only the README and a key does the daily work, and finds no way to more.
4. A reader who did not write it looks for a way in, and writes down each step of what they find.

What each part checks in detail, and the standards behind it, stand in [passkeys](webauthn.md) and [login services](oidc.md), and in the comments of the code.
