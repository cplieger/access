# door

door is the sign-in of a self-hosted app: who the people are, what each person and each API key may do, and how somebody gets in. It keeps all of it in a file of its own, apart from the app's data.

**Early test version: names, behaviour and the stored file still change. No person outside the project has examined it yet, so put nothing real behind it.**

```go
key, err := sealed.CreateKeyFile("/data/keys/app.key")     // github.com/cplieger/go/core/sealed
d, err := door.Open(ctx, door.Options{
	Path:   "/data/accounts.db",
	App:    "myapp",                                       // names its cookie and its keys
	Site:   "https://app.example.com",                     // for passkeys; leave it out and there are none
	Sealer: key.Sealer(),
	Permissions: []rights.Permission{
		{Name: "titles.read", About: "See titles."},
		{Name: "titles.wipe", About: "Remove all titles.", Grave: true, Fresh: true},
	},
})

h, err := api.New(api.Config{                              // github.com/cplieger/go/api
	Permissions: d.Permissions(), Guard: d.Guard, GuardCodes: door.GuardCodes(),
	Calls: append(d.Calls(), myCalls...),
	...
})
```

That is all an app does. Every call of its own names one permission in `Needs`; door decides who has it. `serve.Config.Cookies` gets `d.Cookies()`.

## The first start

A new app answers nothing but `not_set_up`. The first account is made by a command on the server, never over the network:

```sh
myapp call people.first '{"name": "ann"}'
```

It answers a one-time code. Ann opens the app and types her name and the code; the app asks for a password and a second factor, and she is in. Without a page the same goes over `POST /api/sign-in`: send what you know, read in `needed` what is missing, send everything again.

An agent needs a key instead of a password. The server can make one at once, also before Ann has signed in:

```sh
myapp call keys.make '{"name": "agent", "person": <number of ann>, "holds": ["titles.read"]}'
```

## Who may do what

- People and keys get their permissions from one list: the app's, and door's own such as `people.manage`. Nothing is given unless somebody gives it.
- **An admin** may do everything, also what later versions add. Only an admin makes another. A key is never one.
- **Nobody gives what they do not hold,** and nobody changes, removes or resets somebody who holds more.
- **A key** does what is on its own list and its person may do. Its rights never change. A key made by a key gets at most the same, and ends with it.
- **Grave** permissions, such as managing people, must be given to a key by name. Such a key is refused without encryption, because whoever listens would get the whole key. Other keys work over plain HTTP from the home network.
- **Fresh** permissions ask a person to sign in again if the last time is more than ten minutes ago, or longer on networks an admin named. Keys are not asked.
- At least one admin who can sign in always remains.

## Getting in, and getting back in

- Password and authenticator app, or a passkey alone. Everybody needs a second factor, unless an admin switched that off.
- **A login service of your own,** such as Authentik, beside these ways or instead of them (`PUT /api/settings/sign-in`; try it first with `POST /api/settings/sign-in/test`). Give it the address `https://<your app>/api/sign-in/service/return`. It says who somebody is, never what they may do. Admins always keep their own way in, for the day it is down.
- **Lost the phone:** type the recovery code, shown once at the start, in place of the app's code.
- **Lost the password, or everything:** `myapp call people.code '{"id": ..., "second_factor": true}'` on the server, or an admin in the app, makes a one-time code. It goes into the password field, works once, for a day.
- **After ten wrong tries the account pauses,** a minute at first, up to twelve hours. A browser used before goes on working, and a one-time code always does. The answer never says that an account pauses: `wrong_sign_in` is all.
- Changing one's own password, app or passkeys asks for a sign-in right before, each time, and signs out everywhere else.
- A session ends after a day without use and after a week in any case.

## After a restore

A copy can hold a key that was withdrawn since, or a password that was changed because it was stolen. Give `d.Store()` to the app's copies: the accounts are then in every copy, and no call can bring them back. That takes `door.RestoreFile` in a command of the app, while it is stopped. So nobody can sign in and no key works in a restored accounts file. The app's log says so. Make a code for one person on the server (`people.code`); that person wakes the others with `people.wake` and `keys.wake`, or an admin wakes all with `people.wake_all`.

## For the app's own code

| | |
| --- | --- |
| `door.PersonOf(ctx)` | the number of the person behind a call, also for their keys. Store it; ask `people.get` for the name. An unknown number is somebody who is gone; no number is used twice |
| `door.SessionOf(ctx)` | the number of this browser's session |
| `d.Check(ctx, "titles.wipe")` | asks again inside a call, for a second permission or before a late step |
| `d.Holders(ctx, "titles.read")` | the people who may do it now |
| `d.Seen(ctx)` | counts what happens inside an open connection as use |
| `Options.Ended` | hears which sessions, keys and people ended or changed |
| `Options.Changes` | tells open pages that people or keys changed |

A call's `api.Caller(ctx).Context` ends as soon as the session or key ends or may do something else. Tie long work and open connections to it, unless the work is meant to go on.

## What it does not do

No pages, no e-mail, no groups, no rights per object, no rules language, and it is no login service for others. It does not protect the home network or the machine: whoever can run programs as the app's user can read its files. An app that runs foreign code must run it as another user, and it gets no command socket; there the commands above run while the app is stopped.
