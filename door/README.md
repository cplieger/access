# door

door is the sign-in of a self-hosted app: who the people are, what each person and each API key may do, and how somebody gets in. It keeps all of it in a file of its own, apart from the app's data.

**Early test version: names, behaviour and the stored file still change. No person outside the project has examined it yet, so put nothing real behind it.**

```go
// The key file, made only while the app has no data yet: github.com/cplieger/go/core/sealed
key, err := sealed.KeyFileFor("/data/keys/app.key", "/data/accounts.db", "/data/app.db")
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
	Permissions: d.Permissions(), Guard: d.Guard,
	GuardCodes: door.GuardCodes(), FieldCodes: door.FieldCodes(),
	Calls: append(d.Calls(), myCalls...),
	...
})
```

Every call of the app's own names one permission in `Needs`; door decides who has it. `serve.Config.Cookies` gets `d.Cookies()`.

The server's own commands come through a socket that only the app's user can open. They are the same calls behind another guard, and nobody can make the first account without them:

```go
go command.Serve(ctx, "/run/myapp/app.sock", h.For(d.ServerGuard), log) // github.com/cplieger/go/process/command
```

`command.Run` turns `myapp call people.first '{...}'` into such a call. An app without a socket (see the end) gives `command.Env.Open` a function that opens the same files and answers the same `h.For(d.ServerGuard)`.

## The first start

A new app answers nothing but `not_set_up`. The first account is made by a command on the server, never over the network:

```sh
myapp call people.first '{"name": "ann"}'
```

It answers a one-time code. Ann opens the app and types her name and the code; the app asks for a password and a second factor, and she is in. Without a page the same goes over `POST /api/sign-in`: send what you know, read in `needed` what is missing, send everything again.

An agent needs a key instead of a password. The server can make one at once, also before Ann has signed in:

```sh
myapp call keys.make '{"name": "agent", "holds": ["titles.read"]}'
```

`holds` names what it may do, at least one permission; grave ones go under `grave`. It belongs to the first admin; `"person": <number>` names somebody else. An app that has nobody yet gets an admin called `admin` with its first key. A one-time code (`people.code`) lets them in, should anybody ever want to.

## Who may do what

- People and keys get their permissions from one list: the app's, and door's own such as `people.manage`. Nothing is given unless somebody gives it.
- **An admin** may do everything, also what later versions add. Only an admin makes another. A key is never one.
- **Nobody gives what they do not hold,** and nobody changes, removes or resets somebody who holds more.
- **A key** does what is on its own list and its person may do. A key made by a key gets at most the same, and ends with it.
- **Grave** permissions, such as managing people, must be given to a key by name. Such a key is refused without encryption, because whoever listens would get the whole key. Other keys work over plain HTTP from the home network.
- **Fresh** permissions decide who gets in and how, such as managing people. A change asks the person to sign in once more, also when they just signed in; then nothing asks again for ten minutes. Calls that only read (`GET`) do not ask, and keys are never asked.
- At least one admin who can sign in always remains.

## Keys: one for each program

A key has a name, its own ticks, and a secret that the program sends. Its number stands for the program, so store that (`api.Caller(ctx).ID` is `key:<number>`): it stays when the secret changes.

- **Change it** with `keys.save`: name, permissions, end, on or off. What is taken from a key is taken from every key that came from it, in the same save. The first grave permission brings a new secret and ends the old ones, because until then somebody may have read it on the way.
- **A new secret** (`keys.new_secret`) leaves everything else as it is. With `keep_old` the one used last works for one more day, so nothing breaks; `keys.list` shows when each was last used.
- **Who may do that:** the person the key belongs to, and the server. Another person with `keys.manage` can only make it less: take permissions, switch it off and on again, withdraw it. A secret acts in the name of its person, so whoever wants more takes the key over first.
- **Take it over** (`keys.take_over`): it is yours then, with the keys that came from it, and keeps only what it could do until now. It also frees a key from the one that made it. The person before may still know the secrets; `new_secret` ends them, those of the keys that came from it too, and answers a new one for each.
- **A key changes only keys that came from it,** never itself, and takes none over.
- **Removing a person who has keys** is refused until you say for each what becomes of it: `ends`, `goes_on` or `goes_on_with_new_secret`. What goes on is yours.

After a restore a key takes the secrets it had when the copy was made. `keys.list` says when each was made.

## Getting in, and getting back in

- Password and authenticator app, or a passkey alone. Everybody needs a second factor, unless that was switched off in the settings.
- **A login service of your own,** such as Authentik, beside these ways or instead of them (`PUT /api/settings/sign-in`; try it first with `POST /api/settings/sign-in/test`). Give it the address `https://<your app>/api/sign-in/service/return`. It says who somebody is, never what they may do. If you like, whoever it knows gets an account at their first sign-in, or only the members of one group: name the group and, in `new_people_hold`, the ordinary permissions a new person starts with. The service names the groups as the claim `groups`, in the ID token or in its UserInfo answer; what it says later about groups changes nothing here. Admins need a password of their own, for the day it is down. **When it is the only way,** people who are added join there with their name and one-time code (`POST /api/sign-in/service`); whoever has a password already connects their account first, while they are signed in (`POST /api/me/service`). The test asks the service how it works; whether it takes your client and its secret shows at the first sign-in.
- **Lost the phone:** type the recovery code, shown once at the start, in place of the app's code. It counts only after name and password, never alone.
- **Lost the password, or everything:** `myapp call people.code '{"id": ..., "second_factor": true}'` on the server, or an admin in the app, makes a one-time code. It goes into the password field, works once, for a day.
- **A browser the app does not know yet solves a small puzzle** before a password is looked at: some work in the background while the person types, nothing to see. It makes trying many passwords expensive. The page gets it from `GET /api/sign-in` or from the answer that says `"needed": ["puzzle"]`, and sends the solution as `puzzle`. The pages of the ui library do that; for a page of your own, the work stands at the top of `puzzle/puzzle.go`, with worked examples in `puzzle/testdata/examples.json`. A program calls `puzzle.Solve`. One-time codes, passkeys and API keys need none.
- **After ten wrong tries the account pauses,** a minute at first, then longer each time, up to twelve hours; after a hundred wrong tries for good. A browser used before goes on working, and a one-time code always does. The answer never says that an account pauses: `wrong_sign_in` is all.
- Changing one's own password, app or passkeys is fresh too, and signs out everywhere else.

## How long somebody stays signed in

Half an hour after they last did something, twelve hours on networks an admin names (`networks`, such as `192.168.1.0/24` or the range of a VPN), and a week in any case. All three are settings. Whoever goes from a named network to another place gets the shorter time at once. If the app cannot tell where people come from, the shorter time holds for all of them, and its log says so: name the proxy in front of it.

**Your app says what counts as doing something.** No call counts by itself, because a page also sends some that nobody caused. There is one signal, and two ways to give it:

- the page sends `POST /api/me/alive` when somebody presses, types or opens it, at most once a minute. The pages of `@cplieger/ui` do that by themselves. The answer says when the sign-in ends, so the page can warn before; `GET /api/me` says it too.
- the server calls `d.Alive(ctx)` with the context of the person's call, for what it knows better: a film that plays, typing in a terminal, an agent that works for them.

Work can go on while a phone has cut its connection. Keep `context.WithoutCancel(ctx)` of the call that started it or watched it, and give the signal with that, for as long as the work really runs and no longer than some hours. It ends by itself when the person signs out.

Do not give it on a timer alone: a forgotten page would stay signed in until the week is over. The signal is no proof of who is there and opens no fresh permission.

## After a restore

A copy can hold a key that was withdrawn since, or a password that was changed because it was stolen. Give `d.Store()` to the app's copies: the accounts are then in every copy, and no call can bring them back. That takes `door.RestoreFile` in a command of the app, while it is stopped. A copy needs no key file, so it also brings the accounts to a new machine; for that its secrets lie open in it: keep copies where only you can read them. So nobody can sign in and no key works in a restored accounts file. The sign-in only says `wrong_sign_in`, as always; the app's log says what happened. Make a code for one person on the server (`people.code`); that person wakes the others with `people.wake` and `keys.wake`, or an admin wakes all with `people.wake_all`. The login service is off, because it may have been given up since; an admin switches it on again.

## A new key file

`door.ChangeKey(ctx, path, both, fresh, log)` is the accounts' part of `sealed.KeyFile.Change`, while the app is stopped. Browsers count as unknown afterwards. With a key file the accounts do not belong to, the app does not start: bring the right one back. The same when the file is gone, because `sealed.KeyFileFor` never makes a second one beside data. If it is lost, restore a copy; the command for that makes the new one with `sealed.CreateKeyFile`. Without a copy `door.LostKey` takes the accounts into use with another key; whoever has an authenticator app then needs a one-time code that replaces it.

## For the app's own code

| | |
| --- | --- |
| `door.PersonOf(ctx)` | the number of the person behind a call, also for their keys. Store it; ask `people.get` for the name. An unknown number is somebody who is gone; no number is used twice |
| `door.SessionOf(ctx)` | the number of this browser's session |
| `d.Check(ctx, "titles.wipe")` | asks again inside a call, for a second permission or before a late step |
| `d.Holders(ctx, "titles.read")` | the people who may do it now |
| `d.Alive(ctx)` | says that the person is still there, so they stay signed in |
| `Options.Ended` | hears which sessions, keys and people ended or changed |
| `Options.SignedOut` | hears who was signed out everywhere, also when no session was left. An app that sends messages to phones forgets their devices then. Answer an error if you could not: this and `Ended` are told again every minute until you have heard, also after a crash, so either may come twice |
| `Options.Changes` | tells open pages that people or keys changed |

A call's `api.Caller(ctx).Context` ends as soon as the session or key ends or may do something else. Tie long work and open connections to it, unless the work is meant to go on.

## What it does not do

No pages, no e-mail, no groups, no rights per object, no rules language, and it is no login service for others. It does not protect the home network or the machine: whoever can run programs as the app's user can read its files.

**An app that runs foreign code,** such as agents or terminals, keeps it in a container of its own, away from the accounts:

- One container has this package, the accounts, the key file, the copies, the proxy's secret and the ports. It runs nothing foreign.
- The other has the foreign code. It has a network of its own without the first container in it, no port, no mount of the first one's folders or of a folder above them, and none of its secrets in its environment.
- Whoever holds a key that is root on the server, or may use Docker there, walks around this wall. Do not leave such a key with the foreign code.

An app that keeps both in one container runs the foreign code as another user than itself, gives it no way to read those files, and opens no command socket: there the commands above run while the app is stopped.
