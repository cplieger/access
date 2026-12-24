# Non-goals

These are left out of access on purpose.

| Left out | Why, and what to use instead |
| --- | --- |
| Pages | The calls are the same for a page, a program and the command line. A page is one more user of them |
| Groups, rights per object, a language for rules | One short list of permissions that people and keys hold is enough for a home, and few rules leave few holes. "Only my own" is a condition inside the app's call |
| E-mail and SMS: codes, links, notices | access stores no address or phone number and sends nothing. A one-time code from an admin or the server brings somebody back |
| Several programs on one accounts file | One process decides everything. The file is locked while it runs |
| Several login services at once | Put one in front that brokers the others |
| Groups and roles from a login service | It says who somebody is, never what they may do. One group may decide who gets an account at all; what a new person may do stands in the app's settings |
| Signing out here when somebody signs out at the login service | A session ends by itself half an hour after somebody last did something, or later on networks an admin names; an admin ends it at once |
| Being a login service for other apps | Use Authentik, Authelia or Keycloak |
| Choosing which makes of passkey are allowed | That needs an identity provider with a policy of its own |
| A token against forged requests | A write from a browser must name the app's own page as its origin; package api of the shared modules refuses every other |
| Protection of the home network or the machine | Whoever can run programs as the app's user can read its files |
