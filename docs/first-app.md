# A whole small app

This page shows an app that keeps its people in a file, takes API keys and authenticator apps, and has commands for the day nobody can sign in. It is for a developer who has run the example of the [README](../README.md) and wants the next step. Copy it, and take out what you do not need.

## The program

```go
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/ownersock"
	"github.com/cplieger/go/sqlitestore"
)

const origin = "https://localhost:8443" // where people open the app

var (
	data    = must(filepath.Abs("data")) // the folder that the app keeps its files in
	keyFile = data + "/keys/notes.key"   // seals the secrets of authenticator apps
	socket  = data + "/admin/notes.sock" // what the commands on the server speak to
)

// notes is the app's own table. Its rows go when their person is deleted.
var notes = sqlitestore.Part{Name: "notes", Steps: []sqlitestore.Step{{SQL: `create table notes(
	id      integer primary key,
	user_id integer not null references access_users(id) on delete cascade,
	text    text not null
) strict`}}}

func main() {
	ctx := context.Background()
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(accessadmin.Run(ctx, accessadmin.Command{Program: "notes", Socket: socket, Args: os.Args[2:]}))
	}
	logger := slog.Default()
	set := openStore(ctx)
	db := must(set.DB("notes"))
	store := accessdb.New(db)

	authn := must(access.New(account.AuthStore(store), access.Config{
		Cookie: access.CookieConfig{Name: "notes_session"},
	}))
	svc := must(account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        must(access.NewHasher(access.HasherConfig{})),
		Limiter:       must(ratelimit.New(ctx, ratelimit.DefaultConfig())),
		TOTP:          authenticators(ctx, set),
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			return account.Rules{HTTPSOrigin: origin, KeyPrefix: "notes_"}, nil
		},
		Rights: []account.Right{
			{Name: "notes_read", Label: "Read notes", Allows: "Reads your notes."},
			{Name: access.RightUsers},
			{Name: access.RightAPIKeys},
		},
	}))
	auth := must(accesshttp.New(accesshttp.Config{
		Account: svc, Errors: refuse,
		Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", SignInPath: "/login",
	}))

	mux := http.NewServeMux()
	for path, h := range accesshttp.ByPath(auth.Routes()) {
		mux.Handle(path, h)
	}
	mux.Handle("/api/", must(gate.New(
		gate.Config{Authenticator: authn, Errors: refuse, Origins: svc.Origins},
		[]gate.Route{
			{Name: "me", Method: http.MethodGet, Path: "/api/me", Class: gate.Session},
			{Name: "notes", Method: http.MethodGet, Path: "/api/notes", Class: gate.Either, Right: "notes_read"},
		},
		map[string]http.Handler{"me": http.HandlerFunc(me), "notes": readNotes(db)},
	)))

	serveCommands(svc, logger)
	accessadmin.LogSetup(ctx, logger, svc, "notes", origin) // until somebody has set the app up
	log.Fatal(http.ListenAndServeTLS("localhost:8443", "cert.pem", "key.pem", mux))
}

// openStore opens the app's file, and makes it while neither it nor the key file is there.
func openStore(ctx context.Context) *sqlitestore.Set {
	cfg := sqlitestore.Config{
		Dir: data + "/db", Version: "0.1.0",
		Signs: []string{keyFile}, // with the key there, a missing file is a lost one
		Files: []sqlitestore.File{{Name: "notes", Parts: []sqlitestore.Part{accessdb.Part(), notes}}},
	}
	set, err := sqlitestore.Open(ctx, cfg)
	if errors.Is(err, sqlitestore.ErrMissing) {
		set, err = sqlitestore.Create(ctx, cfg)
	}
	return must(set, err)
}

// authenticators has the key that seals the secrets of authenticator apps. It makes one only
// while nothing is sealed, since a disk that comes late looks like a lost key.
func authenticators(ctx context.Context, set *sqlitestore.Set) account.TOTPConfig {
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		log.Fatal(err)
	}
	keys := must(sealed.OpenKeyFile(ctx, keyFile))
	k := must(set.CheckKey(ctx, keys.Sealer()))
	switch {
	case k.Foreign || !k.Newer.IsZero():
		log.Print("this is not the key file that the app needs: ", keyFile)
		return account.TOTPConfig{Away: true, Issuer: "Notes"}
	case keys.Sealer().KeyIDs().Current != "": // all is well
	case k.Sealed == 0:
		if err := keys.Create(ctx); err != nil {
			log.Fatal(err)
		}
	default:
		log.Print("put the key file back: ", keyFile)
		return account.TOTPConfig{Away: true, Issuer: "Notes"}
	}
	return account.TOTPConfig{Sealer: keys.Sealer(), Issuer: "Notes"}
}

// serveCommands answers `notes admin ...` on a socket that only the app's own user reaches.
func serveCommands(svc *account.Service, logger *slog.Logger) {
	listener := must(ownersock.Listen(ownersock.Config{Path: socket, Logger: logger}))
	server := &http.Server{
		Handler: accessadmin.Handler(accessadmin.Config{
			Program: "notes", Accounts: func() *account.Service { return svc }, Logger: logger,
		}),
		ConnContext: ownersock.ConnContext,
	}
	go func() { log.Fatal(server.Serve(listener)) }()
}

// me runs for a signed-in person alone.
func me(w http.ResponseWriter, r *http.Request) {
	p, _ := gate.Principal(r.Context())
	_ = json.NewEncoder(w).Encode(map[string]string{"user": p.User.Username})
}

// readNotes runs for whoever has the right notes_read, in a session or with an API key.
func readNotes(db *sqlitestore.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := gate.Principal(r.Context())
		var count int
		err := db.Read(r.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
			return tx.QueryRowContext(ctx, "select count(*) from notes where user_id = ?", p.User.ID).Scan(&count)
		})
		if err != nil {
			refuse(w, r, access.NewError(access.CodeInternalError, "", err))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"user": p.User.Username, "notes": count})
	}
}

// refuse writes every refusal, in your app's own form.
func refuse(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code": e.Code, "detail": e.Detail, "reason": e.Reason, "fields": access.FieldViews(e.Fields),
	})
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
```

## Start it

In an empty folder, make a module with `go mod init example.com/notes`, save the program as `main.go`, and run these once:

```sh
go mod tidy
go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" --host localhost
go build -o notes .
./notes
```

The log says that nobody has an account yet, and names the command that prints the setup token. In a second terminal, be the first person:

```sh
token=$(./notes admin setup-token)
curl -k -b cookies -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/setup/password \
  --json "{\"token\":\"$token\",\"username\":\"alice@example.com\",\"password\":\"seven green kettles sing\"}"
```

Make an API key that may read notes, and use it. The answer has the key once, in `key`:

```sh
curl -k -b cookies -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/apikeys \
  --json '{"label":"reader","rights":["notes_read"]}'
curl -k -H 'Authorization: Bearer THE KEY' https://localhost:8443/api/notes
```

Both `-b` and `-c` are there because the session gets a new cookie when a key is made. The one before it ends then.

Stop the app and start it again: Alice is still there, and `./notes admin setup-token` says that the app is set up.

## What each part is for

- **The file.** `accessdb.Part()` is the tables of access, and `notes` is the app's own. They share one file because a note belongs to a person, and goes when that person is deleted. Keep data that belongs to nobody in a file of its own ([access/accessdb](../accessdb/README.md)).
- **The key file.** It seals the secrets of authenticator apps, so a stolen `notes.db` does not give them away. Tell people to keep a copy of it apart from the data. While it is missing the app runs on, and asks for it in its log ([When the key file is gone](totp.md#when-the-key-file-is-gone)).
- **The rights.** `notes_read` is this app's own. `users` and `api_keys` are access's, and let somebody manage people and keys. A right that is not in the list exists for nobody ([Rights](configuration.md#rights)).
- **The gate.** One row for each of your routes says who may call it. A path below `/api/` without a row is not found ([Guarding your own routes](gate.md)).
- **The commands.** `./notes admin` lists them. They speak to the running app over a socket that only its own system user reaches ([Commands on the server](server-commands.md)).

## Before others use it

- Ask everybody for a second factor: `RequireSecondFactor: true` in `account.Rules`. The first setup then asks for an authenticator app too.
- Give the server time limits, with an `http.Server` of your own in place of `http.ListenAndServeTLS`.
- Behind a proxy, set `access.Config.ClientAddr` ([Authenticator configuration](configuration.md#authenticator-configuration)).
- Passkeys need an address with a name: set `Rules.Passkeys` ([Passkeys](webauthn.md)).
- Go through the checklist at the end of the [security standard for apps](app-security-standard.md).
