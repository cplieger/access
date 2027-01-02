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
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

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
	data    = must(filepath.Abs("data")) // the folder of the app's files
	keyFile = data + "/keys/notes.key"   // seals the secrets of authenticator apps
	socket  = data + "/admin/admin.sock" // what the commands on the server speak to
)

// notes is the app's own table. It lies beside the accounts because each row is a person's,
// and goes when that person is deleted. Never edit a step that has run: add another one.
var notes = sqlitestore.Part{Name: "notes", Steps: []sqlitestore.Step{{SQL: `create table notes(
	id      integer primary key,
	user_id integer not null references access_users(id) on delete cascade,
	text    text not null
) strict`}}}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(accessadmin.Run(ctx, accessadmin.Command{Program: "./notes", Socket: socket, Args: os.Args[2:]}))
	}
	set := openStore(ctx, len(os.Args) > 1 && os.Args[1] == "new")
	db := must(set.DB("accounts"))
	store := accessdb.New(db)
	keys, totp := openKeys(ctx, set)

	authn := must(access.New(account.AuthStore(store), access.Config{
		Cookie: access.CookieConfig{Name: "notes_session"},
	}))
	svc := must(account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        must(access.NewHasher(access.HasherConfig{})),
		Limiter:       must(ratelimit.New(ctx, ratelimit.DefaultConfig())),
		TOTP:          totp,
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			return account.Rules{HTTPSOrigin: origin, KeyPrefix: "notes_", RequireSecondFactor: true}, nil
		},
		Rights: []account.Right{
			{Name: "notes_read", Label: "Read notes", Allows: "Reads your notes."},
			{Name: access.RightUsers},
			{Name: access.RightAPIKeys},
		},
	}))
	auth := must(accesshttp.New(accesshttp.Config{
		Account: svc, Errors: refuse,
		Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc",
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

	commands := serveCommands(svc, func(ctx context.Context) (int, error) { return newKey(ctx, set, keys) })
	accessadmin.LogSetup(ctx, slog.Default(), svc, "./notes", origin) // until somebody has set the app up
	server := &http.Server{Addr: "localhost:8443", Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := server.ListenAndServeTLS("cert.pem", "key.pem"); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	select {
	case <-ctx.Done(): // Ctrl+C, or a stop by systemd or Docker
	case <-db.Stopped(): // no save and no read works until the file is opened again
		log.Print("the disk failed during a save: start the app again")
	}
	end, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := errors.Join(server.Shutdown(end), commands.Shutdown(end), svc.Shutdown(end), set.Close(end)); err != nil {
		log.Print("stopped with something still running: ", err)
	}
}

// openStore opens the app's file, and makes it with `./notes new` alone: a disk that is not
// mounted looks like a first start.
func openStore(ctx context.Context, first bool) *sqlitestore.Set {
	cfg := sqlitestore.Config{
		Dir: data + "/db", Version: "0.1.0",
		Signs: []string{keyFile}, // a file that is missing beside its key is a lost one
		Files: []sqlitestore.File{{Name: "accounts", Parts: []sqlitestore.Part{accessdb.Part(), notes}}},
	}
	set, err := sqlitestore.Open(ctx, cfg)
	switch {
	case first && errors.Is(err, sqlitestore.ErrMissing):
		set, err = sqlitestore.Create(ctx, cfg)
	case errors.Is(err, sqlitestore.ErrMissing):
		log.Fatalf("no data in %s. If there was some, its disk is not mounted, or this is the wrong folder. A new app begins with ./notes new", cfg.Dir)
	}
	return must(set, err)
}

// openKeys opens the key file, and makes one only while nothing is sealed, since a disk that
// comes late looks like a lost key. Without the right key the app runs on: whoever has an
// authenticator app cannot sign in with it then, and nobody can set one up.
func openKeys(ctx context.Context, set *sqlitestore.Set) (*sealed.KeyFile, account.TOTPConfig) {
	keys, err := sealed.OpenKeyFile(ctx, keyFile)
	if err != nil {
		log.Printf("the key file %s cannot be used: %v", keyFile, err)
		return nil, account.TOTPConfig{Away: true, Issuer: "Notes"}
	}
	k := must(set.CheckKey(ctx, keys.Sealer()))
	if k.Sealed == 0 && noKey(keys) {
		if err := keys.Create(ctx); err != nil {
			log.Fatal(err)
		}
		k = must(set.CheckKey(ctx, keys.Sealer())) // from now on the store knows this key
	}
	if noKey(keys) || k.Foreign || !k.Newer.IsZero() {
		log.Printf("stop the app, put its own key file at %s and start it again", keyFile)
		return keys, account.TOTPConfig{Away: true, Issuer: "Notes"}
	}
	return keys, account.TOTPConfig{Sealer: keys.Sealer(), Issuer: "Notes"}
}

func noKey(keys *sealed.KeyFile) bool { return keys.Sealer().KeyIDs().Current == "" }

// newKey is `./notes admin new-key`, for a key file that is lost for good: it makes another one,
// or goes on with one from before that is there. It answers how many stored values that can cost.
func newKey(ctx context.Context, set *sqlitestore.Set, keys *sealed.KeyFile) (int, error) {
	if keys == nil {
		return 0, accessadmin.ErrKeyThere // damaged: a person moves it away first
	}
	k, err := set.CheckKey(ctx, keys.Sealer())
	if err != nil {
		return 0, err
	}
	if _, err := sealed.OpenKeyFileReadOnly(ctx, keyFile); errors.Is(err, sealed.ErrNoKey) && !noKey(keys) && !k.Foreign {
		return 0, accessadmin.ErrKeyGone // the file was deleted, and the running app alone has the key
	}
	switch {
	case k.Foreign, !noKey(keys) && k.Newer.IsZero():
		return 0, accessadmin.ErrKeyThere
	case noKey(keys):
		err = keys.Create(ctx)
	}
	if err != nil {
		return 0, err
	}
	return k.Sealed, set.NewKey(ctx, keys.Sealer())
}

// serveCommands answers `notes admin ...` on a socket that only the app's own user reaches.
func serveCommands(svc *account.Service, newKey func(context.Context) (int, error)) *http.Server {
	listener := must(ownersock.Listen(ownersock.Config{Path: socket}))
	server := &http.Server{
		Handler: accessadmin.Handler(accessadmin.Config{
			Program: "./notes", Accounts: func() *account.Service { return svc }, NewKey: newKey,
		}),
		ConnContext: ownersock.ConnContext,
	}
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	return server
}

// me runs for a signed-in person alone.
func me(w http.ResponseWriter, r *http.Request) {
	p, _ := gate.Principal(r.Context())
	answer(w, http.StatusOK, map[string]any{"user": p.User.Username})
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
			slog.ErrorContext(r.Context(), "notes.read_failed", "error", err)
			refuse(w, r, access.NewError(access.CodeInternalError, "", err))
			return
		}
		answer(w, http.StatusOK, map[string]any{"user": p.User.Username, "notes": count})
	}
}

// refuse writes every refusal, in your app's own form.
func refuse(w http.ResponseWriter, _ *http.Request, e access.Error) {
	answer(w, e.Status, map[string]any{
		"code": e.Code, "detail": e.Detail, "reason": e.Reason, "fields": access.FieldViews(e.Fields),
	})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
```

## Start it

You need Linux, Go 1.27.5 or newer, and curl. In an empty folder, make a module with `go mod init example.com/notes`, save the program as `main.go`, and run these once:

```sh
go mod tidy
go run "$(go env GOROOT)/src/crypto/tls/generate_cert.go" --host localhost
go build -o notes .
./notes new
```

`new` makes the data folder. From the second start on it is `./notes` alone.

The log says that nobody has an account yet, and names the command that prints the setup token. In a second terminal, be the first person. Choose a password of 15 letters or more:

```sh
token=$(./notes admin setup-token)
curl --cacert cert.pem -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/setup/password \
  --json "{\"token\":\"$token\",\"username\":\"alice@example.com\",\"password\":\"YOUR PASSWORD\"}"
```

The answer has a `ticket` and says `enrol`: the app wants a second factor before anybody is in. Ask for the secret of an authenticator app, and type `text` of the answer into yours:

```sh
curl --cacert cert.pem -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/pending/totp/begin \
  --json '{"ticket":"THE TICKET"}'
curl --cacert cert.pem -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/pending/totp/finish \
  --json '{"ticket":"THE TICKET","code":"THE CODE"}'
```

The last answer has a recovery code. It gets you in once without the phone, so keep it.

Make an API key that may read notes, and use it. The answer shows the key once, in `key`:

```sh
curl --cacert cert.pem -b cookies -c cookies -H 'Sec-Fetch-Site: same-origin' https://localhost:8443/api/auth/apikeys \
  --json '{"label":"reader","rights":["notes_read"]}'
curl --cacert cert.pem -H 'Authorization: Bearer THE KEY' https://localhost:8443/api/notes
```

That call has both `-b` and `-c` because the session gets a new cookie when a key is made. The one before it ends then.

These commands are for a try at a machine of your own. Whoever else uses it can see what stands in a command line while it runs, passwords and keys too.

## What each part is for

- **The data.** `accessdb.Part()` is the tables of access, and `notes` is the app's own. They share the file because a note belongs to a person and goes with them. Keep data that belongs to nobody in a file of its own, so that the sign-in does not hang on it ([access/accessdb](../accessdb/README.md)).
- **The key file.** It seals the secrets of authenticator apps, so a stolen data file does not give them away. Tell people to keep a copy of it apart from the data. When it is lost for good, `./notes admin new-key` goes on without it ([When the key file is gone](totp.md#when-the-key-file-is-gone)).
- **The rights.** `notes_read` is this app's own. `users` and `api_keys` are access's, and let somebody manage people and keys. A right that is not in the list exists for nobody ([Rights](configuration.md#rights)).
- **The gate.** One row for each of your routes says who may call it. A path below `/api/` without a row is not found ([Guarding your own routes](gate.md)).
- **The commands.** `./notes admin` lists them. They speak to the running app over a socket that only its own system user reaches ([Commands on the server](server-commands.md)).

## Before others use it

- **Its address.** Change `origin`, the `Addr` of the server and the certificate to the name people open. The test certificate ends after a year, and the app reads a new one only when it starts. [httpserver](https://github.com/cplieger/go/tree/dev/httpserver), by the same author, opens the ports of an app with a certificate of its own, and takes one from outside without a restart.
- **A proxy.** Behind one, set `access.Config.ClientAddr`, or everybody counts as one visitor ([Authenticator configuration](configuration.md#authenticator-configuration)).
- **Backups.** The program makes none. sqlitestore has [nightly backups](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/nightly-backups.md), and [a command](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/commands.md) that checks the data, brings a backup back, and goes back to the version before an update. Its [conditions](https://github.com/cplieger/go/blob/dev/sqlitestore/docs/conditions.md) say what helps when a disk is full.
- **Passkeys.** They need an address with a name. Set `Rules.Passkeys` ([Passkeys](webauthn.md)).
- **The rest.** Go through the checklist at the end of the [security standard for apps](app-security-standard.md).
