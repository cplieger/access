package accesswire_test

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// openapiJSON stands in for the document wiregen writes from the table.
var openapiJSON = []byte(`{"openapi":"3.1.0"}`)

// ExampleNew guards a table of a Session row and a Key row, which only an
// admin's key with the right notify may call, and serves the Session row a
// request carrying no credential.
func ExampleNew() {
	accounts, stop := exampleAccounts()
	defer stop()

	guard := must(accesswire.New(accesswire.Config{Accounts: accounts}))
	table := &httpwire.Table{
		Prefix: "/api", Catalog: must(httpwire.NewCatalog(accesswire.Specs())), Schemes: guard.Schemes(),
		Areas: []httpwire.Area{{Name: "me", Description: "The signed-in account."}, {Name: "notify", Description: "Notifications."}},
		Endpoints: []httpwire.Endpoint{{
			Name: "me.get", Method: http.MethodGet, Path: "/me",
			Summary: "Read the account", Description: "Reads the signed-in account.",
			Access: httpwire.Access{Class: httpwire.Session, Schemes: []string{accesswire.SchemeSession}},
		}, {
			Name: "notify.send", Method: http.MethodPost, Path: "/notify/send",
			Summary: "Send a notification", Description: "Sends one notification.",
			Access: httpwire.Access{Class: httpwire.Key, Schemes: []string{accesswire.SchemeKey}, Scope: "notify"},
		}},
	}
	ok := func(context.Context, httpwire.Call[httpwire.None, httpwire.None, httpwire.None, httpwire.None]) (httpwire.None, error) {
		return httpwire.None{}, nil
	}
	api := must(httpwire.New(table, []httpwire.Binding{httpwire.Bind("me.get", ok), httpwire.Bind("notify.send", ok)},
		httpwire.WithGuard(guard), httpwire.WithSchema(openapiJSON),
		httpwire.WithKeyRate(must(httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{}))),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return cmp.Or(p.Hint(), p.Credential()) })))

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/api/me", http.NoBody))
	env := must(httpwire.DecodeEnvelope(rec.Body.Bytes()))
	fmt.Println(rec.Code, env.Code)
	// Output: 401 auth_required
}

// exampleAccounts is an account service over the in-memory test store,
// standing in for the app's own, and the func that stops it.
func exampleAccounts() (*account.Service, func()) {
	ctx := context.Background()
	store := accesstest.Direct(accesstest.NewMemStore())
	authn := must(access.New(store, access.Config{Cookie: access.CookieConfig{Name: "example_session"}}))
	lcfg := ratelimit.DefaultConfig()
	lcfg.Devices = access.NewEphemeralSealer()
	limiter := must(ratelimit.New(ctx, lcfg))
	svc := must(account.New(ctx, account.Config{
		Store: store, Policy: account.RightsPolicy{}, Authenticator: authn,
		Rights: []account.Right{{Name: "notify", Label: "Send a notice", Allows: "Send a notice to everybody."}},
		Hasher: must(access.NewHasher(access.HasherConfig{})), Limiter: limiter,
		Rules: func(context.Context, account.Tx) (account.Rules, error) { return account.Rules{}, nil }, FailureKey: []byte("example-failure-key-of-32-bytes!"),
	}))
	return svc, func() {
		_ = svc.Shutdown(ctx)
		_ = limiter.Shutdown(ctx)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
