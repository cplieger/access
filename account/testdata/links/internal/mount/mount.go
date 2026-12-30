// Package mount builds an account Service wired with only the methods its
// caller passes and serves every accesshttp route over it, so one link
// profile differs from another only in what it wires.
package mount

import (
	"context"
	"crypto/rand"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// Serve wires passkeys, sso and totp into a Service over an in-memory
// store, mounts every route on one mux and serves it on localhost:8080.
func Serve(ctx context.Context, passkeys account.PasskeyMethod, sso account.OIDCMethod, totp account.TOTPConfig) error {
	store := accesstest.Direct(accesstest.NewMemStore())
	authn, err := access.New(store, access.Config{})
	if err != nil {
		return err
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		return err
	}
	limits := ratelimit.DefaultConfig()
	limits.Devices = access.NewEphemeralSealer()
	limiter, err := ratelimit.New(ctx, limits)
	if err != nil {
		return err
	}
	failureKey := make([]byte, 32)
	_, _ = rand.Read(failureKey)
	svc, err := account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		TOTP:          totp,
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			return account.Rules{Passkeys: passkeys, OIDC: sso}, nil
		},
		FailureKey: failureKey,
	})
	if err != nil {
		return err
	}
	h, err := accesshttp.New(accesshttp.Config{
		Account:    svc,
		Errors:     func(w http.ResponseWriter, _ *http.Request, e access.Error) { http.Error(w, string(e.Code), e.Status) },
		Prefix:     "/api/auth",
		OIDCPrefix: "/api/auth/oidc",
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	routes := h.Routes()
	for i := range routes {
		mux.Handle(routes[i].Method+" "+routes[i].Path, routes[i].Handler)
	}
	srv := &http.Server{Addr: "localhost:8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
