// Command gateonly is an app that only guards its own API: access, gate and
// ratelimit over the app's own store, with no account.
package main

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
)

type store struct{}

func (store) SessionByHash(context.Context, access.Hash) (*access.Session, bool, error) {
	return nil, false, nil
}

func (store) SessionByID(context.Context, access.SessionRef) (*access.Session, bool, error) {
	return nil, false, nil
}

func (store) SettleSession(context.Context, access.SessionRef, access.Hash, time.Time) error {
	return nil
}

func (store) UpdateSessionActivity(context.Context, access.Hash, access.SessionActivity) error {
	return nil
}

func (store) UserByID(context.Context, int64) (*access.User, bool, error) { return nil, false, nil }

func (store) APIKeyByHash(context.Context, access.Hash) (*access.Key, bool, error) {
	return nil, false, nil
}

func (store) TouchAPIKey(context.Context, int64, access.Hash, time.Time) error { return nil }

func main() {
	ctx := context.Background()
	authn, err := access.New(store{}, access.Config{})
	if err != nil {
		log.Fatal(err)
	}
	limits := ratelimit.DefaultConfig()
	limits.Devices = access.NewEphemeralSealer()
	limiter, err := ratelimit.New(ctx, limits)
	if err != nil {
		log.Fatal(err)
	}
	writeError := func(w http.ResponseWriter, _ *http.Request, e access.Error) { http.Error(w, string(e.Code), e.Status) }
	ping := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, parseErr := netip.ParseAddrPort(r.RemoteAddr)
		if parseErr != nil || limiter.Request(ratelimit.IPKey(addr.Addr())) != nil {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	me := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := gate.Principal(r.Context())
		_, _ = w.Write([]byte(p.User.Username))
	})
	g, err := gate.New(gate.Config{Authenticator: authn, Errors: writeError}, []gate.Route{
		{Name: "ping", Method: http.MethodGet, Path: "/api/ping", Class: gate.Public},
		{Name: "me", Method: http.MethodGet, Path: "/api/me", Class: gate.Session},
	}, map[string]http.Handler{"ping": ping, "me": me})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: "localhost:8080", Handler: g, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
