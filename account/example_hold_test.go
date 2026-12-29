package account_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// Example_heldStream serves a server-sent event stream on plain net/http,
// held with Authenticator.Hold, and ends it when its session is revoked.
func Example_heldStream() {
	ctx := context.Background()
	store := accesstest.NewMemStore()
	authn, err := access.New(account.AuthStore(store), access.Config{Cookie: access.CookieConfig{Name: "app_session"}})
	if err != nil {
		log.Fatal(err)
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		log.Fatal(err)
	}
	limits := ratelimit.DefaultConfig()
	limits.Devices = access.NewEphemeralSealer()
	limiter, err := ratelimit.New(ctx, limits)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = limiter.Shutdown(ctx) }()
	events := make(chan account.Event, 16)
	svc, err := account.New(ctx, account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		Rules:         func(context.Context, account.Tx) (account.Rules, error) { return account.Rules{}, nil },
		Rights:        []account.Right{{Name: "read", Label: "Read", Allows: "Read everything."}},
		FailureKey:    access.GenerateSealerKey(),
		OnEvent: func(ev account.Event) {
			select { // OnEvent must not block: a full feed drops the event
			case events <- ev:
			default:
			}
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = svc.Shutdown(ctx) }()

	// admit is the route's own check, run before Hold and at every recheck.
	admit := func(p access.Principal) error {
		if !p.IsSession() {
			return access.ErrUnauthenticated
		}
		return nil
	}
	ended := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(access.Passive(r.Context())) // holding a stream open is no activity
		p, err := authn.Authenticate(r)
		if err == nil {
			err = admit(p)
		}
		var held context.Context
		var release func()
		if err == nil {
			held, p, release, err = authn.Hold(r.Context(), p, admit) // serve the p Hold checked
		}
		if err != nil {
			e, ok := access.ErrorFor(err)
			switch {
			case ok:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(e.Status)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": string(e.Code)})
			case errors.Is(err, access.ErrHoldEnded):
				// An empty stream, which EventSource reopens; it never
				// reopens one answered with another status.
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
			default:
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
			return
		}
		defer release()
		rc := http.NewResponseController(w)
		w.Header().Set("Content-Type", "text/event-stream")
		if held.Err() != nil { // ended since Hold returned: an empty stream
			ended <- context.Cause(held)
			return
		}
		ready, _ := json.Marshal(map[string][]string{"rights": p.User.Rights})
		_, _ = fmt.Fprintf(w, "event: ready\ndata: %s\n\n", ready)
		_ = rc.Flush()
		for {
			select {
			case <-held.Done():
				ended <- context.Cause(held)
				return
			case ev := <-events:
				if held.Err() == nil { // once the hold ends, write nothing more
					_, _ = fmt.Fprintf(w, "event: %s\ndata: {}\n\n", ev.Kind)
					_ = rc.Flush()
				}
			}
		}
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// alice signed in earlier: her browser holds this session's cookie.
	alice := &access.User{Username: "alice@home", Rights: []string{"read"}, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now()}
	if err := store.Update(ctx, func(tx account.Tx) error { return tx.CreateUser(ctx, alice) }); err != nil {
		log.Fatal(err)
	}
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	laptop := &access.Session{
		ID: "alice-laptop", UserID: alice.ID, TokenHash: hash, MultiFactor: true,
		AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now,
	}
	if err := store.Update(ctx, func(tx account.Tx) error { return tx.CreateSession(ctx, laptop) }); err != nil {
		log.Fatal(err)
	}
	cookieConfig := authn.Cookie()
	cookie := &http.Cookie{Name: cookieConfig.CookieName(), Value: token.Reveal()}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/events", http.NoBody)
	if err != nil {
		log.Fatal(err)
	}
	req.AddCookie(cookie)
	resp, err := srv.Client().Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	lines := bufio.NewScanner(resp.Body)
	next := func() string {
		for lines.Scan() {
			if line := lines.Text(); line != "" && line != "data: {}" {
				return line
			}
		}
		if err := lines.Err(); err != nil {
			return "read: " + err.Error()
		}
		return "end of stream"
	}
	fmt.Println(next())
	fmt.Println(next())

	// An event that ends no hold reaches the stream.
	if _, err := svc.CreateUser(ctx, account.OutOfBand("cli"), account.NewUser{Username: "bob@home", Rights: []string{"read"}}); err != nil {
		log.Fatal(err)
	}
	fmt.Println(next())

	// alice signs out in another tab: her stream ends before the revoke
	// returns, and the session_revoked event it publishes never reaches it.
	signOut := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://app.example/api/auth/logout", http.NoBody)
	signOut.AddCookie(cookie)
	p, err := authn.Authenticate(signOut)
	if err != nil {
		log.Fatal(err)
	}
	if err := svc.RevokeSession(ctx, p, p.SessionID); err != nil {
		log.Fatal(err)
	}
	fmt.Println(next())
	e, _ := access.ErrorFor(<-ended)
	fmt.Println("why:", e.Status, e.Code)
	// Output:
	// event: ready
	// data: {"rights":["read"]}
	// event: user_created
	// end of stream
	// why: 401 auth_session_expired
}
