package accesswire_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// watching is an API with one Held row that takes a session or a key with the
// right to read, over f's Guard. Each call it runs answers the context it runs
// under, and stays until that context or the test's step ends.
type watching struct {
	api  *httpwire.API
	runs chan context.Context
	stop chan struct{}
}

func watch(t *testing.T, f *fixture) *watching {
	t.Helper()
	w := &watching{runs: make(chan context.Context, 1), stop: make(chan struct{})}
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{{
		Name: "items.watch", Method: http.MethodGet, Path: "/items/watch", Summary: "Watch the items", Description: "Watches the items.",
		Access: httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightRead}, Held: true,
	}}}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	w.api, err = httpwire.New(table, []httpwire.Binding{httpwire.Bind("items.watch", func(ctx context.Context, _ call) (httpwire.None, error) {
		w.runs <- ctx
		select {
		case <-ctx.Done():
		case <-w.stop:
		}
		return httpwire.None{}, nil
	})}, httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(refusingDoc)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }),
		httpwire.WithHold(func(*http.Request) (func(), *httpwire.Error) { return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// open calls the row as c and answers what the call runs under, or its answer
// when it does not run. done closes once the call has been answered.
func (w *watching) open(t *testing.T, f *fixture, c credential) (ran context.Context, rec *httptest.ResponseRecorder, done chan struct{}) {
	t.Helper()
	// A server ends the request's context when its handler returns.
	ctx, end := context.WithCancel(t.Context())
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/api/items/watch", http.NoBody)
	c.apply(f, r)
	rec, done = httptest.NewRecorder(), make(chan struct{})
	go func() {
		defer close(done)
		defer end()
		w.api.ServeHTTP(rec, r)
	}()
	select {
	case ran = <-w.runs:
	case <-done:
	}
	return ran, rec, done
}

// TestHoldEndsWithItsCaller: a call that holds its connection ends when what
// let it in is taken back, and says why.
func TestHoldEndsWithItsCaller(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		as   string
		take func(t *testing.T, f *fixture) error
		why  errcode.Code // the refusal the cause names; "" for none
	}{
		"session_revoked": {as: "user", why: se, take: func(t *testing.T, f *fixture) error {
			return f.accounts.RevokeSession(t.Context(), principalOf(t, f, "user"), f.sessions["user"])
		}},
		"key_revoked": {as: "key read", why: ki, take: func(t *testing.T, f *fixture) error {
			return f.accounts.RevokeAnyAPIKey(t.Context(), account.OutOfBand("test"), f.keys["key read"])
		}},
		"other_rights": {as: "user", take: func(t *testing.T, f *fixture) error {
			rights := []string{rightRead, rightWrite}
			_, err := f.accounts.UpdateUser(t.Context(), principalOf(t, f, "admin"), f.bob, account.UserChange{Rights: &rights})
			return err
		}},
		"disabled": {as: "user", take: func(t *testing.T, f *fixture) error {
			_, err := f.accounts.UpdateUser(t.Context(), principalOf(t, f, "admin"), f.bob, account.UserChange{Enabled: new(false)})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, setup{})
			w := watch(t, f)
			ran, rec, done := w.open(t, f, credentialNamed(tc.as))
			if ran == nil {
				t.Fatalf("the call = %d %s, want it to run", rec.Code, rec.Body)
			}
			if p, ok := accesswire.Principal(ran); !ok || p.User == nil {
				t.Errorf("the principal of the call = %+v, %t", p, ok)
			}
			if ran.Err() != nil {
				t.Fatalf("it ended at once: %v", context.Cause(ran))
			}
			if err := tc.take(t, f); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				close(w.stop)
				t.Fatal("the call went on after what let it in was taken back")
			}
			cause := context.Cause(ran)
			if e, _ := access.ErrorFor(cause); !errors.Is(cause, access.ErrHoldEnded) || e.Code != tc.why {
				t.Errorf("why it ended = %v (%q), want ErrHoldEnded and %q", cause, e.Code, tc.why)
			}
		})
	}
}

// TestHoldTakesAPlace: a session has so many places, and a call gives its own
// back when it returns.
func TestHoldTakesAPlace(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{maxHolds: 1})
	w := watch(t, f)
	first, rec, done := w.open(t, f, credentialNamed("user"))
	if first == nil {
		t.Fatalf("the first call = %d %s, want it to run", rec.Code, rec.Body)
	}
	if ran, rec, _ := w.open(t, f, credentialNamed("user")); ran != nil || rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a second call with one place taken = %d %s, want 503 and when to try again", rec.Code, rec.Body)
	}
	w.stop <- struct{}{}
	<-done
	// The place comes back with the end of the request's context, a moment
	// after the answer.
	var third context.Context
	for end := time.Now().Add(5 * time.Second); third == nil; {
		if third, rec, done = w.open(t, f, credentialNamed("user")); third == nil && time.Now().After(end) {
			t.Fatalf("a call after the first returned = %d %s, want it to run", rec.Code, rec.Body)
		}
	}
	w.stop <- struct{}{}
	<-done
}

// principalOf is what the Authenticator answers for the credential name.
func principalOf(t *testing.T, f *fixture, name string) access.Principal {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	credentialNamed(name).apply(f, r)
	p, err := f.authn.Authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
