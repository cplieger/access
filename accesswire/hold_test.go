package accesswire_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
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

// changing is a store that runs change once, when the next read of a user has
// its answer: between the gate's reading of a caller and the hold's.
type changing struct {
	accesstest.DirectStore
	change atomic.Pointer[func()]
	fails  atomic.Bool
}

func (s *changing) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := s.DirectStore.UserByID(ctx, id)
	if change := s.change.Swap(nil); change != nil {
		(*change)()
	}
	return u, found, err
}

func (s *changing) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	if s.fails.Load() {
		return nil, false, errors.New("the disk is gone")
	}
	return s.DirectStore.SessionByHash(ctx, h)
}

// TestHoldReadsItsCallerAgain: a caller who loses what let them in between the
// gate's reading and the hold's opens nothing, and the refusal is recorded.
func TestHoldReadsItsCallerAgain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		take      func(ctx context.Context, f *fixture, s *changing, admin, user access.Principal) error
		code      errcode.Code
		challenge string
		event     string // the Reason of the one gate.forbidden event; "" for none
		log       string
		status    int
	}{
		"right_taken": {
			status: http.StatusForbidden, code: access.CodeRightRequired, challenge: `scope="read"`, event: "right_required",
			take: func(ctx context.Context, f *fixture, _ *changing, admin, _ access.Principal) error {
				_, err := f.accounts.UpdateUser(ctx, admin, f.bob, account.UserChange{Rights: &[]string{rightWrite}})
				return err
			},
		},
		"session_revoked": {
			status: http.StatusUnauthorized, code: access.CodeSessionExpired, challenge: "Bearer realm=", event: "session_expired",
			take: func(ctx context.Context, f *fixture, _ *changing, _, user access.Principal) error {
				return f.accounts.RevokeSession(ctx, user, f.sessions["user"])
			},
		},
		"store_fails": {
			status: http.StatusServiceUnavailable, code: access.CodeAccountsUnavailable, log: "code=accounts_unavailable",
			take: func(_ context.Context, _ *fixture, s *changing, _, _ access.Principal) error {
				s.fails.Store(true)
				return nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := &changing{DirectStore: accesstest.Direct(accesstest.NewMemStore())}
			f := newFixture(t, setup{store: store})
			w := watch(t, f)
			admin, user := principalOf(t, f, "admin"), principalOf(t, f, "user")
			store.change.Store(new(func() {
				if err := tc.take(t.Context(), f, store, admin, user); err != nil {
					t.Error(err)
				}
			}))
			ran, rec, _ := w.open(t, f, credentialNamed("user"))
			if ran != nil {
				close(w.stop)
				t.Fatal("the call ran")
			}
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), `"`+string(tc.code)+`"`) {
				t.Errorf("the answer = %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); (got == "") != (tc.challenge == "") || !strings.Contains(got, tc.challenge) {
				t.Errorf("the challenge = %q, want %q in it", got, tc.challenge)
			}
			switch {
			case tc.event == "":
				if len(f.audits) != 0 {
					t.Errorf("Config.Audit got %+v, want none", f.audits)
				}
			case len(f.audits) != 1:
				t.Errorf("Config.Audit got %+v, want one event", f.audits)
			default:
				if a := f.audits[0]; a.event.Kind != gate.KindForbidden || a.event.Reason != tc.event || a.event.SessionID != f.sessions["user"] || a.path != "/api/items/watch" {
					t.Errorf("Config.Audit got %+v for %s, want %s of the session for the row", a.event, a.path, tc.event)
				}
			}
			want := 0
			if tc.log != "" {
				want = 1
			}
			if refusals := f.logs.refusals(); len(refusals) != want || want == 1 && !strings.Contains(refusals[0], tc.log) {
				t.Errorf("the guard's log lines = %q, want %d with %q", refusals, want, tc.log)
			}
		})
	}
}

// TestHoldAsksAgain: a change that ends the calls of a caller who keeps the
// right does not refuse the call that is being opened, and one that never
// stops does not keep the guard busy.
func TestHoldAsksAgain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		changes int
		runs    bool
	}{"one_change": {changes: 1, runs: true}, "no_end_of_changes": {changes: 100}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := &changing{DirectStore: accesstest.Direct(accesstest.NewMemStore())}
			f := newFixture(t, setup{store: store})
			w := watch(t, f)
			left := tc.changes
			var change func()
			change = func() {
				f.authn.EndHolds(f.bob)
				if left--; left > 0 {
					store.change.Store(&change)
				}
			}
			store.change.Store(&change)
			ran, rec, done := w.open(t, f, credentialNamed("user"))
			if (ran != nil) != tc.runs {
				t.Errorf("the call ran: %t, want %t; its answer = %d %s", ran != nil, tc.runs, rec.Code, rec.Body)
			}
			if ran != nil {
				if ran.Err() != nil {
					t.Errorf("it runs under a hold that has ended: %v", context.Cause(ran))
				}
				close(w.stop)
			}
			<-done
			if !tc.runs && rec.Code != http.StatusServiceUnavailable {
				t.Errorf("the answer = %d %s, want 503", rec.Code, rec.Body)
			}
			if len(f.audits) != 0 {
				t.Errorf("Config.Audit got %+v, want none", f.audits)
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
	if n := strings.Count(f.logs.String(), "code=held_limit"); n != 1 {
		t.Errorf("the log says %d times that the places are taken, want once: %s", n, f.logs)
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
