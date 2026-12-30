package accesswire_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/httpwire"
)

// counted counts the transactions of a store, and fails its reads on request.
type counted struct {
	account.Store
	views, updates atomic.Int64
	down           atomic.Bool
}

func (s *counted) View(ctx context.Context, fn func(account.Tx) error) error {
	s.views.Add(1)
	if s.down.Load() {
		return errors.New("the disk is gone")
	}
	return s.Store.View(ctx, fn)
}

func (s *counted) Update(ctx context.Context, fn func(account.Tx) error) error {
	s.updates.Add(1)
	return s.Store.Update(ctx, fn)
}

// admittedAs is the principal of a call that c got in with.
func admittedAs(t *testing.T, f *fixture, c credential) httpwire.Principal {
	t.Helper()
	for _, path := range []string{"/me", "/feed"} {
		if f.do(t, path, c); f.ran != nil {
			return f.ran.p
		}
	}
	t.Fatalf("%s gets in nowhere", c.name)
	return httpwire.Principal{}
}

func rowsAccess() []httpwire.Access {
	var out []httpwire.Access
	for _, rw := range rows {
		out = append(out, rw.access)
	}
	return out
}

// publicAlone is MayRead's answer over rowsAccess for who may read no other row.
func publicAlone() []bool {
	var out []bool
	for _, rw := range rows {
		out = append(out, rw.access.Class == httpwire.Public)
	}
	return out
}

func mayRead(t *testing.T, f *fixture, p httpwire.Principal) []bool {
	t.Helper()
	got, err := f.guard.MayRead(t.Context(), p, rowsAccess())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestMayReadIsAdmitsAnswer holds MayRead on each row to what a call with the
// same credential gets there, and to one reading that writes nothing.
func TestMayReadIsAdmitsAnswer(t *testing.T) {
	store := &counted{Store: accesstest.NewMemStore()}
	f := newFixture(t, setup{store: accesstest.Direct(store)})
	creds := []credential{
		cookie("admin"), cookie("admin stale"), cookie("admin stepped"), cookie("user"), cookie("user stale"),
		bearer("key read"), bearer("key all"), bearer("key none"), bearer("user key all"),
	}
	for _, c := range creds {
		t.Run(c.name, func(t *testing.T) {
			var want []bool
			for _, rw := range rows {
				f.do(t, rw.path, c)
				want = append(want, f.ran != nil)
			}
			p := admittedAs(t, f, c)
			logged, audited := f.logs.String(), len(f.audits)
			updates, before := store.updates.Load(), store.views.Load()
			if _, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{{Class: httpwire.Scoped, Schemes: both, Scope: rightRead}}); err != nil {
				t.Fatal(err)
			}
			one := store.views.Load() - before
			got := mayRead(t, f, p)
			for i, rw := range rows {
				if got[i] != want[i] {
					t.Errorf("%s: MayRead = %t, and a call gets in: %t", rw.name, got[i], want[i])
				}
			}
			if all := store.views.Load() - before - one; all != one {
				t.Errorf("%d rows took %d reads of the store, and one row %d", len(rows), all, one)
			}
			if store.updates.Load() != updates || f.logs.String() != logged || len(f.audits) != audited {
				t.Error("MayRead wrote to the store, the log or the audit")
			}
		})
	}
}

// TestMayReadAfterAChange: the answer is of now, not of when p got in.
func TestMayReadAfterAChange(t *testing.T) {
	items := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightRead}
	me := httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly}
	for _, tc := range []struct {
		name, cred string
		change     func(ctx context.Context, f *fixture) error
		items, me  bool
	}{
		{"nothing", "user", func(context.Context, *fixture) error { return nil }, true, true},
		{"the right is taken", "user", func(ctx context.Context, f *fixture) error {
			return f.store.UpdateUser(ctx, &access.User{ID: f.bob, Username: "bob", Enabled: true})
		}, false, true},
		{"the user is disabled", "user", func(ctx context.Context, f *fixture) error {
			return f.store.UpdateUser(ctx, &access.User{ID: f.bob, Username: "bob", Rights: []string{rightRead}})
		}, false, false},
		{"the session is gone", "user", func(ctx context.Context, f *fixture) error {
			return f.store.DeleteSession(ctx, access.SessionRef{ID: f.sessions["user"], UserID: f.bob})
		}, false, false},
		{"the key is gone", "key read", func(ctx context.Context, f *fixture) error {
			return f.store.DeleteAPIKey(ctx, access.KeyRef{ID: f.keys["key read"], UserID: f.alice})
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, setup{})
			p := admittedAs(t, f, credentialNamed(tc.cred))
			if err := tc.change(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			got, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{items, {Class: httpwire.Public}, me})
			if want := []bool{tc.items, true, tc.me}; err != nil || !slices.Equal(got, want) {
				t.Errorf("MayRead = %t, %v, want %t", got, err, want)
			}
		})
	}
}

// TestMayReadWhenNobodyCanSay: an outage is an error and never a no, and what
// is not needed is not asked.
func TestMayReadWhenNobodyCanSay(t *testing.T) {
	store, rules := &counted{Store: accesstest.NewMemStore()}, &rulesSwitch{}
	f := newFixture(t, setup{store: accesstest.Direct(store), rules: rules.rules})
	p := admittedAs(t, f, credentialNamed("admin"))
	me := httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly}
	recent := httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, RecentAuth: httpwire.RecentStepUp}
	rules.bad.Store(true)
	if got, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{me}); err != nil || !got[0] {
		t.Errorf("rules nobody can use, on a row that asks for no recent sign-in: %t, %v", got, err)
	}
	if got, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{me, recent}); err == nil {
		t.Errorf("rules nobody can use, on a row that asks for a recent sign-in: %t, want an error", got)
	}
	rules.bad.Store(false)
	store.down.Store(true)
	if got, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{me}); err == nil {
		t.Errorf("a store that cannot be read: %t, want an error", got)
	}
	if got, err := f.guard.MayRead(t.Context(), p, []httpwire.Access{{Class: httpwire.Public}}); err != nil || !got[0] {
		t.Errorf("a Public row beside a store that cannot be read: %t, %v", got, err)
	}
}

// TestMayReadOfNobody: who this Guard did not admit reads Public rows alone.
func TestMayReadOfNobody(t *testing.T) {
	f, other := newFixture(t, setup{}), newFixture(t, setup{})
	for name, p := range map[string]httpwire.Principal{
		"anonymous": httpwire.Anonymous(), "another guard's": admittedAs(t, other, credentialNamed("admin")),
		"built by hand": httpwire.KeyPrincipal("key:1", nil), "zero": {},
	} {
		if got := mayRead(t, f, p); !slices.Equal(got, publicAlone()) {
			t.Errorf("%s: MayRead = %t", name, got)
		}
		if got := f.guard.PersonOf(p); got != "" {
			t.Errorf("%s: PersonOf = %q", name, got)
		}
	}
	// A second guard over the same accounts could look the session up.
	second, err := accesswire.New(accesswire.Config{Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	p := admittedAs(t, f, credentialNamed("admin"))
	if got, err := second.MayRead(t.Context(), p, rowsAccess()); err != nil || !slices.Equal(got, publicAlone()) || second.PersonOf(p) != "" {
		t.Errorf("a second guard: MayRead = %t, %v, PersonOf = %q", got, err, second.PersonOf(p))
	}
}

// TestPersonOf: a person's sessions and API keys name one person.
func TestPersonOf(t *testing.T) {
	f := newFixture(t, setup{})
	for cred, user := range map[string]int64{"admin": f.alice, "admin stale": f.alice, "key read": f.alice, "user": f.bob} {
		if got, want := f.guard.PersonOf(admittedAs(t, f, credentialNamed(cred))), account.PersonID(user); got != want {
			t.Errorf("%s: PersonOf = %q, want %q", cred, got, want)
		}
	}
}
