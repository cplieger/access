package fleet_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/cplieger/access/fleet"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// personWant is Person's answer to each admitted credential for an action
// that needs a recent sign-in and one that needs a full sign-in, as
// RequireRecentAuth and RequireRecentFullAuth give them: a code, and the
// reason "" or full_sign_in.
var personWant = []struct {
	cred, path   string
	recent, full errcode.Code
	fullReason   string
}{
	{cred: "admin", path: "/me"},
	{cred: "user", path: "/me"},
	{cred: "admin stale", path: "/me", recent: ra, full: ra, fullReason: "full_sign_in"},
	{cred: "admin stepped", path: "/me", full: ra, fullReason: "full_sign_in"},
	{cred: "key all", path: "/feed", recent: pr, full: pr},
}

// TestPerson asks the Guard's Person, inside each admitted request, about
// admin_account and each full sign-in action, and holds it to personWant;
// the bypass and a context no Guard admitted get person_required.
func TestPerson(t *testing.T) {
	f := newFixture(t, setup{})
	full := []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "key_rotate"}
	f.askPerson = append([]string{"admin_account"}, full...)
	for _, c := range personWant {
		t.Run(c.cred, func(t *testing.T) {
			if f.do(t, c.path, cookieOrKey(c.cred)); f.ran == nil {
				t.Fatalf("%s did not run as %s", c.path, c.cred)
			}
			checkPerson(t, f.ran.person["admin_account"], c.recent, "")
			for _, action := range full {
				checkPerson(t, f.ran.person[action], c.full, c.fullReason)
			}
		})
	}
	b := newFixture(t, setup{bypass: true})
	b.askPerson = f.askPerson
	b.do(t, "/items", credentialNamed("none"))
	for _, action := range b.askPerson {
		checkPerson(t, b.ran.person[action], pr, "")
	}
	checkPerson(t, f.guard.Person(t.Context(), "admin_account"), pr, "")
}

// cookieOrKey is the fixture credential name: a Bearer key for a "key "
// name, else a session cookie.
func cookieOrKey(name string) credential {
	if strings.HasPrefix(name, "key ") {
		return bearer(name)
	}
	return cookie(name)
}

func checkPerson(t *testing.T, err error, want errcode.Code, reason string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("Person = %v, want nil", err)
		}
		return
	}
	e, ok := errors.AsType[*httpwire.Error](err)
	if !ok || e.Code != want || e.Reason != reason {
		t.Errorf("Person = %#v, want %s with reason %q", err, want, reason)
	}
}

// TestPersonRulesInvalid holds a Person check that cannot read the Rules
// to auth_unavailable.
func TestPersonRulesInvalid(t *testing.T) {
	var rs rulesSwitch
	f := newFixture(t, setup{rules: rs.rules})
	f.askPerson = []string{"admin_account", "key_rotate"}
	rs.bad.Store(true)
	if f.do(t, "/me", credentialNamed("admin")); f.ran == nil {
		t.Fatal("/me did not run")
	}
	for _, action := range f.askPerson {
		checkPerson(t, f.ran.person[action], un, "")
	}
}

// TestPersonOnlyRow serves a PersonOnly POST row listing key_rotate
// through httpwire.New: the binder asks Person before the handler, so a
// session stepped up by a code alone is refused with full_sign_in, and a
// fresh session runs the row; the gate refuses a key person_required.
func TestPersonOnlyRow(t *testing.T) {
	f := newFixture(t, setup{})
	catalog, err := httpwire.NewCatalog(fleet.Specs())
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes()[:1], Endpoints: []httpwire.Endpoint{{
		Name: "keys.rotate", Method: http.MethodPost, Path: "/keys/rotate", Summary: "Rotate a key", Description: "Rotates a key.",
		Access:        httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true, RecentAuth: true},
		PersonActions: []string{"key_rotate"},
	}}}
	api, err := httpwire.New(table, []httpwire.Binding{httpwire.Bind("keys.rotate", func(_ context.Context, _ call) (httpwire.None, error) {
		ran = true
		return httpwire.None{}, nil
	})}, httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cred         string
		want, reason string
	}{
		{"admin", "", ""},
		{"admin stepped", string(ra), "full_sign_in"},
		{"admin stale", string(ra), ""},
		{"key all", string(pr), ""},
	} {
		t.Run(c.cred, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.com/api/keys/rotate", http.NoBody)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			cookieOrKey(c.cred).apply(f, r)
			if _, isKey := f.keys[c.cred]; !isKey {
				r.Header.Set("Account-Expect", strconv.Quote(f.hintOf(t, "/me", cookie(c.cred))))
			}
			ran = false
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			if c.want == "" {
				if !ran {
					t.Errorf("answered %d %s without running the row", rec.Code, rec.Body.String())
				}
				return
			}
			env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
			if err != nil || string(env.Code) != c.want || env.Reason != c.reason || ran {
				t.Errorf("answered %d %s (ran %v), want %s with reason %q", rec.Code, rec.Body.String(), ran, c.want, c.reason)
			}
		})
	}
}

// hintOf is the Account-Hint c's request to the row at path names.
func (f *fixture) hintOf(t *testing.T, path string, c credential) string {
	t.Helper()
	v, err := strconv.Unquote(f.do(t, path, c).Header().Get("Account-Hint"))
	if err != nil {
		t.Fatalf("Account-Hint as %s: %v", c.name, err)
	}
	return v
}
