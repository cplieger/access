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

// TestPersonOnlyRow serves PersonOnly POST rows listing key_rotate, with
// and without RecentAuth, through httpwire.New: the binder asks Person
// before the handler, so a session stepped up by a code alone is refused
// with full_sign_in and a stale session with auth_recent_auth_required,
// each in the row's union, and a fresh session runs the row; the gate
// refuses a key person_required.
func TestPersonOnlyRow(t *testing.T) {
	f := newFixture(t, setup{})
	catalog, err := httpwire.NewCatalog(fleet.Specs())
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	rotate := func(context.Context, call) (httpwire.None, error) {
		ran = true
		return httpwire.None{}, nil
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes()[:1], Endpoints: []httpwire.Endpoint{{
		Name: "keys.rotate", Method: http.MethodPost, Path: "/keys/rotate", Summary: "Rotate a key", Description: "Rotates a key.",
		Access:        httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true, RecentAuth: true},
		PersonActions: []string{"key_rotate"},
	}, {
		Name: "keys.rotate_any", Method: http.MethodPost, Path: "/keys/rotate-any", Summary: "Rotate any key", Description: "Rotates any key.",
		Access:        httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true},
		PersonActions: []string{"key_rotate"},
	}}}
	table.Areas = areas(table.Endpoints)
	api, err := httpwire.New(table, []httpwire.Binding{httpwire.Bind("keys.rotate", rotate), httpwire.Bind("keys.rotate_any", rotate)},
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	// A stale session meets the gate's step-up on the RecentAuth row, and
	// Person's full sign-in check on the other.
	for _, rw := range []struct{ name, path, staleReason string }{
		{"keys.rotate", "/keys/rotate", ""},
		{"keys.rotate_any", "/keys/rotate-any", "full_sign_in"},
	} {
		for _, c := range []struct {
			cred         string
			want, reason string
		}{
			{"admin", "", ""},
			{"admin stepped", string(ra), "full_sign_in"},
			{"admin stale", string(ra), rw.staleReason},
			{"key all", string(pr), ""},
		} {
			t.Run(rw.name+" as "+c.cred, func(t *testing.T) {
				ran = false
				rec := f.postPerson(t, api, rw.path, c.cred)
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
}

// postPerson serves api a same-origin POST to path as cred, naming a
// session's own account in Account-Expect.
func (f *fixture) postPerson(t *testing.T, api *httpwire.API, path, cred string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.com/api"+path, http.NoBody)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	cookieOrKey(cred).apply(f, r)
	if _, isKey := f.keys[cred]; !isKey {
		r.Header.Set("Account-Expect", strconv.Quote(f.hintOf(t, "/me", cookie(cred))))
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, r)
	return rec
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
