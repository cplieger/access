package accesswire_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// personWant is Person's answer to each admitted credential for an action
// that needs a recent sign-in and one that needs a full sign-in, as
// RequireRecentAuth and RequireRecentFullAuth give them: a code, and the
// reason "" or full_sign_in. theirs is the answer for an action that is an owner's or
// that of somebody who manages users, where it is another.
var personWant = []struct {
	cred, path   string
	recent, full errcode.Code
	fullReason   string
	theirs       errcode.Code
}{
	{cred: "admin", path: "/me"},
	{cred: "user", path: "/me", theirs: access.CodeRightRequired},
	{cred: "user stale", path: "/me", recent: ra, full: ra, fullReason: "full_sign_in", theirs: access.CodeRightRequired},
	{cred: "admin stale", path: "/me", recent: ra, full: ra, fullReason: "full_sign_in"},
	{cred: "admin stepped", path: "/me", full: ra, fullReason: "full_sign_in"},
	{cred: "key all", path: "/feed", recent: pr, full: pr},
}

// TestPerson asks the Guard's Person, inside each admitted request, about
// admin_account and each full sign-in action, and holds it to personWant;
// a context no Guard admitted gets person_required.
func TestPerson(t *testing.T) {
	f := newFixture(t, setup{})
	full := []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "key_rotate", "keep_fewer_backups"}
	f.askPerson = append([]string{"admin_account"}, full...)
	for _, c := range personWant {
		t.Run(c.cred, func(t *testing.T) {
			if f.do(t, c.path, cookieOrKey(c.cred)); f.ran == nil {
				t.Fatalf("%s did not run as %s", c.path, c.cred)
			}
			checkPerson(t, f.ran.person["admin_account"], c.recent, "")
			for _, action := range full {
				if c.theirs != "" && action != "key_rotate" {
					checkPerson(t, f.ran.person[action], c.theirs, "")
					continue
				}
				checkPerson(t, f.ran.person[action], c.full, c.fullReason)
			}
		})
	}
	checkPerson(t, f.guard.Person(t.Context(), "admin_account"), pr, "")
}

// TestKeyMay holds the actions an API key may take to the right that is ticked on it and
// that its user has: httpwire asks for one inside a row that takes keys.
func TestKeyMay(t *testing.T) {
	f := newFixture(t, setup{edit: func(c *account.Config) {
		c.Rights = append(slices.Clone(fixtureRights), account.Right{Name: access.RightUsers}, account.Right{Name: access.RightSignIn}, account.Right{Name: access.RightBackups})
	}})
	f.addKey(t, "key sign-in", rightRead, access.RightSignIn)
	f.addKey(t, "key backups", rightRead, access.RightBackups)
	f.addKeyOf(t, f.bob, "user key sign-in", rightRead, access.RightSignIn, access.RightBackups)
	f.addRotatedKey(t, "key replaced", rightRead, access.RightSignIn, access.RightBackups)
	may := map[string][]string{
		"key sign-in": {"sign_in_methods", "trusted_proxies", "secret_retarget"}, "key backups": {"keep_fewer_backups"},
		"key all": nil, "user key sign-in": nil, "admin": nil, "key replaced previous": nil,
	}
	for cred, want := range may {
		c, path := bearer(cred), "/feed"
		if cred == "admin" {
			c, path = cookie(cred), "/me"
		}
		var got []string
		f.ask = func(ctx context.Context) {
			for _, action := range []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "keep_fewer_backups", "key_rotate", "admin_account", ""} {
				if f.guard.KeyMay(ctx, action) {
					got = append(got, action)
				}
			}
		}
		if f.do(t, path, c); f.ran == nil {
			t.Fatalf("%s did not run as %s", path, cred)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s may take %q, want %q", cred, got, want)
		}
	}
	if f.guard.KeyMay(t.Context(), "secret_retarget") {
		t.Error("a context that no Guard admitted may take an action")
	}
}

// TestTheirRows serves the two Accesses that take certain people and the API keys they
// ticked it on, an owner's row and one of whoever manages users, and a row that everybody
// may use and that moves a stored password.
func TestTheirRows(t *testing.T) {
	f := newFixture(t, setup{edit: func(c *account.Config) {
		c.Rights = append(slices.Clone(fixtureRights), account.Right{Name: access.RightUsers}, account.Right{Name: access.RightSignIn}, account.Right{Name: access.RightBackups})
	}})
	f.addKey(t, "key sign-in", access.RightSignIn)
	f.addKey(t, "key backups", access.RightBackups)
	f.addKey(t, "key reads and signs in", rightRead, access.RightSignIn)
	f.addRotatedKey(t, "key replaced", rightRead, access.RightSignIn, access.RightBackups)
	carol := &access.User{Username: "carol", Rights: []string{rightRead, access.RightUsers}, Enabled: true}
	if err := f.store.CreateUser(t.Context(), carol); err != nil {
		t.Fatal(err)
	}
	f.addSession(t, "manager", carol.ID, time.Now(), time.Time{})
	f.addKeyOf(t, carol.ID, "manager's key", access.RightSignIn, access.RightBackups)
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{
		{Name: "reach.get", Method: http.MethodGet, Path: "/reach", Summary: "Read the reach", Description: "Reads the reach.", Access: accesswire.SignInAccess()},
		{Name: "copies.get", Method: http.MethodGet, Path: "/copies", Summary: "Read the copies", Description: "Reads the copies.", Access: accesswire.BackupsAccess()},
		{
			Name: "password.move", Method: http.MethodPost, Path: "/password/move", Summary: "Move a password", Description: "Sends a stored password to a new address.",
			Access: httpwire.Access{Class: httpwire.Scoped, Schemes: accesswire.SignInAccess().Schemes, Scope: rightRead}, PersonActions: []string{"secret_retarget"},
		},
	}}
	table.Areas = areas(table.Endpoints)
	rate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	move := func(ctx context.Context, _ call) (httpwire.None, error) {
		return httpwire.None{}, httpwire.RequirePersonOrKey(ctx, "secret_retarget")
	}
	api, err := httpwire.New(table, []httpwire.Binding{httpwire.Bind("reach.get", f.handler("reach.get")), httpwire.Bind("copies.get", f.handler("copies.get")), httpwire.Bind("password.move", move)},
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(rate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	missing := access.CodeRightRequired
	for cred, want := range map[string]errcode.Code{
		"admin": "", "admin stale": ra, "user": missing, "manager": missing,
		"key all": access.CodePersonRequired, "key reads and signs in": "", "key sign-in": missing, "key replaced previous": access.CodePersonRequired,
	} {
		rec := f.postPerson(t, api, "/password/move", cred)
		var got struct {
			Code errcode.Code `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Code != want || (want == "") != (rec.Code < 300) {
			t.Errorf("%s moves a password = %d %q, want %q", cred, rec.Code, got.Code, want)
		}
	}
	f.api = api
	for cred, want := range map[string][2]errcode.Code{
		"admin": {}, "admin stale": {ra, ra}, "admin stepped": {ra, ra}, "user": {missing, missing}, "manager": {missing, ""},
		"key sign-in": {"", missing}, "key backups": {missing, ""}, "key all": {missing, missing}, "manager's key": {missing, ""}, "key replaced previous": {missing, missing},
	} {
		c := cookie(cred)
		if strings.Contains(cred, "key") {
			c = bearer(cred)
		}
		for i, path := range []string{"/reach", "/copies"} {
			rec := f.do(t, path, c)
			var got struct {
				Code errcode.Code `json:"code"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &got)
			if got.Code != want[i] || (want[i] == "") != (rec.Code < 300) {
				t.Errorf("%s on %s = %d %q, want %q", cred, path, rec.Code, got.Code, want[i])
			}
		}
	}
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
// to accounts_unavailable, which records no audit event.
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
	if len(f.audits) != 0 {
		t.Errorf("Config.Audit got %+v; the gate records no 503", f.audits)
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
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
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
		Access:        httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true, RecentAuth: httpwire.RecentStepUp},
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

// postPerson serves api a POST to path as cred that httpserver's gate
// passed, naming a session's own account in Account-Expect.
func (f *fixture) postPerson(t *testing.T, api *httpwire.API, path, cred string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(gated(t, api), http.MethodPost, "https://example.com/api"+path, http.NoBody)
	cookieOrKey(cred).apply(f, r)
	if !strings.HasPrefix(cred, "key ") {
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

// personAudit is one Person call inside a request admitted as cred on the
// row at path, and the refusal access gives it: person_required for any
// principal but a session, else the account service's recent sign-in
// check, its full sign-in check when full is set.
type personAudit struct {
	cred, path, action string
	class              gate.Class // a standalone gate row admitting cred at path
	person, full       bool
}

var personAudits = []personAudit{
	{cred: "key all", path: "/feed", action: "admin_account", class: gate.Key, person: true},
	{cred: "key all", path: "/feed", action: "key_rotate", class: gate.Key, person: true},
	{cred: "admin stale", path: "/me", action: "admin_account", class: gate.Session},
	{cred: "user stale", path: "/me", action: "admin_account", class: gate.Session},
	{cred: "admin stale", path: "/me", action: "key_rotate", class: gate.Session, full: true},
	{cred: "admin stepped", path: "/me", action: "admin_account", class: gate.Session},
	{cred: "admin stepped", path: "/me", action: "sign_in_methods", class: gate.Session, full: true},
	{cred: "admin stepped", path: "/me", action: "trusted_proxies", class: gate.Session, full: true},
	{cred: "admin stepped", path: "/me", action: "secret_retarget", class: gate.Session, full: true},
	{cred: "admin stepped", path: "/me", action: "key_rotate", class: gate.Session, full: true},
	{cred: "admin", path: "/me", action: "admin_account", class: gate.Session},
	{cred: "admin", path: "/me", action: "key_rotate", class: gate.Session, full: true},
}

// TestPersonAudit holds each refusal Person answers to the one event
// gate.Refuse records for the same principal and refusal on a standalone
// gate, handed to Config.Audit with the request Admit was given; an
// action Person admits records nothing.
func TestPersonAudit(t *testing.T) {
	f := newFixture(t, setup{})
	for _, c := range personAudits {
		t.Run(c.cred+" "+c.action, func(t *testing.T) {
			want, wantN := f.refuseEvent(t, c)
			f.askPerson, f.audits = []string{c.action}, nil
			if f.do(t, c.path, cookieOrKey(c.cred)); f.ran == nil {
				t.Fatalf("%s did not run as %s", c.path, c.cred)
			}
			if wantN == 0 {
				if f.ran.person[c.action] != nil || len(f.audits) != 0 {
					t.Errorf("Person = %v with events %+v; want nil and none", f.ran.person[c.action], f.audits)
				}
				return
			}
			if len(f.audits) != 1 {
				t.Fatalf("Config.Audit got %d events, want 1: %+v", len(f.audits), f.audits)
			}
			got := f.audits[0]
			if got.event != want || got.method != http.MethodGet || got.path != "/api"+c.path {
				t.Errorf("Config.Audit got %s %s %+v, want GET /api%s %+v", got.method, got.path, got.event, c.path, want)
			}
		})
	}
}

// refuseEvent is the event a standalone gate's Config.Audit gets when its
// row of c.class admits c's request and its handler refuses the principal
// through gate.Refuse with access's refusal for c, and how many it got.
func (f *fixture) refuseEvent(t *testing.T, c personAudit) (access.AuditEvent, int) {
	t.Helper()
	var got access.AuditEvent
	n := 0
	refuse := func(w http.ResponseWriter, r *http.Request) {
		p, _ := gate.Principal(r.Context())
		if c.person {
			gate.Refuse(w, r, access.NewError(access.CodePersonRequired, "", nil))
			return
		}
		check := f.accounts.RequireRecentAuth
		if c.full {
			check = f.accounts.RequireRecentFullAuth
		}
		if err := check(p); err != nil {
			e, _ := access.ErrorFor(err)
			gate.Refuse(w, r, e)
		}
	}
	rt := gate.Route{Name: "row", Method: http.MethodGet, Path: c.path, Class: c.class}
	g, err := gate.New(gate.Config{
		Authenticator: f.authn, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
		Audit: func(_ *http.Request, e access.AuditEvent) { got, n = e, n+1 },
	}, []gate.Route{rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(refuse)})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com"+c.path, http.NoBody)
	cookieOrKey(c.cred).apply(f, r)
	g.ServeHTTP(httptest.NewRecorder(), r)
	return got, n
}
