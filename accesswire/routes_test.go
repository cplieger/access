package accesswire_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/httpwire"
)

// budget is a KeyLimiter that gives each name left tokens.
type budget struct {
	spent map[string]int
	left  int
}

func (b *budget) Take(name string) (time.Duration, bool) {
	b.spent[name]++
	return 90 * time.Second, b.spent[name] <= b.left
}

const testPassword = "correct-horse-battery-1"

// routesFixture is a fixture whose table lists access's own routes beside two
// rows of the app's, me.get for a session and feed.get for a key.
func routesFixture(t *testing.T, edit func(*account.Config)) (*fixture, *budget) {
	t.Helper()
	f := newFixture(t, setup{edit: edit})
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{f.alice, f.bob} {
		u, _, err := f.store.UserByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if u.PasswordHash, err = hasher.Hash(t.Context(), testPassword); err != nil {
			t.Fatal(err)
		}
		if err := f.store.UpdateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	b := &budget{spent: map[string]int{}, left: 1}
	catalog, err := httpwire.NewCatalog(accesswire.Specs(), accesswire.RouteSpecs())
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.guard.Routes(accesswire.RoutesConfig{Catalog: catalog, KeyRate: b, Prefix: "/api"})
	if err != nil {
		t.Fatal(err)
	}
	use := httpwire.AdapterUse{Adapter: a, Admits: true}
	for i := range a.Endpoints {
		use.Mount = append(use.Mount, a.Endpoints[i].Name)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Adapters: []httpwire.AdapterUse{use}}
	var bs []httpwire.Binding
	for _, rw := range rows {
		if rw.name != "me.get" && rw.name != "feed.get" {
			continue
		}
		table.Endpoints = append(table.Endpoints, httpwire.Endpoint{
			Name: rw.name, Method: http.MethodGet, Path: rw.path, Summary: "Read " + rw.name, Description: "Reads " + rw.name + ".", Access: rw.access,
		})
		bs = append(bs, httpwire.Bind(rw.name, f.handler(rw.name)))
	}
	table.Areas = areas(table.Endpoints)
	f.api, err = httpwire.New(table, bs,
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(b),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatalf("New with access's routes: %v", err)
	}
	return f, b
}

// keyRights lists the two rights access's own routes ask for.
func keyRights(c *account.Config) {
	c.Rights = append(slices.Clone(fixtureRights), account.Right{Name: access.RightUsers}, account.Right{Name: access.RightAPIKeys})
}

// write is c's POST of body to path, from a page made for the account with
// hint expect, "" for a page made for nobody.
func (f *fixture) write(t *testing.T, path, body, expect string, c credential) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(gated(t, f.api), http.MethodPost, "https://example.com/api"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if expect != "" {
		r.Header.Set("Account-Expect", `"`+expect+`"`)
	}
	c.apply(f, r)
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, r)
	return rec
}

// hint is the Account-Hint the table's own rows answer c's session.
func (f *fixture) hint(t *testing.T, c credential) string {
	t.Helper()
	h := f.do(t, "/me", c).Header().Get("Account-Hint")
	if len(h) < 3 {
		t.Fatalf("the session of %s has no Account-Hint", c.name)
	}
	return strings.Trim(h, `"`)
}

func wantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	got := ""
	if env, err := httpwire.DecodeEnvelope(rec.Body.Bytes()); err == nil {
		got = string(env.Code)
	}
	if rec.Code != status || got != code {
		t.Errorf("%s = %d %q %s, want %d %q", what, rec.Code, got, rec.Body, status, code)
	}
}

// TestRoutesAreRows: httpwire takes every route access has, with and without
// its two rights in the app's list, each under the name and path docs/accesswire.md states.
func TestRoutesAreRows(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*account.Config){"sessions_only": nil, "with_keys": keyRights} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := routesFixture(t, edit)
			served := map[string]string{}
			for i := range f.api.Table().Endpoints {
				ep := &f.api.Table().Endpoints[i]
				if ep.Adapter == accesswire.RoutesName {
					served[ep.Method+" "+f.api.Table().Path(ep)] = ep.Name
				}
			}
			want := accesshttp.Descriptors(accesshttp.DescriptorConfig{Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc"})
			if len(served) != len(want) {
				t.Errorf("%d rows, access has %d routes", len(served), len(want))
			}
			for i := range want {
				if served[want[i].Method+" "+want[i].Path] == "" {
					t.Errorf("no row serves %s, %s %s", want[i].Name, want[i].Method, want[i].Path)
				}
			}
			for at, row := range map[string]string{
				"POST /api/auth/login/password":              "auth.login.password",
				"POST /api/auth/login/second-passkey/finish": "auth.login.second_passkey.finish",
				"POST /api/auth/logout":                      "auth.logout",
				"GET /api/auth/oidc/callback":                "auth.oidc.callback",
				"DELETE /api/auth/oidc/link":                 "auth.oidc.link.delete",
				"POST /api/auth/apikeys":                     "auth.apikeys.create",
				"POST /api/auth/apikeys/{id}/rotate":         "auth.apikeys.rotate",
				"GET /api/auth/apikeys/self":                 "auth.apikeys.self",
				"DELETE /api/auth/sessions/{id}":             "auth.sessions.delete",
				"GET /.well-known/change-password":           "auth.well_known.change_password",
				"POST /api/auth/oidc/pending/create-account": "auth.oidc.pending.create_account",
			} {
				if served[at] != row {
					t.Errorf("%s is row %q, want %q", at, served[at], row)
				}
			}
		})
	}
}

// TestRoutesRefuseAnotherPersonsPage: the page made for alice acts with bob's
// session on no route of access's, and learns that bob is signed in. That
// holds for the sign-out too, which is public.
func TestRoutesRefuseAnotherPersonsPage(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, nil)
	alice, bob := cookie("admin"), cookie("user")
	hintAlice, hintBob := f.hint(t, alice), f.hint(t, bob)
	if hintAlice == hintBob {
		t.Fatal("two accounts share a hint")
	}
	const profile = `{"display_name":"Mallory"}`
	for _, tc := range []struct {
		name, path, body, page string
	}{
		{"a change", "/auth/profile/set-display-name", profile, hintAlice},
		{"a change that names no account", "/auth/profile/set-display-name", profile, ""},
		{"a sign-out", "/auth/logout", "", hintAlice},
	} {
		rec := f.write(t, tc.path, tc.body, tc.page, bob)
		wantCode(t, tc.name, rec, http.StatusConflict, "account_mismatch")
		if got := rec.Header().Get("Account-Hint"); got != `"`+hintBob+`"` {
			t.Errorf("%s: Account-Hint %s, want bob's", tc.name, got)
		}
	}
	if u, _, err := f.store.UserByID(t.Context(), f.bob); err != nil || u.DisplayName != "" {
		t.Errorf("bob's display name = %q, %v; want it unwritten", u.DisplayName, err)
	}
	if rec := f.write(t, "/auth/profile/set-display-name", `{"display_name":"Bob"}`, hintBob, bob); rec.Code != http.StatusOK {
		t.Errorf("bob's own page = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := f.write(t, "/auth/logout", "", hintBob, bob); rec.Code != http.StatusNoContent || rec.Header().Get("Account-Hint") != `""` {
		t.Errorf("bob's own sign-out = %d, Account-Hint %s; want 204 and nobody", rec.Code, rec.Header().Get("Account-Hint"))
	}
}

// TestRoutesNameWhoSignedIn: a sign-in names the new person, whatever session
// and page it came from; a refused one names nobody.
func TestRoutesNameWhoSignedIn(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, nil)
	hintAlice := f.hint(t, cookie("admin"))
	login := func(password string, c credential, page string) *httptest.ResponseRecorder {
		return f.write(t, "/auth/login/password", `{"username":"alice","password":"`+password+`"}`, page, c)
	}
	rec := login("wrong-horse-battery-1", credentialNamed("none"), "")
	wantCode(t, "a wrong password", rec, http.StatusUnauthorized, "auth_invalid_credentials")
	if got := rec.Header().Values("Account-Hint"); got != nil {
		t.Errorf("a wrong password names %q, want nobody", got)
	}
	for _, c := range []credential{credentialNamed("none"), cookie("user")} {
		rec := login(testPassword, c, "")
		if rec.Code != http.StatusOK || rec.Header().Get("Account-Hint") != `"`+hintAlice+`"` || len(rec.Result().Cookies()) == 0 {
			t.Errorf("signing in with %s = %d %s, Account-Hint %s; want alice's session", c.name, rec.Code, rec.Body, rec.Header().Get("Account-Hint"))
		}
	}
}

// TestRoutesSpendTheKeysOneBudget: a key's calls to the app's rows and to
// access's routes come out of one budget, and a key over it is told when to
// come back.
func TestRoutesSpendTheKeysOneBudget(t *testing.T) {
	t.Parallel()
	f, b := routesFixture(t, keyRights)
	k := bearer("key all")
	if rec := f.do(t, "/feed", k); rec.Code != http.StatusNoContent {
		t.Fatalf("the app's row = %d %s, want it served", rec.Code, rec.Body)
	}
	rec := f.do(t, "/auth/users", k)
	wantCode(t, "a key over its budget", rec, http.StatusTooManyRequests, "rate_limited")
	if got := rec.Header().Get("Retry-After"); got != "90" {
		t.Errorf("Retry-After = %q, want 90", got)
	}
	if len(b.spent) != 1 {
		t.Errorf("budgets %v, want one for the key", b.spent)
	}
	b.left = 10
	for _, path := range []string{"/auth/users", "/auth/apikeys/self"} {
		if rec := f.do(t, path, k); rec.Code != http.StatusOK {
			t.Errorf("a key within its budget at %s = %d %s, want 200", path, rec.Code, rec.Body)
		}
	}
	b.left = 0
	wantCode(t, "a key over its budget asking about itself", f.do(t, "/auth/apikeys/self", k), http.StatusTooManyRequests, "rate_limited")
}

// TestRoutesRefusalsAreEnvelopes: access's refusals go out as the app's own,
// with the challenge of RFC 9110 section 15.5.2 and the refused members.
func TestRoutesRefusalsAreEnvelopes(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, nil)
	rec := f.do(t, "/auth/me", credentialNamed("none"))
	wantCode(t, "no credential", rec, http.StatusUnauthorized, "auth_required")
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("a 401 has no WWW-Authenticate")
	}
	rec = f.write(t, "/auth/login/password", `{"username":"alice"}`, "", credentialNamed("none"))
	env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
	if err != nil || env.Code != "invalid_body" || len(env.Fields) != 1 || env.Fields[0].Path != "password" {
		t.Errorf("a missing password = %+v, %v; want invalid_body at password", env, err)
	}
	if n := len(f.audits); n != 0 {
		t.Errorf("%d audit events, want none before a credential was read", n)
	}
	stale := f.write(t, "/auth/totp/begin", "", f.hint(t, cookie("admin stale")), cookie("admin stale"))
	wantCode(t, "a stale session", stale, http.StatusForbidden, "auth_recent_auth_required")
	if got := stale.Header().Get("Account-Hint"); got != `"`+f.hint(t, cookie("admin"))+`"` {
		t.Errorf("a refused session's answer names %s, want its person", got)
	}
	if n := len(f.audits); n != 1 {
		t.Errorf("%d audit events, want one of the refused session", n)
	}
}

// TestRoutesPassiveRead: a read the page marks as started on its own keeps no
// session alive, on access's rows as on the app's.
func TestRoutesPassiveRead(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, nil)
	active := func() time.Time {
		s, found, err := f.store.SessionByHash(t.Context(), access.SessionHash(f.tokens["admin"]))
		if err != nil || !found {
			t.Fatalf("SessionByHash: %v, %v", found, err)
		}
		return s.LastActivity
	}
	before := active()
	for _, mark := range []string{"?1", ""} {
		c := credential{name: "marked", apply: func(f *fixture, r *http.Request) {
			cookie("admin").apply(f, r)
			if mark != "" {
				r.Header.Set("Wire-Passive", mark)
			}
		}}
		if rec := f.do(t, "/auth/sessions", c); rec.Code != http.StatusOK {
			t.Fatalf("GET /auth/sessions = %d %s", rec.Code, rec.Body)
		}
		if moved := !active().Equal(before); moved != (mark == "") {
			t.Errorf("Wire-Passive %q: the session's activity moved: %t", mark, moved)
		}
	}
}

// TestRoutesPassiveKey: the mark holds back no first use of a rotated key's new
// secret, which ends the old one's overlap.
func TestRoutesPassiveKey(t *testing.T) {
	t.Parallel()
	f, b := routesFixture(t, keyRights)
	b.left = 5
	f.addRotatedKey(t, "rotated", access.RightUsers)
	c := credential{name: "marked", apply: func(f *fixture, r *http.Request) {
		bearer("rotated").apply(f, r)
		r.Header.Set("Wire-Passive", "?1")
	}}
	if rec := f.do(t, "/auth/users", c); rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/users = %d %s", rec.Code, rec.Body)
	}
	if f.storedKey(t, "rotated").LastUsedAt.IsZero() {
		t.Error("the key's first use is not recorded")
	}
	wantCode(t, "the previous secret", f.do(t, "/auth/users", bearer("rotated previous")), http.StatusUnauthorized, "auth_key_invalid")
}

// TestRoutesStateWhatTheyAnswer: a secret shown once is marked, a session-only
// row lists no budget, and the callback says how a flow went.
func TestRoutesStateWhatTheyAnswer(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, keyRights)
	rows := map[string]*httpwire.Endpoint{}
	for i := range f.api.Table().Endpoints {
		rows[f.api.Table().Endpoints[i].Name] = &f.api.Table().Endpoints[i]
	}
	for name, want := range map[string]bool{
		"auth.apikeys.create": true, "auth.apikeys.rotate": true, "auth.invites.create": true, "auth.recovery_code": true,
		"auth.totp.begin": true, "auth.pending.totp.begin": true, "auth.login.set_password": true, "auth.users.temporary_password": true,
		"auth.me": false, "auth.apikeys": false, "auth.users": false, "auth.tokens": false, "auth.sessions": false, "auth.state": false,
	} {
		if rows[name] == nil || rows[name].ShownOnce != want {
			t.Errorf("%s: ShownOnce is not %t", name, want)
		}
	}
	for name, want := range map[string]bool{"auth.me": false, "auth.logout": false, "auth.users": true, "auth.apikeys.self": true, "auth.login.password": true} {
		if got := slices.Contains(rows[name].Codes, httpwire.CodeRateLimited); got != want {
			t.Errorf("%s lists rate_limited: %t, want %t", name, got, want)
		}
	}
	if d := rows["auth.oidc.callback"].Description; !strings.Contains(d, "`oidc`") || !strings.Contains(d, "`link`") || !strings.Contains(d, "`auth_error`") {
		t.Errorf("the callback is described as %q, want its answers in the address", d)
	}
	for _, q := range []string{"limit=1&oldest_first=true", "limit=500&oldest_first=false", "kinds=signed_in&user=1&actor=1&after=1&before=9"} {
		if rec := f.do(t, "/auth/security-log?"+q, cookie("admin")); rec.Code != http.StatusOK {
			t.Errorf("the security log with %s = %d %s, want 200", q, rec.Code, rec.Body)
		}
	}
	wantCode(t, "a page of 0", f.do(t, "/auth/security-log?limit=0", cookie("admin")), http.StatusBadRequest, "bad_query")
}

// TestRoutesConfig: a catalog and a limiter are required.
func TestRoutesConfig(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{})
	catalog, err := httpwire.NewCatalog(accesswire.Specs(), accesswire.RouteSpecs())
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]accesswire.RoutesConfig{
		"Catalog": {KeyRate: &budget{}, Prefix: "/api"},
		"KeyRate": {Catalog: catalog, Prefix: "/api"},
		"Prefix":  {Catalog: catalog, KeyRate: &budget{}, Prefix: "api/"},
	} {
		if _, err := f.guard.Routes(cfg); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("Routes = %v, want a refusal naming %s", err, name)
		}
	}
}

// TestRouteQueriesAreDescribed: the types the document shows for a query have
// the keys, in order, and the optional ones accesshttp declares, and those for
// its headers the names.
func TestRouteQueriesAreDescribed(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, keyRights)
	tags := func(q reflect.Type, key string) (out []string) {
		for f := range q.Fields() {
			out = append(out, f.Tag.Get(key))
		}
		return out
	}
	seen := 0
	descriptors := accesshttp.Descriptors(accesshttp.DescriptorConfig{Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc"})
	for i := range descriptors {
		d := &descriptors[i]
		for j := range f.api.Table().Endpoints {
			ep := &f.api.Table().Endpoints[j]
			if ep.Method != d.Method || f.api.Table().Path(ep) != d.Path {
				continue
			}
			switch {
			case (ep.Query == nil) != (d.Query == nil):
				t.Errorf("%s: query %v, accesshttp has %v", ep.Name, ep.Query, d.Query)
			case d.Query != nil:
				seen++
				if got, want := tags(ep.Query, "json"), tags(d.Query, "json"); !slices.Equal(got, want) {
					t.Errorf("%s: keys %q, accesshttp reads %q", ep.Name, got, want)
				}
			}
			want := slices.Clone(d.RequestHeaders)
			if d.TrustsDevice {
				want = append(want, accesshttp.TrustedDeviceHeader+",omitempty")
			}
			var got []string
			if ep.Headers != nil {
				got = tags(ep.Headers, "header")
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: headers %q, accesshttp reads %q", ep.Name, got, want)
			}
		}
	}
	if seen != 3 {
		t.Errorf("%d queries, want 3", seen)
	}
}

// TestRoutesCodesAreInTheCatalog: every code a route lists has access's own
// status there, so an answer and the document agree.
func TestRoutesCodesAreInTheCatalog(t *testing.T) {
	t.Parallel()
	f, _ := routesFixture(t, keyRights)
	table, seen := f.api.Table(), 0
	for i := range table.Endpoints {
		ep := &table.Endpoints[i]
		if ep.Adapter != accesswire.RoutesName {
			continue
		}
		for _, code := range ep.Codes {
			spec, ok := table.Catalog.Lookup(code)
			if want := access.StatusOf(code); !ok || want != 0 && spec.Status != want {
				t.Errorf("%s: %s is %d in the catalog, access answers %d", ep.Name, code, spec.Status, want)
			}
			seen++
		}
	}
	if seen == 0 {
		t.Error("no row lists a code")
	}
}

// TestRoutesTryEveryVisitor sends each kind of visitor to every route of
// access's that is not public, at the address the app publishes: none gets in
// with less than the row states.
func TestRoutesTryEveryVisitor(t *testing.T) {
	t.Parallel()
	f, b := routesFixture(t, keyRights)
	b.left = 1 << 20
	f.addSession(t, "admin older", f.alice, time.Now().Add(-time.Hour), time.Time{})
	table, tried := f.api.Table(), 0
	pages := map[string]string{"admin older": f.hint(t, cookie("admin older"))}
	for i := range table.Endpoints {
		ep := &table.Endpoints[i]
		if ep.Adapter != accesswire.RoutesName || ep.Access.Class == httpwire.Public {
			continue
		}
		want := map[string]string{"none": "auth_required", "key invalid": "auth_key_invalid", "session gone": "auth_session_expired", "mixed": "auth_mixed_credentials", "plain": "auth_https_required"}
		switch ep.Access.Class {
		case httpwire.Scoped:
			want["key none"] = "auth_right_required"
		case httpwire.Key:
			want["admin older"] = "auth_key_required"
		default:
			want["key all"] = "person_required"
		}
		if ep.Access.RecentAuth != 0 {
			want["admin older"] = "auth_recent_auth_required"
		}
		for name, code := range want {
			c := cookie("admin older")
			if name != "admin older" {
				c = credentialNamed(name)
			}
			scheme := "https"
			if c.plain {
				scheme = "http"
			}
			path := strings.ReplaceAll(table.Path(ep), "{id}", "1")
			r := httptest.NewRequestWithContext(gated(t, f.api), ep.Method, scheme+"://example.com"+path, strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			if p := pages[name]; p != "" {
				r.Header.Set("Account-Expect", `"`+p+`"`)
			}
			c.apply(f, r)
			rec := httptest.NewRecorder()
			f.api.ServeHTTP(rec, r)
			env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
			if err != nil || string(env.Code) != code {
				t.Errorf("%s by %s = %d %q, want %s", ep.Name, name, rec.Code, env.Code, code)
			}
			tried++
		}
	}
	if tried < 200 {
		t.Errorf("%d calls tried, want every row with every visitor", tried)
	}
}
