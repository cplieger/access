package accesswire_test

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// The codes tableWant names, as access's code table and docs/gate.md
// give them.
const (
	ar = access.CodeAuthRequired
	se = access.CodeSessionExpired
	ki = access.CodeKeyInvalid
	pr = access.CodePersonRequired
	kr = access.CodeKeyRequired
	sc = access.CodeRightRequired
	fb = access.CodeForbidden
	ra = access.CodeRecentAuthRequired
	hr = access.CodeHTTPSRequired
	mx = access.CodeMixedCredentials
	un = access.CodeAccountsUnavailable
)

// tableWant is each row's answer to each of credentials, in their order,
// "" where the row runs. It is written from docs/gate.md "The classes" and
// httpwire's Access rules: the right a row's Scope names before a session's step-up, RecentAuth
// stepping up sessions only, a Scoped row naming one scheme admitting only
// that credential, and a row taking no key a Session gate row, which
// refuses every principal but a session person_required, and a session the
// row does not take auth_key_required.
var tableWant = map[string][]errcode.Code{
	//               none admin adm-stale user usr-stale key-read key-all key-none invalid gone agent mixed plain
	"open.get":       {"", "", "", "", "", "", "", "", "", "", "", "", ""},
	"me.get":         {ar, "", "", "", "", pr, pr, pr, ki, se, pr, mx, hr},
	"me.recent":      {ar, "", ra, "", ra, pr, pr, pr, ki, se, pr, mx, hr},
	"me.full":        {ar, "", ra, "", ra, pr, pr, pr, ki, se, pr, mx, hr},
	"me.passive":     {ar, "", "", "", "", pr, pr, pr, ki, se, pr, mx, hr},
	"me.keyed":       {ar, kr, kr, kr, kr, pr, pr, pr, ki, se, pr, mx, hr},
	"security.get":   {ar, "", "", "", "", pr, pr, pr, ki, se, pr, mx, hr},
	"roles.get":      {ar, "", "", sc, sc, pr, pr, pr, ki, se, pr, mx, hr},
	"reports.get":    {ar, "", "", sc, sc, pr, pr, pr, ki, se, pr, mx, hr},
	"address.get":    {ar, "", ra, sc, sc, pr, pr, pr, ki, se, pr, mx, hr},
	"feed.get":       {ar, kr, kr, kr, kr, "", "", "", ki, se, kr, mx, hr},
	"feed.recent":    {ar, kr, kr, kr, kr, "", "", "", ki, se, kr, mx, hr},
	"feed.cookie":    {ar, kr, kr, kr, kr, pr, pr, pr, ki, se, pr, mx, hr},
	"exports.get":    {ar, kr, kr, kr, kr, sc, "", sc, ki, se, kr, mx, hr},
	"exports.cookie": {ar, kr, kr, sc, sc, pr, pr, pr, ki, se, pr, mx, hr},
	"items.get":      {ar, "", "", "", "", "", "", sc, ki, se, sc, mx, hr},
	"items.admin":    {ar, "", "", sc, sc, sc, "", sc, ki, se, sc, mx, hr},
	"keys.permit":    {ar, "", ra, sc, sc, sc, "", sc, ki, se, sc, mx, hr},
	"jobs.get":       {ar, kr, kr, kr, kr, sc, "", sc, ki, se, kr, mx, hr},
	"drafts.get":     {ar, "", "", sc, sc, pr, pr, pr, ki, se, pr, mx, hr},
}

// TestAdmit serves every row as every credential through httpwire.New and
// holds each answer to tableWant: a refusal at access's status with its
// challenge, and an admitted request running as the credential's
// principal, which accesswire.Principal answers as a fresh copy each call.
func TestAdmit(t *testing.T) {
	f := newFixture(t, setup{})
	for _, rw := range rows {
		want := tableWant[rw.name]
		for i, c := range credentials {
			t.Run(rw.name+" as "+c.name, func(t *testing.T) {
				rec := f.do(t, rw.path, c)
				if want[i] != "" {
					checkRefused(t, f, rec, want[i])
					return
				}
				checkRan(t, f, rw, c, rec)
			})
		}
	}
}

func checkRefused(t *testing.T, f *fixture, rec *httptest.ResponseRecorder, want errcode.Code) {
	t.Helper()
	env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("answered %d with no envelope: %v", rec.Code, err)
	}
	if env.Code != want || rec.Code != access.StatusOf(want) {
		t.Errorf("answered %d %s, want %d %s", rec.Code, env.Code, access.StatusOf(want), want)
	}
	challenge := rec.Header().Get("WWW-Authenticate")
	if rec.Code == http.StatusUnauthorized && !strings.HasPrefix(challenge, "Bearer ") {
		t.Errorf("a 401 with WWW-Authenticate %q", challenge)
	}
	if want == sc && !strings.Contains(challenge, `error="insufficient_scope"`) {
		t.Errorf("auth_right_required with WWW-Authenticate %q", challenge)
	}
	if f.ran != nil {
		t.Errorf("the row ran for a refused request")
	}
}

func checkRan(t *testing.T, f *fixture, rw row, c credential, rec *httptest.ResponseRecorder) {
	t.Helper()
	if f.ran == nil || f.ran.row != rw.name {
		t.Fatalf("answered %d %s without running the row", rec.Code, rec.Body.String())
	}
	p := f.ran.p
	if rw.access.Class == httpwire.Public {
		if p.Kind() != httpwire.ShapeAnonymous || f.ran.accessOK {
			t.Errorf("a Public row ran as kind %d, accesswire.Principal ok %v; want anonymous and false", p.Kind(), f.ran.accessOK)
		}
		return
	}
	ap := f.ran.ap
	if id, isKey := f.keys[c.name]; isKey {
		if p.Kind() != httpwire.ShapeKey || p.Credential() != "key:"+strconv.FormatInt(id, 10) || !ap.IsAPIKey() || ap.KeyID != id {
			t.Errorf("ran as kind %d %q, access key %d; want key:%d", p.Kind(), p.Credential(), ap.KeyID, id)
		}
	} else {
		id := f.sessions[c.name]
		if p.Kind() != httpwire.ShapeSession || p.Credential() != "session:"+id || !ap.IsSession() || ap.SessionID != id {
			t.Errorf("ran as kind %d %q, access session %q; want session:%s", p.Kind(), p.Credential(), ap.SessionID, id)
		}
	}
	if !f.ran.accessOK || strings.HasSuffix(ap.User.Username, "!") || c.name == "key all" && ap.Rights[0] != rightRead {
		t.Errorf("accesswire.Principal answered ok %v, user %q, rights %v: a change to one read reached the next", f.ran.accessOK, ap.User.Username, ap.Rights)
	}
}

// bypassWant is each row's answer to a principal whose Method is the
// bypass's: a Public row runs anonymously,
// a row whose gate class refuses it answers that class's code (a row
// taking no key is a Session gate row), and every other row
// auth_forbidden, but for a custom verifier's, which has no right,
// auth_right_required.
var bypassWant = map[string]errcode.Code{
	"address.get": pr,
	"open.get":    "", "me.get": pr, "me.recent": pr, "me.full": pr, "me.passive": pr, "me.keyed": pr, "security.get": pr, "roles.get": pr, "reports.get": pr,
	"feed.get": kr, "feed.recent": kr, "feed.cookie": pr, "exports.get": kr, "exports.cookie": pr,
	"items.get": fb, "items.admin": fb, "keys.permit": fb, "jobs.get": kr, "drafts.get": pr,
}

// bypassCredentials are the requests TestAdmitRefusesBypass sends under the
// bypass hook, which answers before any verifier runs: none, and a valid
// session and key, which it replaces.
var bypassCredentials = []credential{credentialNamed("none"), cookie("admin"), bearer("key all")}

// TestAdmitRefusesBypass holds the bypass principal, and a custom
// verifier's principal naming its Method, to bypassWant on every row: on a
// refused row no handler runs, no Account-Hint is named and Config.Audit
// gets one gate.forbidden event naming the principal; a Public row runs it
// as anonymous and records nothing. The checks before the hook still come
// first: under it, a plain request carrying a cookie and a key gets
// auth_https_required and a secure one auth_mixed_credentials, with no
// event.
func TestAdmitRefusesBypass(t *testing.T) {
	b, a := newFixture(t, setup{bypass: true}), newFixture(t, setup{})
	posing := credential{name: "agent bypass", apply: func(_ *fixture, r *http.Request) { r.Header.Set(agentHeader, "bypass") }}
	for _, c := range append(slices.Clone(bypassCredentials), posing) {
		f, userID := b, int64(0)
		if c.name == posing.name {
			f, userID = a, 901
		}
		for _, rw := range rows {
			t.Run(rw.name+" as "+c.name, func(t *testing.T) {
				f.audits = nil
				rec := f.do(t, rw.path, c)
				want := bypassWant[rw.name]
				if want == fb && c.name == posing.name {
					want = sc
				}
				if want == "" {
					checkRan(t, f, rw, c, rec)
					if len(f.audits) != 0 {
						t.Errorf("a Public row recorded %+v", f.audits)
					}
					return
				}
				checkRefused(t, f, rec, want)
				checkBypassRefused(t, f, rec, want, userID)
			})
		}
	}
	mixed := credentialNamed("mixed")
	for _, c := range []struct {
		cred credential
		want errcode.Code
	}{{mixed, mx}, {credential{name: "plain mixed", plain: true, apply: mixed.apply}, hr}} {
		for _, rw := range rows {
			if bypassWant[rw.name] == "" {
				continue
			}
			t.Run(rw.name+" as "+c.cred.name, func(t *testing.T) {
				b.audits = nil
				rec := b.do(t, rw.path, c.cred)
				checkRefused(t, b, rec, c.want)
				if len(b.audits) != 0 {
					t.Errorf("Config.Audit got %+v, want none", b.audits)
				}
			})
		}
	}
}

// checkBypassRefused holds a refused bypass request's answer to the empty
// Account-Hint and one gate.forbidden event naming the principal of user
// userID with Method bypass and want's reason.
func checkBypassRefused(t *testing.T, f *fixture, rec *httptest.ResponseRecorder, want errcode.Code, userID int64) {
	t.Helper()
	if h, err := strconv.Unquote(rec.Header().Get("Account-Hint")); err != nil || h != "" {
		t.Errorf("the refusal names Account-Hint %q", rec.Header().Get("Account-Hint"))
	}
	if len(f.audits) != 1 {
		t.Fatalf("Config.Audit got %d events, want 1: %+v", len(f.audits), f.audits)
	}
	e := f.audits[0].event
	if e.Kind != gate.KindForbidden || e.Method != access.MethodBypass || e.UserID != userID || e.Reason != strings.TrimPrefix(string(want), "auth_") {
		t.Errorf("Config.Audit got %+v, want gate.forbidden naming user %d by %s, reason %s", e, userID, access.MethodBypass, want)
	}
}

// TestAKeyNeedsItsUsersRight: a key with every right does on each row only what
// its user may, however the row is reached.
func TestAKeyNeedsItsUsersRight(t *testing.T) {
	f := newFixture(t, setup{})
	for path, want := range map[string]errcode.Code{"/feed": "", "/items": "", "/items/admin": sc, "/exports": sc, "/jobs": sc} {
		rec := f.do(t, path, bearer("user key all"))
		env, _ := httpwire.DecodeEnvelope(rec.Body.Bytes())
		if (f.ran != nil) != (want == "") || want != "" && (rec.Code != http.StatusForbidden || env.Code != want) {
			t.Errorf("%s ran %v, answered %d %s, want %q", path, f.ran != nil, rec.Code, env.Code, want)
		}
	}
}

// TestAdmitMatchesStandaloneGate holds a Guard to a standalone gate: on each
// class's row, every
// credential, the bypass and a custom verifier's included, is refused
// with the gate's code and challenge or admitted where the gate admits it.
func TestAdmitMatchesStandaloneGate(t *testing.T) {
	for _, bypass := range []bool{false, true} {
		f := newFixture(t, setup{bypass: bypass})
		creds := credentials
		if bypass {
			creds = []credential{credentialNamed("none")}
		}
		for _, rw := range rows {
			rt, ok := standaloneRoute(rw)
			if !ok || bypass && rt.Class == gate.Either { // which the gate lets the bypass pass, and a Guard never
				continue
			}
			var got access.Error
			ran := false
			g, err := gate.New(gate.Config{Authenticator: f.authn, Errors: func(_ http.ResponseWriter, _ *http.Request, e access.Error) { got = e }},
				[]gate.Route{rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range creds {
				t.Run(rw.name+" as "+c.name+" bypass "+strconv.FormatBool(bypass), func(t *testing.T) {
					got, ran = access.Error{}, false
					gr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com"+rw.path, http.NoBody)
					if c.plain {
						gr = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com"+rw.path, http.NoBody)
					}
					c.apply(f, gr)
					grec := httptest.NewRecorder()
					g.ServeHTTP(grec, gr)
					rec := f.do(t, rw.path, c)
					env, _ := httpwire.DecodeEnvelope(rec.Body.Bytes())
					switch {
					case ran != (f.ran != nil):
						t.Errorf("the gate ran the row %v, the Guard %v (answered %d %s)", ran, f.ran != nil, rec.Code, env.Code)
					case !ran && env.Code != got.Code:
						t.Errorf("the Guard refused with %s, the gate with %s", env.Code, got.Code)
					case !ran && rec.Header().Get("WWW-Authenticate") != grec.Header().Get("WWW-Authenticate"):
						t.Errorf("the Guard challenged %q, the gate %q", rec.Header().Get("WWW-Authenticate"), grec.Header().Get("WWW-Authenticate"))
					}
				})
			}
		}
	}
}

// standaloneRoute is the gate row a row of the fixture with no step-up
// and both of its class's schemes is, as an app guarding
// it with gate alone writes it.
func standaloneRoute(rw row) (gate.Route, bool) {
	a := rw.access
	rt := gate.Route{Name: rw.name, Method: http.MethodGet, Path: rw.path, Right: a.Scope}
	switch {
	case a.RecentAuth != 0 || len(a.Schemes) == 1 && a.Class == httpwire.Scoped,
		a.Class == httpwire.Session && !slices.Contains(a.Schemes, accesswire.SchemeSession),
		a.Class == httpwire.Key && !slices.Contains(a.Schemes, accesswire.SchemeKey):
		return gate.Route{}, false
	case a.Class == httpwire.Session:
		rt.Class = gate.Session
	case a.Class == httpwire.Key:
		rt.Class = gate.Key
	case a.Class == httpwire.Scoped:
		rt.Class = gate.Either
	default:
		return gate.Route{}, false
	}
	rt.Passive = a.Passive
	return rt, true
}

// TestAdmitRefusesBypassWrite holds a write from another site under the
// bypass hook, on a Scoped POST row whose Allow passes every principal, to
// the guard's 403 auth_forbidden before httpwire's Account-Expect check:
// the row never runs, whether the write carries no credential, which
// httpserver's gate does not check, or a valid session the hook replaces.
func TestAdmitRefusesBypassWrite(t *testing.T) {
	f := newFixture(t, setup{bypass: true})
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	var ran *httpwire.Principal
	write := func(ctx context.Context, _ call) (httpwire.None, error) {
		ran = new(httpwire.PrincipalOf(ctx))
		return httpwire.None{}, nil
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{{
		Name: "items.write", Method: http.MethodPost, Path: "/items/write", Summary: "Write an item", Description: "Writes an item.",
		Access: httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightWrite},
	}}}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, []httpwire.Binding{httpwire.Bind("items.write", write)},
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range bypassCredentials[:2] {
		t.Run(c.name, func(t *testing.T) {
			ran, f.audits = nil, nil
			r := httptest.NewRequestWithContext(gated(t, api), http.MethodPost, "https://example.com/api/items/write", http.NoBody)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			r.Header.Set("Origin", "https://other.example")
			c.apply(f, r)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			env, _ := httpwire.DecodeEnvelope(rec.Body.Bytes())
			if rec.Code != http.StatusForbidden || env.Code != fb || ran != nil {
				t.Fatalf("answered %d %s (ran %v), want 403 auth_forbidden with the row not run", rec.Code, env.Code, ran != nil)
			}
			checkBypassRefused(t, f, rec, fb, 0)
		})
	}
}

// TestAdmitRefusedKeyUnused holds a key on a row that takes no key to a
// refusal made before the gate records the key's use, as RecordUse's
// contract asks: the refused current secret leaves LastUsedAt zero, so the
// rotation's previous secret still verifies until a row that takes the
// key admits the current one.
func TestAdmitRefusedKeyUnused(t *testing.T) {
	f := newFixture(t, setup{})
	for _, path := range []string{"/me/keyed", "/feed/cookie", "/exports/cookie"} {
		t.Run(path, func(t *testing.T) {
			name := "rotated " + path
			f.addRotatedKey(t, name, rightRead, rightWrite, rightAdmin)
			checkRefused(t, f, f.do(t, path, bearer(name)), pr)
			if k := f.storedKey(t, name); !k.LastUsedAt.IsZero() || !k.PreviousSecretUsable(time.Now()) {
				t.Fatalf("the refused key has LastUsedAt %v, which ends its overlap", k.LastUsedAt)
			}
			if f.do(t, "/feed", bearer(name+" previous")); f.ran == nil {
				t.Fatal("/feed refused the previous secret inside its overlap")
			}
			if f.do(t, "/feed", bearer(name)); f.ran == nil {
				t.Fatal("/feed refused the current secret")
			}
			if k := f.storedKey(t, name); k.LastUsedAt.IsZero() || k.PreviousSecretUsable(time.Now()) {
				t.Errorf("an admitted current secret left LastUsedAt zero and the overlap open")
			}
		})
	}
}

// TestAdmitHints holds each answer's Account-Hint to its account: one
// 22-character base64url hint for every session of an account, another
// for each other account, the refused session's on its refusal, and "" on
// a refusal that read no principal.
func TestAdmitHints(t *testing.T) {
	f := newFixture(t, setup{})
	hint := func(t *testing.T, path, cred string) string {
		t.Helper()
		return f.hintOf(t, path, credentialNamed(cred))
	}
	admin, adminStale, user := hint(t, "/me", "admin"), hint(t, "/me", "admin stale"), hint(t, "/me", "user")
	for _, h := range []string{admin, user} {
		if raw, err := base64.RawURLEncoding.DecodeString(h); err != nil || len(raw) != 16 || len(h) != 22 {
			t.Errorf("hint %q is not 128 bits of unpadded base64url", h)
		}
	}
	switch {
	case admin != adminStale:
		t.Errorf("two sessions of alice name hints %q and %q", admin, adminStale)
	case admin == user:
		t.Errorf("alice and bob share the hint %q", admin)
	}
	for _, c := range []struct{ path, cred, want string }{
		{"/feed", "admin", admin},            // the gate's class refusal
		{"/roles", "user", user},             // the right refused
		{"/me/recent", "admin stale", admin}, // the step-up refusal
		{"/me", "none", ""},
		{"/me", "session gone", ""},
	} {
		if got := hint(t, c.path, c.cred); got != c.want {
			t.Errorf("%s as %s: Account-Hint %q, want %q", c.path, c.cred, got, c.want)
		}
	}
}

// TestAdmitAudit holds Config.Audit to the gate's events, each with the
// request Admit was given rather than the gate's own.
func TestAdmitAudit(t *testing.T) {
	f := newFixture(t, setup{})
	f.do(t, "/feed", credentialNamed("admin"))
	f.do(t, "/roles", credentialNamed("user"))
	f.do(t, "/me", credentialNamed("key invalid"))
	f.do(t, "/me", credentialNamed("none"))
	f.do(t, "/me", credentialNamed("admin"))
	want := []struct{ path, kind, reason string }{
		{"/api/feed", "gate.forbidden", "key_required"},
		{"/api/roles", "gate.forbidden", "right_required"},
		{"/api/me", "gate.failure", "key_unknown"},
	}
	if len(f.audits) != len(want) {
		t.Fatalf("Config.Audit got %d events, want %d: %+v", len(f.audits), len(want), f.audits)
	}
	for i, w := range want {
		a := f.audits[i]
		if a.method != http.MethodGet || a.path != w.path || a.event.Kind != w.kind || a.event.Reason != w.reason {
			t.Errorf("event %d: %s %s %s %s, want GET %s %s %s", i, a.method, a.path, a.event.Kind, a.event.Reason, w.path, w.kind, w.reason)
		}
	}
	if f.audits[1].event.UserID != f.bob || f.audits[1].event.SessionID != f.sessions["user"] {
		t.Errorf("the right's refusal names user %d session %q, want bob's", f.audits[1].event.UserID, f.audits[1].event.SessionID)
	}
}

// auditOf is the audit kind docs/gate.md "The audit" gives an answer with
// code c: none for an admitted request, a request with no credential and
// a plain one; gate.failure for a refused credential; gate.forbidden for
// a refused principal.
func auditOf(c errcode.Code) string {
	switch {
	case slices.Contains([]errcode.Code{"", ar, hr, mx}, c):
		return ""
	case slices.Contains([]errcode.Code{ki, se}, c):
		return "gate.failure"
	}
	return "gate.forbidden"
}

// TestAdmitAuditOnce holds the answer of every row to every credential to
// at most one audit event, of the kind auditOf gives it; a gate.forbidden
// event names the refused principal, and as its reason full_sign_in for a
// RecentFullSignIn row's step-up refusal, as access.RequireRecentFullAuth
// gives it, else the code without auth_. TestAdmitRefusesBypass holds the
// bypass to the same.
func TestAdmitAuditOnce(t *testing.T) {
	f := newFixture(t, setup{})
	for _, rw := range rows {
		for i, c := range credentials {
			want := tableWant[rw.name][i]
			t.Run(rw.name+" as "+c.name, func(t *testing.T) {
				f.audits = nil
				f.do(t, rw.path, c)
				kind := auditOf(want)
				if kind == "" {
					if len(f.audits) != 0 {
						t.Errorf("answered %q with events %+v, want none", want, f.audits)
					}
					return
				}
				if len(f.audits) != 1 || f.audits[0].event.Kind != kind {
					t.Fatalf("answered %q with events %+v, want one %s", want, f.audits, kind)
				}
				e := f.audits[0].event
				reason := strings.TrimPrefix(string(want), "auth_")
				if want == ra && rw.access.RecentAuth == httpwire.RecentFullSignIn {
					reason = "full_sign_in"
				}
				if kind == "gate.forbidden" && (e.Reason != reason || !f.names(&e, c.name)) {
					t.Errorf("answered %q with %+v, which does not name %s with its reason", want, e, c.name)
				}
			})
		}
	}
}

// names reports whether e names the fixture principal of credential cred.
func (f *fixture) names(e *access.AuditEvent, cred string) bool {
	switch id, isKey := f.keys[cred]; {
	case cred == "agent":
		return e.Method == "agent" && e.UserID == 900
	case isKey:
		return e.Method == access.MethodAPIKey && e.KeyID == id && e.UserID == f.alice
	}
	return e.Method == "" && e.SessionID != "" && e.SessionID == f.sessions[cred]
}

// TestAdmitPassive holds a Passive row to verifying a session without
// writing its activity, which any other row writes.
func TestAdmitPassive(t *testing.T) {
	f := newFixture(t, setup{})
	before := f.lastActivity(t, "admin")
	if rec := f.do(t, "/me/passive", credentialNamed("admin")); f.ran == nil {
		t.Fatalf("the Passive row answered %d", rec.Code)
	}
	if f.lastActivity(t, "admin") != before {
		t.Errorf("a Passive row wrote the session's activity")
	}
	f.do(t, "/me", credentialNamed("admin"))
	if f.lastActivity(t, "admin") == before {
		t.Errorf("a row that is not Passive wrote no activity")
	}
}

// TestAdmitWirePassive holds a read whose client marked it with
// Wire-Passive: ?1 to verifying the session without writing its activity,
// as a Passive row does, and a read marked ?0, or marked ?1 twice, to
// writing it.
func TestAdmitWirePassive(t *testing.T) {
	f := newFixture(t, setup{})
	marked := func(name, v string) credential {
		return credential{name: name + " " + v, apply: func(f *fixture, r *http.Request) {
			cookie(name).apply(f, r)
			r.Header.Set(httpwire.HeaderPassive, v)
		}}
	}
	before := f.lastActivity(t, "admin")
	if rec := f.do(t, "/me", marked("admin", "?1")); f.ran == nil {
		t.Fatalf("a read marked ?1 answered %d", rec.Code)
	}
	if f.lastActivity(t, "admin") != before {
		t.Errorf("a read marked %s: ?1 wrote the session's activity", httpwire.HeaderPassive)
	}
	before = f.lastActivity(t, "user")
	if rec := f.do(t, "/me", marked("user", "?0")); f.ran == nil {
		t.Fatalf("a read marked ?0 answered %d", rec.Code)
	}
	if f.lastActivity(t, "user") == before {
		t.Errorf("a read marked %s: ?0 wrote no activity", httpwire.HeaderPassive)
	}
	twice := credential{name: "admin ?1 twice", apply: func(f *fixture, r *http.Request) {
		marked("admin", "?1").apply(f, r)
		r.Header.Add(httpwire.HeaderPassive, "?1")
	}}
	before = f.lastActivity(t, "admin")
	if rec := f.do(t, "/me", twice); f.ran == nil {
		t.Fatalf("a read marked ?1 twice answered %d", rec.Code)
	}
	if f.lastActivity(t, "admin") == before {
		t.Errorf("a read marked %s: ?1 twice wrote no activity", httpwire.HeaderPassive)
	}
}

// TestAdmitWirePassiveMethods holds the Wire-Passive mark to the reads:
// a HEAD marked ?1 writes no activity, a Passive row marked ?0 stays
// passive, and a mark that reaches a row after an unmarked read of it is
// still read.
func TestAdmitWirePassiveMethods(t *testing.T) {
	f := newFixture(t, setup{})
	send := func(method, path, name, v string) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "https://example.com/api"+path, http.NoBody)
		cookie(name).apply(f, r)
		if v != "" {
			r.Header.Set(httpwire.HeaderPassive, v)
		}
		f.ran = nil
		rec := httptest.NewRecorder()
		f.api.ServeHTTP(rec, r)
		if f.ran == nil {
			t.Fatalf("%s %s as %s marked %q answered %d", method, path, name, v, rec.Code)
		}
	}
	f.do(t, "/me", credentialNamed("admin"))
	for _, c := range []struct{ method, path, name, v string }{
		{http.MethodGet, "/me", "user", "?1"},
		{http.MethodHead, "/me", "admin stale", "?1"},
		{http.MethodGet, "/me/passive", "user stale", "?0"},
	} {
		before := f.lastActivity(t, c.name)
		send(c.method, c.path, c.name, c.v)
		if f.lastActivity(t, c.name) != before {
			t.Errorf("%s %s marked %s: %s wrote the session's activity", c.method, c.path, httpwire.HeaderPassive, c.v)
		}
	}
}

// TestAdmitWirePassiveWrite holds a write marked Wire-Passive: ?1 to
// writing the session's activity: the mark is a read's alone.
func TestAdmitWirePassiveWrite(t *testing.T) {
	f := newFixture(t, setup{})
	hint := f.hintOf(t, "/me", credentialNamed("user stale"))
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	mark := func(context.Context, call) (httpwire.None, error) {
		ran = true
		return httpwire.None{}, nil
	}
	schemes := slices.DeleteFunc(f.guard.Schemes(), func(s httpwire.Scheme) bool { return s.Name != accesswire.SchemeSession })
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: schemes, Endpoints: []httpwire.Endpoint{{
		Name: "me.mark", Method: http.MethodPost, Path: "/me/mark", Summary: "Mark the account", Description: "Marks the account.",
		Access: httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly},
	}}}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, []httpwire.Binding{httpwire.Bind("me.mark", mark)},
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	before := f.lastActivity(t, "user")
	r := httptest.NewRequestWithContext(gated(t, api), http.MethodPost, "https://example.com/api/me/mark", http.NoBody)
	cookie("user").apply(f, r)
	r.Header.Set(httpwire.HeaderPassive, "?1")
	r.Header.Set("Account-Expect", strconv.Quote(hint))
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, r)
	if !ran {
		t.Fatalf("the write answered %d %s", rec.Code, rec.Body.String())
	}
	if f.lastActivity(t, "user") == before {
		t.Errorf("a write marked %s: ?1 wrote no activity", httpwire.HeaderPassive)
	}
}

// lastActivity is the stored LastActivity of the named credential's
// session.
func (f *fixture) lastActivity(t *testing.T, name string) int64 {
	t.Helper()
	s, found, err := f.store.SessionByHash(t.Context(), access.SessionHash(f.tokens[name]))
	if err != nil || !found {
		t.Fatalf("SessionByHash = %v, %v", found, err)
	}
	return s.LastActivity.UnixNano()
}

// TestAdmitRecency holds each RecentAuth form to access's check of it: a
// step-up by a code passes RecentStepUp, only a full sign-in passes
// RecentFullSignIn, whose refusal carries the reason full_sign_in.
func TestAdmitRecency(t *testing.T) {
	f := newFixture(t, setup{})
	for _, c := range []struct {
		path, cred   string
		want, reason string
	}{
		{"/me/recent", "admin stepped", "", ""},
		{"/me/full", "admin stepped", string(ra), "full_sign_in"},
		{"/me/recent", "admin stale", string(ra), ""},
		{"/me/full", "admin stale", string(ra), "full_sign_in"},
		{"/me/full", "admin", "", ""},
	} {
		t.Run(c.path+" as "+c.cred, func(t *testing.T) {
			rec := f.do(t, c.path, cookie(c.cred))
			if c.want == "" {
				if f.ran == nil {
					t.Errorf("answered %d %s without running the row", rec.Code, rec.Body.String())
				}
				return
			}
			env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
			if err != nil || string(env.Code) != c.want || env.Reason != c.reason || f.ran != nil {
				t.Errorf("answered %d %s, want %s with reason %q and the row not run", rec.Code, rec.Body.String(), c.want, c.reason)
			}
		})
	}
}

// TestAdmitRecentAuthRulesInvalid holds a step-up check that cannot read
// the Rules to accounts_unavailable with no Account-Hint (httpwire.Unknown), logged
// at ERROR, since the account service's error has no refusal of its own,
// and recording no audit event, as the gate records no 503.
func TestAdmitRecentAuthRulesInvalid(t *testing.T) {
	var rs rulesSwitch
	f := newFixture(t, setup{rules: rs.rules})
	rs.bad.Store(true)
	rec := f.do(t, "/me/recent", credentialNamed("admin"))
	checkRefused(t, f, rec, un)
	if got := rec.Header().Get("Account-Hint"); got != "" {
		t.Errorf("Account-Hint %s, want none: httpwire answers accounts_unavailable only through Unknown", got)
	}
	if got := rec.Header().Get("Retry-After"); got != "5" {
		t.Errorf("Retry-After %q, want the catalog's 5 for accounts_unavailable", got)
	}
	if !f.logs.contains("level=ERROR msg=access.recent_sign_in.failed") {
		t.Errorf("no ERROR line for the failed check:\n%s", f.logs.String())
	}
	if len(f.audits) != 0 {
		t.Errorf("Config.Audit got %+v; the gate records no 503", f.audits)
	}
}

// TestRecentAuthServiceClosed holds the step-up check of an account
// service that has shut down to accounts_unavailable on a RecentAuth row and
// in Person, logged at WARN and recording no audit event, as the gate
// answers a store outage of its own.
func TestRecentAuthServiceClosed(t *testing.T) {
	f := newFixture(t, setup{})
	f.askPerson = []string{"admin_account", "key_rotate"}
	if err := f.accounts.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkRefused(t, f, f.do(t, "/me/recent", credentialNamed("admin")), un)
	if f.do(t, "/me", credentialNamed("admin")); f.ran == nil {
		t.Fatal("/me did not run")
	}
	for _, action := range f.askPerson {
		checkPerson(t, f.ran.person[action], un, "")
	}
	if len(f.audits) != 0 {
		t.Errorf("Config.Audit got %+v; the gate records no 503", f.audits)
	}
	if !f.logs.contains("level=WARN msg=access.recent_sign_in.unavailable") {
		t.Errorf("no WARN line for the closed service:\n%s", f.logs.String())
	}
}

// A line about a request names the app's row, not a word of the guard's own.
func TestTheLogNamesTheRow(t *testing.T) {
	store := &counted{Store: accesstest.NewMemStore()}
	f := newFixture(t, setup{store: accesstest.Direct(store)})
	store.down.Store(true)
	checkRefused(t, f, f.do(t, "/me", credentialNamed("admin")), un)
	if !f.logs.contains("msg=access.credential.unavailable part=gate route=me.get ") {
		t.Errorf("no line names the row:\n%s", f.logs.String())
	}
}

// TestAdmitDefaultLogger holds a Guard with a nil Logger to the
// slog.Default() of each call, set here after the Guard was built. It
// swaps the process logger, so it runs serially.
func TestAdmitDefaultLogger(t *testing.T) {
	var rs rulesSwitch
	f := newFixture(t, setup{rules: rs.rules, defaultLogger: true})
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	rs.bad.Store(true)
	checkRefused(t, f, f.do(t, "/me/recent", credentialNamed("admin")), un)
	if !logs.contains("level=ERROR msg=access.recent_sign_in.failed") {
		t.Errorf("slog.Default() got no ERROR line for the failed check:\n%s", logs.String())
	}
}

// TestNewRefuses holds New to refusing a Config without an account service.
func TestNewRefuses(t *testing.T) {
	if g, err := accesswire.New(accesswire.Config{}); g != nil || err == nil {
		t.Errorf("New = %v, %v; want an error", g, err)
	}
}

// TestCodesPanicsOnAnUnlistedRight: a row whose Scope the app's list lacks
// stops httpwire.New, which asks for its codes, and refuses nobody later.
func TestCodesPanicsOnAnUnlistedRight(t *testing.T) {
	f := newFixture(t, setup{})
	defer func() {
		if v, _ := recover().(string); !strings.Contains(v, `"raed"`) {
			t.Errorf("Codes panicked with %q, want the misspelt right named", v)
		}
	}()
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes()}
	table.Endpoints = []httpwire.Endpoint{{
		Name: "items.get", Method: http.MethodGet, Path: "/items", Summary: "Read the items", Description: "Reads the items.",
		Access: httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: "raed"},
	}}
	table.Areas = areas(table.Endpoints)
	_, err = httpwire.New(table, []httpwire.Binding{httpwire.Bind("items.get", f.handler("items.get"))},
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)))
	t.Errorf("httpwire.New took a right outside the list: %v", err)
}

// TestCodesPanicsOnAnOwnersKeyRow: a row a key may call never asks for an owner,
// since no key has that right.
func TestCodesPanicsOnAnOwnersKeyRow(t *testing.T) {
	f := newFixture(t, setup{})
	for class, schemes := range map[httpwire.Class][]string{httpwire.Key: keyOnly, httpwire.Scoped: both} {
		func() {
			defer func() {
				if v, _ := recover().(string); !strings.Contains(v, `"owner"`) {
					t.Errorf("Codes of a class %d row panicked with %q, want the owner's right named", class, v)
				}
			}()
			f.guard.Codes(httpwire.Access{Class: class, Schemes: schemes, Scope: access.RightOwner})
		}()
	}
}

// TestSchemes holds Schemes to the session cookie the Authenticator reads
// and the Bearer key.
func TestSchemes(t *testing.T) {
	f := newFixture(t, setup{})
	c := f.authn.Cookie()
	want := []httpwire.Scheme{
		{Name: "session", Kind: httpwire.SchemeAPIKeyCookie, Param: c.CookieName()},
		{Name: "key", Kind: httpwire.SchemeBearer},
	}
	if got := f.guard.Schemes(); !slices.Equal(got, want) {
		t.Errorf("Schemes = %+v, want %+v", got, want)
	}
}
