package gate_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
)

var classRoutes = []gate.Route{
	{Name: "pub", Method: http.MethodGet, Path: "/pub", Class: gate.Public},
	{Name: "sess", Method: http.MethodGet, Path: "/sess", Class: gate.Session},
	{Name: "sess_post", Method: http.MethodPost, Path: "/sess", Class: gate.Session},
	{Name: "sess_right", Method: http.MethodGet, Path: "/sess/read", Class: gate.Session, Right: "read"},
	{Name: "either", Method: http.MethodGet, Path: "/either", Class: gate.Either},
	{Name: "key", Method: http.MethodGet, Path: "/key", Class: gate.Key},
	{Name: "key_scoped", Method: http.MethodGet, Path: "/key/read", Class: gate.Key, Right: "read"},
	{Name: "scoped", Method: http.MethodGet, Path: "/scoped", Class: gate.Either, Right: "read"},
	{Name: "scoped_post", Method: http.MethodPost, Path: "/scoped", Class: gate.Either, Right: "read"},
	{Name: "passive", Method: http.MethodGet, Path: "/passive", Class: gate.Session, Passive: true},
	{Name: "active", Method: http.MethodGet, Path: "/active", Class: gate.Session},
}

// ok is an admitted request in a class table.
const ok errcode.Code = ""

// TestClasses is the class table for each principal: the class decides on the
// kind of credential and the right on what it may do, a key's with its user's.
// A bypassed request has every right, and a custom verifier's principal none.
func TestClasses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	bs := &served{}
	bg := mustGate(t, gate.Config{Authenticator: f.bypass}, classRoutes, bs)
	type principal struct {
		g    *gate.Gate
		cred cred
	}
	principals := map[string]principal{
		"session":  {g, sessionCred},
		"key_read": {g, keyReadCred},
		"key_none": {g, keyNoneCred},
		"user":     {g, userCred},
		"user_key": {g, userKeyCred},
		"bypass":   {bg, noCred},
		"agent":    {g, agentCred},
	}
	for _, tc := range []struct {
		path string
		want map[string]errcode.Code
	}{
		{"/pub", map[string]errcode.Code{"session": ok, "key_read": ok, "key_none": ok, "bypass": ok, "agent": ok, "user": ok, "user_key": ok}},
		{"/sess", map[string]errcode.Code{
			"session": ok, "key_read": access.CodePersonRequired, "key_none": access.CodePersonRequired,
			"bypass": access.CodePersonRequired, "agent": access.CodePersonRequired,
			"user": ok, "user_key": access.CodePersonRequired,
		}},
		{"/key", map[string]errcode.Code{
			"session": access.CodeKeyRequired, "key_read": ok, "key_none": ok,
			"bypass": access.CodeKeyRequired, "agent": access.CodeKeyRequired,
			"user": access.CodeKeyRequired, "user_key": ok,
		}},
		{"/key/read", map[string]errcode.Code{
			"session": access.CodeKeyRequired, "key_read": ok, "key_none": access.CodeRightRequired,
			"bypass": access.CodeKeyRequired, "agent": access.CodeKeyRequired,
			"user": access.CodeKeyRequired, "user_key": access.CodeRightRequired,
		}},
		{"/scoped", map[string]errcode.Code{
			"session": ok, "key_read": ok, "key_none": access.CodeRightRequired,
			"bypass": ok, "agent": access.CodeRightRequired,
			"user": access.CodeRightRequired, "user_key": access.CodeRightRequired,
		}},
		{"/sess/read", map[string]errcode.Code{
			"session": ok, "key_read": access.CodePersonRequired, "key_none": access.CodePersonRequired,
			"bypass": access.CodePersonRequired, "agent": access.CodePersonRequired,
			"user": access.CodeRightRequired, "user_key": access.CodePersonRequired,
		}},
		{"/either", map[string]errcode.Code{"session": ok, "key_read": ok, "key_none": ok, "bypass": ok, "agent": ok, "user": ok, "user_key": ok}},
	} {
		for who, want := range tc.want {
			t.Run(strings.TrimPrefix(strings.ReplaceAll(tc.path, "/", "_"), "_")+"_"+who, func(t *testing.T) {
				t.Parallel()
				pr := principals[who]
				a := do(t, f, pr.g, http.MethodGet, tc.path, pr.cred)
				if want == ok {
					if a.status != http.StatusOK {
						t.Errorf("GET %s as %s = %d %q, want admitted", tc.path, who, a.status, a.code)
					}
					return
				}
				if a.status != http.StatusForbidden || a.code != want {
					t.Errorf("GET %s as %s = %d %q, want 403 %s", tc.path, who, a.status, a.code, want)
				}
			})
		}
	}
}

// TestMissingRight: the refusal names the missing right for a program, in the
// challenge (RFC 6750 sec. 3.1), and for a person, in the detail.
func TestMissingRight(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var got access.Error
	g := mustGate(t, gate.Config{Authenticator: f.authn, Errors: func(w http.ResponseWriter, _ *http.Request, e access.Error) {
		got = e
		w.WriteHeader(e.Status)
	}}, classRoutes, &served{})
	a := do(t, f, g, http.MethodGet, "/scoped", userKeyCred)
	if want := `Bearer realm="access", error="insufficient_scope", scope="read"`; a.header.Get("WWW-Authenticate") != want {
		t.Errorf("WWW-Authenticate = %q, want %q", a.header.Get("WWW-Authenticate"), want)
	}
	if got.Right != "read" || !strings.Contains(got.Detail, `"read"`) {
		t.Errorf("the refusal's Right %q and Detail %q, want both to name read", got.Right, got.Detail)
	}
}

// TestRefusedCredentials: what each authenticating row answers for a
// credential the Authenticator refuses or cannot judge, before the handler.
func TestRefusedCredentials(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	for _, path := range []string{"/sess", "/key", "/key/read", "/scoped"} {
		for _, tc := range []struct {
			name      string
			cred      cred
			code      errcode.Code
			status    int
			challenge string
		}{
			{"no_credential", noCred, access.CodeAuthRequired, 401, `Bearer realm="access"`},
			{"session_expired", expiredCred, access.CodeSessionExpired, 401, `Bearer realm="access"`},
			{"session_gone", goneCred, access.CodeSessionExpired, 401, `Bearer realm="access"`},
			{"key_unknown", unknownKey, access.CodeKeyInvalid, 401, `Bearer realm="access", error="invalid_token"`},
			{"custom_refusal", withAgent("bad"), access.CodeInvalidCredentials, 401, `Bearer realm="access"`},
			{"unmapped_error", withAgent("boom"), access.CodeAccountsUnavailable, 503, ""},
		} {
			t.Run(strings.TrimPrefix(strings.ReplaceAll(path, "/", "_"), "_")+"_"+tc.name, func(t *testing.T) {
				t.Parallel()
				a := do(t, f, g, http.MethodGet, path, tc.cred)
				if a.status != tc.status || a.code != tc.code {
					t.Errorf("GET %s = %d %q, want %d %s", path, a.status, a.code, tc.status, tc.code)
				}
				if got := a.header.Get("WWW-Authenticate"); got != tc.challenge {
					t.Errorf("WWW-Authenticate = %q, want %q", got, tc.challenge)
				}
				if tc.status == 503 && a.header.Get("Retry-After") != "5" {
					t.Errorf("Retry-After = %q, want 5", a.header.Get("Retry-After"))
				}
			})
		}
	}
	t.Run("handler_not_called", func(t *testing.T) {
		t.Parallel()
		h := &served{}
		g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, h)
		do(t, f, g, http.MethodGet, "/sess", withAgent("boom"))
		if _, ran := h.principal("sess"); ran {
			t.Error("the handler ran for a refused request")
		}
	})
	t.Run("public_ignores_credentials", func(t *testing.T) {
		t.Parallel()
		for _, c := range []cred{unknownKey, goneCred, withAgent("boom")} {
			if a := do(t, f, g, http.MethodGet, "/pub", c); a.status != http.StatusOK {
				t.Errorf("GET /pub = %d %q, want 200 whatever the credential", a.status, a.code)
			}
		}
	})
}

// TestVerifierErrorLogs: an error access does not map is the verifier's own
// breakage, logged at ERROR; the same error carrying the request's ended
// context is the client walking away, logged at DEBUG.
func TestVerifierErrorLogs(t *testing.T) {
	t.Parallel()
	t.Run("unmapped", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		g := mustGate(t, gate.Config{Authenticator: f.authn, Logger: f.logger()}, classRoutes, &served{})
		a := do(t, f, g, http.MethodGet, "/sess", withAgent("boom"))
		if a.status != http.StatusServiceUnavailable || a.code != access.CodeAccountsUnavailable {
			t.Errorf("GET /sess = %d %q, want 503 %s", a.status, a.code, access.CodeAccountsUnavailable)
		}
		if logs := f.logs.String(); !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "route=sess") || !strings.Contains(logs, "error_type=*errors.errorString") {
			t.Errorf("logs = %q, want one ERROR naming the route and the error's class", logs)
		}
	})
	// ErrorFor maps RequireRecentAuth's refusal, which no row lists: a
	// verifier returning it breaks its contract like any unmapped error.
	t.Run("recent_auth_from_verifier", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		g := mustGate(t, gate.Config{Authenticator: f.authn, Logger: f.logger()}, classRoutes, &served{})
		a := do(t, f, g, http.MethodGet, "/sess", withAgent("recent"))
		if a.status != http.StatusServiceUnavailable || a.code != access.CodeAccountsUnavailable {
			t.Errorf("GET /sess = %d %q, want 503 %s", a.status, a.code, access.CodeAccountsUnavailable)
		}
		if logs := f.logs.String(); !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "route=sess") {
			t.Errorf("logs = %q, want one ERROR naming the route", logs)
		}
	})
	t.Run("request_ended", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		g := mustGate(t, gate.Config{Authenticator: f.authn, Logger: f.logger()}, classRoutes, &served{})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/sess", nil)
		withAgent("ctx")(f, r)
		a := serve(t, g, r)
		if a.status != http.StatusServiceUnavailable || a.code != access.CodeAccountsUnavailable {
			t.Errorf("GET /sess = %d %q, want 503 %s", a.status, a.code, access.CodeAccountsUnavailable)
		}
		logs := f.logs.String()
		if strings.Contains(logs, "level=ERROR") || strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "level=DEBUG") || !strings.Contains(logs, "route=sess") {
			t.Errorf("logs = %q, want one DEBUG line naming the route and no ERROR or WARN", logs)
		}
	})
}

// TestCrossOrigin: an unsafe Session or Scoped row refuses a cross-site
// browser request before reading its cookie, and a Bearer client, which
// sends no Sec-Fetch-Site or Origin, passes.
func TestCrossOrigin(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	for _, path := range []string{"/sess", "/scoped"} {
		a := do(t, f, g, http.MethodPost, path, sessionCred, crossSite)
		if a.status != http.StatusForbidden || a.code != access.CodeCrossOrigin {
			t.Errorf("cross-site POST %s = %d %q, want 403 %s", path, a.status, a.code, access.CodeCrossOrigin)
		}
		if got := a.header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("cross-site POST %s Cache-Control = %q, want no-store", path, got)
		}
	}
	if a := do(t, f, g, http.MethodPost, "/sess", sessionCred, func(_ *fixture, r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }); a.status != http.StatusOK {
		t.Errorf("same-origin POST /sess = %d %q, want 200", a.status, a.code)
	}
	if a := do(t, f, g, http.MethodPost, "/scoped", keyReadCred, nonBrowser); a.status != http.StatusOK {
		t.Errorf("Bearer POST /scoped = %d %q, want 200", a.status, a.code)
	}
	if a := do(t, f, g, http.MethodGet, "/sess", sessionCred, crossSite); a.status != http.StatusOK {
		t.Errorf("cross-site GET /sess = %d %q, want 200: a safe method is not checked", a.status, a.code)
	}
}

// TestPassive: a Passive row verifies the session without writing its
// activity (G4), and the same session on an ordinary row writes it.
func TestPassive(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, &served{})
	stale := withCookie(func(f *fixture) string { return f.stale })
	before := f.lastActivity(t)
	if a := do(t, f, g, http.MethodGet, "/passive", stale); a.status != http.StatusOK {
		t.Fatalf("GET /passive = %d %q, want 200", a.status, a.code)
	}
	if got := f.lastActivity(t); !got.Equal(before) {
		t.Errorf("LastActivity after a Passive row = %v, want unchanged %v", got, before)
	}
	if a := do(t, f, g, http.MethodGet, "/active", stale); a.status != http.StatusOK {
		t.Fatalf("GET /active = %d %q, want 200", a.status, a.code)
	}
	if got := f.lastActivity(t); !got.After(before) {
		t.Errorf("LastActivity after an ordinary row = %v, want after %v", got, before)
	}
}

// TestPrincipal: the handler sees the principal the gate admitted, and a
// Public row's handler sees none.
func TestPrincipal(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	do(t, f, g, http.MethodGet, "/sess", sessionCred)
	if p, ok := s.principal("sess"); !ok || !p.IsSession() || p.SessionID != "full" || p.User == nil || p.User.ID != f.userID {
		t.Errorf("Principal on /sess = %+v, %t, want the full session", p, ok)
	}
	do(t, f, g, http.MethodGet, "/key/read", keyReadCred)
	if p, ok := s.principal("key_scoped"); !ok || !p.IsAPIKey() || p.KeyID != f.keyID {
		t.Errorf("Principal on /key/read = %+v, %t, want key %d", p, ok, f.keyID)
	}
	do(t, f, g, http.MethodGet, "/pub", sessionCred)
	if p, ok := s.principal("pub"); ok || p.User != nil {
		t.Errorf("Principal on /pub = %+v, %t, want none", p, ok)
	}
	if p, ok := gate.Principal(t.Context()); ok || p.User != nil {
		t.Errorf("Principal(a context the gate never saw) = %+v, %t, want none", p, ok)
	}
}

// countedBody counts the Read calls made on it.
type countedBody struct{ reads *atomic.Int64 }

func (b countedBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	return 0, io.EOF
}

func (countedBody) Close() error { return nil }

// TestPlainRefusedEveryClass: every authenticating row answers a plain
// request 403 auth_https_required whatever credential it carries, before
// the app's handler runs and without one Read of the body, so no
// credential is taken over plain HTTP. Standard rule 5.1; ASVS 5.0
// V12.2.1; RFC 6750 sec. 5.2.
func TestPlainRefusedEveryClass(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	creds := map[string]cred{"none": noCred, "session": sessionCred, "key_read": keyReadCred, "agent": agentCred}
	for _, rt := range classRoutes {
		if rt.Class == gate.Public {
			continue
		}
		for who, c := range creds {
			t.Run(rt.Name+"_"+who, func(t *testing.T) {
				t.Parallel()
				reads := &atomic.Int64{}
				r := httptest.NewRequestWithContext(t.Context(), rt.Method, "http://example.com"+rt.Path, countedBody{reads})
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				c(f, r)
				a := serve(t, g, r)
				if a.status != http.StatusForbidden || a.code != access.CodeHTTPSRequired {
					t.Errorf("plain %s %s as %s = %d %q, want 403 auth_https_required", rt.Method, rt.Path, who, a.status, a.code)
				}
				if n := reads.Load(); n != 0 {
					t.Errorf("%d reads of the body, want none", n)
				}
				if _, ran := s.principal(rt.Name); ran {
					t.Errorf("%s's handler ran for a plain request", rt.Name)
				}
			})
		}
	}
}

// TestAKeyInClearEveryClass: where the app takes keys of the home network in clear, a row
// admits one as over HTTPS, a write too, asks where it comes from as there, and admits
// nothing else.
func TestAKeyInClearEveryClass(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	authn, err := access.New(f.store, access.Config{Logger: f.logger(), Cookie: access.CookieConfig{Name: "gate_session"}, PlainKeys: func(access.ClientAddr) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: authn}, classRoutes, s)
	for _, rt := range classRoutes {
		if rt.Class == gate.Public {
			continue
		}
		for who, tc := range map[string]struct {
			c, from cred
			same    bool // as over HTTPS
		}{
			"key": {keyReadCred, nonBrowser, true}, "key_from_another_website": {keyReadCred, crossSite, true},
			"session": {sessionCred, nonBrowser, false}, "none": {noCred, nonBrowser, false},
		} {
			t.Run(rt.Name+"_"+who, func(t *testing.T) {
				t.Parallel()
				a, over := doPlain(t, f, g, rt.Method, rt.Path, tc.c, tc.from), do(t, f, g, rt.Method, rt.Path, tc.c, tc.from)
				if tc.same && (a.status != over.status || a.code != over.code) {
					t.Errorf("in clear %s %s = %d %q, over HTTPS %d %q; want the same", rt.Method, rt.Path, a.status, a.code, over.status, over.code)
				}
				if !tc.same && (a.status != http.StatusForbidden || a.code != access.CodeHTTPSRequired) {
					t.Errorf("in clear %s %s as %s = %d %q, want 403 auth_https_required", rt.Method, rt.Path, who, a.status, a.code)
				}
			})
		}
	}
}

// TestAKeyInClearIsAskedAboutOnce: an app may change its mind about a client between two
// questions. A no is the answer then, and no way around the check of where a write comes from.
func TestAKeyInClearIsAskedAboutOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	asked := 0
	authn, err := access.New(f.store, access.Config{Logger: f.logger(), Cookie: access.CookieConfig{Name: "gate_session"}, PlainKeys: func(access.ClientAddr) bool { asked++; return asked > 1 }})
	if err != nil {
		t.Fatal(err)
	}
	g := mustGate(t, gate.Config{Authenticator: authn}, classRoutes, &served{})
	if a := doPlain(t, f, g, http.MethodPost, "/scoped", keyReadCred, crossSite); a.status != http.StatusForbidden || a.code != access.CodeHTTPSRequired {
		t.Errorf("a write from another website = %d %q, want 403 auth_https_required", a.status, a.code)
	}
}

// TestPlainDecidedBeforeOrigin pins standard rule 5.1's order on a gate
// write: the transport is decided before rule 11.3's origin check, so a
// plain request on an unsafe Session or Scoped row gets 403
// auth_https_required, never auth_cross_origin, whether it proves no
// origin or a cross-site one, its handler never runs, and no audit event
// is written (rule 10.5). ASVS 5.0 V12.2.1.
func TestPlainDecidedBeforeOrigin(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	log := &auditLog{}
	g := mustGate(t, gate.Config{Authenticator: f.authn, Audit: log.record}, classRoutes, s)
	creds := map[string]cred{"none": noCred, "session": sessionCred, "key_read": keyReadCred}
	origins := map[string]cred{"no_origin": nonBrowser, "cross_site": crossSite}
	for _, rt := range classRoutes {
		if rt.Method == http.MethodGet || rt.Class == gate.Public {
			continue
		}
		for who, c := range creds {
			for how, o := range origins {
				t.Run(rt.Name+"_"+who+"_"+how, func(t *testing.T) {
					t.Parallel()
					a := doPlain(t, f, g, rt.Method, rt.Path, c, o)
					if a.status != http.StatusForbidden || a.code != access.CodeHTTPSRequired {
						t.Errorf("plain %s %s as %s, %s = %d %q, want 403 auth_https_required", rt.Method, rt.Path, who, how, a.status, a.code)
					}
					if _, ran := s.principal(rt.Name); ran {
						t.Errorf("%s's handler ran for a plain request", rt.Name)
					}
				})
			}
		}
	}
	t.Cleanup(func() {
		if ev := log.all(); len(ev) != 0 {
			t.Errorf("audit %+v, want none", ev)
		}
	})
}

// TestMixedCredentialsEveryRow pins standard rule 3.7 on every
// authenticating row: a request carrying the session cookie and a Bearer
// key, whichever of them is live, answers 400 auth_mixed_credentials
// with no reason and the challenge error="invalid_request" (RFC 6750
// sec. 2 and sec. 3.1), its handler never runs, and the row's Codes list
// the code; a Public row reads neither credential.
func TestMixedCredentialsEveryRow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, s)
	pairs := map[string][]cred{
		"live_both":       {sessionCred, keyReadCred},
		"gone_session":    {goneCred, keyReadCred},
		"expired_session": {expiredCred, keyNoneCred},
		"unknown_key":     {sessionCred, unknownKey},
	}
	for _, rt := range classRoutes {
		for name, creds := range pairs {
			t.Run(rt.Name+"_"+name, func(t *testing.T) {
				t.Parallel()
				a := do(t, f, g, rt.Method, rt.Path, creds...)
				if rt.Class == gate.Public {
					if a.status != http.StatusOK {
						t.Errorf("%s %s = %d %q, want the Public row served", rt.Method, rt.Path, a.status, a.code)
					}
					return
				}
				var body refusalBody
				_ = json.Unmarshal([]byte(a.body), &body)
				if a.status != http.StatusBadRequest || body.Code != "auth_mixed_credentials" || body.Reason != "" {
					t.Errorf("%s %s = %d %q, want 400 auth_mixed_credentials with no reason", rt.Method, rt.Path, a.status, a.body)
				}
				if got, want := a.header.Get("WWW-Authenticate"), `Bearer realm="access", error="invalid_request"`; got != want {
					t.Errorf("WWW-Authenticate = %q, want %q", got, want)
				}
				if _, ran := s.principal(rt.Name); ran {
					t.Errorf("%s's handler ran", rt.Name)
				}
				if !slices.Contains(gate.Codes(rt), "auth_mixed_credentials") {
					t.Errorf("Codes(%s) = %v, want auth_mixed_credentials listed", rt.Name, gate.Codes(rt))
				}
			})
		}
	}
}

// TestKeyOnSessionRowPersonRequired: a key on a Session row is refused with
// 403 person_required before its handler runs (the standard's rule 4.3;
// RFC 9110 sec. 15.5.4), the row's Codes list it, and the audit records
// gate.forbidden with that reason.
func TestKeyOnSessionRowPersonRequired(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := &served{}
	l := &auditLog{}
	g := mustGate(t, gate.Config{Authenticator: f.authn, Audit: l.record}, classRoutes, s)
	for _, rt := range classRoutes {
		if rt.Class != gate.Session {
			continue
		}
		for who, c := range map[string]cred{"key_read": keyReadCred, "key_none": keyNoneCred} {
			before := len(l.all())
			a := do(t, f, g, rt.Method, rt.Path, c)
			if a.status != http.StatusForbidden || a.code != "person_required" {
				t.Errorf("%s %s as %s = %d %q, want 403 person_required", rt.Method, rt.Path, who, a.status, a.code)
			}
			if _, ran := s.principal(rt.Name); ran {
				t.Errorf("%s's handler ran for a key", rt.Name)
			}
			if ev := l.all()[before:]; len(ev) != 1 || ev[0].Kind != "gate.forbidden" || ev[0].Reason != "person_required" {
				t.Errorf("%s as %s: audit %+v, want one gate.forbidden with reason person_required", rt.Name, who, ev)
			}
		}
		if !slices.Contains(gate.Codes(rt), errcode.Code("person_required")) {
			t.Errorf("Codes(%s) = %v, want person_required listed", rt.Name, gate.Codes(rt))
		}
	}
}

// TestRefusedKeyKeepsItsOverlap: a rotated key's previous secret verifies
// until the new secret is used (the standard's rule 3.6), and a key on a
// Session row is refused before any effect (rule 4.3), so the new secret
// sent there records no use and leaves the previous secret working; the
// same secret admitted on a Key row records its first use, which ends the
// overlap.
func TestRefusedKeyKeepsItsOverlap(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	g := mustGate(t, gate.Config{Authenticator: f.authn}, classRoutes, &served{})
	old, id := f.addKey(t, &access.Key{Label: "rotating"})
	current := f.retire(t, id, old, time.Now().Add(time.Hour))
	lastUsed := func() time.Time {
		t.Helper()
		k, found, err := f.store.APIKeyByHash(t.Context(), access.APIKeyHash(current))
		if err != nil || !found {
			t.Fatalf("APIKeyByHash = %t, %v", found, err)
		}
		return k.LastUsedAt
	}
	newSecret := withBearer(func(*fixture) string { return current })
	oldSecret := withBearer(func(*fixture) string { return old })
	for _, rt := range classRoutes {
		if rt.Class != gate.Session {
			continue
		}
		if a := do(t, f, g, rt.Method, rt.Path, newSecret); a.status != http.StatusForbidden || a.code != "person_required" {
			t.Errorf("%s %s with the new secret = %d %q, want 403 person_required", rt.Method, rt.Path, a.status, a.code)
		}
	}
	if at := lastUsed(); !at.IsZero() {
		t.Errorf("LastUsedAt after refused uses = %v, want zero", at)
	}
	if a := do(t, f, g, http.MethodGet, "/key", oldSecret); a.status != http.StatusOK {
		t.Errorf("GET /key with the previous secret after refused uses = %d %q, want 200: the overlap is open", a.status, a.code)
	}
	if a := do(t, f, g, http.MethodGet, "/key", newSecret); a.status != http.StatusOK {
		t.Fatalf("GET /key with the new secret = %d %q, want 200", a.status, a.code)
	}
	if at := lastUsed(); at.IsZero() {
		t.Error("LastUsedAt after an admitted use is zero, want it recorded")
	}
	if a := do(t, f, g, http.MethodGet, "/key", oldSecret); a.status != http.StatusUnauthorized {
		t.Errorf("GET /key with the previous secret after the admitted use = %d %q, want 401", a.status, a.code)
	}
}
