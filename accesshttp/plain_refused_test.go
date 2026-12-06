package accesshttp

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// plainOrigin is a plain-HTTP LAN origin, an app's own port reached
// without its TLS listener.
const plainOrigin = "http://192.168.1.77:9847"

// transportSession stores a password session for name, signed in now over
// the transport secure names, and returns its cookie under that
// transport's name.
func (e *env) transportSession(t testing.TB, name string, secure bool) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now, Secure: secure,
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cfg := e.authn.Cookie()
	return &http.Cookie{Name: cfg.CookieName(secure), Value: token.Reveal()}
}

// useCountingIdP is useIdP whose Provider counts each call it makes to the
// IdP after NewProvider returns.
func (e *env) useCountingIdP(t testing.TB) (*accesstest.IdP, *atomic.Int64) {
	t.Helper()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: testIssuer})
	calls := &atomic.Int64{}
	base := idp.Client()
	client := &http.Client{Timeout: base.Timeout, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return base.Transport.RoundTrip(r)
	})}
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: testCallback, HTTPClient: client, Name: "Authelia",
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	calls.Store(0)
	e.provider.Store(p)
	return idp, calls
}

// outcome is what one request answered: its status, the code its Error or
// its redirect's auth_error carried ("" for none), and its Set-Cookie
// names.
type outcome struct {
	code    access.Code
	cookies []string
	status  int
}

// observe serves r on rt and returns what it answered.
func (e *env) observe(t *testing.T, rt Route, r *http.Request) outcome {
	t.Helper()
	before := len(e.errs.all())
	w := do(rt, r)
	errs := e.errs.all()[before:]
	out := outcome{status: w.Code}
	for _, c := range w.Result().Cookies() {
		out.cookies = append(out.cookies, c.Name)
	}
	switch {
	case w.Code == http.StatusFound:
		out.code = redirectedCode(t, w)
	case len(errs) == 1:
		out.code = errs[0].Code
	case len(errs) > 1:
		t.Fatalf("%s answered %d errors %+v, want at most one", rt.Name, len(errs), errs)
	default:
	}
	return out
}

// requireHTTPSRequired fails unless out is auth_https_required, at its 403
// or as a callback redirect's auth_error, with no cookie set.
func requireHTTPSRequired(t *testing.T, out outcome) {
	t.Helper()
	want := access.NewError(access.CodeHTTPSRequired, "", nil).Status
	if out.code != access.CodeHTTPSRequired || out.status != want && out.status != http.StatusFound || len(out.cookies) != 0 {
		t.Errorf("status %d, code %q, Set-Cookie %v; want %d auth_https_required and no cookie", out.status, out.code, out.cookies, want)
	}
}

// TestNoCredentialOverPlainHTTPMounted is the mounted handler's half of the
// one plain rule: every route but authState and authLogout answers a plain
// request 403 auth_https_required before it reads its body, its session or
// its key, setting no cookie, calling no IdP and writing no activity, and a
// malformed body changes nothing. ASVS 5.0 V12.2.1, NIST SP 800-63B-4
// sec. 5.1, RFC 6750 sec. 5.2.
func TestNoCredentialOverPlainHTTPMounted(t *testing.T) {
	e := newEnv(t, envOptions{
		edit:  func(c *account.Config) { c.AdminScope = scopeAdminName },
		rules: func(r *account.Rules) { r.Scopes = []string{scopeAdminName} },
	})
	idp, calls := e.useCountingIdP(t)
	e.createUser(t, "root", access.RoleAdmin)
	e.createUser(t, "alice", access.RoleUser)
	cookie := e.sessionCookie(t, "root")
	key := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeAdminName}})
	stored := func(t *testing.T) *access.Session {
		t.Helper()
		s, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
		if err != nil || !found {
			t.Fatalf("SessionByHash = %v, %v; the session is gone", found, err)
		}
		return s
	}
	activity := stored(t).LastActivity
	send := func(t *testing.T, rt Route, body string, edit func(*http.Request)) outcome {
		t.Helper()
		path := strings.NewReplacer("{id}", censusPathValue(t, rt), "{method}", censusPathValue(t, rt)).Replace(rt.Path)
		r := requestAt(plainOrigin, path, rt, body, cookie)
		if edit != nil {
			edit(r)
		}
		return e.observe(t, rt, r)
	}
	refused := 0
	for _, rt := range e.h.Routes() {
		if rt.Name == "authState" || rt.Name == "authLogout" {
			continue
		}
		refused++
		t.Run(rt.Name, func(t *testing.T) {
			if !slices.Contains(rt.Codes, access.CodeHTTPSRequired) {
				t.Errorf("Codes %v, want auth_https_required listed", rt.Codes)
			}
			requireHTTPSRequired(t, send(t, rt, censusBody(t, rt), nil))
			requireHTTPSRequired(t, send(t, rt, `{"not json`, nil))
			requireHTTPSRequired(t, send(t, rt, censusBody(t, rt), func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key.Plaintext.Reveal()) }))
			if got := stored(t).LastActivity; !got.Equal(activity) {
				t.Errorf("LastActivity %v after the refusal, want %v", got, activity)
			}
		})
	}
	if refused < 70 {
		t.Errorf("%d routes refused, want every route but two", refused)
	}
	if n := calls.Load(); n != 0 || len(idp.Authorizations()) != 0 {
		t.Errorf("%d calls to the IdP and %d authorizations, want none", n, len(idp.Authorizations()))
	}
	t.Run("authState", func(t *testing.T) {
		if out := send(t, e.route(t, "authState"), "", nil); out.status != http.StatusOK || out.code != "" {
			t.Errorf("plain authState: status %d code %q, want 200", out.status, out.code)
		}
	})
	t.Run("authLogout", func(t *testing.T) {
		if out := send(t, e.route(t, "authLogout"), "", nil); out.status != http.StatusNoContent || out.code != "" {
			t.Errorf("plain authLogout: status %d code %q, want 204", out.status, out.code)
		}
	})
}
