package accesshttp

import (
	"context"
	"encoding/hex"
	"io"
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
	"github.com/cplieger/go/errcode"
)

// plainOrigin is a plain-HTTP LAN origin, an app's own port reached
// without its TLS listener.
const plainOrigin = "http://192.168.1.77:9847"

// signedInNow stores a password session for name, signed in now, and
// returns its cookie.
func (e *env) signedInNow(t testing.TB, name string) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now,
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cfg := e.authn.Cookie()
	return &http.Cookie{Name: cfg.CookieName(), Value: token.Reveal()}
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
	code    errcode.Code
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

// readCounter counts the Read calls made on its body.
type readCounter struct {
	r     io.Reader
	reads *atomic.Int64
}

func (b readCounter) Read(p []byte) (int, error) {
	b.reads.Add(1)
	return b.r.Read(p)
}

func (readCounter) Close() error { return nil }

// TestNoCredentialOverPlainHTTPMounted is the mounted handler's half of the
// one plain rule: every route but authState answers a plain request 403
// auth_https_required without one Read of its body and before it reads its
// session or its key, setting no cookie, calling no IdP and writing no
// activity, and a malformed body changes nothing. ASVS 5.0 V12.2.1, NIST
// SP 800-63B-4 sec. 5.1, RFC 6750 sec. 5.2.
func TestNoCredentialOverPlainHTTPMounted(t *testing.T) {
	e := newEnv(t, envOptions{
		edit:  func(c *account.Config) { c.AdminScope = scopeAdminName },
		rules: func(r *account.Rules) { r.Scopes = []string{scopeAdminName} },
	})
	idp, calls := e.useCountingIdP(t)
	e.createUser(t, "root@home", access.RoleAdmin)
	e.createUser(t, "alice@home", access.RoleUser)
	cookie := e.sessionCookie(t, "root@home")
	key := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Scopes: []string{scopeAdminName}})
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
		path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
		r := requestAt(plainOrigin, path, rt, body, cookie)
		reads := &atomic.Int64{}
		r.Body = readCounter{r: strings.NewReader(body), reads: reads}
		if edit != nil {
			edit(r)
		}
		out := e.observe(t, rt, r)
		if n := reads.Load(); n != 0 && rt.Name != "authState" {
			t.Errorf("%d reads of the body, want none before the refusal", n)
		}
		return out
	}
	refused := 0
	for _, rt := range e.h.Routes() {
		if rt.Name == "authState" {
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
		t.Errorf("%d routes refused, want every route but authState", refused)
	}
	if n := calls.Load(); n != 0 || len(idp.Authorizations()) != 0 {
		t.Errorf("%d calls to the IdP and %d authorizations, want none", n, len(idp.Authorizations()))
	}
	t.Run("authState", func(t *testing.T) {
		if out := send(t, e.route(t, "authState"), "", nil); out.status != http.StatusOK || out.code != "" {
			t.Errorf("plain authState: status %d code %q, want 200", out.status, out.code)
		}
	})
}

// presentedSpy records the Client each State call gets and the name of
// every account operation the handler calls.
type presentedSpy struct {
	accountAPI
	states *recorded[account.Client]
	ops    *recorded[string]
}

func (s presentedSpy) State(ctx context.Context, c account.Client) (account.State, error) {
	s.states.add(c)
	return s.accountAPI.State(ctx, c)
}

// plainCall marks the context of a request the store spy counts.
type plainCall struct{}

// TestPlainRequestPresentsNoCookie pins standard rule 5.1's "a plain
// request reads no session" on every route: a plain request carrying a
// live session cookie and a device cookie reads no session from the store
// and hands account neither cookie. authState gets a Client with no
// Presented and no Device, every other route answers 403
// auth_https_required and calls no account operation, Logout included, and
// the session survives. ASVS 5.0 V12.2.1, RFC 6750 sec. 5.2.
func TestPlainRequestPresentsNoCookie(t *testing.T) {
	var sessionReads atomic.Int64
	cs := &countingStore{mark: plainCall{}}
	spy := presentedSpy{states: &recorded[account.Client]{}, ops: &recorded[string]{}}
	e := newEnv(t, envOptions{
		store: func(m accesstest.DirectStore) account.Store {
			cs.wrap(m)
			cs.seen = func(ctx context.Context, call string, _ bool) {
				if ctx.Value(plainCall{}) != nil && strings.Contains(call, "Session") {
					sessionReads.Add(1)
				}
			}
			return cs
		},
		wrap: func(_ *env, s *account.Service) accountAPI {
			spy.accountAPI = stubAccount{accountAPI: s, answer: func(op string) (bool, error) {
				spy.ops.add(op)
				return false, nil
			}}
			return spy
		},
	})
	e.createUser(t, "alice@home", access.RoleUser)
	session := e.signedInNow(t, "alice@home")
	dc := deviceCookie(e.authn.Cookie())
	device := &http.Cookie{Name: dc.CookieName(), Value: "test-device"}
	for _, rt := range e.h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
			r := requestAt(plainOrigin, path, rt, censusBody(t, rt), session, device)
			r = r.WithContext(context.WithValue(r.Context(), plainCall{}, true))
			ops, states := len(spy.ops.all()), len(spy.states.all())
			out := e.observe(t, rt, r)
			if rt.Name == "authState" {
				got := spy.states.all()[states:]
				if len(got) != 1 || !got[0].Presented.IsZero() || got[0].Device.Reveal() != "" {
					t.Errorf("State got %+v, want one Client with no Presented and no Device", got)
				}
				return
			}
			requireHTTPSRequired(t, out)
			if called := spy.ops.all()[ops:]; len(called) != 0 {
				t.Errorf("account operations %v ran, want none", called)
			}
		})
	}
	if n := sessionReads.Load(); n != 0 {
		t.Errorf("%d session store calls on plain requests, want none", n)
	}
	if !e.authenticates(t, session) {
		t.Error("the presented session ended over plain HTTP, want it kept")
	}
}

// TestPlainDecidedBeforeOrigin pins standard rule 5.1's order: the
// transport is decided before any other check, so a plain request that
// proves no origin, sending neither Sec-Fetch-Site nor Origin, gets 403
// auth_https_required on every unsafe route, never auth_cross_origin (rule
// 11.3's refusal), and reaches no audit event (rule 10.5). ASVS 5.0
// V12.2.1.
func TestPlainDecidedBeforeOrigin(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", access.RoleUser)
	cookie := e.signedInNow(t, "alice@home")
	checked := 0
	for _, rt := range e.h.Routes() {
		if rt.Method == http.MethodGet || specNamed(t, rt.Name).plainOK {
			continue
		}
		checked++
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
			r := requestAt(plainOrigin, path, rt, censusBody(t, rt), cookie)
			r.Header.Del("Sec-Fetch-Site")
			r.Header.Del("Origin")
			audits := len(e.audits.all())
			requireHTTPSRequired(t, e.observe(t, rt, r))
			if ev := e.audits.all()[audits:]; len(ev) != 0 {
				t.Errorf("audit %+v, want none", ev)
			}
		})
	}
	if checked < 50 {
		t.Errorf("%d unsafe routes checked, want every one", checked)
	}
}
