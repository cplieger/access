package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

// testIssuer is the issuer every test IdP presents unless a test names
// another.
const testIssuer = "https://idp.example.com"

// testCallback is the callback route's URL, the Provider's RedirectURL.
const testCallback = testOrigin + "/api/auth/oidc/callback"

// useIdP starts an IdP for o, presenting testIssuer unless o.URL names
// another, and makes its Provider, sealing flows with sealer (nil: the
// Provider's own), the one Rules.OIDC resolves to.
func (e *env) useIdP(t testing.TB, o accesstest.IdPOptions, sealer *sealed.Sealer) *accesstest.IdP {
	t.Helper()
	if o.URL == "" {
		o.URL = testIssuer
	}
	idp := accesstest.NewIdP(t, o)
	e.provider.Store(newProvider(t, idp, sealer))
	e.idp = idp
	return idp
}

func newProvider(t testing.TB, idp *accesstest.IdP, sealer *sealed.Sealer) *oidc.Provider {
	t.Helper()
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(idp.ClientSecret()),
		RedirectURL: testCallback, HTTPClient: idp.Client(), FlowSealer: sealer, Name: "Authelia", LastingKeys: sealed.NewEphemeral(),
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	return p
}

// idpIdentity is the identity an IdP presenting issuer signs in by default.
func idpIdentity(issuer string) access.OIDCIdentity {
	return access.OIDCIdentity{Issuer: issuer, Subject: accesstest.DefaultIdPSubject}
}

// linkUser stores id as name's OIDC link.
func (e *env) linkUser(t testing.TB, name string, id access.OIDCIdentity) {
	t.Helper()
	u := e.user(t, name)
	u.OIDC = id
	if err := e.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser(link): %v", err)
	}
}

// browser is one user agent's cookies for one origin.
type browser struct {
	jar    *cookiejar.Jar
	app    *url.URL
	origin string
}

// newBrowser is a browser for testOrigin.
func newBrowser(t testing.TB, cookies ...*http.Cookie) *browser {
	t.Helper()
	return newBrowserAt(t, testOrigin, cookies...)
}

func newBrowserAt(t testing.TB, origin string, cookies ...*http.Cookie) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	app, err := url.Parse(origin + "/")
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	jar.SetCookies(app, cookies)
	return &browser{jar: jar, app: app, origin: origin}
}

// request is a same-origin request for rt from the browser's origin, its
// cookies added by send.
func (b *browser) request(rt Route, body string) *http.Request {
	return requestAt(b.origin, rt.Path, rt, body)
}

// with adds the browser's cookies to r.
func (b *browser) with(r *http.Request) *http.Request {
	for _, c := range b.jar.Cookies(b.app) {
		r.AddCookie(c)
	}
	return r
}

// send serves r on rt with the browser's cookies and keeps what it sets.
func (b *browser) send(rt Route, r *http.Request) *httptest.ResponseRecorder {
	w := do(rt, b.with(r))
	b.jar.SetCookies(b.app, w.Result().Cookies())
	return w
}

// get is a GET of rt's path with rawQuery.
func get(rt Route, rawQuery string) *http.Request {
	target := testOrigin + rt.Path
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	return httptest.NewRequest(http.MethodGet, target, nil)
}

// authorize follows authURL at idp and returns the callback request its
// redirect names.
func authorize(t testing.TB, idp *accesstest.IdP, authURL string) *http.Request {
	t.Helper()
	client := &http.Client{Transport: idp.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize answered %s with no redirect", resp.Status)
	}
	return httptest.NewRequestWithContext(t.Context(), http.MethodGet, loc.String(), nil)
}

// startSignIn serves the sign-in start with redirect and returns its
// authorization URL.
func (e *env) startSignIn(t testing.TB, b *browser, redirect string) string {
	t.Helper()
	rt := e.route(t, "authOIDCStartSignIn")
	return startURL(t, b.send(rt, signInStart(t, rt, redirect)))
}

// signInStart is a same-origin sign-in start request for rt with redirect.
func signInStart(t testing.TB, rt Route, redirect string) *http.Request {
	t.Helper()
	return request(rt, jsonBody(t, RedirectRequest{Redirect: redirect}))
}

// startURL is the authorization URL a start answered in w.
func startURL(t testing.TB, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out OIDCStartResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.URL == "" {
		t.Fatalf("start = %d %q, want 200 with the provider URL", w.Code, w.Body.String())
	}
	return out.URL
}

// startSession serves the link or step-up start route with target as its
// redirect and returns its authorization URL.
func (e *env) startSession(t testing.TB, b *browser, route, target string) string {
	t.Helper()
	rt := e.route(t, route)
	w := b.send(rt, request(rt, jsonBody(t, RedirectRequest{Redirect: target})))
	if w.Code != http.StatusOK {
		t.Fatalf("%s = %d, want 200", route, w.Code)
	}
	var out OIDCStartResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", route, err)
	}
	return out.URL
}

// callback serves the callback request r with the browser's cookies.
func (e *env) callback(t testing.TB, b *browser, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	return b.send(e.route(t, "authOIDCCallback"), r)
}

// signInFlow is a whole sign-in flow from b back to redirect, returning the
// callback's response.
func (e *env) signInFlow(t testing.TB, b *browser, idp *accesstest.IdP, redirect string) *httptest.ResponseRecorder {
	t.Helper()
	return e.callback(t, b, authorize(t, idp, e.startSignIn(t, b, redirect)))
}

// sessionFlow is a whole link or step-up flow from b back to target,
// returning the callback's response; between runs before the callback.
func (e *env) sessionFlow(t testing.TB, b *browser, idp *accesstest.IdP, route, target string, between func()) *httptest.ResponseRecorder {
	t.Helper()
	cb := authorize(t, idp, e.startSession(t, b, route, target))
	if between != nil {
		between()
	}
	return e.callback(t, b, cb)
}

// linkHeld is the page's yes in b to the identity its link's callback held: it
// reads the identity, then links it.
func (e *env) linkHeld(t testing.TB, b *browser) *httptest.ResponseRecorder {
	t.Helper()
	read, link := e.route(t, "authOIDCPending"), e.route(t, "authOIDCLinkPending")
	var held PendingLinkResponse
	if w := b.send(read, b.request(read, "")); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &held) != nil || !held.Fresh || held.CanCreate {
		t.Fatalf("authOIDCPending = %d %s, want an identity ready to link", w.Code, w.Body)
	}
	w := b.send(link, b.request(link, jsonBody(t, PendingAttemptRequest{Attempt: held.Attempt})))
	if w.Code != http.StatusOK {
		t.Fatalf("authOIDCLinkPending = %d %s, want 200", w.Code, w.Body)
	}
	return w
}

// The addresses a test's own pending flow begins and returns from: neither
// is testClientIP, and each takes one request, so the flow charges none of
// a scenario's limits.
const (
	pendingStartRemote    = "198.51.100.71:4000"
	pendingCallbackRemote = "198.51.100.72:4000"
	confirmStartRemote    = "198.51.100.73:4000"
	confirmCallbackRemote = "198.51.100.74:4000"
	attemptReadRemote     = "198.51.100.75:4000"
)

// noAttempt is a well-formed attempt no pending cookie names, sent where a
// request holds no pending identity to read one from.
const noAttempt = "AAAAAAAAAAAAAAAAAAAAAA"

// attemptOf is the attempt authOIDCPending answers on a request carrying
// cookies, as a page reads it before a write on the pending identity, from
// an address whose request window no test spends; noAttempt when it
// answers none.
func (e *env) attemptOf(t testing.TB, cookies ...*http.Cookie) string {
	t.Helper()
	rt := e.route(t, "authOIDCPending")
	r := get(rt, "")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	r.RemoteAddr = attemptReadRemote
	w := do(rt, r)
	var v PendingLinkResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Attempt == "" {
		return noAttempt
	}
	return v.Attempt
}

// attempt is attemptOf with b's cookies.
func (b *browser) attempt(t testing.TB, e *env) string {
	t.Helper()
	return e.attemptOf(t, b.jar.Cookies(b.app)...)
}

// attemptBody is a PendingAttemptRequest naming attempt.
func attemptBody(t testing.TB, attempt string) string {
	t.Helper()
	return jsonBody(t, PendingAttemptRequest{Attempt: attempt})
}

// notLinkedCookie runs a sign-in flow at the IdP useIdP last started for an
// identity no account is linked to, and answers the pending cookie its
// callback set.
func (e *env) notLinkedCookie(t testing.TB) *http.Cookie {
	t.Helper()
	b := newBrowser(t)
	rt := e.route(t, "authOIDCStartSignIn")
	r := signInStart(t, rt, "")
	r.RemoteAddr = pendingStartRemote
	return e.followToPending(t, b, startURL(t, b.send(rt, r)))
}

// confirmedCookie is notLinkedCookie confirmed at the same IdP, in a
// browser signed out, so a link from no session may use its proof.
func (e *env) confirmedCookie(t testing.TB) *http.Cookie {
	t.Helper()
	return e.confirmIn(t, newBrowser(t, e.notLinkedCookie(t)))
}

// notLinkedIn runs notLinkedCookie's flow in b, which keeps the pending
// cookie, so it belongs to the session b holds.
func (e *env) notLinkedIn(t testing.TB, b *browser) {
	t.Helper()
	rt := e.route(t, "authOIDCStartSignIn")
	r := signInStart(t, rt, "")
	r.RemoteAddr = pendingStartRemote
	e.followToPending(t, b, startURL(t, b.send(rt, r)))
}

// linkConfirmedIn gives b, which holds a session, notLinkedIn confirmed in
// b, so a link from that session may use its proof.
func (e *env) linkConfirmedIn(t testing.TB, b *browser) {
	t.Helper()
	e.notLinkedIn(t, b)
	e.confirmIn(t, b)
}

// confirmIn is the confirm of the pending cookie b holds, which b keeps
// renewed.
func (e *env) confirmIn(t testing.TB, b *browser) *http.Cookie {
	t.Helper()
	rt := e.route(t, "authOIDCStartConfirm")
	r := request(rt, attemptBody(t, b.attempt(t, e)))
	r.RemoteAddr = confirmStartRemote
	w := b.send(rt, r)
	var out OIDCStartResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("confirm start = %d %s, want 200 OIDCStartResponse", w.Code, w.Body.String())
	}
	cb := authorize(t, e.idp, out.URL)
	cb.RemoteAddr = confirmCallbackRemote
	w = e.callback(t, b, cb)
	if loc := location(t, w); loc != "/signin?oidc=confirmed" {
		t.Fatalf("confirm callback Location %q, want /signin?oidc=confirmed", loc)
	}
	c := cookieNamed(w, e.pendingCookieName())
	if c == nil || c.Value == "" {
		t.Fatalf("confirm callback cookies %v, want the pending cookie sealed again", w.Result().Cookies())
	}
	return c
}

// followToPending follows authURL through e's IdP back to the callback,
// which must answer not linked, and answers the pending cookie it set.
func (e *env) followToPending(t testing.TB, b *browser, authURL string) *http.Cookie {
	t.Helper()
	cb := authorize(t, e.idp, authURL)
	cb.RemoteAddr = pendingCallbackRemote
	w := e.callback(t, b, cb)
	if loc := location(t, w); loc != "/signin?oidc=not_linked" {
		t.Fatalf("callback Location %q, want /signin?oidc=not_linked", loc)
	}
	c := cookieNamed(w, e.pendingCookieName())
	if c == nil || c.Value == "" {
		t.Fatalf("callback cookies %v, want the pending cookie", w.Result().Cookies())
	}
	return c
}

// flowCookieName is the flow cookie's name on testOrigin.
func (e *env) flowCookieName() string {
	cfg := e.authn.Cookie().Derive("oidc", http.SameSiteLaxMode)
	return cfg.CookieName()
}

// pendingCookieName is the pending-link cookie's name.
func (e *env) pendingCookieName() string {
	cfg := e.authn.Cookie().Derive("oidc_pending", http.SameSiteLaxMode)
	return cfg.CookieName()
}

// location is w's redirect target, failing unless w is a 302.
func location(t testing.TB, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusFound {
		t.Fatalf("status %d, want 302", w.Code)
	}
	return w.Header().Get("Location")
}
