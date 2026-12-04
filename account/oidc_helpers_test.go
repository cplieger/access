package account_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
)

// oidcIssuer is the issuer every test IdP presents, so the identities of
// two IdPs in one test differ by subject alone.
const oidcIssuer = "https://idp.example.com"

const oidcCallback = "https://" + rpID + "/auth/oidc/callback"

// oidcRig is one IdP and the Provider discovered from it, on the IdP's
// clock.
type oidcRig struct {
	idp      *accesstest.IdP
	provider *oidc.Provider
	subject  string
}

// newOIDCRig starts an IdP presenting oidcIssuer for o and discovers it as
// "Authelia".
func newOIDCRig(t testing.TB, o accesstest.IdPOptions) *oidcRig {
	t.Helper()
	return newNamedRig(t, o, "Authelia")
}

// newNamedRig is newOIDCRig with the provider's oidc.Config.Name.
func newNamedRig(t testing.TB, o accesstest.IdPOptions, name string) *oidcRig {
	t.Helper()
	o.URL = oidcIssuer
	subject := accesstest.DefaultIdPSubject
	if o.Subject != nil {
		subject = *o.Subject
	}
	idp := accesstest.NewIdP(t, o)
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: oidcCallback, HTTPClient: idp.Client(), Name: name, Now: o.Now,
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	return &oidcRig{idp: idp, provider: p, subject: subject}
}

// rigFor is a rig whose IdP signs in subject.
func rigFor(t testing.TB, subject string) *oidcRig {
	t.Helper()
	return newOIDCRig(t, accesstest.IdPOptions{Subject: &subject})
}

func (g *oidcRig) identity() access.OIDCIdentity {
	return access.OIDCIdentity{Issuer: oidcIssuer, Subject: g.subject}
}

// withOIDC is a Config edit resolving g's Provider; a test that copies
// another rig over g switches the Service to that rig's Provider.
func (g *oidcRig) withOIDC(c *account.Config) {
	c.OIDC = oidc.Method(func() *oidc.Provider { return g.provider })
}

// startClient is the Client every rig flow begins from, an address no
// finish under test charges.
var startClient = clientAt(0x5157)

// callback is the browser's return from the IdP for a flow a begin opened:
// the callback request, carrying the flow cookie, its query, and the
// principal the request's session cookie verifies as, zero for none.
type callback struct {
	r     *http.Request
	query access.OIDCCallback
	p     access.Principal
}

// startRequest is the request a begin answers.
func startRequest(t testing.TB) *http.Request {
	return httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+rpID+"/auth/oidc/start", http.NoBody)
}

// follow is the browser taking authURL, which a begin answered while it set
// the flow cookie on rec, through g's IdP back to the callback.
func (g *oidcRig) follow(t testing.TB, rec *httptest.ResponseRecorder, authURL string) callback {
	t.Helper()
	browser := &http.Client{Transport: g.idp.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Get(authURL)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize answered %s with no redirect", resp.Status)
	}
	q := loc.Query()
	back := httptest.NewRequestWithContext(t.Context(), http.MethodGet, oidcCallback+"?"+loc.RawQuery, http.NoBody)
	for _, c := range rec.Result().Cookies() {
		back.AddCookie(c)
	}
	return callback{r: back, query: access.OIDCCallback{State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error")}}
}

// signInFlow is a sign-in s began, returning to /home, that g's IdP
// answered.
func (g *oidcRig) signInFlow(t testing.TB, s *account.Service) callback {
	t.Helper()
	rec := httptest.NewRecorder()
	authURL, err := s.OIDCStart(startClient, rec, startRequest(t), "/home")
	if err != nil {
		t.Fatalf("OIDCStart: %v", err)
	}
	return g.follow(t, rec, authURL)
}

// sessionStart is a begin bound to a session: OIDCStartLink or
// OIDCStartStepUp.
type sessionStart func(s *account.Service, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error)

var (
	startLink   sessionStart = (*account.Service).OIDCStartLink
	startStepUp sessionStart = (*account.Service).OIDCStartStepUp
)

// sessionFlow is a link or step-up s began from p's session, returning to
// /settings, that g's IdP answered, its callback presenting p's session.
func (g *oidcRig) sessionFlow(t testing.TB, s *account.Service, start sessionStart, p access.Principal) callback {
	t.Helper()
	rec := httptest.NewRecorder()
	authURL, err := start(s, startClient, p, rec, startRequest(t), "/settings")
	if err != nil {
		t.Fatalf("session begin: %v", err)
	}
	cb := g.follow(t, rec, authURL)
	cb.p = p
	return cb
}

// continuationOf is the continuation cookie of a step-up s began from p's
// session that g's IdP answered, its callback reaching OIDCFinish without
// the session, as a SameSite=Strict session cookie stays behind.
func continuationOf(t testing.TB, s *account.Service, g *oidcRig, p access.Principal) *http.Cookie {
	t.Helper()
	cb := g.sessionFlow(t, s, startStepUp, p)
	rec := httptest.NewRecorder()
	out, _, err := s.OIDCFinish(t.Context(), startClient, access.Principal{}, rec, cb.r, cb.query)
	if err != nil || out.Kind != account.OutcomeContinue {
		t.Fatalf("OIDCFinish without the session = %+v, %v; want OutcomeContinue", out, err)
	}
	cfg := s.Authenticator().Cookie().Derive("oidc_continue", http.SameSiteLaxMode)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CookieName(true) && c.Value != "" {
			return &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	t.Fatalf("OIDCFinish without the session set %v, want the continuation cookie", rec.Result().Cookies())
	return nil
}

// finish is OIDCFinish of cb on s from c.
func finish(t testing.TB, s *account.Service, c account.Client, cb callback) (account.OIDCOutcome, string, error) {
	t.Helper()
	return s.OIDCFinish(t.Context(), c, cb.p, httptest.NewRecorder(), cb.r, cb.query)
}

// complete is finish's outcome and error, for a test that reads no failure
// redirect.
func complete(t testing.TB, s *account.Service, c account.Client, cb callback) (account.OIDCOutcome, error) {
	t.Helper()
	out, _, err := finish(t, s, c, cb)
	return out, err
}

// pendingCookieName is the pending cookie's name on a secure request to s.
func pendingCookieName(s *account.Service) string {
	cfg := s.Authenticator().Cookie().Derive("oidc_pending", http.SameSiteLaxMode)
	return cfg.CookieName(true)
}

// pendingCookieOf is the pending cookie rec holds from s, nil for none.
func pendingCookieOf(s *account.Service, rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == pendingCookieName(s) {
			return c
		}
	}
	return nil
}

// finishPending is OIDCFinish of cb on s from c and the pending cookie it
// set, nil for none.
func finishPending(t testing.TB, s *account.Service, c account.Client, cb callback) (account.OIDCOutcome, *http.Cookie, error) {
	t.Helper()
	rec := httptest.NewRecorder()
	out, _, err := s.OIDCFinish(t.Context(), c, cb.p, rec, cb.r, cb.query)
	return out, pendingCookieOf(s, rec), err
}

// notLinked is the pending cookie cb's callback on s from c set, failing
// unless it answered OutcomeNotLinked with one.
func notLinked(t testing.TB, s *account.Service, c account.Client, cb callback) *http.Cookie {
	t.Helper()
	out, cookie, err := finishPending(t, s, c, cb)
	if err != nil || out.Kind != account.OutcomeNotLinked || cookie == nil {
		t.Fatalf("OIDCFinish = %+v, %v, pending cookie %v; want NotLinked with the cookie", out, err, cookie)
	}
	return cookie
}

// pendingRequest is a secure request to the app on ctx carrying cookie,
// none when it is nil.
func pendingRequest(ctx context.Context, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://"+rpID+"/auth/oidc/pending", http.NoBody)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

// pendingView is PendingOIDC of cookie on s from c.
func pendingView(t testing.TB, s *account.Service, c account.Client, cookie *http.Cookie) account.PendingLinkView {
	t.Helper()
	v, err := s.PendingOIDC(c, pendingRequest(t.Context(), cookie))
	if err != nil {
		t.Fatalf("PendingOIDC = %v", err)
	}
	return v
}

// createPending is CreatePendingOIDC of name from c on a request carrying
// cookie, and the pending cookie it left on its recorder: cleared, or nil
// when it set none.
func createPending(t testing.TB, s *account.Service, c account.Client, cookie *http.Cookie, name string) (account.SignedIn, *http.Cookie, error) {
	t.Helper()
	rec := httptest.NewRecorder()
	in, err := s.CreatePendingOIDC(t.Context(), c, rec, pendingRequest(t.Context(), cookie), name)
	return in, pendingCookieOf(s, rec), err
}

// pendingOf is the pending cookie s sets for id at a confirm's callback
// for a creation, whose proof is fresh and bound to no link.
func pendingOf(t testing.TB, s *account.Service, id access.OIDCIdentity) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, s, account.PendingState{Identity: id, Fresh: true})
}

// linkCookie is the pending cookie s sets for id at a confirm's callback for
// a link from p's session.
func linkCookie(t testing.TB, s *account.Service, id access.OIDCIdentity, p access.Principal) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, s, account.PendingState{Identity: id, Fresh: true, Confirm: account.PendingConfirm{Intent: account.ConfirmLink}, For: p})
}

// adminLinkCookie is the pending cookie s sets for id at a confirm's
// callback for an admin link to username, bound to its temporary password
// as it stands.
func adminLinkCookie(t testing.TB, s *account.Service, id access.OIDCIdentity, username string) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, s, account.PendingState{Identity: id, Fresh: true, Confirm: account.PendingConfirm{Intent: account.ConfirmAdminLink, Username: username}})
}

// forCreate is the confirm a creation submits after.
var forCreate = account.PendingConfirm{Intent: account.ConfirmCreate}

// forLink is the confirm a link from a session submits after.
var forLink = account.PendingConfirm{Intent: account.ConfirmLink}

// forAdminLink is the confirm an admin link to username submits after.
func forAdminLink(username string) account.PendingConfirm {
	return account.PendingConfirm{Intent: account.ConfirmAdminLink, Username: username}
}

// confirmCallback is a creation's confirm s began for the pending cookie
// pending, that g's IdP answered; the callback carries the flow cookie
// alone.
func (g *oidcRig) confirmCallback(t testing.TB, s *account.Service, pending *http.Cookie) callback {
	t.Helper()
	return g.confirmCallbackAs(t, s, pending, forCreate, access.Principal{})
}

// confirmCallbackAs is confirmCallback for in, begun from p.
func (g *oidcRig) confirmCallbackAs(t testing.TB, s *account.Service, pending *http.Cookie, in account.PendingConfirm, p access.Principal) callback {
	t.Helper()
	rec := httptest.NewRecorder()
	r := startRequest(t)
	r.AddCookie(pending)
	authURL, err := s.OIDCStartConfirm(t.Context(), startClient, p, rec, r, in)
	if err != nil {
		t.Fatalf("OIDCStartConfirm: %v", err)
	}
	return g.follow(t, rec, authURL)
}

// confirmFlow is confirmCallback with pending on the callback too, as the
// browser that began the confirm returns.
func (g *oidcRig) confirmFlow(t testing.TB, s *account.Service, pending *http.Cookie) callback {
	t.Helper()
	return g.confirmFlowAs(t, s, pending, forCreate, access.Principal{})
}

// confirmFlowAs is confirmFlow for in, begun from p.
func (g *oidcRig) confirmFlowAs(t testing.TB, s *account.Service, pending *http.Cookie, in account.PendingConfirm, p access.Principal) callback {
	t.Helper()
	cb := g.confirmCallbackAs(t, s, pending, in, p)
	cb.r.AddCookie(pending)
	return cb
}

// confirmed is the pending cookie a creation's confirm of pending on s
// through g's IdP sealed again, failing unless its callback answered
// OutcomeConfirmed.
func (g *oidcRig) confirmed(t testing.TB, s *account.Service, pending *http.Cookie) *http.Cookie {
	t.Helper()
	return g.confirmedAs(t, s, pending, forCreate, access.Principal{})
}

// confirmedAs is confirmed for in, begun from p.
func (g *oidcRig) confirmedAs(t testing.TB, s *account.Service, pending *http.Cookie, in account.PendingConfirm, p access.Principal) *http.Cookie {
	t.Helper()
	out, cookie, err := finishPending(t, s, localClient, g.confirmFlowAs(t, s, pending, in, p))
	if err != nil || out.Kind != account.OutcomeConfirmed || cookie == nil {
		t.Fatalf("the confirm's OIDCFinish = %+v, %v, pending cookie %v; want Confirmed with the cookie", out, err, cookie)
	}
	return cookie
}

// linkIdentity stores id as u's OIDC link.
func linkIdentity(t testing.TB, s account.Store, u *access.User, id access.OIDCIdentity) {
	t.Helper()
	u.OIDC = id
	if err := s.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser(link): %v", err)
	}
}

// putSession stores sess under a fresh token, unverified, and returns it
// as stored.
func putSession(t testing.TB, s account.Store, sess access.Session) access.Session {
	t.Helper()
	_, hash := access.GenerateSessionToken()
	sess.TokenHash = hash
	if err := s.CreateSession(t.Context(), &sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return sess
}

// admitFixture is a Service under posture whose limiter admits one request
// per IP an hour, with OIDC resolving to provider (nil: OIDC off).
func admitFixture(t *testing.T, posture access.CookiePosture, provider *oidc.Provider) (*fixture, *ratelimit.Limiter) {
	t.Helper()
	lcfg := ratelimit.DefaultConfig()
	lcfg.Devices = access.NewEphemeralSealer()
	lcfg.Request = ratelimit.Rate{Limit: 1, Window: time.Hour}
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	f := newFixture(t, options{posture: posture, edit: func(c *account.Config) {
		c.Limiter = limiter
		c.OIDC = oidc.Method(func() *oidc.Provider { return provider })
	}})
	return f, limiter
}

// requireUncharged fails unless c's IP still has its one request: a call
// that charged it leaves this one refused.
func requireUncharged(t *testing.T, l *ratelimit.Limiter, c account.Client) {
	t.Helper()
	if err := l.Request(ratelimit.IPKey(c.IP())); err != nil {
		t.Errorf("Limiter.Request after the refusal = %v, want admitted: the refusal charged the IP", err)
	}
}
