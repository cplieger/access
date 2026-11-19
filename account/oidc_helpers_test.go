package account_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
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

// newOIDCRig starts an IdP presenting oidcIssuer for o and discovers it.
func newOIDCRig(t testing.TB, o accesstest.IdPOptions) *oidcRig {
	t.Helper()
	o.URL = oidcIssuer
	subject := accesstest.DefaultIdPSubject
	if o.Subject != nil {
		subject = *o.Subject
	}
	idp := accesstest.NewIdP(t, o)
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: oidcCallback, HTTPClient: idp.Client(), Name: "Authelia", Now: o.Now,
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
// the callback request, carrying the flow cookie, and its query.
type callback struct {
	r     *http.Request
	query access.OIDCCallback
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
// /settings, that g's IdP answered.
func (g *oidcRig) sessionFlow(t testing.TB, s *account.Service, start sessionStart, p access.Principal) callback {
	t.Helper()
	rec := httptest.NewRecorder()
	authURL, err := start(s, startClient, p, rec, startRequest(t), "/settings")
	if err != nil {
		t.Fatalf("session begin: %v", err)
	}
	return g.follow(t, rec, authURL)
}

// finish is OIDCFinish of cb on s from c.
func finish(t testing.TB, s *account.Service, c account.Client, cb callback) (account.OIDCOutcome, string, error) {
	t.Helper()
	return s.OIDCFinish(t.Context(), c, httptest.NewRecorder(), cb.r, cb.query)
}

// complete is finish's outcome and error, for a test that reads no failure
// redirect.
func complete(t testing.TB, s *account.Service, c account.Client, cb callback) (account.OIDCOutcome, error) {
	t.Helper()
	out, _, err := finish(t, s, c, cb)
	return out, err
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
