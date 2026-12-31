package conformance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
)

// useIdP starts an identity provider and makes it the one Rules.OIDC
// resolves to.
func (w *world) useIdP(t testing.TB) *accesstest.IdP {
	t.Helper()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: "https://idp.example.org"})
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(idp.ClientSecret()),
		RedirectURL: origin + "/api/auth/oidc/callback", HTTPClient: idp.Client(), Name: "Authelia",
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	w.provider.Store(p)
	w.idp = idp
	return idp
}

// browser is one user agent: its cookies, and redirects left to the test,
// as a page reads a navigation's Location.
type browser struct {
	w      *world
	client *http.Client
}

func (w *world) browser(t testing.TB, c cred) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	if c.session.Reveal() != "" {
		app, _ := url.Parse(origin + "/")
		jar.SetCookies(app, []*http.Cookie{{Name: w.cookieName(), Value: c.session.Reveal(), Path: "/"}})
	}
	return &browser{w: w, client: &http.Client{Transport: w.client.Transport, Jar: jar, CheckRedirect: w.client.CheckRedirect}}
}

// call sends name's route from b.
func (b *browser) call(t testing.TB, name, body string) answer {
	t.Helper()
	return b.send(t, b.w.request(t, name, "", body))
}

func (b *browser) send(t testing.TB, r *http.Request) answer {
	t.Helper()
	resp, err := b.client.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", r.Method, r.URL, err)
	}
	defer resp.Body.Close()
	var a answer
	a.status, a.header = resp.StatusCode, resp.Header
	if err := a.read(resp); err != nil {
		t.Fatalf("read %s: %v", r.URL, err)
	}
	return a
}

// navigate follows a start route's answer through the identity provider
// back to the callback, as the page's navigation does, and answers the
// callback's response.
func (b *browser) navigate(t testing.TB, start answer) answer {
	t.Helper()
	var out accesshttp.OIDCStartResponse
	start.decode(t, &out)
	idpClient := &http.Client{Transport: b.w.idp.Client().Transport, CheckRedirect: b.w.client.CheckRedirect}
	resp, err := idpClient.Get(out.URL)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize answered %s with no redirect", resp.Status)
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loc.String(), http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return b.send(t, r)
}

// signIn runs a single sign-on sign-in from b with redirect as its return
// path and answers the callback's response.
func (b *browser) signIn(t testing.TB, redirect string) answer {
	t.Helper()
	return b.navigate(t, b.call(t, "authOIDCStartSignIn", jsonOf(t, accesshttp.RedirectRequest{Redirect: redirect})))
}

// attempt is the pending identity b holds, as the page reads it.
func (b *browser) attempt(t testing.TB) string {
	t.Helper()
	var v accesshttp.PendingLinkResponse
	if a := b.call(t, "authOIDCPending", ""); a.status != http.StatusOK || json.Unmarshal(a.body, &v) != nil {
		t.Fatalf("pending read %d %s", a.status, a.body)
	}
	return v.Attempt
}

// confirm signs the pending identity b holds in again at the provider, so
// a link may use it.
func (b *browser) confirm(t testing.TB) {
	t.Helper()
	cb := b.navigate(t, b.call(t, "authOIDCStartConfirm", jsonOf(t, accesshttp.PendingAttemptRequest{Attempt: b.attempt(t)})))
	if loc := cb.header.Get("Location"); loc != "/signin?oidc=confirmed" {
		t.Fatalf("confirm callback Location %q, want /signin?oidc=confirmed", loc)
	}
}

// cookies is b's cookies for the app, as a Go caller's request carries them.
func (b *browser) cookies() []*http.Cookie {
	app, _ := url.Parse(origin + "/")
	return b.client.Jar.Cookies(app)
}

// notLinked is a browser, signed in as c, holding the pending identity a
// sign-in no account is linked to left, confirmed when confirmed.
func (w *world) notLinked(t testing.TB, c cred, confirmed bool) *browser {
	t.Helper()
	b := w.browser(t, c)
	if loc := b.signIn(t, "").header.Get("Location"); loc != "/signin?oidc=not_linked" {
		t.Fatalf("callback Location %q, want /signin?oidc=not_linked", loc)
	}
	if confirmed {
		b.confirm(t)
	}
	return b
}

// pendingRequest is name's request carrying body and b's cookies.
func (b *browser) pendingRequest(t testing.TB, name, body string) *http.Request {
	t.Helper()
	r := b.w.request(t, name, "", body)
	for _, c := range b.cookies() {
		r.AddCookie(c)
	}
	return r
}

// goRequest is a request carrying b's cookies, for a Go call that reads
// the pending identity from one.
func (b *browser) goRequest(ctx context.Context) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, origin+"/", http.NoBody)
	for _, c := range b.cookies() {
		r.AddCookie(c)
	}
	return r
}

// oidcProofCases are the pending-identity routes, multi-user only: the
// single-owner policy refuses a sign-in no account is linked to, so no
// identity waits.
func oidcProofCases() []proofCase {
	return []proofCase{
		{route: "authOIDCCreatePending", multiUser: true, events: []account.EventKind{account.EventUserCreated, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			w.turnOn(func(r *account.Rules) { r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights} })
			w.useIdP(t)
			w.createUser(t, accesstest.DefaultIdPEmail, userRights, false)
			b := w.notLinked(t, cred{}, false)
			at := b.attempt(t)
			return attempt{
				req: func() *http.Request {
					return b.pendingRequest(t, "authOIDCCreatePending", jsonOf(t, accesshttp.PendingCreateRequest{Attempt: at, Username: "picked@home"}))
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.CreatePendingOIDC(ctx, client(), httptest.NewRecorder(), b.goRequest(ctx), account.PendingAttempt(at), "picked@home")
					return err
				},
			}
		}},
		{route: "authOIDCLinkByAdmin", multiUser: true, events: []account.EventKind{account.EventOIDCLinked, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			w.useIdP(t)
			b := w.notLinked(t, cred{}, true)
			if err := w.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			w.createUser(t, "alice@home", userRights, false)
			secret := w.temporaryPassword(t, "alice@home")
			at := b.attempt(t)
			return attempt{
				req: func() *http.Request {
					return b.pendingRequest(t, "authOIDCLinkByAdmin", jsonOf(t, accesshttp.PendingLinkByAdminRequest{Attempt: at, Username: "alice@home", TemporaryPassword: secret.Reveal()}))
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.LinkPendingOIDCByAdmin(ctx, client(), httptest.NewRecorder(), b.goRequest(ctx), account.PendingAttempt(at), "alice@home", secret)
					return err
				},
			}
		}},
		{route: "authOIDCLinkPending", multiUser: true, events: []account.EventKind{account.EventOIDCLinked}, arrange: func(t testing.TB, w *world) attempt {
			w.useIdP(t)
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			b := w.notLinked(t, c, true)
			at := b.attempt(t)
			return attempt{
				req: func() *http.Request {
					return b.pendingRequest(t, "authOIDCLinkPending", jsonOf(t, accesshttp.PendingAttemptRequest{Attempt: at}))
				},
				call: func(ctx context.Context) error {
					_, _, err := w.svc.LinkPendingOIDC(ctx, client(), p, httptest.NewRecorder(), b.goRequest(ctx), account.PendingAttempt(at))
					return err
				},
			}
		}},
	}
}

// holds reports whether b keeps a cookie named name for the app.
func (b *browser) holds(name string) bool {
	return slices.ContainsFunc(b.cookies(), func(c *http.Cookie) bool { return c.Name == name && c.Value != "" })
}

// flowCookieName is the single sign-on flow cookie's name.
func (w *world) flowCookieName() string {
	cfg := w.authn.Cookie().Derive("oidc", http.SameSiteLaxMode)
	return cfg.CookieName()
}
