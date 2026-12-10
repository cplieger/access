package oidc_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

// RFC 9700 §4.12 and RFC 9110 §15.4.8: a 307 or 308 resends the POST body,
// which carries the code, the PKCE verifier and the client secret, and a
// 301, 302 or 303 sends the client on to an address the provider picked
// (RFC 9110 §15.4.2 to §15.4.4), so the token call follows no redirect
// whatever the app's CheckRedirect says. The app's transport, with its TLS
// settings, and its Timeout still carry it.
func TestTokenExchangeFollowsNoRedirect(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			t.Parallel()
			var moved, front atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				moved.Add(1)
				http.Error(w, "the redirect target", http.StatusInternalServerError)
			}))
			t.Cleanup(target.Close)
			redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				front.Add(1)
				http.Redirect(w, r, target.URL+"/token", status)
			}))
			t.Cleanup(redirecting.Close)
			idp := accesstest.NewIdP(t, accesstest.IdPOptions{TokenEndpoint: redirecting.URL + "/token"})
			var asked atomic.Int32
			for name, check := range map[string]func(*http.Request, []*http.Request) error{
				"no CheckRedirect": nil,
				"an allowing CheckRedirect": func(*http.Request, []*http.Request) error {
					asked.Add(1)
					return nil
				},
			} {
				guard := &recordingTransport{next: redirecting.Client().Transport}
				cfg := configFor(idp)
				cfg.HTTPClient = &http.Client{Transport: guard, CheckRedirect: check, Timeout: 7 * time.Second}
				p := mustProvider(t, cfg)
				if got := oidc.ProviderHTTPClient(p).Timeout; got != 7*time.Second {
					t.Errorf("%s: the provider's client Timeout = %v, want the app's 7s", name, got)
				}
				if f := newBrowser(t).run(idp, p, signIn); !errors.Is(f.err, access.ErrOIDCExchange) {
					t.Errorf("%s: Finish through a %d token endpoint = %v, want ErrOIDCExchange", name, status, f.err)
				}
				if !guard.saw("/token") {
					t.Errorf("%s: the app's transport carried no token call", name)
				}
			}
			if front.Load() == 0 {
				t.Error("the token endpoint, reached over TLS through the app's transport, saw no request")
			}
			if moved.Load() != 0 || asked.Load() != 0 {
				t.Errorf("the redirect target served %d requests and CheckRedirect was asked %d times, want 0 and 0", moved.Load(), asked.Load())
			}
		})
	}
}

// RFC 9110 §15.4.8: a 307 keeps the method and body. x/oauth2, given no
// AuthStyle, sends the client's credentials in an Authorization header and,
// after any failed answer, a redirect included, once more in the body to the
// same address, so a token endpoint answering 307 and then 200 completes the
// exchange there and the redirect target still sees nothing.
func TestTokenExchange307Then200(t *testing.T) {
	t.Parallel()
	var moved, front atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		moved.Add(1)
		http.Error(w, "the redirect target", http.StatusInternalServerError)
	}))
	t.Cleanup(target.Close)
	var (
		proxy   atomic.Pointer[httputil.ReverseProxy]
		styles  [2]string
		stylesM sync.Mutex
	)
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := front.Add(1)
		_ = r.ParseForm()
		style := "body"
		if _, _, basic := r.BasicAuth(); basic && r.PostForm.Get("client_secret") == "" {
			style = "header"
		}
		stylesM.Lock()
		if n <= 2 {
			styles[n-1] = style
		}
		stylesM.Unlock()
		if n == 1 {
			http.Redirect(w, r, target.URL+"/token", http.StatusTemporaryRedirect)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(r.PostForm.Encode()))
		r.ContentLength = int64(len(r.PostForm.Encode()))
		proxy.Load().ServeHTTP(w, r)
	}))
	t.Cleanup(endpoint.Close)
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{TokenEndpoint: endpoint.URL + "/token"})
	upstream, err := url.Parse(idp.Issuer())
	if err != nil {
		t.Fatal(err)
	}
	rp := httputil.NewSingleHostReverseProxy(upstream)
	rp.Transport = idp.Client().Transport
	proxy.Store(rp)
	cfg := configFor(idp)
	cfg.HTTPClient = &http.Client{Transport: endpoint.Client().Transport}
	p := mustProvider(t, cfg)
	if f := newBrowser(t).run(idp, p, signIn); f.err != nil {
		t.Fatalf("Finish through a token endpoint answering 307 then 200 = %v, want the sign-in", f.err)
	}
	if front.Load() != 2 || moved.Load() != 0 {
		t.Errorf("the token endpoint saw %d requests and the redirect target %d, want 2 and 0", front.Load(), moved.Load())
	}
	stylesM.Lock()
	defer stylesM.Unlock()
	if styles != [2]string{"header", "body"} {
		t.Errorf("the client credentials went in the %v, want the header and then the body", styles)
	}
}
