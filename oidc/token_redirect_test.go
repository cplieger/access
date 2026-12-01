package oidc_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

// RFC 9700 §4.12 and RFC 9110 §15.4.8: a 307 or 308 resends the POST body,
// which carries the code, the PKCE verifier and the client secret, so the
// token call follows no redirect whatever the app's CheckRedirect says. The
// app's transport, with its TLS settings, and its Timeout still carry it.
func TestTokenExchangeFollowsNoRedirect(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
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
