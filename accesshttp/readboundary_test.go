package accesshttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
)

// TestCredentialsReadAfterAdmission pins the credential read boundary: a
// request's session and device cookies reach its account.Client only once
// the mixed-credential check, Admit and the class guard have admitted it,
// and a well-known route reads neither.
func TestCredentialsReadAfterAdmission(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		bearer, refuse, wellKnown, read bool
	}{
		"mixed_credentials": {bearer: true},
		"admit_refuses":     {refuse: true},
		"well_known":        {wellKnown: true},
		"admitted":          {read: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{})
			e.h.errors = func(w http.ResponseWriter, _ *http.Request, _ access.Error) { w.WriteHeader(http.StatusTeapot) }
			e.h.hook = func(*http.Request, string) error {
				if tc.refuse {
					return errors.New("refused by the app")
				}
				return nil
			}
			s := &routeSpec{name: "testRoute", method: http.MethodGet, class: ClassPublic, wellKnown: tc.wellKnown, serve: func(*Handler, *call) error { return nil }}
			d := &Descriptor{Name: "testRoute", Method: http.MethodGet, Path: "/test", Class: ClassPublic}
			authn := e.h.acct.Authenticator()
			session := authn.Cookie()
			device := deviceCookie(session)
			r := httptest.NewRequest(http.MethodGet, "https://app.example/test", nil)
			r.AddCookie(&http.Cookie{Name: session.CookieName(), Value: "a-session-token"})
			r.AddCookie(&http.Cookie{Name: device.CookieName(), Value: "a-device-token"})
			if tc.bearer {
				r.Header.Set("Authorization", "Bearer ak_x")
			}
			r, _ = authn.ResolveClient(r)
			c := &call{w: httptest.NewRecorder(), r: r, spec: s, desc: d, client: e.h.client(r)}
			if !c.client.Presented.IsZero() || c.client.Device.Reveal() != "" {
				t.Fatal("client read a cookie before admission")
			}
			e.h.serve(c)
			if read := !c.client.Presented.IsZero(); read != tc.read {
				t.Errorf("session cookie read = %v, want %v", read, tc.read)
			}
			if read := c.client.Device.Reveal() == "a-device-token"; read != tc.read {
				t.Errorf("device cookie read = %v, want %v", read, tc.read)
			}
		})
	}
}
