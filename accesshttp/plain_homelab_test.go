package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// docs/plain-http.md: first setup and a temporary password over
// http://ip:port. Under PosturePerRequest with the default rules, a homelab
// app reached at a LAN address is set up with the setup token, its owner is
// let back in with an out-of-band temporary password and chooses a new
// password, and that password signs in, every step over plain HTTP. Under
// PostureSecure every one of those plain steps answers auth_https_required.
func TestPlainHomelabPath(t *testing.T) {
	t.Parallel()
	defaults := envOptions{rules: func(r *account.Rules) { r.SetupTokenRequired = nil }}
	post := func(e *env, name, body string) *httptest.ResponseRecorder {
		rt := e.route(t, name)
		return do(rt, requestAt(plainOrigin, rt.Path, rt, body))
	}
	t.Run("per_request", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, with(perRequest, defaults))
		w := post(e, "authSetupPassword", jsonBody(t, SetupPasswordRequest{Token: e.setupToken(t), Username: "owner", Password: testPassword}))
		if out := signInOutcome(t, e, w); out.SignedIn == nil || !sessionCookieSet(e, w, false) {
			t.Fatalf("plain setup with the setup token = %s, want {signed_in} and the plain session cookie", w.Body.Bytes())
		}
		issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, "owner").ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword(out of band): %v", err)
		}
		w = post(e, "authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: issued.Password.Reveal()}))
		out := signInOutcome(t, e, w)
		if out.Pending == nil || out.Pending.Next != account.NextSetCredential {
			t.Fatalf("plain sign-in with the temporary password = %s, want a set_credential ticket", w.Body.Bytes())
		}
		w = post(e, "authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: chosenPassword}))
		if got := signInOutcome(t, e, w); got.SignedIn == nil || !sessionCookieSet(e, w, false) {
			t.Fatalf("plain set-password = %s, want {signed_in} and the plain session cookie", w.Body.Bytes())
		}
		w = post(e, "authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: chosenPassword}))
		if got := signInOutcome(t, e, w); got.SignedIn == nil || !sessionCookieSet(e, w, false) {
			t.Errorf("plain sign-in with the chosen password = %s, want {signed_in} and the plain session cookie", w.Body.Bytes())
		}
	})
	t.Run("posture_secure", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, defaults)
		refused := func(what string, w *httptest.ResponseRecorder) {
			t.Helper()
			errs := e.errs.all()
			if w.Code != http.StatusForbidden || len(errs) == 0 || errs[len(errs)-1].Code != access.CodeHTTPSRequired {
				t.Errorf("%s: status %d, errors %+v; want 403 auth_https_required", what, w.Code, errs)
			}
		}
		refused("plain setup with the setup token", post(e, "authSetupPassword", jsonBody(t, SetupPasswordRequest{Token: e.setupToken(t), Username: "owner", Password: testPassword})))
		if n, err := e.mem.UserCount(t.Context()); err != nil || n != 0 {
			t.Errorf("users after the refused setup = %d, %v; want none", n, err)
		}
		e.createUser(t, "owner", access.RoleAdmin)
		issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, "owner").ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword(out of band): %v", err)
		}
		refused("plain sign-in with the temporary password", post(e, "authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: issued.Password.Reveal()})))
		ticket, _ := e.temporaryTicket(t, "owner", true)
		refused("plain set-password", post(e, "authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: ticket, Password: chosenPassword})))
		refused("plain sign-in with a password", post(e, "authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: testPassword})))
	})
}
