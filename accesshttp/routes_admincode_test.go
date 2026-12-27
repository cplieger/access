package accesshttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// adminCodeOutcome decodes w's 200 body strictly.
func adminCodeOutcome(t *testing.T, e *env, w *httptest.ResponseRecorder) AdminCodeOutcome {
	t.Helper()
	e.requireStatus(t, w, http.StatusOK)
	var out AdminCodeOutcome
	strictDecode(t, w.Body.Bytes(), &out)
	return out
}

// requireAnswer requires w's 200 body to hold key alone, as the JSON want.
func requireAnswer(t *testing.T, e *env, w *httptest.ResponseRecorder, key, want string) {
	t.Helper()
	e.requireStatus(t, w, http.StatusOK)
	var keys map[string]json.RawMessage
	strictDecode(t, w.Body.Bytes(), &keys)
	if len(keys) != 1 || string(keys[key]) != want {
		t.Errorf("answer %s, want {%q:%s} alone", w.Body, key, want)
	}
}

// requireGranted requires w to set a device cookie of name's account and
// no session cookie, and returns the device cookie.
func (e *env) requireGranted(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	if sessionCookieSet(e, w) {
		t.Error("the redemption set a session cookie")
	}
	_, deviceName := e.names()
	device := cookieNamed(w, deviceName)
	if device == nil {
		t.Fatalf("Set-Cookie %v, want the granted device cookie", w.Result().Cookies())
	}
	u := e.user(t, name)
	if id, generation, ok := e.limiter.KnownBrowser(access.NewSecret(device.Value)); !ok || id != u.ID || generation != u.DeviceGeneration {
		t.Errorf("the device cookie opens to (%d, %d, %t), want %s's (%d, %d)", id, generation, ok, name, u.ID, u.DeviceGeneration)
	}
	return device
}

// adminCodeEvents are e's audit events sent under the route's name.
func adminCodeEvents(e *env) []access.AuditEvent {
	var out []access.AuditEvent
	for _, ev := range e.audits.all() {
		if strings.HasPrefix(ev.Kind, "login.admin_code.") {
			out = append(out, ev)
		}
	}
	return out
}

// TestLoginAdminCodeAnswers checks authLoginAdminCode's arms on the wire,
// each with Cache-Control: no-store: a nothing code answers sign_in with
// the username and the granted device cookie, and that browser then signs
// in with the password; an everything code answers the set-credential step
// with the granted cookie, and its ticket's password signs in; a link code
// answers sso, true, sets no cookie and stays live.
func TestLoginAdminCodeAnswers(t *testing.T) {
	t.Parallel()
	const route = "authLoginAdminCode"
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice", access.RoleUser)
		w := do(e.route(t, route), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal()))
		requireAnswer(t, e, w, "sign_in", `"alice"`)
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control %q, want no-store", got)
		}
		device := e.requireGranted(t, w, "alice")
		login := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", signInBody(t, "alice"), device))
		e.requireLoggedIn(t, login, "alice")
	})
	t.Run("set_credential", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice", access.RoleUser)
		w := do(e.route(t, route), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostEverything).Code.Reveal()))
		out := adminCodeOutcome(t, e, w)
		if out.Pending == nil || out.Pending.Next != account.NextSetCredential || !slices.Contains(out.Pending.Methods, PendingPassword) || out.SignIn != "" || out.SSO {
			t.Fatalf("answer %s, want the set-credential step offering a password", w.Body)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control %q, want no-store", got)
		}
		device := e.requireGranted(t, w, "alice")
		set := e.setPassword(t, testOrigin, out.Pending.Ticket, chosenPassword)
		set.AddCookie(device)
		signedInOnly(t, e, do(e.route(t, "authLoginSetPassword"), set))
	})
	t.Run("sso", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil) // a link code is issued only while its recovery can start
		e.createUser(t, "root", access.RoleAdmin)
		e.createUser(t, "alice", access.RoleUser)
		if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
			t.Fatalf("SetSSOMode: %v", err)
		}
		issued := e.adminCode(t, "alice", account.LostNothing)
		if !issued.Link {
			t.Fatal("the dormant account's code is no link code")
		}
		for i := range 2 {
			w := do(e.route(t, route), e.redeem(t, testOrigin, issued.Code.Reveal()))
			requireAnswer(t, e, w, "sso", "true")
			if cookies := w.Result().Cookies(); len(cookies) != 0 {
				t.Errorf("answer %d set cookies %v, want none", i, cookies)
			}
		}
	})
}

// TestAdminCodeBodyRefusedBeforeTheCode checks the route's body decode
// against the code's vectors: every code and typed spelling reaches the
// lookup (a code no issue drew answers 401); every refused value answers
// invalid_body on "code", required when empty and pattern otherwise, as
// does a value that is not one JSON value, bad_body; none of them is
// audited or counted toward the IP's misses.
func TestAdminCodeBodyRefusedBeforeTheCode(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "web", "testdata", "admin-code", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Codes []struct {
			Shown string `json:"shown"`
		} `json:"codes"`
		Typed []struct {
			Typed string `json:"typed"`
		} `json:"typed"`
		Refused []string `json:"refused"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var admitted []string
	for _, c := range v.Codes {
		admitted = append(admitted, c.Shown)
	}
	for _, c := range v.Typed {
		admitted = append(admitted, c.Typed)
	}
	if len(admitted) >= adminCodeMisses || len(v.Refused) == 0 {
		t.Fatalf("%d admitted and %d refused vectors; the count below needs fewer than %d admitted and some refused", len(admitted), len(v.Refused), adminCodeMisses)
	}
	e := newEnv(t, envOptions{})
	rt := e.route(t, "authLoginAdminCode")
	for _, code := range admitted {
		if got, breaks := e.answer(t, rt, e.redeem(t, testOrigin, code)); got != access.CodeTokenInvalid || breaks != 0 {
			t.Errorf("%q answered %s with %d breaks, want auth_token_invalid from the lookup", code, got, breaks)
		}
	}
	events := len(adminCodeEvents(e))
	for _, code := range v.Refused {
		got, _, _ := e.refusalOf(t, rt, e.redeem(t, testOrigin, code))
		want := "code:pattern"
		if code == "" {
			want = "code:required"
		}
		if got.Code != access.CodeInvalidBody || fieldsText(got) != want {
			t.Errorf("%q answered %s %q, want invalid_body %q", code, got.Code, fieldsText(got), want)
		}
	}
	if got, _, _ := e.refusalOf(t, rt, request(rt, `{"code":`)); got.Code != access.CodeBadBody {
		t.Errorf("a truncated body answered %s, want bad_body", got.Code)
	}
	if n := len(adminCodeEvents(e)) - events; n != 0 {
		t.Errorf("refused bodies sent %d events, want none", n)
	}
	left := 0
	for left < adminCodeMisses {
		if got, _ := e.answer(t, rt, e.redeem(t, testOrigin, strangerCode())); got != access.CodeTokenInvalid {
			break
		}
		left++
	}
	if want := adminCodeMisses - len(admitted); left != want {
		t.Errorf("%d misses left before rate_limited, want %d: a refused body was counted", left, want)
	}
}

// TestAdminCodeEvents pins the route's audit: AuditKinds lists its
// failure, rate_limited and success and no other kind; a miss sends one
// failure with reason token_invalid, one past the IP's misses a
// rate_limited, and so does a full pending table; a redeemed code sends one
// success naming the account, whichever arm it answers; a link code's
// answer and an outage send none.
func TestAdminCodeEvents(t *testing.T) {
	t.Parallel()
	const route = "authLoginAdminCode"
	var kinds []string
	for _, k := range AuditKinds() {
		if strings.HasPrefix(k, "login.admin_code.") {
			kinds = append(kinds, k)
		}
	}
	if want := []string{"login.admin_code.failure", "login.admin_code.rate_limited", "login.admin_code.success"}; !slices.Equal(kinds, want) {
		t.Errorf("AuditKinds lists %v for the route, want %v", kinds, want)
	}
	only := func(t *testing.T, e *env, kind string) access.AuditEvent {
		t.Helper()
		evs := adminCodeEvents(e)
		if len(evs) != 1 || evs[0].Kind != kind {
			t.Fatalf("events %+v, want one %s", evs, kind)
		}
		return evs[0]
	}
	t.Run("miss", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		do(e.route(t, route), e.redeem(t, testOrigin, strangerCode()))
		if ev := only(t, e, "login.admin_code.failure"); ev.Reason != "token_invalid" || ev.IP != testClientIP.String() || ev.Username != "" || ev.Success {
			t.Errorf("event %+v, want reason token_invalid from %s naming no one", ev, testClientIP)
		}
	})
	t.Run("past_the_misses", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		for range adminCodeMisses {
			do(e.route(t, route), e.redeem(t, testOrigin, strangerCode()))
		}
		mark := len(adminCodeEvents(e))
		w := do(e.route(t, route), e.redeem(t, testOrigin, strangerCode()))
		e.requireStatus(t, w, http.StatusTooManyRequests)
		if evs := adminCodeEvents(e)[mark:]; len(evs) != 1 || evs[0].Kind != "login.admin_code.rate_limited" {
			t.Errorf("events %+v, want one login.admin_code.rate_limited", evs)
		}
	})
	t.Run("full_pending_table", func(t *testing.T) {
		t.Parallel()
		full := &ratelimit.RefusedError{Dimension: "pending", RetryAfter: time.Minute}
		e := newEnv(t, envOptions{wrap: func(_ *env, s *account.Service) accountAPI {
			return stubAccount{accountAPI: s, answer: func(op string) (bool, error) { return op == "RedeemAdminCode", full }}
		}})
		w := do(e.route(t, route), e.redeem(t, testOrigin, strangerCode()))
		e.requireStatus(t, w, http.StatusTooManyRequests)
		only(t, e, "login.admin_code.rate_limited")
	})
	for _, tc := range []struct {
		name string
		lost account.Lost
	}{
		{"redeemed_sign_in", account.LostNothing},
		{"redeemed_set_credential", account.LostEverything},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{})
			e.createUser(t, "alice", access.RoleUser)
			e.requireStatus(t, do(e.route(t, route), e.redeem(t, testOrigin, e.adminCode(t, "alice", tc.lost).Code.Reveal())), http.StatusOK)
			if ev := only(t, e, "login.admin_code.success"); !ev.Success || ev.Username != "alice" || ev.SessionID != "" {
				t.Errorf("event %+v, want a success naming alice with no session", ev)
			}
		})
	}
	t.Run("link_code", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil) // a link code is issued only while its recovery can start
		e.createUser(t, "root", access.RoleAdmin)
		e.createUser(t, "alice", access.RoleUser)
		if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
			t.Fatalf("SetSSOMode: %v", err)
		}
		e.requireStatus(t, do(e.route(t, route), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal())), http.StatusOK)
		if evs := adminCodeEvents(e); len(evs) != 0 {
			t.Errorf("a link code's answer sent %+v, want none", evs)
		}
	})
	t.Run("outage", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice", access.RoleUser)
		r := e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal())
		e.shutdown(t)
		e.requireStatus(t, do(e.route(t, route), r), http.StatusServiceUnavailable)
		if evs := adminCodeEvents(e); len(evs) != 0 {
			t.Errorf("an outage sent %+v, want none", evs)
		}
	})
}

// TestAdminCodeAtBreakGlassAddress checks the owner's redemption and the
// sign-in after it at the break-glass address, an IP host where no passkey
// ceremony runs: a nothing code answers sign_in and the granted
// browser signs in with the password there; an everything code opens a
// set-credential step offering the password alone, which signs in there.
func TestAdminCodeAtBreakGlassAddress(t *testing.T) {
	t.Parallel()
	const ipOrigin = "https://192.0.2.10:8443"
	at := with(passkeys, envOptions{rules: func(r *account.Rules) { r.HTTPSOrigin, r.Origins = ipOrigin, []string{testOrigin} }})
	t.Run("nothing", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, at)
		e.createUser(t, "root", access.RoleAdmin)
		w := do(e.route(t, "authLoginAdminCode"), e.redeem(t, ipOrigin, e.adminCode(t, "root", account.LostNothing).Code.Reveal()))
		if out := adminCodeOutcome(t, e, w); out.SignIn != "root" {
			t.Fatalf("answer %s, want sign_in as root", w.Body)
		}
		device := e.requireGranted(t, w, "root")
		rt := e.route(t, "authLoginPassword")
		e.requireLoggedIn(t, do(rt, requestAt(ipOrigin, rt.Path, rt, signInBody(t, "root"), device)), "root")
	})
	t.Run("everything", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, at)
		e.createUser(t, "root", access.RoleAdmin)
		w := do(e.route(t, "authLoginAdminCode"), e.redeem(t, ipOrigin, e.adminCode(t, "root", account.LostEverything).Code.Reveal()))
		out := adminCodeOutcome(t, e, w)
		if out.Pending == nil || !slices.Equal(out.Pending.Methods, []PendingMethod{PendingPassword}) {
			t.Fatalf("answer %s, want the set-credential step offering the password alone", w.Body)
		}
		set := e.setPassword(t, ipOrigin, out.Pending.Ticket, chosenPassword)
		set.AddCookie(e.requireGranted(t, w, "root"))
		signedInOnly(t, e, do(e.route(t, "authLoginSetPassword"), set))
	})
}

// TestAdminCodeRouteOutsideNameWindowAndPool is the route's pool half (the
// account's tests hold the name's window): with the anonymous hash share
// full, a new browser's password sign-in answers busy, while an admin code
// redeems and the browser it grants then signs in with the password.
func TestAdminCodeRouteOutsideNameWindowAndPool(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice", access.RoleUser)
	for {
		permit, err := e.hasher.ReserveAnonymous(t.Context())
		if errors.Is(err, access.ErrHashBusy) {
			break
		}
		if err != nil {
			t.Fatalf("ReserveAnonymous: %v", err)
		}
		t.Cleanup(permit.Release)
	}
	login := e.route(t, "authLoginPassword")
	if got, _ := e.answer(t, login, e.post(t, "authLoginPassword", signInBody(t, "alice"))); got != access.CodeBusy {
		t.Fatalf("a new browser's sign-in with the anonymous share full answered %s, want busy", got)
	}
	w := do(e.route(t, "authLoginAdminCode"), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal()))
	if out := adminCodeOutcome(t, e, w); out.SignIn != "alice" {
		t.Fatalf("answer %s, want sign_in as alice", w.Body)
	}
	e.requireLoggedIn(t, do(login, e.post(t, "authLoginPassword", signInBody(t, "alice"), e.requireGranted(t, w, "alice"))), "alice")
}
