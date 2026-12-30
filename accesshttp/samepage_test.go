package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// ceremonyBegins are the routes that answer a CeremonyResponse, the passkey
// begins.
func ceremonyBegins(t *testing.T) []string {
	t.Helper()
	var out []string
	for i := range specs {
		if specs[i].response == ceremonyResponse {
			out = append(out, specs[i].name)
			if !strings.Contains(specs[i].docText(), "Origin") {
				t.Errorf("%s does not say that it checks Origin", specs[i].name)
			}
		}
	}
	if len(out) != 8 {
		t.Fatalf("passkey begins %v, want the 8", out)
	}
	return out
}

// requireCrossOrigin checks that w is 403 auth_cross_origin and the only
// error recorded since before.
func requireCrossOrigin(t *testing.T, e *env, before, code int) {
	t.Helper()
	if errs := e.errs.all()[before:]; code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeCrossOrigin {
		t.Errorf("status %d errors %+v, want 403 auth_cross_origin", code, errs)
	}
}

// TestPasskeyBeginSamePage: a passkey begin binds its ceremony to the
// request's page origin, account.Client.Origin, the one the offers read, and
// the client data must name it at the finish (WebAuthn L3 §7.1 step 9,
// WebAuthn L3 §7.2 step 13). An Origin header naming another page, or sent
// twice, is refused before account runs, and a begin with none needs no
// header.
func TestPasskeyBeginSamePage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, passkeys)
	for _, name := range ceremonyBegins(t) {
		for label, edit := range map[string]func(*http.Request){
			"other_page": func(r *http.Request) { r.Header.Set("Origin", "https://sibling."+testRPID) },
			"other_port": func(r *http.Request) { r.Header.Set("Origin", testOrigin+":8443") },
			"two_values": func(r *http.Request) { r.Header.Add("Origin", testOrigin) },
			"malformed":  func(r *http.Request) { r.Header.Set("Origin", "https://"+testRPID+".") },
		} {
			t.Run(name+"_"+label, func(t *testing.T) {
				rt := e.route(t, name)
				r := request(rt, "")
				edit(r)
				before := len(e.errs.all())
				w := do(rt, r)
				requireCrossOrigin(t, e, before, w.Code)
			})
		}
	}
	t.Run("no_origin_header", func(t *testing.T) {
		rt := e.route(t, "authLoginPasskeyBegin")
		r := request(rt, "")
		r.Header.Del("Origin")
		if w := do(rt, r); w.Code != http.StatusOK {
			t.Errorf("a passkey sign-in begin with no Origin header: status %d, errors %+v, want 200", w.Code, e.errs.all())
		}
	})
}

// TestPasskeyBeginSiblingPage: a sibling page Rules.Origins lists, which
// the relying party's origins leave out, passes the cross-origin check on
// Origin alone when its browser sends no Sec-Fetch-Site. Its step-up begin
// is refused, so it cannot replace the ceremony the user's own page began,
// and that ceremony still finishes.
func TestPasskeyBeginSiblingPage(t *testing.T) {
	t.Parallel()
	const sibling = "https://sibling." + testRPID
	e := newEnv(t, with(passkeys, envOptions{rules: func(r *account.Rules) { r.HTTPSOrigin, r.Origins = testOrigin, []string{sibling} }}))
	cookie := e.recentSession(t, "alice@home")
	dev := e.enrolFrom(t, cookie)
	cookie = e.storedSession(t, "alice@home", 0, 0)
	id, options := e.begin(t, "authStepUpPasskeyBegin", "", "", cookie)
	rt := e.route(t, "authStepUpPasskeyBegin")
	r := request(rt, "", cookie)
	r.Header.Del("Sec-Fetch-Site")
	r.Header.Set("Origin", sibling)
	before := len(e.errs.all())
	requireCrossOrigin(t, e, before, do(rt, r).Code)
	if w := do(e.route(t, "authStepUpPasskeyFinish"), finish(e.route(t, "authStepUpPasskeyFinish"), id, dev.Assert(options), cookie)); w.Code != http.StatusNoContent {
		t.Errorf("the user's own step-up after the sibling's begin: status %d, errors %+v, want 204", w.Code, e.errs.all()[before:])
	}
}

// TestPasskeyBeginStrippedPort: a proxy that drops the browser's port from
// Host gives the request another page origin than the browser's. The begin
// refuses the browser's Origin header; a client sending none begins at the
// Host's origin, and its finish is refused, the client data naming the
// browser's origin (WebAuthn L3 §7.2 step 13).
func TestPasskeyBeginStrippedPort(t *testing.T) {
	t.Parallel()
	e := newEnv(t, passkeys)
	cookie := e.recentSession(t, "alice@home")
	dev := e.enrolFrom(t, cookie)
	cookie = e.storedSession(t, "alice@home", 0, 0)
	rt := e.route(t, "authStepUpPasskeyBegin")
	r := request(rt, "", cookie)
	r.Header.Set("Origin", testOrigin+":8443")
	before := len(e.errs.all())
	requireCrossOrigin(t, e, before, do(rt, r).Code)
	r = request(rt, "", cookie)
	r.Header.Del("Origin")
	w := do(rt, r)
	if w.Code != http.StatusOK {
		t.Fatalf("begin with no Origin header: status %d, errors %+v", w.Code, e.errs.all())
	}
	id, options := decodeCeremony(t, w.Body.Bytes())
	dev.Origin = testOrigin + ":8443"
	before = len(e.errs.all())
	fin := e.route(t, "authStepUpPasskeyFinish")
	w = do(fin, finish(fin, id, dev.Assert(options), cookie))
	if errs := e.errs.all()[before:]; w.Code == http.StatusOK || len(errs) != 1 || errs[0].Code != access.CodeAssertionFailed {
		t.Errorf("finish naming the browser's port: status %d, errors %+v, want auth_assertion_failed", w.Code, errs)
	}
}

// decodeCeremony is a begin's answer: its ceremony ID and options.
func decodeCeremony(t *testing.T, body []byte) (id string, options []byte) {
	t.Helper()
	var resp CeremonyResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return resp.Ceremony, resp.PublicKey
}

// TestStepUpOfferMatchesBegin runs authMe and the passkey step-up begin on
// one request shape each: the offer lists a passkey exactly when the begin
// admits, since both read the request's page origin, also behind a proxy
// that rewrites Host and with no Origin header at all.
func TestStepUpOfferMatchesBegin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, host, origin string // origin "" sends no Origin header
		offered            bool
	}{
		{name: "same_page", host: testRPID, origin: testOrigin, offered: true},
		{name: "no_origin_header", host: testRPID, offered: true},
		{name: "rewritten_host", host: "app.internal", origin: testOrigin},
		{name: "rewritten_host_no_origin_header", host: "app.internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, passkeys)
			cookie := e.recentSession(t, "alice@home")
			e.enrolFrom(t, cookie)
			cookie = e.storedSession(t, "alice@home", 0, 0)
			shape := func(r *http.Request) *http.Request {
				r.Host = tc.host
				r.Header.Del("Origin")
				if tc.origin != "" {
					r.Header.Set("Origin", tc.origin)
				}
				return r
			}
			me := e.route(t, "authMe")
			w := do(me, shape(request(me, "", cookie)))
			if w.Code != http.StatusOK {
				t.Fatalf("authMe: status %d, errors %+v", w.Code, e.errs.all())
			}
			var got MeResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode authMe: %v", err)
			}
			begin := e.route(t, "authStepUpPasskeyBegin")
			admitted := do(begin, shape(request(begin, "", cookie))).Code == http.StatusOK
			if offered := slices.Contains(got.Methods.StepUp, access.MethodPasskey); offered != tc.offered || admitted != tc.offered {
				t.Errorf("offered %t, begin admitted %t, want both %t", offered, admitted, tc.offered)
			}
		})
	}
}
