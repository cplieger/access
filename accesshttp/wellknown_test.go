package accesshttp

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// uiPages are the account pages ui's screens serve.
var uiPages = AccountPages{ChangePassword: "/account/password", PasskeyEnroll: "/account/passkeys/new", PasskeyManage: "/account/passkeys"}

func pages(p AccountPages) envOptions {
	return envOptions{handler: func(c *Config) { c.Pages = p }}
}

// wellKnown sends method to the route's fixed path on host, as a password
// or credential manager does: no Origin, no cookie.
func wellKnown(t *testing.T, e *env, name, method, host string) *httptest.ResponseRecorder {
	t.Helper()
	rt := e.route(t, name)
	r := httptest.NewRequest(method, "https://"+host+rt.Path, http.NoBody)
	return do(rt, r)
}

// TestWellKnownChangePassword checks W3C Change Password URL §3: a 302 to
// the change-password page, never the page itself (RFC 8615 §1.1), and the
// standard's rules 5.2, 11.1 and 11.5.
func TestWellKnownChangePassword(t *testing.T) {
	t.Parallel()
	const name = "authWellKnownChangePassword"
	t.Run("redirects_to_the_page", func(t *testing.T) {
		e := newEnv(t, pages(uiPages))
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := wellKnown(t, e, name, method, "evil.example.com")
			if w.Code != http.StatusFound {
				t.Fatalf("%s = %d, want 302", method, w.Code)
			}
			if loc := w.Header().Get("Location"); loc != "/account/password" {
				t.Errorf("%s Location %q, want the page's path, never one built from Host", method, loc)
			}
			if w.Body.Len() != 0 {
				t.Errorf("%s body %q, want none", method, w.Body)
			}
			if csp := w.Header().Get("Content-Security-Policy"); csp != apiCSP {
				t.Errorf("%s Content-Security-Policy %q", method, csp)
			}
			if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("%s X-Content-Type-Options %q", method, got)
			}
		}
		if got := len(e.audits.all()); got != 0 {
			t.Errorf("%d audit events, want none: the route reads no credential", got)
		}
	})
	for _, tc := range []struct {
		opts envOptions
		name string
	}{
		{name: "page_unset", opts: envOptions{}},
		{name: "password_sign_in_off", opts: with(pages(uiPages), envOptions{totp: true, rules: func(r *account.Rules) { r.DisablePasswordLogin = true }})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.opts)
			if w := wellKnown(t, e, name, http.MethodGet, testRPID); w.Code != http.StatusNotFound {
				t.Errorf("= %d, want 404", w.Code)
			}
			if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != access.CodeNotFound {
				t.Errorf("errors %+v, want not_found", errs)
			}
			if got := len(e.audits.all()); got != 0 {
				t.Errorf("%d audit events, want none", got)
			}
		})
	}
	t.Run("plain_request_refused", func(t *testing.T) {
		e := newEnv(t, pages(uiPages))
		rt := e.route(t, name)
		w := do(rt, httptest.NewRequest(http.MethodGet, plainOrigin+rt.Path, http.NoBody))
		if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != access.CodeHTTPSRequired {
			t.Errorf("= %d, errors %+v, want auth_https_required", w.Code, errs)
		}
	})
	t.Run("other_methods_refused", func(t *testing.T) {
		e := newEnv(t, pages(uiPages))
		w := wellKnown(t, e, name, http.MethodPost, testRPID)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("POST = %d, Allow %q, want 405 with GET, HEAD", w.Code, w.Header().Get("Allow"))
		}
	})
}

// registrationParams is pubKeyCredParams of a registration's creation
// options (WebAuthn L3 §5.4).
func registrationParams(t *testing.T, e *env) json.RawMessage {
	t.Helper()
	_, options := e.begin(t, "authRegisterPasskeyBegin", "", jsonBody(t, RegisterPasskeyBeginRequest{Username: "bob@home"}))
	return optionMembers(t, options)["pubKeyCredParams"]
}

// relyingPartyAs answers RelyingParty with rp.
type relyingPartyAs struct {
	accountAPI
	rp account.RelyingParty
}

func (a relyingPartyAs) RelyingParty(context.Context, account.Client) (account.RelyingParty, bool, error) {
	return a.rp, true, nil
}

// TestWellKnownPasskeyEndpoints checks W3C Passkey Endpoints §3 and §3.1:
// a 200 application/json document at the relying party ID, never a
// redirect, holding enroll, manage and capabilities.pubKeyCredParams in a
// registration's order.
func TestWellKnownPasskeyEndpoints(t *testing.T) {
	t.Parallel()
	const name = "authWellKnownPasskeyEndpoints"
	t.Run("answers_the_document", func(t *testing.T) {
		e := newEnv(t, with(passkeys, registration(account.RegistrationOpen), pages(uiPages)))
		w := wellKnown(t, e, name, http.MethodGet, "APP.example.com:443")
		if w.Code != http.StatusOK {
			t.Fatalf("= %d, want 200", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type %q", ct)
		}
		if csp := w.Header().Get("Content-Security-Policy"); csp != apiCSP || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("Content-Security-Policy %q, X-Content-Type-Options %q", csp, w.Header().Get("X-Content-Type-Options"))
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatalf("body %s: %v", w.Body, err)
		}
		if got := slices.Sorted(maps.Keys(doc)); !slices.Equal(got, []string{"capabilities", "enroll", "manage"}) {
			t.Errorf("members %v, want capabilities, enroll and manage", got)
		}
		for member, want := range map[string]string{"enroll": `"https://app.example.com/account/passkeys/new"`, "manage": `"https://app.example.com/account/passkeys"`} {
			if got := string(doc[member]); got != want {
				t.Errorf("%s = %s, want %s, built from the relying party ID", member, got, want)
			}
		}
		var caps map[string]json.RawMessage
		if err := json.Unmarshal(doc["capabilities"], &caps); err != nil || len(caps) != 1 {
			t.Fatalf("capabilities = %s, want only pubKeyCredParams", doc["capabilities"])
		}
		if got, want := compactJSON(t, caps["pubKeyCredParams"]), compactJSON(t, registrationParams(t, e)); got != want {
			t.Errorf("pubKeyCredParams %s, a registration offers %s", got, want)
		}
		head := wellKnown(t, e, name, http.MethodHead, testRPID)
		if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Type") != "application/json" {
			t.Errorf("HEAD = %d, body %q, Content-Type %q, want 200 with no body", head.Code, head.Body, head.Header().Get("Content-Type"))
		}
	})
	t.Run("pages_unset_leaves_them_out", func(t *testing.T) {
		e := newEnv(t, passkeys)
		w := wellKnown(t, e, name, http.MethodGet, testRPID)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "enroll") || strings.Contains(w.Body.String(), "manage") {
			t.Errorf("= %d %s, want 200 with capabilities alone", w.Code, w.Body)
		}
	})
	for _, tc := range []struct {
		opts envOptions
		name string
		host string
	}{
		{name: "another_host", opts: with(passkeys, pages(uiPages)), host: "evil.example.com"},
		{name: "another_port", opts: with(passkeys, pages(uiPages)), host: testRPID + ":8443"},
		{name: "ip_literal_host", opts: with(passkeys, pages(uiPages)), host: "192.0.2.1"},
		{name: "passkeys_off", opts: pages(uiPages), host: testRPID},
		{name: "nothing_to_say", opts: with(passkeys, envOptions{wrap: func(_ *env, s *account.Service) accountAPI {
			return relyingPartyAs{accountAPI: s, rp: account.RelyingParty{ID: testRPID}}
		}}), host: testRPID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.opts)
			if w := wellKnown(t, e, name, http.MethodGet, tc.host); w.Code != http.StatusNotFound {
				t.Errorf("= %d %s, want 404", w.Code, w.Body)
			}
			if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != access.CodeNotFound {
				t.Errorf("errors %+v, want not_found", errs)
			}
		})
	}
	t.Run("plain_request_refused", func(t *testing.T) {
		e := newEnv(t, with(passkeys, pages(uiPages)))
		rt := e.route(t, name)
		do(rt, httptest.NewRequest(http.MethodGet, plainOrigin+rt.Path, http.NoBody))
		if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != access.CodeHTTPSRequired {
			t.Errorf("errors %+v, want auth_https_required", errs)
		}
	})
}

func compactJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestWellKnownDescribed: RFC 8615 §3 fixes both paths at the root, outside
// either prefix; each is public, reads no credential and is served only
// over HTTPS (the standard's rule 5.2).
func TestWellKnownDescribed(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"authWellKnownChangePassword":   "/.well-known/change-password",
		"authWellKnownPasskeyEndpoints": "/.well-known/passkey-endpoints",
	}
	for _, dc := range []DescriptorConfig{{}, {Prefix: "/api/auth", OIDCPrefix: "/auth/oidc"}} {
		got := map[string]string{}
		for _, d := range Descriptors(dc) {
			if !d.WellKnown {
				continue
			}
			got[d.Name] = d.Path
			if d.Class != ClassPublic || d.PlainHTTP || d.Method != http.MethodGet || d.Resend != "" || d.PersonOnly {
				t.Errorf("%s: class %s, plain %t, method %s, resend %q", d.Name, d.Class, d.PlainHTTP, d.Method, d.Resend)
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("well-known routes %v, want %v", got, want)
		}
	}
	for _, k := range AuditKinds() {
		if strings.HasPrefix(k, "authWellKnown") {
			t.Errorf("AuditKinds lists %s", k)
		}
	}
}

// TestPagesRefused: a page is a local absolute path (RFC 3986 §4.2), so no
// Config can send a password manager to another origin.
func TestPagesRefused(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"account/password", "//evil.example.com/x", "https://evil.example.com/x", "/a?b=1", "/a#b", "/a%2e", "/a b", `/a\b`} {
		for _, pg := range []AccountPages{{ChangePassword: p}, {PasskeyEnroll: p}, {PasskeyManage: p}} {
			e := newEnv(t, envOptions{})
			cfg := Config{Errors: e.h.errors, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", Pages: pg}
			if _, err := newHandler(cfg, e.svc); err == nil {
				t.Errorf("Pages %+v accepted", pg)
			}
		}
	}
	e := newEnv(t, envOptions{})
	if _, err := newHandler(Config{Errors: e.h.errors, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", Pages: uiPages}, e.svc); err != nil {
		t.Errorf("ui's pages refused: %v", err)
	}
}
