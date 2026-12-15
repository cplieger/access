package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// mounted is every route of e on one ServeMux at its Method and Path, as
// an app mounts them.
func mounted(e *env) *http.ServeMux {
	mux := http.NewServeMux()
	for _, rt := range e.h.Routes() {
		mux.Handle(rt.Method+" "+rt.Path, rt.Handler)
	}
	return mux
}

// sameOrigin is a request to path on testOrigin as the browser sends it.
func sameOrigin(method, path string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, testOrigin+path, http.NoBody)
	r.Header.Set("Origin", testOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func serveOn(mux *http.ServeMux, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// TestMethodsByShape holds each route's method to RFC 9110 section 9.3: a
// read is a GET, a removal without content a DELETE (RFC 9110 section 9.3.5
// gives DELETE content no meaning), and every other change a POST; none is
// a PUT or a PATCH, which replace or patch a document no route serves whole.
func TestMethodsByShape(t *testing.T) {
	for _, d := range Descriptors(DescriptorConfig{Prefix: "/a", OIDCPrefix: "/o"}) {
		switch d.Method {
		case http.MethodGet, http.MethodPost:
		case http.MethodDelete:
			if d.Request != nil {
				t.Errorf("%s is a DELETE with a %s body", d.Name, d.Request.Name())
			}
		default:
			t.Errorf("%s is served at %s", d.Name, d.Method)
		}
	}
}

// TestRoutesMoved: each change that was a PUT, a DELETE with a body or a
// path ending in create is served only at its POST path, whose last
// segment names the act; the old method and path answer 404 or 405.
func TestRoutesMoved(t *testing.T) {
	const prefix = "/api/auth"
	moved := []struct{ name, oldMethod, oldPath, path string }{
		{"authProfile", http.MethodPut, "/profile", "/profile/set-display-name"},
		{"authPasswordSet", http.MethodPut, "/password", "/password/set"},
		{"authPasswordRemove", http.MethodDelete, "/password", "/password/remove"},
		{"authTOTPRemove", http.MethodDelete, "/totp", "/totp/remove"},
		{"authPasskeyRename", http.MethodPut, "/passkeys/{id}", "/passkeys/{id}/rename"},
		{"authPasskeyRemove", http.MethodDelete, "/passkeys/{id}", "/passkeys/{id}/remove"},
		{"authSessionRename", http.MethodPut, "/sessions/{id}", "/sessions/{id}/rename"},
		{"authKeyRename", http.MethodPut, "/apikeys/{id}", "/apikeys/{id}/rename"},
		{"authAdminUserUpdate", http.MethodPut, "/users/{id}", "/users/{id}/update"},
		{"authAdminOwner", http.MethodPut, "/users/{id}/owner", "/users/{id}/set-owner"},
		{"authAdminSSOApply", http.MethodPut, "/sso", "/sso/apply"},
		{"authOIDCCreatePending", http.MethodPost, "/oidc/pending/create", "/oidc/pending/create-account"},
	}
	e := newEnv(t, envOptions{})
	cookie := e.rootSession(t)
	mux := mounted(e)
	for _, tc := range moved {
		t.Run(tc.name, func(t *testing.T) {
			rt := e.route(t, tc.name)
			if rt.Method != http.MethodPost || rt.Path != prefix+tc.path {
				t.Errorf("served at %s %s, want POST %s", rt.Method, rt.Path, prefix+tc.path)
			}
			old := sameOrigin(tc.oldMethod, prefix+strings.ReplaceAll(tc.oldPath, "{id}", "1"), cookie)
			if w := serveOn(mux, old); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 404 or 405", tc.oldMethod, tc.oldPath, w.Code)
			}
		})
	}
}

// TestCreatesNameTheirItem: a create's 201 carries a Location naming the
// item it made (RFC 9110 section 15.3.2), the URI whose DELETE removes it.
func TestCreatesNameTheirItem(t *testing.T) {
	e := newEnv(t, envOptions{})
	cookie := e.rootSession(t)
	mux := mounted(e)
	create := func(t *testing.T, name, body string) (loc string, w *httptest.ResponseRecorder) {
		t.Helper()
		rt := e.route(t, name)
		w = serveOn(mux, request(rt, body, cookie))
		e.requireStatus(t, w, http.StatusCreated)
		if rotated := cookieNamed(w, cookie.Name); rotated != nil {
			cookie = rotated
		}
		return w.Header().Get("Location"), w
	}
	removes := func(t *testing.T, loc string) {
		t.Helper()
		if w := serveOn(mux, sameOrigin(http.MethodDelete, loc, cookie)); w.Code != http.StatusNoContent {
			t.Errorf("DELETE %s = %d, errors %+v, want 204", loc, w.Code, e.errs.all())
		}
	}
	t.Run("authKeyCreate", func(t *testing.T) {
		loc, w := create(t, "authKeyCreate", `{"label":"ci","scopes":[],"expires_in_days":2}`)
		got := decoded[KeyCreatedResponse](t, e, w, http.StatusCreated)
		if want := "/api/auth/apikeys/" + strconv.FormatInt(got.Details.ID, 10); loc != want {
			t.Fatalf("Location %q, want %q", loc, want)
		}
		removes(t, loc)
	})
	t.Run("authAdminUserCreate", func(t *testing.T) {
		loc, w := create(t, "authAdminUserCreate", jsonBody(t, NewUserRequest{Username: "carol"}))
		got := decoded[UserView](t, e, w, http.StatusCreated)
		if want := "/api/auth/users/" + strconv.FormatInt(got.ID, 10); loc != want {
			t.Fatalf("Location %q, want %q", loc, want)
		}
		removes(t, loc)
	})
	t.Run("authAdminInvite", func(t *testing.T) {
		loc, _ := create(t, "authAdminInvite", `{"username":"invitee","role":"user"}`)
		tokens := decoded[[]TokenView](t, e, serveOn(mux, sameOrigin(http.MethodGet, "/api/auth/tokens", cookie)), http.StatusOK)
		if len(tokens) != 1 || loc != "/api/auth/invites/"+tokens[0].ID {
			t.Fatalf("Location %q, tokens %+v, want the one invite's", loc, tokens)
		}
		removes(t, loc)
	})
}

// TestGETAnswersHEAD: every GET route answers HEAD as it answers GET, with
// no body (RFC 9110 sections 9.1 and 9.3.2), and names both in Allow; the
// single sign-on callback, whose GET spends its flow, answers HEAD 405.
func TestGETAnswersHEAD(t *testing.T) {
	e := newEnv(t, pages(uiPages))
	cookie := e.rootSession(t)
	mux := mounted(e)
	heads := 0
	for _, rt := range e.h.Routes() {
		if rt.Method != http.MethodGet {
			continue
		}
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.ReplaceAll(rt.Path, "{id}", "1")
			if q, ok := requiredQueries[rt.Name]; ok {
				path += "?" + q
			}
			get := serveOn(mux, sameOrigin(http.MethodGet, path, cookie))
			head := serveOn(mux, sameOrigin(http.MethodHead, path, cookie))
			other := do(rt, sameOrigin(http.MethodPatch, path, cookie))
			if rt.Name == routeOIDCCallback {
				if head.Code != http.StatusMethodNotAllowed || head.Header().Get("Allow") != http.MethodGet {
					t.Errorf("HEAD = %d Allow %q, want 405 Allow GET", head.Code, head.Header().Get("Allow"))
				}
				return
			}
			heads++
			if head.Code != get.Code || head.Body.Len() != 0 || head.Header().Get("Content-Type") != get.Header().Get("Content-Type") {
				t.Errorf("HEAD = %d %q body %d bytes, GET = %d %q", head.Code, head.Header().Get("Content-Type"), head.Body.Len(), get.Code, get.Header().Get("Content-Type"))
			}
			if other.Code != http.StatusMethodNotAllowed || other.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("PATCH = %d Allow %q, want 405 Allow GET, HEAD", other.Code, other.Header().Get("Allow"))
			}
		})
	}
	if heads == 0 {
		t.Fatal("no GET route answered HEAD")
	}
}
