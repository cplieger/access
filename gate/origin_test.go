package gate_test

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/urlform"
)

func fetchSite(v string) cred {
	return func(_ *fixture, r *http.Request) { r.Header.Set("Sec-Fetch-Site", v) }
}

// originOnly sends Origin v and no Sec-Fetch-Site, as a browser without
// Fetch Metadata does.
func originOnly(v string) cred {
	return func(_ *fixture, r *http.Request) {
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Set("Origin", v)
	}
}

// TestExactOrigin follows the standard's rule 11.3 (Fetch Metadata Request
// Headers sec. 2.1, RFC 6454 sec. 5): an unsafe Session or Either row admits
// Sec-Fetch-Site same-origin, or with no Sec-Fetch-Site an Origin equal to
// one Config.Origins answers, and a Bearer key sent with neither header; it
// refuses every other request 403 auth_cross_origin before its handler
// runs, and rule 10.5 keeps that refusal, made before any credential is
// read, out of Config.Audit.
func TestExactOrigin(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	listed, err := urlform.ParseOrigin("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		path     string
		creds    []cred
		unset    bool // Config.Origins nil
		admitted bool
	}{
		{name: "cookie_neither", path: "/sess", creds: []cred{sessionCred, nonBrowser}},
		{name: "cookie_neither_scoped", path: "/scoped", creds: []cred{sessionCred, nonBrowser}},
		{name: "cookie_origin_http", path: "/sess", creds: []cred{sessionCred, originOnly("http://example.com")}},
		{name: "cookie_origin_other_port", path: "/sess", creds: []cred{sessionCred, originOnly("https://example.com:8443")}},
		{name: "cookie_origin_foreign", path: "/scoped", creds: []cred{sessionCred, originOnly("https://evil.example")}},
		{name: "cookie_same_site", path: "/sess", creds: []cred{sessionCred, fetchSite("same-site")}},
		{name: "cookie_fetch_site_none", path: "/scoped", creds: []cred{sessionCred, fetchSite("none")}},
		{name: "cookie_same_origin", path: "/sess", creds: []cred{sessionCred, fetchSite("same-origin")}, admitted: true},
		{name: "cookie_origin_listed", path: "/sess", creds: []cred{sessionCred, originOnly("https://example.com")}, admitted: true},
		{name: "cookie_origin_default_port", path: "/scoped", creds: []cred{sessionCred, originOnly("https://example.com:443")}, admitted: true},
		{name: "cookie_origin_unset", path: "/sess", creds: []cred{sessionCred, originOnly("https://example.com")}, unset: true},
		{name: "key_neither", path: "/scoped", creds: []cred{keyReadCred, nonBrowser}, admitted: true},
		{name: "key_cross_site", path: "/scoped", creds: []cred{keyReadCred, crossSite}},
		{name: "key_origin_foreign", path: "/scoped", creds: []cred{keyReadCred, originOnly("https://evil.example")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			log := &auditLog{}
			cfg := gate.Config{Authenticator: f.authn, Audit: log.record, Origins: func() []urlform.Origin { return []urlform.Origin{listed} }}
			if tc.unset {
				cfg.Origins = nil
			}
			s := &served{}
			g := mustGate(t, cfg, classRoutes, s)
			a := do(t, f, g, http.MethodPost, tc.path, tc.creds...)
			_, ran := s.principal(map[string]string{"/sess": "sess_post", "/scoped": "scoped_post"}[tc.path])
			switch {
			case tc.admitted && (a.status != http.StatusOK || !ran):
				t.Errorf("POST %s = %d %q, handler ran %t, want 200", tc.path, a.status, a.code, ran)
			case !tc.admitted && (a.status != http.StatusForbidden || a.code != access.CodeCrossOrigin || ran):
				t.Errorf("POST %s = %d %q, handler ran %t, want 403 %s", tc.path, a.status, a.code, ran, access.CodeCrossOrigin)
			}
			if events := log.all(); !tc.admitted && len(events) != 0 {
				t.Errorf("audit %+v, want no event for a refusal made before any credential is read", events)
			}
		})
	}
}
