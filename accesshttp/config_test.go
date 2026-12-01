package accesshttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cplieger/access"
)

// RFC 3986 §3.3: Config.Prefix and Config.OIDCPrefix are each a
// path-absolute the routes mount under, "/" then one or more non-empty
// segments of pchar. A dot segment, which RFC 3986 §5.2.4 removes, or an
// empty one names a path a mux cleans to another; a percent-encoded octet
// gives the path two spellings; an empty or "/" prefix mounts the routes at
// the app's root.
func TestNewPrefixIsAbsolutePath(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	build := func(prefix, oidcPrefix string) error {
		_, err := New(Config{
			Account: e.svc, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
			Prefix: prefix, OIDCPrefix: oidcPrefix,
		})
		return err
	}
	refused := []string{
		"", "/", "api/auth", "/api/auth/", "//api", "/api//auth", "/./api", "/api/./auth", "/api/../auth", "/api/.", "/api/..",
		"/api auth", "/api/{id}", "/api%2Fauth", "/api?x", "/api#x", "/caf\u00e9", "/api\x00", "/api\\auth",
	}
	for _, p := range refused {
		err := build(p, "/api/auth/oidc")
		if err == nil || !strings.Contains(err.Error(), "Config.Prefix") {
			t.Errorf("New(Prefix %q) = %v, want a refusal naming Config.Prefix", p, err)
		}
		err = build("/api/auth", p)
		if err == nil || !strings.Contains(err.Error(), "Config.OIDCPrefix") {
			t.Errorf("New(OIDCPrefix %q) = %v, want a refusal naming Config.OIDCPrefix", p, err)
		}
	}
	accepted := []string{"/api/auth", "/a", "/v1.0/auth", "/~me/auth", "/api/auth-v2_x", "/api:x/@y", "/a!$&'()*+,;=", "/..a/b.."}
	for _, p := range accepted {
		if err := build(p, p+"/oidc"); err != nil {
			t.Errorf("New(Prefix %q, OIDCPrefix %q) = %v, want nil", p, p+"/oidc", err)
		}
	}
}
