package accesstest_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cplieger/access/accesstest"
)

// TestIdPUserInfoNeedsItsToken: RFC 6750 §3.1: a request without an access
// token the IdP issued is answered 401, and is counted. Discovery 1.0 §3 names
// the endpoint.
func TestIdPUserInfoNeedsItsToken(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	get := func(url, authorization string) (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := idp.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}
	if _, doc := get(idp.Issuer()+"/.well-known/openid-configuration", ""); !strings.Contains(doc, `"userinfo_endpoint":"`+idp.Issuer()+`/userinfo"`) {
		t.Errorf("discovery %s names no UserInfo endpoint", doc)
	}
	for _, authorization := range []string{"", "Bearer made up", "Basic made up"} {
		if status, body := get(idp.Issuer()+"/userinfo", authorization); status != http.StatusUnauthorized || strings.Contains(body, accesstest.DefaultIdPEmail) {
			t.Errorf("UserInfo with Authorization %q = %d %s, want 401 and nothing of the person", authorization, status, body)
		}
	}
	if n := idp.UserInfoRequests(); n != 3 {
		t.Errorf("UserInfoRequests = %d, want 3", n)
	}
}
