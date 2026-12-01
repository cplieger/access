package account_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// docs/plain-http.md, "What the screens learn": a plain screen told that a
// temporary password works only over HTTPS links to Rules.HTTPSOrigin, so
// New WARNs once when the rules or the wiring can raise that hint while no
// address is set.
func TestNewWarnsHTTPSOnlyWithoutOrigin(t *testing.T) {
	t.Parallel()
	wireSSO := func(c *account.Config) { c.OIDC = oidc.Method(func() *oidc.Provider { return nil }) }
	for name, tc := range map[string]struct {
		edit    func(*account.Config)
		rules   account.Rules
		posture access.CookiePosture
		want    int
	}{
		"password_login_off":            {posture: access.PosturePerRequest, rules: account.Rules{DisablePasswordLogin: true}, want: 1},
		"sso_wired":                     {posture: access.PosturePerRequest, edit: wireSSO, want: 1},
		"password_login_off_and_sso":    {posture: access.PosturePerRequest, edit: wireSSO, rules: account.Rules{DisablePasswordLogin: true}, want: 1},
		"password_login_off_origin_set": {posture: access.PosturePerRequest, rules: account.Rules{DisablePasswordLogin: true, HTTPSOrigin: testHTTPSOrigin}},
		"sso_wired_origin_set":          {posture: access.PosturePerRequest, edit: wireSSO, rules: account.Rules{HTTPSOrigin: testHTTPSOrigin}},
		"nothing_https_only":            {posture: access.PosturePerRequest},
		"sso_wired_single_user": {posture: access.PosturePerRequest, edit: func(c *account.Config) {
			wireSSO(c)
			c.Policy = account.SingleOwnerPolicy{}
		}},
		"posture_secure": {posture: access.PostureSecure, edit: wireSSO, rules: account.Rules{DisablePasswordLogin: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{posture: tc.posture, edit: tc.edit, rules: func() account.Rules { return tc.rules }})
			named := 0
			for _, r := range f.logs.Records("") {
				if r.Level == slog.LevelWarn && strings.Contains(recordText(r), "Rules.HTTPSOrigin") {
					named++
				}
			}
			if named != tc.want {
				t.Errorf("New logged %d WARN lines naming Rules.HTTPSOrigin, want %d", named, tc.want)
			}
		})
	}
}
