package account_test

import (
	"testing"

	"github.com/cplieger/access/account"
)

// TestEverySignInRemembersItsBrowser holds every path that creates a session to
// storing the browser it came from and answering its cookie, whatever its
// limiter reservation was: an IP-only one (password setup, invite acceptance)
// included.
func TestEverySignInRemembersItsBrowser(t *testing.T) {
	t.Parallel()
	for _, p := range creationPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-"+p.name), pwOptions{rules: func() account.Rules {
				return account.Rules{SetupTokenRequired: tokenless, Provisioning: account.Provisioning{Enabled: true, Rights: userRights}}
			}})
			in, _, err := p.run(t, f, localClient)
			if err != nil || in.User == nil {
				t.Fatalf("creating call = %+v, %v; want a session", in, err)
			}
			b := browserOf(t, f.mem, in.DeviceCookie)
			if b == nil || b.UserID != in.User.ID || b.Failures != 0 {
				t.Fatalf("the cookie's browser = %+v, want one of %s with no failed try", b, in.User.Username)
			}
			if b.LastIP != localClient.IP().String() || b.LastIP == "" || !b.FirstUsed.Equal(b.LastUsed) || b.LastUsed.IsZero() {
				t.Errorf("the browser = %+v, want its first and last use now, from %s", b, localClient.IP())
			}
			if in.Session.BrowserID != b.ID {
				t.Errorf("Session.BrowserID = %q, want %q", in.Session.BrowserID, b.ID)
			}
		})
	}
}
