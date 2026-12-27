package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// sessionFixture is linkFixture with alice's recent session's principal,
// alice linked to the rig's identity when linked is set, and admission
// rules that require the groups claim "staff" once strict is set.
func sessionFixture(t *testing.T, linked bool) (*oidcFixture, *access.User, access.Principal, *atomic.Bool) {
	t.Helper()
	strict := new(atomic.Bool)
	f, u := linkFixture(t, pwOptions{rules: func() account.Rules {
		r := account.Rules{SecondFactorOptional: true}
		if strict.Load() {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		}
		return r
	}})
	if linked {
		linkIdentity(t, f.mem, u, f.rig.identity())
	}
	sess := liveSession(t, u)
	p, _ := f.principalOf(t, &sess)
	return f, u, p, strict
}

// RFC 6265bis §5.2 and §8.8: a Lax session cookie rides the provider's
// cross-site return, so a link or step-up callback that carries no session
// cookie commits, journals and sets nothing, admitted or not, and one
// whose session cookie does not verify is ErrSessionGone.
func TestOIDCCallbackWithoutSession(t *testing.T) {
	t.Parallel()
	for _, start := range []struct {
		call   sessionStart
		name   string
		linked bool
	}{{call: startLink, name: "link"}, {call: startStepUp, name: "step_up", linked: true}} {
		for name, admitted := range map[string]bool{"admitted": true, "not_admitted": false} {
			t.Run(start.name+"_"+name, func(t *testing.T) {
				t.Parallel()
				f, u, p, strict := sessionFixture(t, start.linked)
				strict.Store(!admitted)
				cb := f.sessionFlow(t, start.call, p)
				rec := httptest.NewRecorder()
				out, _, err := f.svc.OIDCFinish(t.Context(), localClient, access.Principal{}, rec, cb.r, cb.query)
				if !errors.Is(err, account.ErrSessionRequired) {
					t.Fatalf("OIDCFinish with no session cookie = %+v, %v; want ErrSessionRequired", out, err)
				}
				for _, c := range rec.Result().Cookies() {
					if c.MaxAge >= 0 {
						t.Errorf("OIDCFinish set %s, want only cleared cookies", c.Name)
					}
				}
				if evs := f.events.all(); len(evs) != 0 {
					t.Errorf("events = %+v, want none", evs)
				}
				if got := storedSession(t, f.mem, u.ID, p.SessionID); got.AuthMethod != access.MethodPassword || !got.TokenHash.Equal(p.SessionTokenHash()) {
					t.Errorf("alice's session %+v, want it unchanged", got)
				}
				if got := storedUser(t, f.mem, u.ID).OIDC; !start.linked && !got.IsZero() {
					t.Errorf("alice linked to %+v, want no link", got)
				}
			})
		}
	}
	t.Run("dead_session_cookie", func(t *testing.T) {
		t.Parallel()
		f, u, p, _ := sessionFixture(t, true)
		cb := f.sessionFlow(t, startStepUp, p)
		cfg := f.svc.Authenticator().Cookie()
		cb.r.AddCookie(&http.Cookie{Name: cfg.CookieName(), Value: "not-a-session"})
		rec := httptest.NewRecorder()
		_, _, err := f.svc.OIDCFinish(t.Context(), localClient, access.Principal{}, rec, cb.r, cb.query)
		if !errors.Is(err, account.ErrSessionGone) {
			t.Fatalf("OIDCFinish with a session cookie that does not verify = %v, want ErrSessionGone", err)
		}
		if got := storedSession(t, f.mem, u.ID, p.SessionID); got.AuthMethod != access.MethodPassword {
			t.Errorf("alice's session signed in by %s, want it unchanged", got.AuthMethod)
		}
	})
}
