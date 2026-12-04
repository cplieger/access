package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// continueCookieIn is the continuation cookie rec sets for s, nil for none.
func continueCookieIn(s *account.Service, rec *httptest.ResponseRecorder) *http.Cookie {
	cfg := s.Authenticator().Cookie().Derive("oidc_continue", http.SameSiteLaxMode)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CookieName(true) && c.Value != "" {
			return c
		}
	}
	return nil
}

// continueFixture is linkFixture with alice linked to the rig's identity,
// her recent session's principal, and admission rules that require the
// groups claim "staff" once strict is set.
func continueFixture(t *testing.T) (*oidcFixture, *access.User, access.Principal, *atomic.Bool) {
	t.Helper()
	strict := new(atomic.Bool)
	f, u := linkFixture(t, pwOptions{rules: func() account.Rules {
		var r account.Rules
		if strict.Load() {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		}
		return r
	}})
	linkIdentity(t, f.mem, u, f.rig.identity())
	sess := liveSession(t, u)
	p, _ := f.principalOf(t, &sess)
	return f, u, p, strict
}

// OpenID Connect Core 1.0 §3.1.2.7 and RFC 6265bis §8.8: a step-up whose
// callback came back without the session cookie commits only through
// OIDCContinue, under the provider and the admission rule its callback
// verified with.
func TestOIDCContinueArms(t *testing.T) {
	t.Parallel()
	t.Run("not_admitted_seals_nothing", func(t *testing.T) {
		t.Parallel()
		f, u, p, strict := continueFixture(t)
		strict.Store(true)
		cb := f.sessionFlow(t, startStepUp, p)
		rec := httptest.NewRecorder()
		_, _, err := f.svc.OIDCFinish(t.Context(), localClient, access.Principal{}, rec, cb.r, cb.query)
		if !errors.Is(err, account.ErrNotAdmitted) || continueCookieIn(f.svc, rec) != nil {
			t.Fatalf("OIDCFinish of a refused token without the session = %v, continuation %v; want ErrNotAdmitted and none", err, continueCookieIn(f.svc, rec))
		}
		if evs := f.events.all(); len(evs) != 1 || evs[0].Kind != account.EventOIDCNotAdmitted || evs[0].UserID != u.ID {
			t.Errorf("events = %+v, want one EventOIDCNotAdmitted for alice", evs)
		}
	})
	t.Run("dead_session_cookie", func(t *testing.T) {
		t.Parallel()
		f, u, p, _ := continueFixture(t)
		cb := f.sessionFlow(t, startStepUp, p)
		cfg := f.svc.Authenticator().Cookie()
		cb.r.AddCookie(&http.Cookie{Name: cfg.CookieName(true), Value: "not-a-session"})
		rec := httptest.NewRecorder()
		_, _, err := f.svc.OIDCFinish(t.Context(), localClient, access.Principal{}, rec, cb.r, cb.query)
		if !errors.Is(err, account.ErrSessionGone) || continueCookieIn(f.svc, rec) != nil {
			t.Fatalf("OIDCFinish with a session cookie that does not verify = %v, continuation %v; want ErrSessionGone and none", err, continueCookieIn(f.svc, rec))
		}
		if got := storedSession(t, f.mem, u.ID, p.SessionID); got.AuthMethod != access.MethodPassword {
			t.Errorf("alice's session signed in by %s, want it unchanged", got.AuthMethod)
		}
	})
	for name, change := range map[string]func(f *oidcFixture, strict *atomic.Bool){
		"admission_changed": func(_ *oidcFixture, strict *atomic.Bool) { strict.Store(true) },
		"client_changed": func(f *oidcFixture, _ *atomic.Bool) {
			subject := f.rig.subject
			*f.rig = *newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, ClientID: "client-b"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, u, p, strict := continueFixture(t)
			cont := continuationOf(t, f.svc, f.rig, p)
			change(f, strict)
			rec := httptest.NewRecorder()
			_, err := f.svc.OIDCContinue(t.Context(), localClient, p, rec, pendingRequest(t.Context(), cont))
			if !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("OIDCContinue = %v, want ErrNotFound", err)
			}
			if c := cookieNamedIn(rec, cont.Name); c == nil || c.MaxAge >= 0 {
				t.Errorf("continuation cookie %+v, want it cleared", c)
			}
			if got := storedSession(t, f.mem, u.ID, p.SessionID); got.AuthMethod != access.MethodPassword {
				t.Errorf("alice's session signed in by %s, want it unchanged", got.AuthMethod)
			}
		})
	}
}

// cookieNamedIn is the cookie named name rec sets, nil for none.
func cookieNamedIn(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
