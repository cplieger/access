package account_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// principals are one of each kind a guard meets, for one admin user.
type principals struct {
	fresh, stale, bypass, zero access.Principal
	custom                     access.Principal // every right, through a custom verifier
	customLabelledKey          access.Principal
	keys                       map[string]access.Principal
	outlived                   access.Principal // a key with users whose user has it no more
}

func newPrincipals(t *testing.T, f *fixture) principals {
	t.Helper()
	u := mustUser(t, f.mem, "owner@home", adminRights)
	ps := principals{
		fresh:             f.sessionPrincipal(t, u, time.Now()),
		stale:             f.sessionPrincipal(t, u, time.Now().Add(-time.Hour)),
		bypass:            f.bypassPrincipal(t),
		custom:            f.customPrincipal(t, "agent", 0, access.RightUsers, access.RightAPIKeys),
		customLabelledKey: f.customPrincipal(t, access.MethodAPIKey, 77, access.RightUsers, access.RightAPIKeys),
		keys:              map[string]access.Principal{},
	}
	for _, s := range []string{access.RightUsers, access.RightAPIKeys} {
		ps.keys[s] = f.keyPrincipal(t, u, s)
	}
	ps.outlived = f.keyPrincipal(t, mustUser(t, f.mem, "former@home", userRights), access.RightUsers)
	return ps
}

func TestKeyRightGuards(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	ps := newPrincipals(t, f)
	for _, tc := range []struct {
		name         string
		p            access.Principal
		want, recent error // of RequireKeyRight and RequireRecentOrKeyRight
	}{
		{name: "fresh_session", p: ps.fresh},
		{name: "stale_session", p: ps.stale, recent: access.ErrRecentAuthRequired},
		{name: "key_with_the_right", p: ps.keys[access.RightUsers]},
		{name: "key_with_another", p: ps.keys[access.RightAPIKeys], want: account.ErrRightRequired, recent: account.ErrRightRequired},
		{name: "key_whose_user_lacks_it", p: ps.outlived, want: account.ErrRightRequired, recent: account.ErrRightRequired},
		{name: "custom_every_right", p: ps.custom, want: account.ErrSessionRequired, recent: account.ErrSessionRequired},
		{name: "custom_labelled_key", p: ps.customLabelledKey, want: account.ErrSessionRequired, recent: account.ErrSessionRequired},
		{name: "bypass", p: ps.bypass, want: account.ErrSessionRequired, recent: account.ErrSessionRequired},
		{name: "zero", p: ps.zero, want: account.ErrSessionRequired, recent: account.ErrSessionRequired},
	} {
		if err := f.svc.RequireKeyRight(tc.p, access.RightUsers); !errors.Is(err, tc.want) {
			t.Errorf("%s: RequireKeyRight = %v, want %v", tc.name, err, tc.want)
		}
		if err := f.svc.RequireRecentOrKeyRight(tc.p, access.RightUsers); !errors.Is(err, tc.recent) {
			t.Errorf("%s: RequireRecentOrKeyRight = %v, want %v", tc.name, err, tc.recent)
		}
	}
	err := f.svc.RequireKeyRight(ps.keys[access.RightAPIKeys], access.RightUsers)
	if re, ok := errors.AsType[*account.RightError](err); !ok || re.Right != access.RightUsers {
		t.Errorf("RequireKeyRight = %v, want a *RightError naming users", err)
	}
}

// blankSessionID is a store adapter breaking storage rule 17: every
// session it reads back has no ID.
type blankSessionID struct{ access.AuthenticatorStore }

func (s blankSessionID) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	sess, found, err := s.AuthenticatorStore.SessionByHash(ctx, h)
	if sess != nil {
		blank := *sess
		blank.ID = ""
		sess = &blank
	}
	return sess, found, err
}

// sessionWithoutID is the principal an Authenticator over blankSessionID
// grants for a live session of u.
func sessionWithoutID(t *testing.T, f *fixture, u *access.User) access.Principal {
	t.Helper()
	now := time.Now()
	_, token := f.principalOf(t, &access.Session{ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now})
	authn, err := access.New(blankSessionID{account.AuthStore(f.mem)}, access.Config{})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	cookie := authn.Cookie()
	req.AddCookie(&http.Cookie{Name: cookie.CookieName(), Value: token.Reveal()})
	p, err := authn.Authenticate(req)
	if err != nil || !p.IsSession() || p.SessionID != "" {
		t.Fatalf("Authenticate over a store blanking the ID = %+v, %v; want a session principal with no ID", p.SessionID, err)
	}
	return p
}

func TestActorPrecondition(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	ps := newPrincipals(t, f)
	noID := sessionWithoutID(t, f, ps.fresh.User)
	for _, tc := range []struct {
		want error
		name string
		p    access.Principal
	}{
		{name: "full_session", p: ps.fresh},
		{name: "session_without_id", p: noID, want: account.ErrSessionRequired},
		{name: "stale_full_session", p: ps.stale},
		{name: "bypass", p: ps.bypass, want: account.ErrSessionRequired},
		{name: "key", p: ps.keys[access.RightUsers], want: account.ErrSessionRequired},
		{name: "custom", p: ps.custom, want: account.ErrSessionRequired},
		{name: "zero", p: ps.zero, want: account.ErrSessionRequired},
	} {
		if err := account.RequireSession(tc.p); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: RequireSession = %v, want %v", tc.name, err, tc.want)
		}
	}
	t.Run("actor_accessors", func(t *testing.T) {
		t.Parallel()
		if p, ok := account.As(ps.fresh).Principal(); !ok || p.SessionID != ps.fresh.SessionID {
			t.Errorf("As(p).Principal() = %v, %t, want p and true", p.SessionID, ok)
		}
		if _, ok := account.As(ps.fresh).OutOfBandChannel(); ok {
			t.Error("As(p).OutOfBandChannel() ok = true")
		}
		if ch, ok := account.OutOfBand("socket").OutOfBandChannel(); !ok || ch != "socket" {
			t.Errorf("OutOfBand(socket).OutOfBandChannel() = %q, %t", ch, ok)
		}
		if _, ok := account.OutOfBand("socket").Principal(); ok {
			t.Error("OutOfBand(socket).Principal() ok = true")
		}
		var zero account.Actor
		if _, ok := zero.Principal(); ok {
			t.Error("the zero Actor has a principal")
		}
		if _, ok := zero.OutOfBandChannel(); ok {
			t.Error("the zero Actor has a channel")
		}
	})
	t.Run("event_actor", func(t *testing.T) {
		t.Parallel()
		key := ps.keys[access.RightUsers]
		for name, tc := range map[string]struct {
			a    account.Actor
			want account.EventActor
		}{
			"session":     {a: account.As(ps.fresh), want: account.EventActor{UserID: ps.fresh.User.ID, SessionID: ps.fresh.SessionID}},
			"key":         {a: account.As(key), want: account.EventActor{UserID: key.User.ID, KeyID: key.KeyID}},
			"out_of_band": {a: account.OutOfBand("socket"), want: account.EventActor{OutOfBand: "socket"}},
			"zero":        {},
		} {
			if got := account.EventActorOf(tc.a); got != tc.want {
				t.Errorf("%s: event actor = %+v, want %+v", name, got, tc.want)
			}
		}
	})
}
