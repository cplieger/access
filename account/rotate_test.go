package account_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

func TestRotationKeepsSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rotate func(t *testing.T, p *pkFixture, rig *oidcRig, pr access.Principal) (account.Issued, error)
		name   string
		stepUp access.Method // the method a step-up records; empty for any other rotation
		// remembers: the rotation proved a secret of the account's own first.
		remembers bool
	}{
		{name: "password_step_up", remembers: true, stepUp: access.MethodPassword, rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			return p.stepUp(t.Context(), localClient, pr, goodPassword)
		}},
		{name: "passkey_step_up", remembers: true, stepUp: access.MethodPasskey, rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			dev := accesstest.NewPasskeyDevice(t)
			p.enrol(t, pr.User, dev)
			return p.stepUpPasskey(t, localClient, pr, dev)
		}},
		{name: "set_password", remembers: true, rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			return p.setPassword(t.Context(), pr, goodPassword, newPassword)
		}},
		{name: "passkey_enrolment", rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			reg, err := p.register(t, pr, accesstest.NewPasskeyDevice(t))
			return reg.Issued, err
		}},
		{name: "oidc_step_up", remembers: true, stepUp: access.MethodOIDC, rotate: func(t *testing.T, p *pkFixture, rig *oidcRig, pr access.Principal) (account.Issued, error) {
			linkIdentity(t, p.mem, storedUser(t, p.mem, pr.User.ID), rig.identity())
			out, err := complete(t, p.svc, localClient, rig.sessionFlow(t, p.svc, startStepUp, pr))
			return out.Issued, err
		}},
		{name: "oidc_link", rotate: func(t *testing.T, p *pkFixture, rig *oidcRig, pr access.Principal) (account.Issued, error) {
			is, err := linkOver(t, p.svc, localClient, rig.sessionFlow(t, p.svc, startLink, pr))
			return is, err
		}},
		{name: "oidc_pending_link", rotate: func(t *testing.T, p *pkFixture, rig *oidcRig, pr access.Principal) (account.Issued, error) {
			pending := linkCookie(t, p.svc, rig.identity(), pr)
			is, _, err := p.svc.LinkPendingOIDC(t.Context(), localClient, pr, httptest.NewRecorder(), pendingRequest(t.Context(), pending), account.AttemptOf(p.svc, pending))
			return is, err
		}},
		{name: "password_removal", remembers: true, rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			p.enrol(t, pr.User, accesstest.NewPasskeyDevice(t))
			return p.svc.RemovePassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword))
		}},
		{name: "key_minting", rotate: func(t *testing.T, p *pkFixture, _ *oidcRig, pr access.Principal) (account.Issued, error) {
			created, err := p.svc.CreateAPIKey(t.Context(), account.As(pr), pr.User.ID, account.NewKey{Label: "ci", Rights: []string{"read"}})
			return created.Issued, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rig := newOIDCRig(t, accesstest.IdPOptions{})
			p := newPK(t, pwOptions{edit: rig.withOIDC})
			u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			now := time.Now().Truncate(time.Second)
			sess := &access.Session{
				ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPasskey,
				CreatedAt: now.Add(-3 * time.Hour), LastActivity: now, AuthTime: now.Add(-5 * time.Minute),
				UserAgent: "test-agent", Label: "laptop", LastIP: "192.0.2.7",
				IdleCap: 30 * time.Minute, AbsoluteCap: 12 * time.Hour,
			}
			pr, _ := p.principalOf(t, sess)
			before := storedSession(t, p.mem, u.ID, sess.ID)
			start := time.Now()
			is, err := tc.rotate(t, p, rig, pr)
			if err != nil {
				t.Fatalf("rotation = %v", err)
			}
			after := storedSession(t, p.mem, u.ID, sess.ID)
			if !after.TokenHash.Equal(access.SessionHash(is.Token.Reveal())) || after.TokenHash.Equal(before.TokenHash) {
				t.Error("the stored token hash is not the issued token's, or did not change")
			}
			kept := after
			if tc.stepUp != "" {
				// A single sign-on step-up's AuthTime is the provider's auth_time, in
				// whole seconds (OpenID Connect Core 1.0 §2, a NumericDate).
				// Each of these step-ups is a full sign-in, so it sets both times.
				if after.AuthMethod != tc.stepUp || after.AuthTime.Before(start.Truncate(time.Second)) || !after.StepUpTime.Equal(after.AuthTime) {
					t.Errorf("AuthMethod %q, AuthTime %v, StepUpTime %v; want %q and both one time from the step-up on", after.AuthMethod, after.AuthTime, after.StepUpTime, tc.stepUp)
				}
				kept.AuthTime, kept.StepUpTime, kept.AuthMethod = before.AuthTime, before.StepUpTime, before.AuthMethod
				if after.ViaProvider != (tc.stepUp == access.MethodOIDC) {
					t.Errorf("ViaProvider = %t after a step-up by %s", after.ViaProvider, tc.stepUp)
				}
				kept.ViaProvider = before.ViaProvider
			}
			// Whoever has just proved the account's own secret makes this
			// browser a known one; the others leave that as it was.
			if b := browserOf(t, p.mem, is.DeviceCookie); (b != nil) != tc.remembers || b != nil && after.BrowserID != b.ID {
				t.Errorf("Session.BrowserID %q beside the cookie's browser %+v; want a remembered one: %t", after.BrowserID, b, tc.remembers)
			}
			if tc.remembers {
				kept.BrowserID = before.BrowserID
			}
			if !reflect.DeepEqual(withoutToken(kept), withoutToken(before)) {
				t.Errorf("rotated session = %+v, want %+v apart from its token and a step-up's times and AuthMethod", after, before)
			}
			if after.IdleCap != 30*time.Minute || after.AbsoluteCap != 12*time.Hour {
				t.Errorf("caps after the rotation = %v and %v, want 30m and 12h kept", after.IdleCap, after.AbsoluteCap)
			}
			if !reflect.DeepEqual(withoutToken(is.Session), withoutToken(after)) || !is.Session.TokenHash.Equal(after.TokenHash) {
				t.Errorf("Issued.Session = %+v, want the stored %+v", is.Session, after)
			}
		})
	}
}

// TestRotationNeedsALiveSession: a write that rotates its session refuses one
// whose lifetime ended while the write waited for the store, though the
// session is still stored: a key it handed out would outlive it.
func TestRotationNeedsALiveSession(t *testing.T) {
	t.Parallel()
	for name, write := range map[string]func(t *testing.T, w rotWorld) error{
		"key_minting": func(t *testing.T, w rotWorld) error {
			_, err := w.f.svc.CreateAPIKey(t.Context(), account.As(w.sess), w.alice.ID, account.NewKey{Label: "late@home", Rights: []string{"read"}})
			return err
		},
		"key_rotation": func(t *testing.T, w rotWorld) error {
			_, err := w.f.svc.RotateAPIKey(t.Context(), account.As(w.sess), w.key.Key.ID)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRotWorld(t, nil)
			w.fs.onUpdate(func(context.Context, int) { w.clock.add(25 * time.Hour) })
			if err := write(t, w); !errors.Is(err, account.ErrSessionGone) {
				t.Errorf("%s from an expired session = %v, want ErrSessionGone", name, err)
			}
			w.unchanged(t)
			if n := len(keysOf(t, w.f.mem, w.alice.ID)); n != 1 {
				t.Errorf("keys after the refusal = %d, want the one alice held", n)
			}
		})
	}
}

// withoutToken is s with no TokenHash, whose masked form differs between
// two reads of one hash; compare hashes with Hash.Equal.
func withoutToken(s access.Session) access.Session {
	s.TokenHash = access.Hash{}
	return s
}

// TestRotateRacingRevoke races a step-up's rotation of a session against
// RevokeSession of it, in both serial orders and concurrently: afterwards
// no token of that session authenticates and the store holds none.
func TestRotateRacingRevoke(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*pwFixture, access.Principal, masked.Secret, access.Principal) {
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		target, token := p.signedInVia(t, u, access.MethodPassword)
		other, _ := p.signedInVia(t, u, access.MethodPassword)
		return p, target, token, other
	}
	dead := func(t *testing.T, p *pwFixture, target access.Principal, tokens ...masked.Secret) {
		t.Helper()
		for _, tok := range tokens {
			if tok.IsZero() {
				continue
			}
			if _, err := p.authenticate(t.Context(), tok); err == nil {
				t.Error("a token of the revoked session still authenticates")
			}
		}
		if slices.Contains(sessionIDsOf(t, p.fixture, target.User.ID), target.SessionID) {
			t.Error("the revoked session is still stored")
		}
	}
	t.Run("revoke_first", func(t *testing.T) {
		t.Parallel()
		p, target, token, other := setup(t)
		if err := p.svc.RevokeSession(t.Context(), other, target.SessionID); err != nil {
			t.Fatalf("RevokeSession = %v", err)
		}
		is, err := p.stepUp(t.Context(), localClient, target, goodPassword)
		if !errors.Is(err, account.ErrSessionGone) {
			t.Errorf("a step-up of the revoked session = %v, want ErrSessionGone", err)
		}
		dead(t, p, target, token, is.Token)
	})
	t.Run("rotate_first", func(t *testing.T) {
		t.Parallel()
		p, target, token, other := setup(t)
		is, err := p.stepUp(t.Context(), localClient, target, goodPassword)
		if err != nil {
			t.Fatalf("StepUpPassword = %v", err)
		}
		if err := p.svc.RevokeSession(t.Context(), other, target.SessionID); err != nil {
			t.Fatalf("RevokeSession of the rotated session = %v", err)
		}
		dead(t, p, target, token, is.Token)
	})
	t.Run("concurrent", func(t *testing.T) {
		t.Parallel()
		for range 20 {
			p, target, token, other := setup(t)
			var (
				wg       sync.WaitGroup
				is       account.Issued
				rotErr   error
				revokErr error
			)
			wg.Go(func() { is, rotErr = p.stepUp(t.Context(), localClient, target, goodPassword) })
			wg.Go(func() { revokErr = p.svc.RevokeSession(t.Context(), other, target.SessionID) })
			wg.Wait()
			if revokErr != nil {
				t.Fatalf("RevokeSession = %v", revokErr)
			}
			if rotErr != nil && !errors.Is(rotErr, account.ErrSessionGone) {
				t.Fatalf("StepUpPassword = %v, want success or ErrSessionGone", rotErr)
			}
			dead(t, p, target, token, is.Token)
		}
	})
}
