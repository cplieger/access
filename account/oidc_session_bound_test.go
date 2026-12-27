package account_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// The security standard's rule 2.5 and OpenID Connect Core 1.0 §2
// (auth_time): a session single sign-on creates lives at most 24 hours from
// the provider sign-in it verified, whatever longer absolute timeout or
// Rules.SessionCaps the app sets, and keeps that bound through a code's
// step-up; a lower SessionCaps limit still wins, and a password session
// keeps the timeout.
func TestSSOSessionAbsoluteDeadline24h(t *testing.T) {
	t.Parallel()
	month := access.SessionTimeouts{Idle: 30 * 24 * time.Hour, Absolute: 30 * 24 * time.Hour}
	const providerAge = 2 * time.Hour
	// signedIn is alice, linked and holding a TOTP, signed in through the
	// provider providerAge after her provider sign-in, under caps.
	signedIn := func(t *testing.T, caps time.Duration) (*oidcFixture, *access.User, []byte, account.SignedIn) {
		t.Helper()
		sealer := access.NewEphemeralSealer()
		o := pwOptions{
			rules: rulesWith(func(r *account.Rules) {
				r.SessionCaps = func(context.Context, account.Client, access.Method) (time.Duration, time.Duration) { return 0, caps }
			}),
			timeouts: func() access.SessionTimeouts { return month },
			edit:     func(c *account.Config) { c.TOTP = account.TOTPConfig{Sealer: sealer, Issuer: testIssuer} },
		}
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{AuthTimeOffset: -providerAge}), o)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		secret := sealTOTP(t, f.mem, sealer, u)
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		return f, u, secret, out.SignedIn
	}
	absolute := func(s *access.Session) time.Time {
		_, abs := access.SessionDeadlines(s, month)
		return abs
	}
	for name, tc := range map[string]struct {
		caps time.Duration
		want func(s *access.Session) time.Time
	}{
		"no_caps":         {want: func(s *access.Session) time.Time { return s.AuthTime.Add(24 * time.Hour) }},
		"caps_above_24h":  {caps: 48 * time.Hour, want: func(s *access.Session) time.Time { return s.AuthTime.Add(24 * time.Hour) }},
		"caps_lower_kept": {caps: time.Hour, want: func(s *access.Session) time.Time { return s.CreatedAt.Add(time.Hour) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, u, _, in := signedIn(t, tc.caps)
			s := storedSession(t, f.mem, u.ID, in.Session.ID)
			if got, want := absolute(&s), tc.want(&s); !got.Equal(want) {
				t.Errorf("absolute deadline %v, want %v (provider sign-in %v, created %v)", got, want, s.AuthTime, s.CreatedAt)
			}
			if err := access.ValidateSession(&s, month, s.AuthTime.Add(24*time.Hour+time.Second)); !errors.Is(err, access.ErrSessionExpired) {
				t.Errorf("ValidateSession 24h1s after the provider sign-in = %v, want ErrSessionExpired", err)
			}
		})
	}
	t.Run("kept_through_code_step_up", func(t *testing.T) {
		t.Parallel()
		f, u, secret, in := signedIn(t, 0)
		before := storedSession(t, f.mem, u.ID, in.Session.ID)
		pr, err := f.authenticate(t.Context(), in.Token)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if _, err := f.svc.StepUpCode(t.Context(), localClient, pr, codeNow(secret)); err != nil {
			t.Fatalf("StepUpCode = %v", err)
		}
		after := storedSession(t, f.mem, u.ID, in.Session.ID)
		if after.AuthMethod != access.MethodTOTP || !absolute(&after).Equal(before.AuthTime.Add(24*time.Hour)) {
			t.Errorf("after the step-up: method %s, absolute deadline %v; want totp and %v", after.AuthMethod, absolute(&after), before.AuthTime.Add(24*time.Hour))
		}
	})
	t.Run("password_session_keeps_the_timeout", func(t *testing.T) {
		t.Parallel()
		f, _, _, _ := signedIn(t, 0)
		u := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		in, err := f.login(t.Context(), localClient, "bob", goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		s := storedSession(t, f.mem, u.ID, in.Session.ID)
		if got := absolute(&s); !got.Equal(s.CreatedAt.Add(month.Absolute)) {
			t.Errorf("password session's absolute deadline %v, want the 30-day timeout from %v", got, s.CreatedAt)
		}
	})
}
