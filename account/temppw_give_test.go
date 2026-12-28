package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// The user's words of 26 and 27 December: an admin gives a temporary password
// to somebody who forgot theirs, never to an owner, to another admin only as
// an owner, and the second factor stays.
func TestGiveTemporaryPassword(t *testing.T) {
	t.Parallel()
	manager := []string{"read", access.RightUsers}
	type people struct{ owner, admin, other, alice *access.User }
	setup := func(t *testing.T) (*sfFixture, people) {
		t.Helper()
		f := newSF(t, account.Rules{}, pwOptions{})
		user := func(name string, rights []string, owner bool) *access.User {
			u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
			u.Rights, u.Owner = rights, owner
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return u
		}
		return f, people{owner: user("root@home", adminRights, true), admin: user("ann@home", manager, false), other: user("otto@home", manager, false), alice: user("alice@home", userRights, false)}
	}
	now := time.Now
	t.Run("the_factor_stays_and_the_keys_go", func(t *testing.T) {
		t.Parallel()
		for _, keep := range []bool{false, true} {
			f, who := setup(t)
			secret := sealTOTP(t, f.mem, f.sealer, who.alice)
			key := f.keyPrincipal(t, who.alice, "read")
			own := f.sessionPrincipal(t, who.alice, now())
			iss, err := f.svc.GiveTemporaryPassword(t.Context(), f.sessionPrincipal(t, who.admin, now()), who.alice.ID, keep)
			if err != nil || iss.Password.IsZero() || time.Until(iss.ExpiresAt) > 24*time.Hour || time.Until(iss.ExpiresAt) < 23*time.Hour {
				t.Fatalf("GiveTemporaryPassword = %+v, %v; want a password for a day", iss, err)
			}
			if _, found, err := f.mem.SessionByHash(t.Context(), own.SessionTokenHash()); err != nil || found {
				t.Errorf("alice's session after it: %t, %v; want it ended", found, err)
			}
			if _, found, err := f.mem.APIKeyByHash(t.Context(), key.KeyHash()); err != nil || found != keep {
				t.Errorf("keep %t: alice's key is there %t, %v", keep, found, err)
			}
			out, err := f.step1(t.Context(), clientAt(1), "alice@home", iss.Password.Reveal())
			if err != nil || out.Pending == nil || out.Pending.Next != account.NextSecondFactor {
				t.Fatalf("the temporary password at the sign-in = %+v, %v; want her second factor asked", out, err)
			}
			if out, err = f.svc.SignInWithCode(t.Context(), clientAt(1), out.Pending.Ticket, codeNow(secret)); err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
				t.Errorf("after the code = %+v, %v; want a password of her own asked", out, err)
			}
		}
	})
	for name, tc := range map[string]struct {
		actor  func(t *testing.T, f *sfFixture, who people) access.Principal
		target func(who people) *access.User
		adapt  func(t *testing.T, f *sfFixture, who people)
		want   error
		reason string // of a *PolicyError
	}{
		"an_owner_by_an_admin": {target: func(who people) *access.User { return who.owner }, want: account.ErrPolicyRefused, reason: account.ReasonOwnerTarget},
		"an_owner_by_themselves": {
			actor: func(t *testing.T, f *sfFixture, who people) access.Principal {
				return f.sessionPrincipal(t, who.owner, now())
			},
			target: func(who people) *access.User { return who.owner }, want: account.ErrPolicyRefused, reason: account.ReasonOutOfBandOnly,
		},
		"another_admin_by_an_admin": {target: func(who people) *access.User { return who.other }, want: account.ErrPolicyRefused, reason: account.ReasonAdminTarget},
		"themselves":                {target: func(who people) *access.User { return who.admin }, want: account.ErrPolicyRefused, reason: account.ReasonAdminTarget},
		"another_admin_by_an_owner": {
			actor: func(t *testing.T, f *sfFixture, who people) access.Principal {
				return f.sessionPrincipal(t, who.owner, now())
			},
			target: func(who people) *access.User { return who.other },
		},
		"by_somebody_without_the_right": {
			actor: func(t *testing.T, f *sfFixture, who people) access.Principal {
				return f.sessionPrincipal(t, who.alice, now())
			},
			want: account.ErrPolicyRefused, reason: account.ReasonRightRequired,
		},
		"by_a_key": {
			actor: func(t *testing.T, f *sfFixture, who people) access.Principal {
				return f.keyPrincipal(t, who.owner, access.RightUsers)
			},
			want: account.ErrSessionRequired,
		},
		"by_an_old_sign_in": {
			actor: func(t *testing.T, f *sfFixture, who people) access.Principal {
				return f.sessionPrincipal(t, who.admin, now().Add(-11*time.Minute))
			},
			want: access.ErrRecentAuthRequired,
		},
		"somebody_of_single_sign_on": {want: account.ErrSSOLinked, adapt: func(t *testing.T, f *sfFixture, who people) {
			linkIdentity(t, f.mem, who.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
		}},
		"a_dormant_password": {want: account.ErrSSOOnly, adapt: func(t *testing.T, f *sfFixture, _ people) {
			if err := f.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, who := setup(t)
			if tc.adapt != nil {
				tc.adapt(t, f, who)
			}
			actor := func() access.Principal { return f.sessionPrincipal(t, who.admin, now()) }
			if tc.actor != nil {
				actor = func() access.Principal { return tc.actor(t, f, who) }
			}
			target := who.alice
			if tc.target != nil {
				target = tc.target(who)
			}
			_, err := f.svc.GiveTemporaryPassword(t.Context(), actor(), target.ID, false)
			if !errors.Is(err, tc.want) || tc.reason != "" && reason(err) != tc.reason {
				t.Errorf("GiveTemporaryPassword = %v, want %v %s", err, tc.want, tc.reason)
			}
			_, held, err := f.mem.TemporaryPasswordByUserID(t.Context(), target.ID)
			if err != nil || held != (tc.want == nil) {
				t.Errorf("a temporary password is there: %t, %v; want %t", held, err, tc.want == nil)
			}
			if u := storedUser(t, f.mem, target.ID); u.PasswordHash.IsZero() != (tc.want == nil) {
				t.Errorf("the password they had is gone: %t, want %t", u.PasswordHash.IsZero(), tc.want == nil)
			}
		})
	}
}
