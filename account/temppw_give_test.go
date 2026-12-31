package account_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// The user's words of 26 and 27 December: an admin gives a temporary password
// to somebody who forgot theirs, never to an owner, to another admin only as
// an owner, and the second factor stays.
func TestGiveTemporaryPassword(t *testing.T) {
	t.Parallel()
	manager := append(slices.Clone(userRights), access.RightUsers)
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
		"somebody_with_a_right_the_admin_has_not": {want: account.ErrPolicyRefused, reason: account.ReasonRightNotHeld, adapt: func(t *testing.T, f *sfFixture, who people) {
			who.admin.Rights = []string{"read", access.RightUsers} // alice may write too
			if err := f.mem.UpdateUser(t.Context(), who.admin); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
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
		"somebody_disabled": {want: account.ErrPolicyRefused, reason: account.ReasonNotEnabledUser, adapt: func(t *testing.T, f *sfFixture, who people) {
			who.alice.Enabled, who.alice.WaitingApproval = false, true
			if err := f.mem.UpdateUser(t.Context(), who.alice); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		"somebody_the_mode_sends_to_the_provider": {want: account.ErrSSOLinked, adapt: func(t *testing.T, f *sfFixture, who people) {
			linkIdentity(t, f.mem, who.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
			if err := f.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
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

// Whoever gave a temporary password knows it. So it works only while they
// could still give it, whatever has changed since for either of them, and at
// each of its two steps.
func TestATemporaryPasswordWorksWhileItsGiverMayGiveIt(t *testing.T) {
	t.Parallel()
	type people struct{ owner, ann, otto, alice *access.User }
	rights := func(names ...string) func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
		return func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
			_, err := f.svc.UpdateUser(t.Context(), by, u.ID, account.UserChange{Rights: &names})
			return err
		}
	}
	disable := func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
		_, err := f.svc.UpdateUser(t.Context(), by, u.ID, account.UserChange{Enabled: new(false)})
		return err
	}
	remove := func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
		return deleteUser(t.Context(), f.svc, by, u.ID)
	}
	ann, alice, otto := func(p people) *access.User { return p.ann }, func(p people) *access.User { return p.alice }, func(p people) *access.User { return p.otto }
	for name, tc := range map[string]struct {
		whose  func(people) *access.User
		change func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error
		works  bool
	}{
		"nothing":                                   {works: true},
		"the_holder_gets_a_right_the_giver_has":     {whose: alice, change: rights("read", "write"), works: true},
		"the_holder_gets_a_right_the_giver_has_not": {whose: alice, change: rights("read", access.RightAPIKeys)},
		"the_holder_manages_users":                  {whose: alice, change: rights("read", access.RightUsers)},
		"the_giver_is_disabled":                     {whose: ann, change: disable},
		"the_giver_is_deleted":                      {whose: ann, change: remove},
		"the_giver_no_longer_manages_users":         {whose: ann, change: rights("read", "write")},
		"the_giver_has_less_than_the_holder":        {whose: ann, change: rights(access.RightUsers)},
		"the_giver_was_off_and_is_on_again": {whose: ann, change: func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
			if err := disable(t, f, by, u); err != nil {
				return err
			}
			_, err := f.svc.UpdateUser(t.Context(), by, u.ID, account.UserChange{Enabled: new(true)})
			return err
		}},
		"the_giver_got_a_temporary_one": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			_, err := f.svc.SetTemporaryPassword(t.Context(), socket, u.ID, account.TemporaryPasswordOptions{})
			return err
		}},
		"the_giver_ended_the_other_sessions": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			return f.svc.RevokeOtherSessions(t.Context(), f.sessionPrincipal(t, u, time.Now()))
		}},
		"the_giver_ended_them_when_none_was_left": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			if _, err := f.mem.DeleteUserSessions(t.Context(), u.ID, ""); err != nil {
				return err
			}
			return f.svc.RevokeOtherSessions(t.Context(), f.sessionPrincipal(t, u, time.Now()))
		}},
		"the_giver_adds_an_authenticator_app": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			enrolTOTP(t, f, f.sessionPrincipal(t, u, time.Now()))
			return nil
		}},
		"the_giver_adds_a_passkey": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			pr := f.sessionPrincipal(t, u, time.Now())
			pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{})
			if err != nil {
				return err
			}
			_, err = f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options)))
			return err
		}},
		"the_giver_ended_their_own_session": {whose: ann, works: true, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			p := f.sessionPrincipal(t, u, time.Now())
			return f.svc.RevokeSession(t.Context(), p, p.SessionID)
		}},
		"the_giver_ended_one_session": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			return f.svc.RevokeSession(t.Context(), f.sessionPrincipal(t, u, time.Now()), f.sessionPrincipal(t, u, time.Now()).SessionID)
		}},
		"the_givers_link_is_removed": {whose: ann, change: func(t *testing.T, f *sfFixture, by access.Principal, u *access.User) error {
			linkIdentity(t, f.mem, u, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "ann"})
			return f.svc.AdminUnlinkOIDC(t.Context(), account.As(by), u.ID)
		}},
		"the_giver_signed_in_again": {whose: ann, works: true, change: func(t *testing.T, f *sfFixture, _ access.Principal, _ *access.User) error {
			_, err := completed(f.step1(t.Context(), clientAt(2), "ann@home", goodPassword))
			return err
		}},
		"the_giver_changed_their_password": {whose: ann, change: func(t *testing.T, f *sfFixture, _ access.Principal, u *access.User) error {
			_, err := f.setPassword(t.Context(), f.sessionPrincipal(t, u, time.Now()), goodPassword, newPassword)
			return err
		}},
		"another_admin_is_disabled": {whose: otto, change: disable, works: true},
	} {
		for _, begun := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: "_after_the_first_step"}[begun], func(t *testing.T) {
				t.Parallel()
				f := newSF(t, account.Rules{}, pwOptions{})
				user := func(name string, rights ...string) *access.User {
					u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
					u.Rights = rights
					if err := f.mem.UpdateUser(t.Context(), u); err != nil {
						t.Fatalf("UpdateUser: %v", err)
					}
					return u
				}
				who := people{
					owner: passwordOwner(t, f.pwFixture, "root@home"), ann: user("ann@home", "read", "write", access.RightUsers),
					otto: user("otto@home", "read", access.RightUsers), alice: user("alice@home", "read"),
				}
				iss, err := f.svc.GiveTemporaryPassword(t.Context(), f.sessionPrincipal(t, who.ann, time.Now()), who.alice.ID, false)
				if err != nil {
					t.Fatalf("GiveTemporaryPassword: %v", err)
				}
				first := func() (string, error) {
					out, err := f.step1(t.Context(), clientAt(1), "alice@home", iss.Password.Reveal())
					if err != nil {
						return "", err
					}
					return pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket.Reveal(), nil
				}
				var ticket string
				if begun {
					if ticket, err = first(); err != nil {
						t.Fatalf("the first step: %v", err)
					}
				}
				if tc.change != nil {
					if err := tc.change(t, f, f.sessionPrincipal(t, who.owner, time.Now()), tc.whose(who)); err != nil {
						t.Fatalf("the change: %v", err)
					}
				}
				if !begun {
					if ticket, err = first(); errors.Is(err, account.ErrInvalidCredentials) == tc.works {
						t.Fatalf("the first step = %v, want it to work: %t", err, tc.works)
					}
					if !tc.works {
						return
					}
				}
				_, err = f.svc.SetCredentialPassword(t.Context(), clientAt(1), masked.NewSecret(ticket), masked.NewSecret(newPassword), false)
				if (err == nil) != tc.works || err != nil && !errors.Is(err, access.ErrTokenInvalid) {
					t.Errorf("a new password = %v, want it set: %t", err, tc.works)
				}
			})
		}
	}
}

// An app that moves an admin to single sign-on closes their password, and with
// it what was given by whoever knew it, signed in still or not.
func TestATemporaryPasswordEndsWithTheMoveToSingleSignOn(t *testing.T) {
	t.Parallel()
	for name, signedOut := range map[string]bool{"signed_in": false, "signed_out": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			endsWithTheMove(t, signedOut)
		})
	}
}

func endsWithTheMove(t *testing.T, signedOut bool) {
	t.Helper()
	f, _, ann := adminLinkFixture(t, pwOptions{}, nil)
	storeMode(t, f.mem, account.SSOAlongside)
	ann.Rights = adminRights
	if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	iss, err := f.svc.GiveTemporaryPassword(t.Context(), f.sessionPrincipal(t, ann, time.Now()), bob.ID, false)
	if err != nil {
		t.Fatalf("GiveTemporaryPassword: %v", err)
	}
	if signedOut {
		if _, err := f.mem.DeleteUserSessions(t.Context(), ann.ID, ""); err != nil {
			t.Fatalf("DeleteUserSessions: %v", err)
		}
	}
	ann = storedUser(t, f.mem, ann.ID)
	linkIdentity(t, f.mem, ann, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "ann"})
	if err := f.svc.ApplySSO(t.Context(), socket, account.SSOForLinked); err != nil {
		t.Fatalf("ApplySSO: %v", err)
	}
	if _, err := f.step1(t.Context(), clientAt(1), "bob@home", iss.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("it afterwards = %v, want ErrInvalidCredentials", err)
	}
}

// An app that asks for a second factor from now on closes a password alone, and
// with it what was given by whoever knew one, signed in still or not.
func TestATemporaryPasswordEndsWithTheSecondFactorRule(t *testing.T) {
	t.Parallel()
	for name, signedOut := range map[string]bool{"signed_in": false, "signed_out": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			ann := passwordUser(t, f.mem, f.hasher, "ann@home", goodPassword)
			ann.Rights = adminRights
			if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
			if _, err := f.login(t.Context(), clientAt(2), "ann@home", goodPassword); err != nil {
				t.Fatalf("PasswordLogin: %v", err)
			}
			iss, err := f.svc.GiveTemporaryPassword(t.Context(), f.sessionPrincipal(t, ann, time.Now()), bob.ID, false)
			if err != nil {
				t.Fatalf("GiveTemporaryPassword: %v", err)
			}
			if signedOut {
				if _, err := f.mem.DeleteUserSessions(t.Context(), ann.ID, ""); err != nil {
					t.Fatalf("DeleteUserSessions: %v", err)
				}
			}
			_, other := twoFactorSession(t, f.fixture, bob)
			f.set(secondFactorOn(account.Rules{}))
			if _, err := f.authenticate(t.Context(), other); err != nil { // the request that applies the rule
				t.Fatalf("Authenticate: %v", err)
			}
			if _, err := f.step1(t.Context(), clientAt(1), "bob@home", iss.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("it afterwards = %v, want ErrInvalidCredentials", err)
			}
		})
	}
}

// A mode that closes nothing of an admin's ends nothing they gave.
func TestATemporaryPasswordOutlivesAModeThatClosesNothingMore(t *testing.T) {
	t.Parallel()
	f, _, ann := adminLinkFixture(t, pwOptions{}, nil)
	linkIdentity(t, f.mem, ann, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "ann"})
	storeMode(t, f.mem, account.SSOForLinked)
	ann = storedUser(t, f.mem, ann.ID)
	ann.Rights = adminRights
	if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	for _, mode := range []account.SSOMode{account.SSOOnly, account.SSOForLinked} {
		if err := f.svc.ApplySSO(t.Context(), socket, mode); err != nil {
			t.Fatalf("ApplySSO(%s): %v", mode, err)
		}
	}
	if got := storedUser(t, f.mem, ann.ID).GrantGeneration; got != ann.GrantGeneration {
		t.Errorf("GrantGeneration after both changes = %d, want %d as before", got, ann.GrantGeneration)
	}
}

// An app may offer the right to manage people again tomorrow.
func TestATemporaryPasswordEndsWhileTheAppOffersNoUsersRight(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{edit: func(c *account.Config) {
		c.Rights = slices.DeleteFunc(slices.Clone(c.Rights), func(r account.Right) bool { return r.Name == access.RightUsers })
	}})
	ann := mustUser(t, f.mem, "ann@home", []string{"read"})
	ann.Rights = append(ann.Rights, access.RightUsers)
	if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if err := f.svc.RevokeOtherSessions(t.Context(), f.sessionPrincipal(t, ann, time.Now())); err != nil {
		t.Fatalf("RevokeOtherSessions: %v", err)
	}
	if got := storedUser(t, f.mem, ann.ID).GrantGeneration; got <= ann.GrantGeneration {
		t.Errorf("GrantGeneration = %d, want it raised", got)
	}
}

// Whoever knows a temporary password has nothing once its holder was switched
// off and on again, unless the server gave it.
func TestATemporaryPasswordEndsWithADisable(t *testing.T) {
	t.Parallel()
	for _, server := range []bool{false, true} {
		t.Run(map[bool]string{false: "an_admins", true: "the_servers"}[server], func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			root := passwordOwner(t, f.pwFixture, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			owner := f.sessionPrincipal(t, root, time.Now())
			iss, err := f.svc.GiveTemporaryPassword(t.Context(), owner, alice.ID, false)
			if server {
				iss, err = f.svc.SetTemporaryPassword(t.Context(), socket, alice.ID, account.TemporaryPasswordOptions{})
			}
			if err != nil {
				t.Fatalf("the temporary password: %v", err)
			}
			for _, enabled := range []bool{false, true} {
				if _, err := f.svc.UpdateUser(t.Context(), owner, alice.ID, account.UserChange{Enabled: &enabled}); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			if _, err := f.step1(t.Context(), clientAt(1), "alice@home", iss.Password.Reveal()); (err == nil) != server {
				t.Errorf("it afterwards = %v, want it to work: %t", err, server)
			}
			if evs := eventsOf(f.events, account.EventTemporaryPasswordWithdrawn); (len(evs) == 0) != server {
				t.Errorf("withdrawn events = %+v, want one: %t", evs, !server)
			}
		})
	}
}

// An owner is never helped by an admin's temporary password, so somebody whose
// only way in it is cannot become one.
func TestATemporaryPasswordOfAnAdminMakesNoOwner(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	root := passwordOwner(t, f.pwFixture, "root@home")
	otto := passwordUser(t, f.mem, f.hasher, "otto@home", goodPassword)
	owner := f.sessionPrincipal(t, root, time.Now())
	if _, err := f.svc.UpdateUser(t.Context(), owner, otto.ID, account.UserChange{Rights: &adminRights}); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if _, err := f.svc.GiveTemporaryPassword(t.Context(), owner, otto.ID, false); err != nil {
		t.Fatalf("GiveTemporaryPassword: %v", err)
	}
	if _, err := f.svc.SetOwner(t.Context(), account.As(owner), otto.ID, true); reason(err) != account.ReasonOwnerNeedsBreakGlass {
		t.Errorf("SetOwner = %v, want owner_needs_break_glass", err)
	}
}
