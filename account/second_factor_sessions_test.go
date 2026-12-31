package account_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// secondFactorOn is the second-factor rule on, as an app's settings save
// turns it.
func secondFactorOn(r account.Rules) account.Rules {
	r.RequireSecondFactor, r.HTTPSOrigin = true, testHTTPSOrigin
	return r
}

// sessionExpiredByRule fails t unless err is the refusal of a session
// whose sign-in proved no second factor while the rule holds.
func sessionExpiredByRule(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, access.ErrSessionExpired) || failreason.Of(err) != failreason.SecondFactorRule {
		t.Errorf("%s = %v (reason %q), want ErrSessionExpired with reason second_factor_rule", what, err, failreason.Of(err))
	}
}

// onlySessionOf is u's one stored session.
func onlySessionOf(t *testing.T, s account.Store, u *access.User) access.Session {
	t.Helper()
	ss := sessionsOf(t, s, u.ID)
	if len(ss) != 1 {
		t.Fatalf("%s holds %d sessions, want 1", u.Username, len(ss))
	}
	return ss[0]
}

// TestSessionRecordsMultiFactor: NIST SP 800-63B-4 sec. 2.2.3 (AAL2 is two
// factors, or a multi-factor authenticator) and the standard's rule 1.4. A
// session records whether its sign-in proved two factors: a password with
// a second step or an enrolment, and every single sign-on, whatever
// RequireSecondFactor says; a step-up keeps the record of the sign-in.
func TestSessionRecordsMultiFactor(t *testing.T) {
	t.Parallel()
	t.Run("password_then_code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		step1, err := f.step1(t.Context(), localClient, "alice@home", goodPassword)
		p := pending(t, step1, err, account.NextSecondFactor, access.MethodTOTP)
		out, err := f.svc.SignInWithCode(t.Context(), localClient, p.Ticket, codeNow(secret))
		in := requireSignedIn(t, out, err, u.ID)
		if !in.Session.MultiFactor || !onlySessionOf(t, f.mem, u).MultiFactor {
			t.Error("a password and a code made a session that did not prove two factors")
		}
	})
	t.Run("password_then_passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorOn(account.Rules{}), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		step1, err := f.step1(t.Context(), localClient, "alice@home", goodPassword)
		p := pending(t, step1, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode)
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), localClient, p.Ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		out, err := f.svc.SecondFactorPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
		in := requireSignedIn(t, out, err, u.ID)
		if !storedSession(t, f.mem, u.ID, in.Session.ID).MultiFactor {
			t.Error("a password and a passkey made a session that did not prove two factors")
		}
	})
	t.Run("password_then_enrolment", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorOn(account.Rules{}), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		c := localClient
		c.Device = f.knownDevice("alice@home")
		step1, err := f.step1(t.Context(), c, "alice@home", goodPassword)
		p := pending(t, step1, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		if _, _, err := pendingEnrolTOTP(t, f, c, p.Ticket); err != nil {
			t.Fatalf("PendingTOTPFinish = %v", err)
		}
		if !onlySessionOf(t, f.mem, u).MultiFactor {
			t.Error("a password and an enrolled code made a session that did not prove two factors")
		}
	})
	t.Run("password_alone", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		if _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		if onlySessionOf(t, p.mem, u).MultiFactor {
			t.Error("a password alone made a session that proved two factors")
		}
	})
	// Whoever comes through single sign-on has the provider's second factor, so
	// each of its flows counts as two, the rule on or off, whatever the token says.
	for name, rules := range map[string]func() account.Rules{
		"rule_on":  rulesWith(func(r *account.Rules) { *r = secondFactorOn(*r) }),
		"rule_off": rulesWith(func(*account.Rules) {}),
	} {
		passwordOnly := claimIdP("amr", `["pwd"]`)
		t.Run("sso_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, passwordOnly), pwOptions{rules: rules})
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			linkIdentity(t, f.mem, alice, f.rig.identity())
			out, err := f.complete(t, localClient, f.signInFlow(t))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("callback = %+v, %v; want signed in", out, err)
			}
			if !onlySessionOf(t, f.mem, alice).MultiFactor || !out.SignedIn.Session.MultiFactor {
				t.Error("a single sign-on made a session that does not count as two factors")
			}
		})
		t.Run("sso_invite_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, passwordOnly), pwOptions{rules: rules})
			mustOwner(t, f.mem, "owner@home")
			out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, userRights, nil)))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("invite callback = %+v, %v; want signed in", out, err)
			}
			if !onlySessionOf(t, f.mem, out.SignedIn.User).MultiFactor {
				t.Error("an invite accepted by single sign-on made a session that does not count as two factors")
			}
		})
		t.Run("sso_pending_create_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: func() account.Rules {
				r := rules()
				r.Provisioning.Enabled, r.Provisioning.Rights = true, userRights
				return r
			}})
			mustOwner(t, f.mem, "owner@home")
			in, _, err := createPending(t, f.svc, localClient, pendingWith(t, f.svc, f.rig.identity(), nil, access.Principal{}), "carol@home")
			if err != nil || in.User == nil {
				t.Fatalf("CreatePendingOIDC = %v, want the account", err)
			}
			if !onlySessionOf(t, f.mem, in.User).MultiFactor {
				t.Error("an account made by single sign-on got a session that does not count as two factors")
			}
		})
		t.Run("sso_admin_link_"+name, func(t *testing.T) {
			t.Parallel()
			f, _, alice := adminLinkFixture(t, pwOptions{rules: rules}, nil)
			issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
			id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
			if err := f.adminLink(t, localClient, pendingWith(t, f.svc, id, nil, access.Principal{}), "alice@home", issued.Password.Reveal()); err != nil {
				t.Fatalf("LinkPendingOIDCByAdmin = %v", err)
			}
			if !onlySessionOf(t, f.mem, alice).MultiFactor {
				t.Error("an admin link made a session that does not count as two factors")
			}
		})
	}
	// A step-up rotates the session and keeps its record either way.
	t.Run("step_ups_keep_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		for _, proved := range []bool{true, false} {
			now := time.Now()
			sess := access.Session{ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now}
			p, _ := f.principalOf(t, &sess)
			if !proved {
				next := storedSession(t, f.mem, u.ID, sess.ID)
				next.MultiFactor = false
				if err := f.mem.RotateSession(t.Context(), account.Rotation{ID: sess.ID, UserID: u.ID, Next: next}); err != nil {
					t.Fatalf("RotateSession: %v", err)
				}
			}
			steps := map[string]func(access.Principal) (account.Issued, error){
				"code": func(p access.Principal) (account.Issued, error) {
					return f.svc.StepUpCode(t.Context(), clientAt(1), p, codeAt(secret, f.now()))
				},
				"passkey": func(p access.Principal) (account.Issued, error) { return f.stepUpPasskey(t, clientAt(1), p, dev) },
			}
			for _, name := range []string{"passkey", "code"} {
				f.nextStep()
				is, err := steps[name](p)
				if err != nil {
					t.Fatalf("step-up by %s of a session that proved %t = %v", name, proved, err)
				}
				if got := storedSession(t, f.mem, u.ID, sess.ID).MultiFactor; got != proved || is.Session.MultiFactor != proved {
					t.Errorf("after a step-up by %s, MultiFactor stored %t, answered %t, want the sign-in's %t", name, got, is.Session.MultiFactor, proved)
				}
				p = f.principal(t, is.Token)
			}
		}
	})
}

// twoFactorSession stores a live session of u's whose sign-in proved two
// factors and returns its ID and token.
func twoFactorSession(t *testing.T, f *fixture, u *access.User) (string, masked.Secret) {
	t.Helper()
	now := time.Now()
	p, token := f.principalOf(t, &access.Session{ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now})
	return p.SessionID, token
}

// TestRuleOnEndsWeakSessions: the standard's rule 1.4 ("Turning it on MUST
// end every session that did not meet it, in the same save") and ASVS 5.0
// V7.4.1 (a terminated session cannot be used again). The verification
// that meets the rule turned on applies it in one write that deletes every
// session whose sign-in proved no second factor, journalling one
// user_sessions_revoked entry per user with the detail second_factor_rule
// and no actor, so turning the rule off again restores none.
func TestRuleOnEndsWeakSessions(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	carol := passwordUser(t, f.mem, f.hasher, "carol@home", goodPassword)
	weak := map[int64][]string{}
	var tokens []masked.Secret
	for _, u := range []*access.User{alice, alice, bob} {
		in, err := f.login(t.Context(), localClient, u.Username, goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin(%s) = %v", u.Username, err)
		}
		weak[u.ID] = append(weak[u.ID], in.Session.ID)
		tokens = append(tokens, in.Token)
	}
	proved, provedToken := twoFactorSession(t, f.fixture, alice)
	kept, keptToken := twoFactorSession(t, f.fixture, carol)
	f.set(secondFactorOn(account.Rules{}))
	if _, err := f.authenticate(t.Context(), keptToken); err != nil {
		t.Fatalf("Authenticate of a session that proved two factors = %v, want it", err)
	}
	for _, u := range []*access.User{alice, bob, carol} {
		var want []string
		switch u {
		case alice:
			want = []string{proved}
		case carol:
			want = []string{kept}
		}
		if got := sessionIDsOf(t, f.fixture, u.ID); !slices.Equal(got, want) {
			t.Errorf("%s's sessions right after the verification that met the rule = %v, want %v", u.Username, got, want)
		}
	}
	var entries []account.LogEntry
	for _, e := range logOf(t, f.mem) {
		if e.Event.Kind == account.EventUserSessionsRevoked {
			entries = append(entries, e)
		}
	}
	if len(entries) != 2 {
		t.Fatalf("user_sessions_revoked entries = %d, want one for alice and one for bob", len(entries))
	}
	for _, e := range entries {
		ids := slices.Sorted(slices.Values(e.Event.SessionIDs))
		want := slices.Sorted(slices.Values(weak[e.Event.UserID]))
		if e.Detail != account.LogDetailSecondFactorRule || !slices.Equal(ids, want) || e.Event.Actor != (account.EventActor{}) {
			t.Errorf("entry %+v (detail %q), want user %d's %v with detail second_factor_rule and no actor", e.Event, e.Detail, e.Event.UserID, want)
		}
	}
	if p, set := storedPolicy(t, f.fixture); !set || !p.RequireSecondFactor {
		t.Errorf("the stored policy = %+v (set %t), want the rule on", p, set)
	}
	// A weak session the store holds while the rule is applied, as a
	// restored backup brings back, is refused where it is verified.
	restored, hash := access.GenerateSessionToken()
	now := time.Now()
	if err := f.mem.CreateSession(t.Context(), &access.Session{ID: newSessionID(t), TokenHash: hash, UserID: bob.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, err := f.authenticate(t.Context(), restored)
	sessionExpiredByRule(t, "Authenticate of a restored password-only session under the applied rule", err)
	f.set(account.Rules{})
	for i, token := range tokens {
		if _, err := f.authenticate(t.Context(), token); err == nil {
			t.Errorf("Authenticate of ended session %d with the rule off again = nil, want it refused", i)
		}
	}
	if _, err := f.authenticate(t.Context(), provedToken); err != nil {
		t.Errorf("Authenticate of the two-factor session with the rule off = %v, want it", err)
	}
}

// The standard's rule 1.4: whoever comes from the provider has no second factor
// of the app's own, so the rule turned on ends none of their sessions and holds
// no sign-in back.
func TestRuleOnLeavesSingleSignOn(t *testing.T) {
	t.Parallel()
	live := newLiveRules(account.Rules{HTTPSOrigin: testHTTPSOrigin})
	f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", `["pwd"]`)), pwOptions{rules: live.get})
	alice := passwordUser(t, f.mem, nil, "alice@home", goodPassword)
	linkIdentity(t, f.mem, alice, f.rig.identity())
	before, err := f.complete(t, localClient, f.signInFlow(t))
	if err != nil || before.Kind != account.OutcomeSignedIn {
		t.Fatalf("callback = %+v, %v; want signed in", before, err)
	}
	passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	weak, err := f.login(t.Context(), localClient, "bob@home", goodPassword)
	if err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	live.edit(func(r *account.Rules) { *r = secondFactorOn(*r) })
	if _, err := f.authenticate(t.Context(), before.SignedIn.Token); err != nil {
		t.Errorf("Authenticate of a single sign-on session once the rule is on = %v, want it", err)
	}
	if p, set := storedPolicy(t, f.fixture); !set || !p.RequireSecondFactor {
		t.Fatalf("the stored policy = %+v (set %t), want the rule applied", p, set)
	}
	if _, err := f.authenticate(t.Context(), weak.Token); err == nil {
		t.Error("the session of a password alone outlived the rule")
	}
	if after, err := f.complete(t, localClient, f.signInFlow(t)); err != nil || after.Kind != account.OutcomeSignedIn {
		t.Errorf("a single sign-on under the rule = %+v, %v; want signed in", after, err)
	}
}

// TestSignInBegunBeforeTheRuleMeetsIt: the standard's rule 1.4 ("a sign-in,
// enrolment or step-up begun before the save MUST meet the setting before
// it yields a usable session"). A password sign-in whose password verified
// before the rule applied, and that commits after, stores no session and
// answers ErrSecondFactorRequired; its correct password counts no failure
// (ratelimit.Reservation.Cancel), so turning the rule off again signs the
// user in at once.
func TestSignInBegunBeforeTheRuleMeetsIt(t *testing.T) {
	t.Parallel()
	var (
		f     *sfFixture
		armed atomic.Bool
		other masked.Secret
	)
	o := pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }}
	o.hooks.AfterVerify = func(ctx context.Context) {
		if !armed.CompareAndSwap(true, false) {
			return
		}
		f.set(secondFactorOn(account.Rules{}))
		if _, err := f.authenticate(ctx, other); err != nil {
			t.Errorf("the verification that applies the rule = %v, want it", err)
		}
	}
	f = newSF(t, account.Rules{}, o)
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	_, other = twoFactorSession(t, f.fixture, mustUser(t, f.mem, "root@home", adminRights))
	armed.Store(true)
	_, err := f.login(t.Context(), localClient, "alice@home", goodPassword)
	if !errors.Is(err, account.ErrSecondFactorRequired) {
		t.Fatalf("the sign-in the rule met while it ran = %v, want ErrSecondFactorRequired", err)
	}
	if p, set := storedPolicy(t, f.fixture); !set || !p.RequireSecondFactor {
		t.Fatalf("the stored policy = %+v (set %t), want the rule on", p, set)
	}
	if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
		t.Errorf("alice's sessions after the refused sign-in = %d, want none", n)
	}
	f.set(account.Rules{})
	if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
		t.Errorf("alice's sessions once the rule is off again = %d, want none", n)
	}
	if _, err := f.login(t.Context(), localClient, "alice@home", goodPassword); err != nil {
		t.Errorf("alice's sign-in with the rule off again = %v, want it: the refused sign-in counted a failure", err)
	}
}
