package account_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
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
// a second step or an enrolment, and a single sign-on carrying
// Rules.OIDCMultiFactor's evidence, whatever RequireSecondFactor says; a
// step-up keeps the record of the sign-in.
func TestSessionRecordsMultiFactor(t *testing.T) {
	t.Parallel()
	t.Run("password_then_code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		step1, err := f.step1(t.Context(), localClient, "alice", goodPassword)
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
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		step1, err := f.step1(t.Context(), localClient, "alice", goodPassword)
		p := pending(t, step1, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode)
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), localClient, p.Ticket, f.origin)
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
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		c := localClient
		c.Device = f.knownDevice("alice")
		step1, err := f.step1(t.Context(), c, "alice", goodPassword)
		p := pending(t, step1, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		if _, _, err := pendingEnrolTOTP(t, f, c, p.Ticket); err != nil {
			t.Fatalf("PendingTOTPFinish = %v", err)
		}
		if !onlySessionOf(t, f.mem, u).MultiFactor {
			t.Error("a password and an enrolled code made a session that did not prove two factors")
		}
	})
	t.Run("temporary_password_then_passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		in, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
		if err != nil {
			t.Fatalf("SetCredentialPasskeyFinish = %v", err)
		}
		if !in.Session.MultiFactor || !storedSession(t, f.mem, alice.ID, in.Session.ID).MultiFactor {
			t.Error("a passkey set in place of a temporary password made a session that did not prove two factors")
		}
	})
	t.Run("password_alone", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		if _, err := p.login(t.Context(), localClient, "alice", goodPassword); err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		if onlySessionOf(t, p.mem, u).MultiFactor {
			t.Error("a password alone made a session that proved two factors")
		}
	})
	for name, tc := range map[string]struct {
		rules func() account.Rules
		amr   string
		want  bool
	}{
		"sso_evidence_rule_on": {rules: mfaRules("amr", "mfa"), amr: `["pwd","mfa"]`, want: true},
		"sso_evidence_rule_off": {rules: rulesWith(func(r *account.Rules) {
			r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
		}), amr: `["mfa"]`, want: true},
		"sso_password_rule_off": {rules: rulesWith(func(r *account.Rules) {
			r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
		}), amr: `["pwd"]`},
		"sso_no_claim_named_off": {rules: rulesWith(func(*account.Rules) {}), amr: `["mfa"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", tc.amr)), pwOptions{rules: tc.rules})
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			linkIdentity(t, f.mem, alice, f.rig.identity())
			out, err := f.complete(t, localClient, f.signInFlow(t))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("callback = %+v, %v; want signed in", out, err)
			}
			if got := onlySessionOf(t, f.mem, alice).MultiFactor; got != tc.want || out.SignedIn.Session.MultiFactor != tc.want {
				t.Errorf("single sign-on with amr %s: stored MultiFactor %t, answered %t, want %t", tc.amr, got, out.SignedIn.Session.MultiFactor, tc.want)
			}
		})
	}
	// The invite, the pending creation and the admin link record the
	// evidence their commit read, the rule on or off.
	flows := map[string]struct {
		rules func() account.Rules
		amr   []string
		want  bool
	}{
		"evidence_rule_on": {rules: mfaRules("amr", "mfa"), amr: []string{"mfa"}, want: true},
		"password_rule_off": {rules: rulesWith(func(r *account.Rules) {
			r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
		}), amr: []string{"pwd"}},
	}
	for name, tc := range flows {
		amrJSON := `["` + strings.Join(tc.amr, `","`) + `"]`
		t.Run("sso_invite_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", amrJSON)), pwOptions{rules: tc.rules})
			mustOwner(t, f.mem, "owner")
			out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil)))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("invite callback = %+v, %v; want signed in", out, err)
			}
			if got := onlySessionOf(t, f.mem, out.SignedIn.User).MultiFactor; got != tc.want {
				t.Errorf("an invite accepted with amr %v: MultiFactor %t, want %t", tc.amr, got, tc.want)
			}
		})
		t.Run("sso_pending_create_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: func() account.Rules {
				r := tc.rules()
				r.Provisioning.Enabled = true
				return r
			}})
			mustOwner(t, f.mem, "owner")
			cookie := pendingWith(t, f.svc, f.rig.identity(), map[string][]string{"amr": tc.amr}, access.Principal{})
			in, _, err := createPending(t, f.svc, localClient, cookie, "carol")
			if err != nil || in.User == nil {
				t.Fatalf("CreatePendingOIDC = %v, want the account", err)
			}
			if got := onlySessionOf(t, f.mem, in.User).MultiFactor; got != tc.want {
				t.Errorf("a pending creation carrying amr %v: MultiFactor %t, want %t", tc.amr, got, tc.want)
			}
		})
		t.Run("sso_admin_link_"+name, func(t *testing.T) {
			t.Parallel()
			f, _, alice := adminLinkFixture(t, pwOptions{rules: tc.rules}, nil)
			issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
			id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
			if err := f.adminLink(t, localClient, pendingWith(t, f.svc, id, map[string][]string{"amr": tc.amr}, access.Principal{}), "alice", issued.Password.Reveal()); err != nil {
				t.Fatalf("LinkPendingOIDCByAdmin = %v", err)
			}
			if got := onlySessionOf(t, f.mem, alice).MultiFactor; got != tc.want {
				t.Errorf("an admin link carrying amr %v: MultiFactor %t, want %t", tc.amr, got, tc.want)
			}
		})
	}
	// A step-up rotates the session and keeps its record either way.
	t.Run("step_ups_keep_it", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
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

// TestRuleOnRefusesWeakSessions: the standard's rule 1.4 and NIST
// SP 800-63B-4 sec. 2.2.3. From the moment Config.Rules answers the
// second-factor rule on, with no new Service, a session whose sign-in proved
// no second factor no longer authenticates, one that did still does, and
// turning the rule off admits one the sweep has not ended.
func TestRuleOnRefusesWeakSessions(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, bob)
	weak, err := f.login(t.Context(), localClient, "alice", goodPassword)
	if err != nil {
		t.Fatalf("alice's password sign-in = %v", err)
	}
	// Bob's sign-in began under the old rule: its second step reads the
	// rule in force when it completes.
	step1, err := f.step1(t.Context(), localClient, "bob", goodPassword)
	p := pending(t, step1, err, account.NextSecondFactor, access.MethodTOTP)
	f.set(secondFactorOn(account.Rules{}))
	code, err := f.svc.SignInWithCode(t.Context(), localClient, p.Ticket, codeNow(secret))
	strong := requireSignedIn(t, code, err, bob.ID)
	_, err = f.authenticate(t.Context(), weak.Token)
	sessionExpiredByRule(t, "Authenticate of a password-only session under the rule", err)
	if _, err := f.authenticate(t.Context(), strong.Token); err != nil {
		t.Errorf("Authenticate of a session that proved two factors = %v, want it", err)
	}
	if len(sessionsOf(t, f.mem, alice.ID)) != 1 {
		t.Error("the verifier deleted the refused session, want it left to the sweep")
	}
	f.set(account.Rules{})
	if _, err := f.authenticate(t.Context(), weak.Token); err != nil {
		t.Errorf("Authenticate of the unswept session with the rule off = %v, want it", err)
	}
}

// TestSweepEndsWeakSessions: the standard's rule 1.4 and ASVS 5.0 7.4.3
// (sessions end when their authentication no longer suffices). While the
// rule is on, the sweep deletes every session whose sign-in proved no second
// factor, in one Update per user, each journalling user_sessions_revoked
// with the detail second_factor_rule; with the rule off it deletes none.
func TestSweepEndsWeakSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSF(t, account.Rules{}, pwOptions{edit: withInterval})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		carol := passwordUser(t, f.mem, f.hasher, "carol", goodPassword)
		weak := map[int64][]string{}
		for _, u := range []*access.User{alice, alice, bob} {
			in, err := f.login(t.Context(), localClient, u.Username, goodPassword)
			if err != nil {
				t.Fatalf("PasswordLogin(%s) = %v", u.Username, err)
			}
			weak[u.ID] = append(weak[u.ID], in.Session.ID)
		}
		proved := f.sessionPrincipal(t, alice, time.Now())
		kept := f.sessionPrincipal(t, carol, time.Now())
		tick()
		if n := len(sessionsOf(t, f.mem, alice.ID)) + len(sessionsOf(t, f.mem, bob.ID)); n != 4 {
			t.Fatalf("sessions after a sweep with the rule off = %d, want all 4", n)
		}
		f.set(secondFactorOn(account.Rules{}))
		tick()
		for _, u := range []*access.User{alice, bob, carol} {
			var want []string
			switch u {
			case alice:
				want = []string{proved.SessionID}
			case carol:
				want = []string{kept.SessionID}
			}
			if got := sessionIDsOf(t, f.fixture, u.ID); !slices.Equal(got, want) {
				t.Errorf("%s's sessions after a sweep under the rule = %v, want %v", u.Username, got, want)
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
	})
}

// TestRaisedLimitNeverRevives: the standard's rule 2.4 and ASVS 5.0 7.3.1
// and 7.3.2 (the idle and absolute limits end a session, and a session past
// one is never used again). A session keeps the timeouts in force at its
// creation as its own limits: raising a timeout never revives a session
// already past the old one, and lowering one applies to every session at
// once.
func TestRaisedLimitNeverRevives(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                string
		idle, absolute      time.Duration // the timeouts at creation
		after               time.Duration // the session's age, never used since
		raiseIdle, raiseAbs time.Duration // the timeouts then
		admit               bool
	}{
		{name: "idle_raised", idle: time.Hour, absolute: 24 * time.Hour, after: 90 * time.Minute, raiseIdle: 2 * time.Hour, raiseAbs: 24 * time.Hour},
		{name: "absolute_raised", idle: 48 * time.Hour, absolute: 24 * time.Hour, after: 25 * time.Hour, raiseIdle: 48 * time.Hour, raiseAbs: 48 * time.Hour},
		{name: "idle_lowered", idle: 2 * time.Hour, absolute: 24 * time.Hour, after: 90 * time.Minute, raiseIdle: time.Hour, raiseAbs: 24 * time.Hour},
		{name: "absolute_lowered", idle: 48 * time.Hour, absolute: 48 * time.Hour, after: 25 * time.Hour, raiseIdle: 48 * time.Hour, raiseAbs: 24 * time.Hour},
		{name: "within_both", idle: time.Hour, absolute: 24 * time.Hour, after: 30 * time.Minute, raiseIdle: 2 * time.Hour, raiseAbs: 48 * time.Hour, admit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := newTimeoutSource(tc.idle, tc.absolute)
			p := newPW(t, pwOptions{timeouts: src.get})
			passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
			in, err := p.login(t.Context(), localClient, "alice", goodPassword)
			if err != nil {
				t.Fatalf("PasswordLogin = %v", err)
			}
			src.set(tc.raiseIdle, tc.raiseAbs)
			stored := storedSession(t, p.mem, in.User.ID, in.Session.ID)
			err = access.ValidateSession(&stored, p.authn.Timeouts(), stored.CreatedAt.Add(tc.after))
			switch {
			case tc.admit && err != nil:
				t.Errorf("ValidateSession %v after creation under the new timeouts = %v, want the session", tc.after, err)
			case !tc.admit && !errors.Is(err, access.ErrSessionExpired):
				t.Errorf("ValidateSession %v after creation under the new timeouts = %v, want ErrSessionExpired", tc.after, err)
			}
		})
	}
}
