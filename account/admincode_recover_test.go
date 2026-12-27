package account_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
)

// linkCodeWorld is a Service under SSOOnly with single sign-on on a rig
// whose IdP signs in alice-new, an owner root, and alice, unlinked, holding
// the link code an admin issued her.
type linkCodeWorld struct {
	*oidcFixture
	root, alice *access.User
	code        access.Secret
}

// linkOptions shape a linkCodeWorld. Nil rules are keyRules with
// provisioning on, an empty answer is LostNothing, and off turns the
// provider off while it holds true, unless edit replaces Config.OIDC.
type linkOptions struct {
	idp     accesstest.IdPOptions
	rules   func() account.Rules
	edit    func(*account.Config)
	limiter func(*ratelimit.Config)
	store   *faultStore
	hooks   account.Hooks
	off     *atomic.Bool
	lost    account.Lost
}

func newLinkCodeWorld(t *testing.T, o linkOptions) *linkCodeWorld {
	t.Helper()
	if o.idp.Subject == nil {
		subject := "alice-new"
		o.idp.Subject = &subject
	}
	if o.rules == nil {
		o.rules = func() account.Rules {
			r := keyRules()
			r.Provisioning.Enabled = true
			return r
		}
	}
	rig := newOIDCRig(t, o.idp)
	edit := o.edit
	if o.off != nil {
		edit = func(c *account.Config) {
			c.OIDC = oidc.Method(func() *oidc.Provider {
				if o.off.Load() {
					return nil
				}
				return rig.provider
			})
			if o.edit != nil {
				o.edit(c)
			}
		}
	}
	opts := keyOptions(options{rules: o.rules, edit: edit, store: o.store, hooks: o.hooks}, nil)
	f := newOIDCFixture(t, rig, pwOptions{options: opts, limiter: o.limiter})
	root := passwordOwner(t, f.pwFixture, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	storeMode(t, f.mem, account.SSOOnly)
	w := &linkCodeWorld{oidcFixture: f, root: root}
	w.code = w.issueLink(t, alice, o.lost)
	w.alice = storedUser(t, f.mem, alice.ID)
	return w
}

// issueLink is the link code an admin issues u under lost.
func (w *linkCodeWorld) issueLink(t *testing.T, u *access.User, lost account.Lost) access.Secret {
	t.Helper()
	if lost == "" {
		lost = account.LostNothing
	}
	issued, err := w.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: lost})
	if err != nil || !issued.Link {
		t.Fatalf("IssueAdminCode(%s) = link %t, %v; want a link code", u.Username, issued.Link, err)
	}
	return issued.Code
}

// recoverWith is a recovery begun from startClient with code, that the rig
// answered.
func (f *oidcFixture) recoverWith(t testing.TB, code access.Secret) callback {
	t.Helper()
	rec := httptest.NewRecorder()
	authURL, err := f.svc.OIDCStartRecover(startClient, rec, startRequest(t), code)
	if err != nil {
		t.Fatalf("OIDCStartRecover: %v", err)
	}
	return f.rig.follow(t, rec, authURL)
}

// startRecover is OIDCStartRecover of code from startClient.
func (f *oidcFixture) startRecover(t testing.TB, code access.Secret) error {
	t.Helper()
	_, err := f.svc.OIDCStartRecover(startClient, httptest.NewRecorder(), startRequest(t), code)
	return err
}

// codeLive reports whether u still holds a live admin code.
func codeLive(f *oidcFixture, u *access.User) bool {
	_, _, _, ok := account.LiveAdminCode(f.svc, u.ID)
	return ok
}

// requireRecoveryRefused checks a refused recovery left alice unlinked and
// with no session.
func (w *linkCodeWorld) requireRecoveryRefused(t *testing.T) {
	t.Helper()
	requireUnlinked(t, w.oidcFixture, w.alice)
	if s := sessionsOf(t, w.mem, w.alice.ID); len(s) != 0 {
		t.Errorf("a refused recovery left alice sessions %+v", s)
	}
}

// TestLinkCodeRecovers: a link code begins a recovery whose callback links
// the identity the provider proved to the code's account and signs it in by
// single sign-on, in one write journalling oidc_linked,
// admin_code_redeemed (Detail the code's answer) and signed_in, for every
// answer; the code is spent and no account is provisioned, whatever
// Rules.Provisioning says.
func TestLinkCodeRecovers(t *testing.T) {
	t.Parallel()
	for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor, account.LostEverything} {
		t.Run(string(lost), func(t *testing.T) {
			t.Parallel()
			w := newLinkCodeWorld(t, linkOptions{lost: lost})
			users := userCount(t, w.fixture)
			cb := w.recoverWith(t, w.code)
			mark := len(w.events.all())
			out, err := w.complete(t, localClient, cb)
			if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != w.alice.ID {
				t.Fatalf("the recovery's OIDCFinish = %+v, %v; want alice signed in", out, err)
			}
			if out.SignedIn.Session.AuthMethod != access.MethodOIDC {
				t.Errorf("the recovery's session method = %q, want oidc", out.SignedIn.Session.AuthMethod)
			}
			if u := storedUser(t, w.mem, w.alice.ID); u.OIDC != w.rig.identity() {
				t.Errorf("alice's link = %+v, want %+v", u.OIDC, w.rig.identity())
			}
			var got []account.EventKind
			for _, k := range kinds(w.events.all()[mark:]) {
				if k == account.EventOIDCLinked || k == account.EventAdminCodeRedeemed || k == account.EventSignedIn {
					got = append(got, k)
				}
			}
			if want := []account.EventKind{account.EventOIDCLinked, account.EventAdminCodeRedeemed, account.EventSignedIn}; !slices.Equal(got, want) {
				t.Errorf("the recovery's events %v, want %v in order", got, want)
			}
			entries, err := w.mem.ListLog(t.Context(), account.LogRange{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(entries, func(e account.LogEntry) bool { return e.Event.Kind == account.EventAdminCodeRedeemed }); i < 0 || entries[i].Detail != string(lost) || entries[i].Event.UserID != w.alice.ID {
				t.Errorf("no admin_code_redeemed entry of alice with Detail %q: %+v", lost, entries)
			}
			if codeLive(w.oidcFixture, w.alice) {
				t.Error("the recovered code stays live")
			}
			if err := w.startRecover(t, w.code); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("a start with the spent code = %v, want access.ErrTokenInvalid", err)
			}
			if n := userCount(t, w.fixture); n != users {
				t.Errorf("the recovery left %d accounts, want %d: it provisioned one", n, users)
			}
		})
	}
}

// TestLinkCodeOfInactiveAccountWaits pins the recovery of a link code issued
// while its account is disabled or waits for approval: it carries the
// inactive warning, misses at the callback and stays live, and once an admin
// enables the account it recovers.
func TestLinkCodeOfInactiveAccountWaits(t *testing.T) {
	t.Parallel()
	for _, waiting := range []bool{false, true} {
		name := "disabled"
		if waiting {
			name = "waiting"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newLinkCodeWorld(t, linkOptions{})
			admin := w.sessionPrincipal(t, w.root, time.Now())
			off, on := false, true
			if _, err := w.svc.UpdateUser(t.Context(), admin, w.alice.ID, account.UserChange{Enabled: &off}); err != nil {
				t.Fatalf("the disable = %v", err)
			}
			if waiting {
				u := storedUser(t, w.mem, w.alice.ID)
				u.WaitingApproval = true
				if err := w.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatal(err)
				}
			}
			issued, err := w.svc.IssueAdminCode(t.Context(), socket, w.alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
			if err != nil || !issued.Link || len(issued.Warnings) == 0 || issued.Warnings[0] != inactiveWarning {
				t.Fatalf("the inactive account's issue = link %t, warnings %q, %v; want a link code with the inactive warning", issued.Link, issued.Warnings, err)
			}
			if _, err := w.complete(t, localClient, w.recoverWith(t, issued.Code)); !errors.Is(err, access.ErrTokenInvalid) {
				t.Fatalf("the recovery before the enable = %v, want access.ErrTokenInvalid", err)
			}
			w.alice = storedUser(t, w.mem, w.alice.ID)
			w.requireRecoveryRefused(t)
			if !codeLive(w.oidcFixture, w.alice) {
				t.Fatal("a recovery before the enable spent the code")
			}
			if _, err := w.svc.UpdateUser(t.Context(), admin, w.alice.ID, account.UserChange{Enabled: &on}); err != nil {
				t.Fatalf("the enable = %v", err)
			}
			out, err := w.complete(t, localClient, w.recoverWith(t, issued.Code))
			if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != w.alice.ID {
				t.Fatalf("the recovery after the enable = %+v, %v; want alice signed in", out, err)
			}
		})
	}
}

// TestRecoverForcesFreshSignIn: a recovery asks the provider to sign the
// person in again (OpenID Connect Core 1.0 sec. 3.1.2.1, prompt=login and
// max_age=0), so its proof is fresh whatever provider session is left.
func TestRecoverForcesFreshSignIn(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	rec := httptest.NewRecorder()
	authURL, err := w.svc.OIDCStartRecover(startClient, rec, startRequest(t), w.code)
	if err != nil {
		t.Fatalf("OIDCStartRecover: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "0" {
		t.Errorf("the authorization request asks prompt %q, max_age %q; want login and 0", q.Get("prompt"), q.Get("max_age"))
	}
}

// TestLinkCodeSpentOnlyAtCallback: the start spends nothing, so a person
// who gives up at the provider keeps a live code; and of two flows begun
// with one code at most one links: the other's callback finds it spent.
func TestLinkCodeSpentOnlyAtCallback(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	abandoned := w.recoverWith(t, w.code)
	if !codeLive(w.oidcFixture, w.alice) {
		t.Fatal("the start spent the code")
	}
	if out, err := w.complete(t, localClient, w.recoverWith(t, w.code)); err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("the second flow's OIDCFinish = %+v, %v; want signed in", out, err)
	}
	linkIdentity(t, w.mem, storedUser(t, w.mem, w.alice.ID), access.OIDCIdentity{})
	if _, err := w.complete(t, localClient, abandoned); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the first flow's callback after the code was spent = %v, want access.ErrTokenInvalid", err)
	}
	requireUnlinked(t, w.oidcFixture, w.alice)
}

// TestLinkCodeIgnoresAnotherIdentity: on a shared browser X left a pending
// identity, and V's link code recovers V: the callback links only the
// identity its own flow proved, never the pending one.
func TestLinkCodeIgnoresAnotherIdentity(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	x := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "x-sub"}
	cb := w.recoverWith(t, w.code)
	cb.r.AddCookie(pendingOf(t, w.svc, x))
	if out, err := w.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v; want signed in", out, err)
	}
	if u := storedUser(t, w.mem, w.alice.ID); u.OIDC != w.rig.identity() {
		t.Errorf("alice's link = %+v, want her own flow's %+v and never X's", u.OIDC, w.rig.identity())
	}
}

// TestLinkCodeBoundToItsFlow: a flow spends only the code it sealed: one
// begun with alice's code links alice, and bob's code stays live.
func TestLinkCodeBoundToItsFlow(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	bob := passwordUser(t, w.mem, w.hasher, "bob", goodPassword)
	bobs := w.issueLink(t, bob, account.LostNothing)
	if out, err := w.complete(t, localClient, w.recoverWith(t, w.code)); err != nil || out.SignedIn.User == nil || out.SignedIn.User.ID != w.alice.ID {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v; want alice signed in", out, err)
	}
	requireUnlinked(t, w.oidcFixture, bob)
	if !codeLive(w.oidcFixture, bob) {
		t.Error("alice's recovery spent bob's code")
	}
	if err := w.startRecover(t, bobs); err != nil {
		t.Errorf("a start with bob's code = %v, want it live", err)
	}
}

// TestLinkCodeWhileSSOIsOff: a link code's answer is its recovery, judged
// at the recovery start, never at its issue, redemption or listing. While
// the provider is off, the code page answers Link and the start answers
// ErrOIDCUnavailable before its lookup, both from startClient and charging
// no miss and no request: startClient's one request slot is left for the
// recovery once the provider is back. The admin list shows the code, and a
// new issue answers a link code that replaces the old one.
func TestLinkCodeWhileSSOIsOff(t *testing.T) {
	t.Parallel()
	var off atomic.Bool
	oneRequest := func(c *ratelimit.Config) { c.Request = ratelimit.Rate{Limit: 1, Window: time.Hour} }
	w := newLinkCodeWorld(t, linkOptions{off: &off, limiter: oneRequest})
	off.Store(true)
	if out, err := w.svc.RedeemAdminCode(t.Context(), startClient, w.code); err != nil || !out.Link {
		t.Fatalf("the link code with the provider off = %+v, %v; want Link", out, err)
	}
	for name, code := range map[string]access.Secret{"live": w.code, "absent": access.NewSecret(strangerCode())} {
		if err := w.startRecover(t, code); !errors.Is(err, account.ErrOIDCUnavailable) {
			t.Fatalf("the recovery start of a %s code with the provider off = %v, want ErrOIDCUnavailable", name, err)
		}
	}
	for i := range 10 {
		if _, err := w.svc.RedeemAdminCode(t.Context(), startClient, access.NewSecret(strangerCode())); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("miss %d = %v, want access.ErrTokenInvalid", i+1, err)
		}
	}
	if _, err := w.svc.RedeemAdminCode(t.Context(), startClient, access.NewSecret(strangerCode())); !errors.Is(err, ratelimit.ErrRefused) {
		t.Errorf("the 11th miss = %v, want the refusal (ten wrong codes charged, the link code and the start not)", err)
	}
	rows, err := w.svc.Users(t.Context(), w.sessionPrincipal(t, w.root, time.Now()), account.UserFilter{})
	if err != nil {
		t.Fatalf("Users: %v", err)
	}
	if i := slices.IndexFunc(rows, func(r account.ListedUser) bool { return r.User.ID == w.alice.ID }); i < 0 || rows[i].AdminCode == nil {
		t.Error("the list with the provider off shows no code for alice, want her live link code")
	}
	issued, err := w.svc.IssueAdminCode(t.Context(), socket, w.alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
	if err != nil || !issued.Link {
		t.Fatalf("an issue with the provider off = link %t, %v; want a link code", issued.Link, err)
	}
	off.Store(false)
	if _, err := w.svc.RedeemAdminCode(t.Context(), clientAt(3), w.code); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the replaced link code with the provider back = %v, want access.ErrTokenInvalid", err)
	}
	if out, err := w.svc.RedeemAdminCode(t.Context(), clientAt(3), issued.Code); err != nil || !out.Link {
		t.Fatalf("the new link code with the provider back = %+v, %v; want Link", out, err)
	}
	out, err := w.complete(t, localClient, w.recoverWith(t, issued.Code))
	if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != w.alice.ID {
		t.Errorf("the recovery with the provider back = %+v, %v; want alice signed in", out, err)
	}
}

// TestSignInCodeAtRecoverStartIsAMiss: the recovery start takes link codes
// only. A value that is no code is a *MalformedError charging nothing; a
// well-formed sign-in code is the miss a stranger's code is, charged to the
// IP key's admin-code misses, and stays live for its own route; past ten
// misses a miss is refused, and a right code never is.
func TestSignInCodeAtRecoverStartIsAMiss(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	issued, err := w.svc.IssueAdminCode(t.Context(), socket, w.root.ID, account.AdminCodeOptions{Lost: account.LostNothing})
	if err != nil || issued.Link {
		t.Fatalf("the owner's IssueAdminCode = link %t, %v; want a sign-in code", issued.Link, err)
	}
	for range 3 {
		if err := w.startRecover(t, access.NewSecret("not a code")); !errors.Is(err, account.ErrCodeMalformed) {
			t.Fatalf("a start with no code = %v, want a *MalformedError", err)
		}
	}
	if err := w.startRecover(t, issued.Code); !errors.Is(err, access.ErrTokenInvalid) {
		t.Fatalf("a start with the owner's sign-in code = %v, want access.ErrTokenInvalid", err)
	}
	if !codeLive(w.oidcFixture, w.root) {
		t.Fatal("the sign-in code was spent at the recovery start")
	}
	for i := range 9 {
		if err := w.startRecover(t, access.NewSecret(strangerCode())); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("miss %d = %v, want access.ErrTokenInvalid", i+2, err)
		}
	}
	if err := w.startRecover(t, access.NewSecret(strangerCode())); !errors.As(err, new(*ratelimit.RefusedError)) {
		t.Errorf("the eleventh miss = %v, want the limiter's refusal", err)
	}
	if err := w.startRecover(t, w.code); err != nil {
		t.Errorf("the right link code past the misses = %v, want the start", err)
	}
}

// TestLinkCodeEarlyChecksSpareTheCode: the callback's checks before the
// spend refuse a proof that cannot link and keep the code: no fresh
// sign-in time, an identity admission refuses (journalled oidc_not_admitted,
// naming the account the identity is linked to, else none), one without
// the multi-factor evidence RequireSecondFactor asks for, and one linked to
// an account. A token with no sign-in time never reaches them: the forced
// flow refuses it first, as stale.
func TestLinkCodeEarlyChecksSpareTheCode(t *testing.T) {
	t.Parallel()
	staff := accesstest.IdPOptions{Groups: []string{"staff"}}
	contractors := func() account.Rules {
		r := keyRules()
		r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"contractors"}}
		return r
	}
	for _, tc := range []struct {
		o        linkOptions
		want     error
		name     string
		bobOwns  bool // bob is linked to the identity the IdP proves
		refusals int  // oidc_not_admitted entries naming bob (-1: none naming no account)
	}{
		{name: "no_auth_time", o: linkOptions{idp: accesstest.IdPOptions{OmitAuthTime: true}}, want: access.ErrOIDCStaleAuthentication},
		{name: "clock_behind_the_proof", o: linkOptions{edit: func(c *account.Config) { c.Now = func() time.Time { return time.Now().Add(-time.Hour) } }}, want: account.ErrConfirmRequired},
		{name: "not_admitted", o: linkOptions{idp: staff, rules: contractors}, want: account.ErrNotAdmitted, refusals: -1},
		{name: "not_admitted_names_its_account", o: linkOptions{idp: staff, rules: contractors}, want: account.ErrNotAdmitted, bobOwns: true, refusals: 1},
		{name: "assurance", o: linkOptions{rules: mfaRules("amr", "mfa")}, want: account.ErrOIDCAssurance},
		{name: "identity_taken", want: account.ErrOIDCIdentityTaken, bobOwns: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newLinkCodeWorld(t, tc.o)
			var bob *access.User
			if tc.bobOwns {
				bob = passwordUser(t, w.mem, w.hasher, "bob", goodPassword)
				linkIdentity(t, w.mem, bob, w.rig.identity())
			}
			if _, err := w.complete(t, localClient, w.recoverWith(t, w.code)); !errors.Is(err, tc.want) {
				t.Fatalf("the recovery's OIDCFinish = %v, want %v", err, tc.want)
			}
			w.requireRecoveryRefused(t)
			if !codeLive(w.oidcFixture, w.alice) {
				t.Error("an early refusal spent the code")
			}
			stored := notAdmittedStored(t, w.mem)
			switch {
			case tc.refusals == 0 && len(stored) != 0:
				t.Errorf("oidc_not_admitted %+v, want none", stored)
			case tc.refusals < 0 && (len(stored) != 1 || stored[0].UserID != 0):
				t.Errorf("oidc_not_admitted %+v, want one naming no account", stored)
			case tc.refusals > 0 && (len(stored) != 1 || stored[0].UserID != bob.ID):
				t.Errorf("oidc_not_admitted %+v, want one naming bob", stored)
			}
		})
	}
}

// TestLinkCodeEndsWithAnotherLink pins docs/totp.md's link code, "whose
// one use is to link a single sign-on identity": once its account is linked
// by another path, the admin list, which reads a code through its
// redemption's test, shows none. A recovery under way names the link
// instead (TestLinkCodeRechecksInWrite, linked_meanwhile).
func TestLinkCodeEndsWithAnotherLink(t *testing.T) {
	t.Parallel()
	w := newLinkCodeWorld(t, linkOptions{})
	p := w.sessionPrincipal(t, w.root, time.Now())
	listed := func() *account.AdminCodeState {
		rows, err := w.svc.Users(t.Context(), p, account.UserFilter{})
		if err != nil {
			t.Fatalf("Users: %v", err)
		}
		i := slices.IndexFunc(rows, func(r account.ListedUser) bool { return r.User.ID == w.alice.ID })
		if i < 0 {
			t.Fatal("alice is not listed")
		}
		return rows[i].AdminCode
	}
	if listed() == nil {
		t.Fatal("the admin list shows no code before alice is linked")
	}
	linkIdentity(t, w.mem, w.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "elsewhere"})
	if code := listed(); code != nil {
		t.Errorf("the admin list shows %+v once alice is linked, want no code", code)
	}
}

// TestLinkCodeRechecksInWrite: a change made while the recovery's write
// waits on its store decides it, in its order: the account disabled,
// waiting, raised, linked meanwhile (alone and with a later refusal) or of
// another kind; admission withdrawn, freshness tightened, the multi-factor
// rule on, the identity linked elsewhere; the code's expiry or the flow's
// deadline passed; a store fault at a current code's mode read. The table
// keeps the code unless its kind decided the refusal, which answers its
// own sentinel; a standing refusal reads no stored mode.
func TestLinkCodeRechecksInWrite(t *testing.T) {
	t.Parallel()
	staff := accesstest.IdPOptions{Groups: []string{"staff"}}
	type change func(t *testing.T, w *linkCodeWorld, live *liveRules, clock *testClock)
	user := func(edit func(*access.User)) change {
		return func(t *testing.T, w *linkCodeWorld, _ *liveRules, _ *testClock) {
			u := storedUser(t, w.mem, w.alice.ID)
			edit(u)
			if err := w.mem.UpdateUser(t.Context(), u); err != nil {
				t.Error(err)
			}
		}
	}
	rules := func(edit func(*account.Rules)) change {
		return func(_ *testing.T, _ *linkCodeWorld, live *liveRules, _ *testClock) { live.edit(edit) }
	}
	later := func(d time.Duration) change {
		return func(_ *testing.T, _ *linkCodeWorld, _ *liveRules, clock *testClock) { clock.add(d) }
	}
	and := func(changes ...change) change {
		return func(t *testing.T, w *linkCodeWorld, live *liveRules, clock *testClock) {
			for _, c := range changes {
				c(t, w, live, clock)
			}
		}
	}
	linked := user(func(u *access.User) { u.OIDC = access.OIDCIdentity{Issuer: oidcIssuer, Subject: "elsewhere"} })
	withdrawn := rules(func(r *account.Rules) {
		r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"contractors"}}
	})
	tightened := func(_ *testing.T, _ *linkCodeWorld, live *liveRules, clock *testClock) {
		live.edit(func(r *account.Rules) { r.RecentAuth = time.Minute })
		clock.add(2 * time.Minute)
	}
	multiFactor := rules(func(r *account.Rules) {
		r.RequireSecondFactor, r.HTTPSOrigin = true, testHTTPSOrigin
		r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
	})
	for _, tc := range []struct {
		during     change
		want       error
		name       string
		linked     bool // alice is linked during the flow
		retired    bool // the code's kind decides the refusal, which deletes the code
		modeFault  bool // the stored mode's read is faulted
		applyFault bool // an Update whose callback returns nil fails once it published
	}{
		{name: "disabled", during: user(func(u *access.User) { u.Enabled = false }), want: access.ErrTokenInvalid, modeFault: true},
		{name: "waiting", during: user(func(u *access.User) { u.WaitingApproval = true }), want: access.ErrTokenInvalid, modeFault: true},
		{name: "recovery_generation", during: user(func(u *access.User) { u.RecoveryGeneration++ }), want: access.ErrTokenInvalid, modeFault: true},
		{name: "linked_meanwhile", during: linked, want: account.ErrAlreadyLinked, linked: true, retired: true},
		{name: "linked_meanwhile_past_deadline", during: and(linked, later(10*time.Minute)), want: access.ErrOIDCStateLost, linked: true},
		{name: "linked_meanwhile_proof_stale", during: and(linked, tightened), want: account.ErrConfirmRequired, linked: true},
		{name: "linked_meanwhile_not_admitted", during: and(linked, withdrawn), want: account.ErrNotAdmitted, linked: true},
		{name: "linked_meanwhile_unassured", during: and(linked, multiFactor), want: account.ErrOIDCAssurance, linked: true},
		{name: "linked_meanwhile_publish_fault", during: linked, want: account.ErrAlreadyLinked, linked: true, retired: true, applyFault: true},
		{name: "mode_changed", during: func(t *testing.T, w *linkCodeWorld, _ *liveRules, _ *testClock) {
			storeMode(t, w.mem, account.SSOForLinked)
		}, want: access.ErrTokenInvalid, retired: true},
		{name: "admission_withdrawn", during: withdrawn, want: account.ErrNotAdmitted},
		{name: "freshness_tightened", during: tightened, want: account.ErrConfirmRequired},
		{name: "multi_factor_rule_on", during: multiFactor, want: account.ErrOIDCAssurance},
		{name: "identity_linked_elsewhere", during: func(t *testing.T, w *linkCodeWorld, _ *liveRules, _ *testClock) {
			linkIdentity(t, w.mem, passwordUser(t, w.mem, w.hasher, "bob", goodPassword), w.rig.identity())
		}, want: account.ErrOIDCIdentityTaken},
		{name: "code_expired", during: later(time.Hour), want: access.ErrTokenInvalid, modeFault: true},
		{name: "mode_read_faulted", during: func(*testing.T, *linkCodeWorld, *liveRules, *testClock) {}, want: access.ErrAuthBackend, modeFault: true},
		{name: "flow_deadline_passed", during: later(10 * time.Minute), want: access.ErrOIDCStateLost}, // the clock began a minute ahead
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := keyRules()
			base.RecentAuth = 2 * time.Hour
			live := newLiveRules(base)
			clock := newTestClock(time.Now().Add(time.Minute)) // never behind the IdP's auth_time
			fs := newFaultStore()
			w := newLinkCodeWorld(t, linkOptions{idp: staff, rules: live.get, store: fs, edit: func(c *account.Config) { c.Now = clock.now }})
			cb := w.recoverWith(t, w.code)
			err := heldWrite(t, fs, func(ctx context.Context) error {
				_, _, err := w.svc.OIDCFinish(ctx, localClient, cb.p, httptest.NewRecorder(), cb.r, cb.query)
				return err
			}, func() {
				tc.during(t, w, live, clock)
				if tc.modeFault {
					fs.refuseCall("SSOMode", errFault)
				}
				if tc.applyFault {
					fs.failAfterApply()
				}
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("the recovery whose write waited = %v, want %v", err, tc.want)
			}
			if tc.retired {
				requireBare(t, err, tc.want, "the recovery its code's kind refused")
			}
			if tc.modeFault {
				read := fs.refuseNamed.Swap(nil) == nil
				if want := errors.Is(tc.want, access.ErrAuthBackend); read != want {
					t.Errorf("the recovery read the stored mode %t, want %t: only a current code's write reads it", read, want)
				}
			}
			if tc.applyFault && !fs.failApplied.Swap(false) {
				t.Error("the already-linked refusal reached its publish, want its Update rolled back")
			}
			if !tc.linked {
				requireUnlinked(t, w.oidcFixture, w.alice)
			}
			if s := sessionsOf(t, w.mem, w.alice.ID); len(s) != 0 {
				t.Errorf("a refused recovery left alice sessions %+v", s)
			}
			if held := account.HeldAdminCode(w.svc, w.alice.ID); held == tc.retired {
				t.Errorf("after a recovery refused in its write the table holds the code %t, want %t", held, !tc.retired)
			}
			if tc.name == "admission_withdrawn" {
				if stored := notAdmittedStored(t, w.mem); len(stored) != 1 || stored[0].UserID != 0 {
					t.Errorf("oidc_not_admitted %+v, want one naming no account", stored)
				}
			}
		})
	}
}

// TestLinkCodeReissueSerialisedWithRecovery: a recovery and an issue of the
// same user run one at a time. An issue started while a recovery's write
// waits on its store waits for it, then applies to the account as the
// recovery left it, linked (ErrSSOLinked); an issue first makes the older
// code a miss at the callback.
func TestLinkCodeReissueSerialisedWithRecovery(t *testing.T) {
	t.Parallel()
	t.Run("recovery_first", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		w := newLinkCodeWorld(t, linkOptions{store: fs})
		cb := w.recoverWith(t, w.code)
		entered, release := fs.holdUpdate()
		recovered := make(chan error, 1)
		go func() {
			_, err := w.complete(t, localClient, cb)
			recovered <- err
		}()
		select {
		case <-entered:
		case err := <-recovered:
			t.Fatalf("the recovery answered %v before its write", err)
		case <-time.After(30 * time.Second):
			t.Fatal("the recovery never reached its write")
		}
		issued := make(chan error, 1)
		go func() {
			_, err := w.svc.IssueAdminCode(t.Context(), socket, w.alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
			issued <- err
		}()
		select {
		case err := <-issued:
			t.Fatalf("the issue answered %v while the recovery's write held the user's lock", err)
		case <-time.After(50 * time.Millisecond):
		}
		release()
		select {
		case err := <-recovered:
			if err != nil {
				t.Fatalf("the recovery = %v, want it committed", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the recovery never ended after its write was released")
		}
		select {
		case err := <-issued:
			if !errors.Is(err, account.ErrSSOLinked) {
				t.Errorf("the issue that waited = %v, want ErrSSOLinked on the account the recovery linked", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the issue never ran after the recovery released the user's lock")
		}
	})
	t.Run("issue_first", func(t *testing.T) {
		t.Parallel()
		w := newLinkCodeWorld(t, linkOptions{})
		cb := w.recoverWith(t, w.code)
		newer := w.issueLink(t, w.alice, account.LostNothing)
		if _, err := w.complete(t, localClient, cb); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the recovery of the replaced code = %v, want access.ErrTokenInvalid", err)
		}
		w.requireRecoveryRefused(t)
		if err := w.startRecover(t, newer); err != nil {
			t.Errorf("a start with the new code = %v, want it live", err)
		}
	})
}

// TestLinkCodeStoreFailureSettlesTheCode: a store failure in the recovery's
// write sends no event. One that never staged (a rolled-back write, a
// panicking callback) signs no one in and keeps the code, which then
// recovers; one after the write staged, an error or a panic, published or
// not, may have committed (storage rule 10) and leaves the code spent.
func TestLinkCodeStoreFailureSettlesTheCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		arm    func(fs *faultStore)
		name   string
		kept   bool
		panics bool
	}{
		{name: "rolled_back", arm: func(fs *faultStore) { fs.failWrite(1) }, kept: true},
		{name: "callback_panicked", arm: func(fs *faultStore) { fs.panicWrite(1) }, kept: true, panics: true},
		{name: "published_then_erred", arm: func(fs *faultStore) { fs.failAfterApplyOf("AppendLog") }},
		{name: "staged_then_panicked", arm: func(fs *faultStore) { fs.panicOnceStaged() }, panics: true},
		{name: "published_then_panicked", arm: func(fs *faultStore) { fs.panicAfterApply() }, panics: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			w := newLinkCodeWorld(t, linkOptions{store: fs})
			cb := w.recoverWith(t, w.code)
			mark := len(w.events.all())
			tc.arm(fs)
			recovery := func() error {
				_, err := w.complete(t, localClient, cb)
				return err
			}
			if tc.panics {
				mustPanicInjected(t, func() { _ = recovery() })
			} else if err := recovery(); !errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("the recovery whose write failed = %v, want access.ErrAuthBackend", err)
			}
			if n := len(w.events.all()) - mark; n != 0 {
				t.Errorf("the failed recovery sent %d events", n)
			}
			if got := codeLive(w.oidcFixture, w.alice); got != tc.kept {
				t.Fatalf("after the failed recovery the code is live %t, want %t", got, tc.kept)
			}
			if !tc.kept {
				return
			}
			w.requireRecoveryRefused(t)
			if out, err := w.complete(t, localClient, w.recoverWith(t, w.code)); err != nil || out.Kind != account.OutcomeSignedIn {
				t.Errorf("the kept code's recovery = %+v, %v; want alice signed in", out, err)
			}
		})
	}
}

// TestLinkCodeRecoveryDispatchesUnlocked: the recovery's events reach
// OnEvent after the user's lock is released, so a hook that issues a code
// for the same user runs.
func TestLinkCodeRecoveryDispatchesUnlocked(t *testing.T) {
	t.Parallel()
	var (
		w     *linkCodeWorld
		inner = make(chan error, 1)
	)
	w = newLinkCodeWorld(t, linkOptions{edit: func(c *account.Config) {
		c.OnEvent = func(ev account.Event) {
			if ev.Kind != account.EventOIDCLinked {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := w.svc.IssueAdminCode(ctx, socket, ev.UserID, account.AdminCodeOptions{Lost: account.LostNothing})
			inner <- err
		}
	}})
	if _, err := w.complete(t, localClient, w.recoverWith(t, w.code)); err != nil {
		t.Fatalf("the recovery = %v", err)
	}
	select {
	case err := <-inner:
		if !errors.Is(err, account.ErrSSOLinked) {
			t.Errorf("the hook's issue for the same user = %v, want it to run and meet the link (ErrSSOLinked)", err)
		}
	default:
		t.Error("the hook's issue for the same user did not run")
	}
}
