package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// asAuthelia are the claims Authelia answers at its UserInfo endpoint alone.
var asAuthelia = []string{"email", "email_verified", "preferred_username", "groups"}

// familyRules let in the groups family and guests, make an account at the first
// sign-in, and give the family write, again at each one.
func familyRules() account.Rules {
	return account.Rules{
		OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"family", "guests"}},
		Provisioning: account.Provisioning{
			Enabled: true, Rights: []string{"read"}, RightsClaim: "groups", RightsByValue: map[string][]string{"family": {"write"}}, SyncRights: true,
		},
	}
}

// atUserInfo is alice's world with a provider that names her groups, email and
// name at its UserInfo endpoint alone: in is what it says of her groups there,
// and while down is set it does not answer.
func atUserInfo(t *testing.T, rules func() account.Rules) (f *oidcFixture, in *atomic.Pointer[string], down *atomic.Bool) {
	t.Helper()
	in, down = new(atomic.Pointer[string]), new(atomic.Bool)
	groups := `["family"]`
	in.Store(&groups)
	says := func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"subject-y","email":"kim@example.org","email_verified":true,"groups":` + *in.Load() + `}`))
	}
	f = newOIDCFixture(t, rigWith(t, "subject-y", accesstest.IdPOptions{AtUserInfo: asAuthelia, UserInfoHandler: says}), pwOptions{rules: rules})
	mustOwner(t, f.mem, "root@home")
	return f, in, down
}

// TestGroupsAtUserInfoDecide: a provider that names somebody's groups only when
// asked lets in whom the rule names and nobody else, makes their account with
// their name and rights, and takes a right away when its group is gone.
func TestGroupsAtUserInfoDecide(t *testing.T) {
	t.Parallel()
	f, in, _ := atUserInfo(t, familyRules)
	signIn := func() (account.OIDCOutcome, error) { return f.complete(t, localClient, f.signInFlow(t)) }
	out, err := signIn()
	if err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("the first sign-in = %+v, %v; want signed in", out, err)
	}
	u := storedUser(t, f.mem, out.SignedIn.User.ID)
	if u.Username != "kim@example.org" || u.MadeBy != nil || u.OIDCName != "kim@example.org" || !slices.Contains(u.Rights, "write") {
		t.Errorf("the account = %+v, want kim@example.org with write", u)
	}
	guests := `["guests"]`
	in.Store(&guests)
	if _, err := signIn(); err != nil {
		t.Fatalf("a guest's sign-in = %v, want signed in", err)
	}
	if got := storedUser(t, f.mem, u.ID).Rights; slices.Contains(got, "write") {
		t.Errorf("rights once they left the family = %v, want no write", got)
	}
	strangers := `["strangers"]`
	in.Store(&strangers)
	if _, err := signIn(); !errors.Is(err, account.ErrNotAdmitted) {
		t.Errorf("a stranger's sign-in = %v, want ErrNotAdmitted", err)
	}
}

// TestRightsAtUserInfoReachAHeldIdentity: a rule that reads groups for the
// rights alone asks for them too, and an identity whose name is taken keeps them
// until the person has picked another.
func TestRightsAtUserInfoReachAHeldIdentity(t *testing.T) {
	t.Parallel()
	f, _, _ := atUserInfo(t, func() account.Rules {
		r := familyRules()
		r.OIDCAdmission = account.OIDCAdmission{}
		return r
	})
	passwordUser(t, f.mem, f.hasher, "kim@example.org", goodPassword)
	in, _, err := createPending(t, f.svc, localClient, notLinked(t, f.svc, localClient, f.signInFlow(t)), "picked@home")
	if err != nil || !slices.Contains(storedUser(t, f.mem, in.User.ID).Rights, "write") {
		t.Errorf("CreatePendingOIDC = %+v, %v; want an account with write", in.User, err)
	}
}

// TestGroupsNotKnownDecideNothing: while the provider's UserInfo endpoint does
// not answer, a rule on groups can be judged neither way. Every flow fails as a
// provider that is down, nobody is refused, and nothing is taken or spent.
func TestGroupsNotKnownDecideNothing(t *testing.T) {
	t.Parallel()
	const kim = "kim@example.org"
	refused := func(t *testing.T, err error) {
		t.Helper()
		if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); !ok || de.Status != http.StatusBadGateway || errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("the callback = %v, want an OIDCDiscoveryError of status 502", err)
		}
	}
	// linked is kim with an account, write, a session and an API key.
	linked := func(t *testing.T, f *oidcFixture) *access.User {
		t.Helper()
		u := passwordUser(t, f.mem, f.hasher, kim, goodPassword)
		u.Rights = []string{"read", "write"}
		linkIdentity(t, f.mem, u, f.rig.identity())
		return storedUser(t, f.mem, u.ID)
	}
	same := func(t *testing.T, f *oidcFixture, u *access.User, sess access.Session) {
		t.Helper()
		if got := storedUser(t, f.mem, u.ID); !slices.Equal(got.Rights, u.Rights) || got.OIDC != u.OIDC {
			t.Errorf("kim is %+v, want them as before: %+v", got, u)
		}
		if got := storedSession(t, f.mem, u.ID, sess.ID); !got.TokenHash.Equal(sess.TokenHash) {
			t.Error("kim's session changed")
		}
		if evs := f.events.all(); len(evs) != 0 {
			t.Errorf("events = %+v, want none", evs)
		}
	}
	t.Run("sign_in_and_step_up", func(t *testing.T) {
		t.Parallel()
		f, _, down := atUserInfo(t, familyRules)
		u := linked(t, f)
		sess := liveSession(t, u)
		p, _ := f.principalOf(t, &sess)
		down.Store(true)
		_, err := f.complete(t, localClient, f.signInFlow(t))
		refused(t, err)
		_, err = f.complete(t, localClient, f.sessionFlow(t, startStepUp, p))
		refused(t, err)
		same(t, f, u, sess)
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		f, _, down := atUserInfo(t, familyRules)
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		sess := liveSession(t, u)
		p, _ := f.principalOf(t, &sess)
		cb := f.sessionFlow(t, startLink, p)
		down.Store(true)
		_, cookie, err := finishPending(t, f.svc, presenting(localClient, p), cb)
		refused(t, err)
		if cookie != nil {
			t.Errorf("the link holds %v, want nothing", cookie)
		}
		same(t, f, u, sess)
	})
	t.Run("invitation", func(t *testing.T) {
		t.Parallel()
		f, _, down := atUserInfo(t, familyRules)
		token := storeInvite(t, f.mem, userRights, nil)
		cb := f.rig.inviteFlow(t, f.svc, token)
		down.Store(true)
		_, err := f.complete(t, localClient, cb)
		refused(t, err)
		if !inviteUsable(t, f.mem, token) || userCount(t, f.fixture) != 1 {
			t.Error("the invitation was spent, or made an account")
		}
	})
	t.Run("confirmation_and_recovery", func(t *testing.T) {
		t.Parallel()
		f, _, down := atUserInfo(t, familyRules)
		passwordUser(t, f.mem, f.hasher, kim, goodPassword) // their name is taken, so the identity waits
		held := notLinked(t, f.svc, localClient, f.signInFlow(t))
		cb := f.rig.confirmFlow(t, f.svc, held)
		rec := httptest.NewRecorder()
		authURL, err := f.svc.OIDCStartRecover(startClient, rec, startRequest(t))
		if err != nil {
			t.Fatalf("OIDCStartRecover = %v", err)
		}
		recover := f.rig.follow(t, rec, authURL)
		down.Store(true)
		_, left, err := finishPending(t, f.svc, localClient, cb)
		refused(t, err)
		if left != nil {
			t.Errorf("the failed confirmation set %v, want the held identity left alone", left)
		}
		_, left, err = finishPending(t, f.svc, localClient, recover)
		refused(t, err)
		if left != nil {
			t.Errorf("the failed recovery holds %v, want nothing", left)
		}
	})
	// Without a rule that reads them nobody waits for the groups. A mapping that
	// neither a new account nor a sync uses is none.
	atRest := func() account.Rules {
		r := familyRules()
		r.OIDCAdmission, r.Provisioning.Enabled, r.Provisioning.SyncRights = account.OIDCAdmission{}, false, false
		return r
	}
	for name, rules := range map[string]func() account.Rules{"no_rule": nil, "a_mapping_at_rest": atRest} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _, down := atUserInfo(t, rules)
			u := linked(t, f)
			if out, err := f.complete(t, localClient, f.signInFlow(t)); err != nil || storedUser(t, f.mem, u.ID).OIDCName != kim {
				t.Fatalf("sign-in = %+v, %v; want kim signed in and named", out, err)
			}
			down.Store(true)
			if out, err := f.complete(t, localClient, f.signInFlow(t)); err != nil || out.Kind != account.OutcomeSignedIn || storedUser(t, f.mem, u.ID).OIDCName != kim {
				t.Errorf("sign-in without an answer = %+v, %v; want signed in and the name kept", out, err)
			}
		})
	}
	// Taken up while an identity waits, that mapping decides nobody by a claim
	// nobody asked for.
	t.Run("a_mapping_taken_up_later", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(atRest())
		f, _, down := atUserInfo(t, live.get)
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeMode(t, f.mem, account.SSOOnly)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		down.Store(true)
		rec := httptest.NewRecorder()
		authURL, err := f.svc.OIDCStartRecover(startClient, rec, startRequest(t))
		if err != nil {
			t.Fatalf("OIDCStartRecover = %v", err)
		}
		held := notLinked(t, f.svc, localClient, f.rig.follow(t, rec, authURL))
		live.edit(func(r *account.Rules) { r.Provisioning.SyncRights = true })
		if err := f.adminLink(t, localClient, held, "alice@home", issued.Password.Reveal()); !errors.Is(err, account.ErrConfirmRequired) {
			t.Errorf("the admin link = %v, want ErrConfirmRequired: the groups are not known", err)
		}
	})
}

// TestLinkNamesWhomUserInfoNames: the question a link asks has the name a
// provider gives only when asked.
func TestLinkNamesWhomUserInfoNames(t *testing.T) {
	t.Parallel()
	f, _, _ := atUserInfo(t, nil)
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	p := f.sessionPrincipal(t, u, time.Now())
	cookie := heldLink(t, f.svc, localClient, f.sessionFlow(t, startLink, p))
	if v := pendingView(t, f.svc, presenting(localClient, p), cookie); v.UsernameHint != "kim@example.org" {
		t.Errorf("the page asks about %q, want kim@example.org", v.UsernameHint)
	}
}
