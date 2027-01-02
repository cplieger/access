package account_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
)

// stay is an app that asks its login service about people, on a clock the test
// moves.
type stay struct {
	*oidcFixture
	ahead *atomic.Int64 // nanoseconds the clock is ahead
	asked *atomic.Int64 // refreshes the service was sent
	// owners leaves passwords to the owners.
	owners atomic.Bool
	root   *access.User
}

func newStay(t *testing.T, edit func(*account.Rules)) *stay {
	t.Helper()
	s := &stay{ahead: &atomic.Int64{}, asked: &atomic.Int64{}}
	rig := newOIDCRig(t, accesstest.IdPOptions{
		LastingKeys: true, Groups: []string{"family"}, Now: s.now,
		Refresh: func(w http.ResponseWriter, r *http.Request, own http.Handler) { s.asked.Add(1); own.ServeHTTP(w, r) },
	})
	s.oidcFixture = newOIDCFixture(t, rig, pwOptions{edit: func(c *account.Config) {
		c.Now = s.now
		editRules(c, func(r *account.Rules) {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"family"}}
			r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights}
			r.OwnerPasswordsOnly = s.owners.Load()
			if edit != nil {
				edit(r)
			}
		})
	}})
	s.root = mustOwner(t, s.mem, "root@home") // the app is set up
	return s
}

func (s *stay) now() time.Time { return time.Now().Add(time.Duration(s.ahead.Load())) }

func (s *stay) wait(d time.Duration) { s.ahead.Add(int64(d)) }

// signIn signs in through the service and waits for the question right after it,
// which tries the key.
func (s *stay) signIn(t *testing.T) (*access.User, masked.Secret) {
	t.Helper()
	before := s.asked.Load()
	out, err := complete(t, s.svc, localClient, s.signInFlow(t))
	if err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("the sign-in = %+v, %v", out, err)
	}
	u := out.SignedIn.User
	if !u.Owner {
		eventually(t, "the question right after the sign-in", func() bool {
			rec, _, err := s.mem.ProviderCheckByUserID(t.Context(), u.ID)
			return err == nil && rec.Tried && s.asked.Load() == before+1 && !account.AsksAbout(s.svc, u.ID)
		})
	}
	return u, out.SignedIn.Token
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !is(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s did not come", what)
		}
	}
}

// withdrawals is the log's entries of people the service let go of.
func (s *stay) withdrawals(t *testing.T) (all []account.LogEntry) {
	t.Helper()
	for _, e := range logOf(t, s.mem) {
		if e.Event.Kind == account.EventProviderWithdrew {
			all = append(all, e)
		}
	}
	return all
}

// The user's decision of 26 December: once an hour of use the service is asked,
// and whoever it lets in no more is signed out, their API keys and invitations
// rest, and come back with their next sign-in.
func TestSwitchedOffAtTheProvider(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u, session := s.signIn(t)
	_, phone := s.signIn(t)
	key, err := s.svc.CreateAPIKey(t.Context(), account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	invitation := storeInvite(t, s.mem, userRights, func(tok *access.OneTimeToken) {
		tok.IssuedByUser, tok.ExpiresAt = u.ID, time.Now().Add(24*time.Hour)
	})
	s.rig.idp.Forget()

	before := s.asked.Load()
	s.wait(59 * time.Minute)
	if _, err := s.authenticate(t.Context(), session); err != nil || s.asked.Load() != before {
		t.Fatalf("within the hour a request = %v after %d questions, want neither a refusal nor a question", err, s.asked.Load()-before)
	}
	s.wait(2 * time.Minute)
	if _, err := s.authenticate(t.Context(), session); !errors.Is(err, access.ErrUnauthenticated) {
		t.Fatalf("an hour later a request = %v, want signed out", err)
	}
	if _, err := s.authenticate(t.Context(), phone); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("their phone = %v, want signed out too", err)
	}
	if _, err := s.bearer(t, key.Plaintext); !errors.Is(err, access.ErrAccountDisabled) || failreason.Of(err) != failreason.ProviderWithdrew {
		t.Errorf("their API key = %v (%s), want refused as withdrawn", err, failreason.Of(err))
	}
	if _, err := s.accept(t, invitation); !errors.Is(err, access.ErrTokenInvalid) || !inviteUsable(t, s.mem, invitation) {
		t.Errorf("their invitation = %v, usable later %t; want refused and kept", err, inviteUsable(t, s.mem, invitation))
	}
	if got := storedUser(t, s.mem, u.ID).Away; got != access.AwayRefused {
		t.Errorf("Away = %q, want refused", got)
	}
	log := s.withdrawals(t)
	if len(log) != 1 || log[0].Detail != string(access.AwayRefused) || log[0].Event.UserID != u.ID || len(log[0].Event.SessionIDs) != 2 {
		t.Errorf("the log says %+v, want one withdrawal of the person with both sessions", log)
	}
	if got := s.asked.Load() - before; got != 1 {
		t.Errorf("the service was asked %d times, want once", got)
	}

	s.signIn(t)
	if _, err := s.bearer(t, key.Plaintext); err != nil {
		t.Errorf("after the next sign-in their API key = %v, want it to work again", err)
	}
	if _, err := s.accept(t, invitation); err != nil {
		t.Errorf("after the next sign-in their invitation = %v, want it to work again", err)
	}
	if got := storedUser(t, s.mem, u.ID).Away; got != "" {
		t.Errorf("Away = %q after the sign-in, want none", got)
	}
}

// TestTakenOffWhileAway: whoever the service lets in no more, and who is taken off it on
// the server, is back once they have signed in another way. Until then their API keys and
// invitations rest, whatever ways in they have.
func TestTakenOffWhileAway(t *testing.T) {
	t.Parallel()
	relink := func(t *testing.T, s *stay, id int64) masked.Secret {
		t.Helper()
		issued, err := s.svc.AdminRelinkOIDC(t.Context(), account.OutOfBand("socket"), id, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("AdminRelinkOIDC = %v", err)
		}
		return issued.Password
	}
	signIn := func(t *testing.T, s *stay, name, pw string) {
		t.Helper()
		if _, err := s.login(t.Context(), localClient, name, pw); err != nil {
			t.Fatalf("the sign-in with a password = %v", err)
		}
	}
	for name, tc := range map[string]struct {
		mode    account.SSOMode
		local   bool // they had a password before the link
		gone    bool // the app has no login service any more by then
		off     func(t *testing.T, s *stay, id int64) masked.Secret
		steps   func(t *testing.T, s *stay, name string, temp masked.Secret) // before the sign-in
		back    func(t *testing.T, s *stay, name string, temp masked.Secret)
		invites bool
	}{
		"a_password_of_their_own": {mode: account.SSOAlongside, off: relink, invites: true, gone: true, steps: func(t *testing.T, s *stay, name string, temp masked.Secret) {
			out, err := s.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: name, Password: temp})
			if err != nil || out.Pending == nil {
				t.Fatalf("the temporary password = %+v, %v; want the step for their own", out, err)
			}
			if _, err := s.svc.SetCredentialPassword(t.Context(), localClient, out.Pending.Ticket, masked.NewSecret(chosenPassword)); err != nil {
				t.Fatalf("SetCredentialPassword = %v", err)
			}
		}, back: func(t *testing.T, s *stay, name string, _ masked.Secret) { signIn(t, s, name, chosenPassword) }},
		"another_account_at_the_service": {mode: account.SSOOnly, off: relink, back: func(t *testing.T, s *stay, name string, temp masked.Secret) {
			if err := s.adminLink(t, localClient, s.pendingFor(t, "another"), name, temp.Reveal()); err != nil {
				t.Fatalf("the new link = %v", err)
			}
		}},
		"the_password_that_was_asleep": {mode: account.SSOForLinked, local: true, off: func(t *testing.T, s *stay, id int64) masked.Secret {
			if err := s.svc.AdminUnlinkOIDC(t.Context(), account.OutOfBand("socket"), id); err != nil {
				t.Fatalf("AdminUnlinkOIDC = %v", err)
			}
			return masked.Secret{}
		}, back: func(t *testing.T, s *stay, name string, _ masked.Secret) { signIn(t, s, name, goodPassword) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var gone atomic.Bool
			s := newStay(t, func(r *account.Rules) {
				r.OIDCAdmission = account.OIDCAdmission{}
				if gone.Load() {
					r.OIDC, r.Provisioning = account.Rules{}.OIDC, account.Provisioning{}
				}
			})
			setMode(t, s.mem, tc.mode)
			if tc.local {
				linkIdentity(t, s.mem, passwordUser(t, s.mem, s.hasher, "alice@home", goodPassword), s.rig.identity())
			}
			u, _ := s.signIn(t)
			key, err := s.svc.CreateAPIKey(t.Context(), account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
			if err != nil {
				t.Fatal(err)
			}
			invitation := storeInvite(t, s.mem, userRights, func(tok *access.OneTimeToken) {
				tok.IssuedByUser, tok.ExpiresAt = u.ID, time.Now().Add(24*time.Hour)
			})
			rest := func(when string) {
				t.Helper()
				if _, err := s.bearer(t, key.Plaintext); failreason.Of(err) != failreason.ProviderWithdrew {
					t.Errorf("their API key %s = %v, want it to rest", when, err)
				}
				if !tc.invites {
					return
				}
				if _, err := s.accept(t, invitation); !errors.Is(err, access.ErrTokenInvalid) || !inviteUsable(t, s.mem, invitation) {
					t.Errorf("their invitation %s = %v, want it to rest", when, err)
				}
			}
			s.rig.idp.Forget()
			s.wait(61 * time.Minute)
			rest("once the service refuses them")
			temp := tc.off(t, s, u.ID)
			rest("once they are off the service")
			if gone.Store(tc.gone); tc.gone {
				rest("once the app has no such service")
			}
			if tc.steps != nil {
				tc.steps(t, s, u.Username, temp)
				rest("before they signed in")
			}
			tc.back(t, s, u.Username, temp)
			if _, err := s.bearer(t, key.Plaintext); err != nil {
				t.Errorf("their API key once they are back = %v, want it to work", err)
			}
			if _, err := s.accept(t, invitation); tc.invites && err != nil {
				t.Errorf("their invitation once they are back = %v, want it to work", err)
			}
			if got := storedUser(t, s.mem, u.ID).Away; got != "" {
				t.Errorf("Away = %q once they are back, want none", got)
			}
		})
	}
}

// TestAPasskeyOfAnotherAddress is no way in, so the service is the only one.
func TestAPasskeyOfAnotherAddress(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u, _ := s.signIn(t)
	addPasskey(t, s.mem, u, "old.example")
	key := s.mint(t, account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	s.rig.idp.Forget()
	s.wait(61 * time.Minute)
	if _, err := s.authn.Recheck(t.Context(), key.p); failreason.Of(err) != failreason.ProviderWithdrew {
		t.Errorf("their API key = %v, want it to rest", err)
	}
}

// TestAKeyThatRestsWritesNothing: the service's no can come after a request was let in
// and before it writes. An invitation the key gave waits for its person.
func TestAKeyThatRestsWritesNothing(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := mustUser(t, s.mem, "ann@home", adminRights)
	linkIdentity(t, s.mem, u, s.rig.identity())
	key := s.mint(t, account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
	invite := func(name string) (account.IssuedToken, error) {
		return s.svc.CreateInvite(t.Context(), key.p, account.NewUser{Username: name, Rights: plainRights}, 0, account.DeliverLink)
	}
	first, err := invite("first@home")
	if err != nil {
		t.Fatalf("CreateInvite = %v", err)
	}
	u = storedUser(t, s.mem, u.ID)
	u.Away = access.AwayRefused
	if err := s.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	if _, err := invite("second@home"); !errors.Is(err, account.ErrPolicyRefused) || reasonOf(err) != account.ReasonKeyNotCurrent {
		t.Errorf("CreateInvite once the service refused its person = %v, want key_not_current", err)
	}
	if _, err := s.accept(t, first.Plaintext); !errors.Is(err, access.ErrTokenInvalid) || !inviteUsable(t, s.mem, first.Plaintext) {
		t.Errorf("the key's invitation = %v, want it refused and kept", err)
	}
}

// The user, 30 December: a local account that is linked too stays the app's own.
func TestLinkedToTheProviderToo(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := passwordUser(t, s.mem, s.hasher, "alice@home", goodPassword)
	linkIdentity(t, s.mem, u, s.rig.identity())
	key := s.mint(t, account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	own := liveSession(t, u)
	_, password := s.principalOf(t, &own)
	_, session := s.signIn(t)
	s.rig.idp.Forget()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), session); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session from the service = %v, want signed out", err)
	}
	if _, err := s.authenticate(t.Context(), password); err != nil {
		t.Errorf("the session of their password = %v, want it to go on", err)
	}
	if _, err := s.authn.Recheck(t.Context(), key.p); err != nil {
		t.Errorf("their API key = %v, want it to go on", err)
	}
	owner := s.sessionPrincipal(t, s.root, time.Now())
	away := func() access.Away {
		t.Helper()
		users, err := s.svc.Users(t.Context(), owner)
		if err != nil {
			t.Fatal(err)
		}
		return users[slices.IndexFunc(users, func(l account.ListedUser) bool { return l.User.ID == u.ID })].Away
	}
	if got := away(); got != "" {
		t.Errorf("the list of people says that they are away (%s), want that they are not", got)
	}
	if log := s.withdrawals(t); len(log) != 1 || len(log[0].Event.SessionIDs) != 1 {
		t.Errorf("the log says %+v, want the one session", log)
	}
	asked := s.asked.Load()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), password); err != nil || s.asked.Load() != asked {
		t.Errorf("without a session from the service, a request = %v after %d questions, want none", err, s.asked.Load()-asked)
	}
	s.owners.Store(true) // passwords are the owners' alone from now on, so the service was their only way in
	if _, err := s.authn.Recheck(t.Context(), key.p); failreason.Of(err) != failreason.ProviderWithdrew || away() != access.AwayRefused {
		t.Errorf("their API key = %v, away %q; want it to rest, since the service has refused them", err, away())
	}
}

// A step-up through the service makes a password's session one it can end.
func TestSteppedUpAtTheProvider(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := passwordUser(t, s.mem, s.hasher, "alice@home", goodPassword)
	linkIdentity(t, s.mem, u, s.rig.identity())
	out, err := complete(t, s.svc, localClient, s.rig.sessionFlow(t, s.svc, startStepUp, s.sessionPrincipal(t, u, time.Now())))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the question right after the step-up", func() bool {
		rec, _, err := s.mem.ProviderCheckByUserID(t.Context(), u.ID)
		return err == nil && rec.Tried && !account.AsksAbout(s.svc, u.ID)
	})
	s.rig.idp.Forget()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), out.Issued.Token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session = %v, want signed out", err)
	}
}

// A session that came through the service and is confirmed with the password of the
// app since stays one of the service's.
func TestAPasswordHidesNothing(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := passwordUser(t, s.mem, s.hasher, "alice@home", goodPassword)
	linkIdentity(t, s.mem, u, s.rig.identity())
	_, session := s.signIn(t)
	issued, err := s.svc.StepUpPassword(t.Context(), localClient, s.principal(t, session), masked.NewSecret(goodPassword), "")
	if err != nil {
		t.Fatal(err)
	}
	if issued.Session.AuthMethod != access.MethodPassword {
		t.Fatalf("the session is by %s, want the password", issued.Session.AuthMethod)
	}
	s.rig.idp.Forget()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), issued.Token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session = %v, want signed out", err)
	}
}

// A new token takes the mark along.
func TestASessionStaysTheProviders(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u, session := s.signIn(t)
	p := s.principal(t, session)
	created, err := s.svc.CreateAPIKey(t.Context(), account.As(p), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}}) // which gives the session a new token
	if err != nil {
		t.Fatal(err)
	}
	s.rig.idp.Forget()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), created.Issued.Token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session with its new token = %v, want signed out", err)
	}
}

// The app's rule on who may come in is applied again to what the service says of
// the person now, and so are the rights that follow their groups.
func TestAGoodAnswerIsReadAgain(t *testing.T) {
	t.Parallel()
	mapped := account.Provisioning{Enabled: true, Rights: userRights, SyncRights: true, RightsClaim: "groups", RightsByValue: map[string][]string{"staff": {"write"}}}
	s := newStay(t, func(r *account.Rules) { r.Provisioning = mapped })
	u, session := s.signIn(t)
	s.rig.idp.Change(map[string]any{"groups": []string{"family", "staff"}})
	s.wait(time.Hour)
	p, err := s.authenticate(t.Context(), session)
	if err != nil || !p.User.May("write") {
		t.Fatalf("in the group staff a request = %v with the rights %v, want write among them", err, p.User.Rights)
	}
	s.rig.idp.Change(map[string]any{"groups": []string{"staff"}})
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), session); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("out of the family = %v, want signed out", err)
	}
	if got := storedUser(t, s.mem, u.ID).Away; got != access.AwayNotAdmitted {
		t.Errorf("Away = %q, want not_admitted", got)
	}
}

// Nobody asks about an owner (the user, 27 December).
func TestAnOwnerIsNeverAskedAbout(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := mustOwner(t, s.mem, "alice@home")
	linkIdentity(t, s.mem, u, s.rig.identity())
	out, err := complete(t, s.svc, localClient, s.signInFlow(t))
	if err != nil {
		t.Fatal(err)
	}
	s.rig.idp.Forget()
	for range 3 {
		s.wait(8 * 24 * time.Hour)
		if _, err := s.authenticate(t.Context(), out.SignedIn.Token); err != nil {
			t.Fatalf("the owner = %v, want signed in", err)
		}
	}
	if n := s.asked.Load(); n != 0 {
		t.Errorf("the service was asked %d times about an owner", n)
	}
}

// RFC 6749 section 6 lets a service give each lasting key for one use: requests
// at the same moment share one question.
func TestManyRequestsAskOnce(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	_, session := s.signIn(t)
	before := s.asked.Load()
	for range 3 {
		s.wait(time.Hour)
		var all sync.WaitGroup
		for range 20 {
			all.Go(func() {
				if _, err := s.authenticate(t.Context(), session); err != nil {
					t.Errorf("a request = %v, want signed in", err)
				}
			})
		}
		all.Wait()
	}
	if n := s.asked.Load() - before; n != 3 {
		t.Errorf("60 requests in three hours asked %d times, want 3", n)
	}
}

// scripted is an app whose login service gives the next answer of ask.
type scripted struct {
	*stay
	answer wiring.OIDCAnswer
	during func(ctx context.Context, keep func(wiring.OIDCKey) error) // runs while the service is asked, when set
	keys   []string
	off    atomic.Bool // the app has no service any more
	// missing is a service that could not be reached at the app's start.
	missing atomic.Bool
	wanted  atomic.Int64 // how often a browser was told to ask for consent again
	noKeys  atomic.Bool  // a sign-in brings no key
	asks    atomic.Bool  // the app asks its service
	claim   atomic.Pointer[string]
	broken  atomic.Int64 // how many more reads of the rules fail
}

func newScripted(t *testing.T, asks bool, edit func(*account.Rules)) *scripted {
	t.Helper()
	a := &scripted{}
	a.asks.Store(asks)
	a.stay = newStay(t, func(r *account.Rules) {
		if edit != nil {
			edit(r)
		}
		if name := a.claim.Load(); name != nil {
			r.OIDCAdmission.Claim = *name
		}
		if a.broken.Load() > 0 && a.broken.Add(-1) >= 0 {
			r.OIDCAdmission.AllowedValues = nil // which no rules may say
		}
		if a.off.Load() {
			r.OIDC = account.OIDCMethod{}
			return
		}
		if a.missing.Load() {
			r.OIDC = oidc.Method(nil)
			return
		}
		ops, _ := wiring.ResolveOIDC(r.OIDC)
		ops.WantKey = func(http.ResponseWriter, access.CookieConfig) { a.wanted.Add(1) }
		finish := ops.Finish
		ops.Finish = func(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback, needed []string) (wiring.OIDCFlow, wiring.OIDCClaims, error) {
			flow, claims, err := finish(w, r, session, cb, needed)
			if a.noKeys.Load() {
				claims.Key = wiring.OIDCKey{}
			}
			return flow, claims, err
		}
		ops.Ask = nil
		if a.asks.Load() {
			ops.Ask = func(ctx context.Context, key string, _ []string, keep func(wiring.OIDCKey) error) wiring.OIDCAnswer {
				a.keys = append(a.keys, key)
				if a.during != nil {
					a.during(ctx, keep)
				}
				return a.answer
			}
		}
		r.OIDC = wiring.NewOIDC(&ops)
	})
	return a
}

// managed stores somebody the service manages alone, with a session from it and an
// API key, and rec about them, its times counted back from now.
func (a *scripted) managed(t *testing.T, rec account.ProviderCheck) (*access.User, masked.Secret, minted) {
	t.Helper()
	u := passwordUser(t, a.mem, nil, "alice@home", "")
	linkIdentity(t, a.mem, u, a.rig.identity())
	key := a.mint(t, account.OutOfBand("socket"), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	sess := liveSession(t, u)
	sess.AuthMethod, sess.ViaProvider = access.MethodPasskey, true
	_, token := a.principalOf(t, &sess)
	rec.UserID = u.ID
	if err := a.mem.SetProviderCheck(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	a.wait(time.Hour) // past the look that the first request had
	return u, token, key
}

// The rules of design-provider-check.md, 3 to 8, each with the time and the answer
// that decide it. No answer throws anybody out by itself, and a refusal only
// does where it can be about nothing else than the person.
func TestWhatAnAnswerMeans(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	good := wiring.OIDCAnswer{Outcome: wiring.OIDCGood, Sent: true, Claims: wiring.OIDCClaims{PreferredUsername: "alice", Strings: map[string][]string{"groups": {"family"}}}}
	answers := func(o wiring.OIDCOutcome) wiring.OIDCAnswer { return wiring.OIDCAnswer{Outcome: o, Sent: true} }
	// ago is a record whose times lie so far back once the question is asked.
	type ago struct {
		signedIn, good, asked, silent, nameless, from, until time.Duration
		noKey, sent, untried                                 bool
	}
	for name, tc := range map[string]struct {
		rec                  ago
		answer               wiring.OIDCAnswer
		noQuestion, noGroups bool // the app asks nothing, or names no claim
		asked                bool // the service has to have been asked
		out, rests           bool // the session ends, the API key rests
		lost                 bool // the key is dropped
		silent               bool // the record says that no answer comes
		away                 access.Away
	}{
		"good":                                 {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: good, asked: true},
		"good_after_six_days_without":          {rec: ago{signedIn: 90 * day, good: 6 * day, asked: 5 * time.Minute, silent: 6 * day, sent: true}, answer: good, asked: true},
		"refused":                              {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCRefused), asked: true, out: true, rests: true, away: access.AwayRefused},
		"denied_with_an_old_key":               {rec: ago{signedIn: 90 * day, good: 3 * day, asked: 3 * day}, answer: answers(wiring.OIDCDenied), asked: true, out: true, rests: true, away: access.AwayRefused},
		"denied_with_a_key_sent_before":        {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: time.Hour, silent: time.Hour, sent: true}, answer: answers(wiring.OIDCDenied), asked: true, out: true, rests: true, away: access.AwayRefused},
		"denied_with_a_key_never_tried":        {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, untried: true}, answer: answers(wiring.OIDCDenied), asked: true, lost: true},
		"no_name":                              {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCGone), asked: true},
		"no_name_for_59_minutes":               {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: time.Hour, nameless: 59 * time.Minute}, answer: answers(wiring.OIDCGone), asked: true},
		"no_name_for_an_hour":                  {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: time.Hour, nameless: time.Hour}, answer: answers(wiring.OIDCGone), asked: true, out: true, rests: true, away: access.AwayRefused},
		"no_name_after_two_days_of_silence":    {rec: ago{signedIn: 90 * day, good: 2 * day, asked: 5 * time.Minute, silent: 2 * day}, answer: answers(wiring.OIDCGone), asked: true},
		"refused_with_an_old_key":              {rec: ago{signedIn: 90 * day, good: 3 * day, asked: 3 * day}, answer: answers(wiring.OIDCRefused), asked: true, lost: true},
		"refused_with_a_key_a_week_old":        {rec: ago{signedIn: 90 * day, good: 7 * day, asked: 7 * day}, answer: answers(wiring.OIDCRefused), asked: true, lost: true, out: true, rests: true, away: access.AwayUnreachable},
		"refused_with_a_key_sent_before":       {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: time.Hour, silent: time.Hour, sent: true}, answer: answers(wiring.OIDCRefused), asked: true, lost: true},
		"refused_with_a_key_never_tried":       {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, untried: true}, answer: answers(wiring.OIDCRefused), asked: true, lost: true},
		"no_name_with_a_key_never_tried":       {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, nameless: time.Hour, untried: true}, answer: answers(wiring.OIDCGone), asked: true, lost: true},
		"no_answer":                            {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"no_answer_for_six_days":               {rec: ago{signedIn: 90 * day, good: 6 * day, asked: 5 * time.Minute, silent: 6 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"no_answer_for_a_week":                 {rec: ago{signedIn: 90 * day, good: 8 * day, asked: 5 * time.Minute, silent: 7 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, out: true, rests: true, away: access.AwayUnreachable},
		"no_answer_the_first_time_in_a_month":  {rec: ago{signedIn: 90 * day, good: 30 * day, asked: 30 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"no_answer_before_and_after_a_holiday": {rec: ago{signedIn: 90 * day, good: 14 * day, asked: 14 * day, silent: 14 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"asked_four_minutes_ago_in_vain":       {rec: ago{signedIn: 90 * day, good: time.Hour, asked: 4 * time.Minute, silent: time.Hour}, answer: good, silent: true},
		"a_clock_set_back":                     {rec: ago{signedIn: day, good: time.Hour, asked: -3 * day}, answer: good, asked: true},
		"a_key_not_yet_taken":                  {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, from: -time.Minute}, answer: good},
		"a_key_that_ran_out_today":             {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: 2 * time.Hour, until: time.Minute}, answer: good},
		"a_key_that_ran_out_a_week_ago":        {rec: ago{signedIn: 90 * day, good: 7*day + time.Hour, asked: 7*day + time.Hour, until: 7 * day}, answer: good, out: true, rests: true, away: access.AwayUnreachable},
		"no_key":                               {rec: ago{signedIn: 6 * day, good: 6 * day, noKey: true}, answer: good},
		"no_key_for_a_week":                    {rec: ago{signedIn: 7 * day, good: 7 * day, noKey: true}, answer: good, out: true, rests: true, away: access.AwayUnreachable},
		"a_key_nobody_can_open":                {rec: ago{signedIn: day / 2, good: day / 2, asked: time.Hour}, answer: answers(wiring.OIDCUnusable), asked: true, lost: true},
		"the_app_may_not_ask":                  {rec: ago{signedIn: day / 2, good: day / 2, asked: time.Hour}, answer: answers(wiring.OIDCNotSetUp), asked: true, lost: true},
		"no_group_rule":                        {rec: ago{signedIn: 6 * day, good: time.Hour, asked: time.Hour}, answer: good, noGroups: true, asked: true},
		"no_group_rule_for_a_week":             {rec: ago{signedIn: 7 * day, good: time.Hour, asked: time.Hour}, answer: good, noGroups: true, asked: true, out: true},
		"an_app_that_asks_nothing":             {rec: ago{signedIn: 6 * day, good: 6 * day}, answer: good, noQuestion: true},
		"an_app_that_asks_nothing_for_a_week":  {rec: ago{signedIn: 7 * day, good: 7 * day}, answer: good, noQuestion: true, out: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newScripted(t, !tc.noQuestion, func(r *account.Rules) {
				if tc.noGroups {
					r.OIDCAdmission = account.OIDCAdmission{}
				}
			})
			a.answer = tc.answer
			then := a.now().Add(time.Hour)
			at := func(d time.Duration) time.Time {
				if d == 0 {
					return time.Time{}
				}
				return then.Add(-d)
			}
			rec := account.ProviderCheck{
				Key: "sealed", SignedInAt: at(tc.rec.signedIn), GoodAt: at(tc.rec.good), AskedAt: at(tc.rec.asked), SilentSince: at(tc.rec.silent), NamelessSince: at(tc.rec.nameless),
				KeyFrom: at(tc.rec.from), KeyUntil: at(tc.rec.until), Sent: tc.rec.sent, Tried: !tc.rec.untried,
			}
			if tc.rec.noKey {
				rec.Key = ""
			}
			u, session, key := a.managed(t, rec)
			_, err := a.authenticate(t.Context(), session)
			if signedOut := errors.Is(err, access.ErrUnauthenticated); signedOut != tc.out || err != nil && !signedOut {
				t.Errorf("a request = %v, want signed out %t", err, tc.out)
			}
			if asked := len(a.keys) > 0; asked != tc.asked {
				t.Errorf("the service was asked %t, want %t", asked, tc.asked)
			}
			if _, err := a.authn.Recheck(t.Context(), key.p); (failreason.Of(err) == failreason.ProviderWithdrew) != tc.rests || err != nil && !tc.rests {
				t.Errorf("the API key = %v, want it to rest %t", err, tc.rests)
			}
			if got := storedUser(t, a.mem, u.ID).Away; got != tc.away {
				t.Errorf("Away = %q, want %q", got, tc.away)
			}
			after, found, err := a.mem.ProviderCheckByUserID(t.Context(), u.ID)
			if err != nil || !found {
				t.Fatalf("the record is there %t, %v", found, err)
			}
			if (after.Key == "") != (tc.lost || tc.rec.noKey || tc.away != "") || after.SilentSince.IsZero() == tc.silent && !tc.lost {
				t.Errorf("the record = %+v, want the key dropped %t and no answer noted %t", after, tc.lost, tc.silent)
			}
			if n := len(a.withdrawals(t)); n != min(1, len(tc.away)) {
				t.Errorf("the log has %d withdrawals", n)
			}
		})
	}
}

// OpenID Connect Core 1.0 section 12 and RFC 6749 section 6: the key that comes
// back is stored before anything else is made of the answer, and what is said
// about an older key ends no newer sign-in.
func TestASignInWhileTheProviderIsAsked(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{"with_another_key": "of a sign-in", "with_no_other_key": "next"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newScripted(t, true, nil)
			a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCRefused, Sent: true}
			at := a.now()
			rec := account.ProviderCheck{Key: "old", SignedInAt: at, GoodAt: at.Add(time.Hour), AskedAt: at, Tried: true}
			u, session, _ := a.managed(t, rec)
			var kept, late error
			a.during = func(_ context.Context, keep func(wiring.OIDCKey) error) {
				kept = keep(wiring.OIDCKey{Sealed: "next"})
				newer := account.ProviderCheck{UserID: u.ID, Key: key, SignedInAt: a.now(), GoodAt: a.now(), AskedAt: a.now(), Tried: true}
				if err := a.mem.SetProviderCheck(t.Context(), newer); err != nil {
					t.Error(err)
				}
				late = keep(wiring.OIDCKey{Sealed: "later"})
			}
			if _, err := a.authenticate(t.Context(), session); err != nil {
				t.Errorf("a request = %v, want signed in: the refusal was about the key before the sign-in", err)
			}
			after, _, err := a.mem.ProviderCheckByUserID(t.Context(), u.ID)
			if err != nil || kept != nil || late == nil || after.Key != key {
				t.Errorf("keep = %v, then %v, the record %+v, %v; want the first kept, the second refused, and the sign-in's key there", kept, late, after, err)
			}
		})
	}
}

// A switch that goes off, or other rules, while the service is asked: its answer is
// about something the app does not go by any more.
func TestTheRulesChangeWhileTheProviderIsAsked(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(a *scripted){
		"asks_nothing":  func(a *scripted) { a.asks.Store(false) },
		"another_claim": func(a *scripted) { a.claim.Store(new("roles")) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newScripted(t, true, nil)
			a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCGood, Sent: true, Claims: wiring.OIDCClaims{PreferredUsername: "alice"}} // in no group
			at := a.now()
			u, session, _ := a.managed(t, account.ProviderCheck{Key: "sealed", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
			a.during = func(context.Context, func(wiring.OIDCKey) error) { change(a) }
			if _, err := a.authenticate(t.Context(), session); err != nil || storedUser(t, a.mem, u.ID).Away != "" {
				t.Errorf("a request = %v, want signed in", err)
			}
		})
	}
}

// Somebody about whom there is no record, as in a store that began before there
// were any: their time begins at the first use, and ends as anybody's.
func TestNoRecordYet(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	u, session, _ := a.managed(t, account.ProviderCheck{})
	if err := a.mem.DeleteProviderCheck(t.Context(), u.ID); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		wait time.Duration
		in   bool
	}{{0, true}, {7*24*time.Hour - time.Hour, true}, {time.Hour, false}} {
		a.wait(step.wait)
		if _, err := a.authenticate(t.Context(), session); (err == nil) != step.in {
			t.Errorf("%v later a request = %v, want signed in %t", step.wait, err, step.in)
		}
	}
	if len(a.keys) != 0 {
		t.Error("the service was asked with no key")
	}
}

// Who gave an invitation and has not used the app since is asked about when it is
// used: the service may have let go of them.
func TestAnInvitationAsksAboutItsGiver(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u, _ := s.signIn(t)
	invitation := storeInvite(t, s.mem, userRights, func(tok *access.OneTimeToken) {
		tok.IssuedByUser, tok.ExpiresAt = u.ID, time.Now().Add(48*time.Hour)
	})
	s.rig.idp.Forget()
	s.wait(2 * time.Hour)
	if _, err := s.accept(t, invitation); !errors.Is(err, access.ErrTokenInvalid) || !inviteUsable(t, s.mem, invitation) {
		t.Errorf("the invitation = %v, want it refused and kept", err)
	}
	if got := storedUser(t, s.mem, u.ID).Away; got != access.AwayRefused {
		t.Errorf("Away = %q, want refused", got)
	}
}

// A link waits for its person's yes, and so does the key that came with it: a
// service such as Google gives none at the next sign-in.
func TestALinkBringsItsKey(t *testing.T) {
	t.Parallel()
	s := newStay(t, nil)
	u := passwordUser(t, s.mem, s.hasher, "alice@home", goodPassword)
	p := s.sessionPrincipal(t, u, time.Now())
	if _, err := linkOver(t, s.svc, presenting(localClient, p), s.rig.sessionFlow(t, s.svc, startLink, p)); err != nil {
		t.Fatal(err)
	}
	rec, found, err := s.mem.ProviderCheckByUserID(t.Context(), u.ID)
	if err != nil || !found || rec.Key == "" {
		t.Errorf("after the link the record = %+v, %t, %v; want the key of the sign-in", rec, found, err)
	}
}

// A key that is sealed again before it is sent counts as sent: when the answer is
// lost, the service may have used it up, and its next no says nothing about the
// person (RFC 6749 section 6).
func TestAKeySealedAgainCountsAsSent(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	at := a.now()
	u, session, _ := a.managed(t, account.ProviderCheck{Key: "under the key before", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
	a.answer = wiring.OIDCAnswer{Sent: true}
	a.during = func(_ context.Context, keep func(wiring.OIDCKey) error) {
		if err := keep(wiring.OIDCKey{Sealed: "again", Leaves: true}); err != nil {
			t.Error(err)
		}
	}
	if _, err := a.authenticate(t.Context(), session); err != nil {
		t.Fatalf("a request whose answer was lost = %v, want signed in", err)
	}
	if rec, _, err := a.mem.ProviderCheckByUserID(t.Context(), u.ID); err != nil || rec.Key != "again" || !rec.Sent {
		t.Errorf("the record = %+v, %v; want the key as it was sealed again, noted as sent", rec, err)
	}
}

// A store that fails once does not lose what the service said.
func TestARefusalIsSavedAgain(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCRefused, Sent: true}
	at := a.now()
	u, session, _ := a.managed(t, account.ProviderCheck{Key: "sealed", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
	a.during = func(context.Context, func(wiring.OIDCKey) error) { a.broken.Store(1) }
	if _, err := a.authenticate(t.Context(), session); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("a request = %v, want signed out", err)
	}
	if got := storedUser(t, a.mem, u.ID).Away; got != access.AwayRefused || len(a.keys) != 1 {
		t.Errorf("Away = %q after %d questions, want refused after one", got, len(a.keys))
	}
}

// A service that does not answer costs one request five seconds, and once five
// people in a row have heard nothing, nobody waits any more.
func TestNobodyWaitsForAServiceThatIsAway(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	synctest.Test(t, func(t *testing.T) {
		var running, most, asked atomic.Int64
		var answers atomic.Bool
		ops, _ := wiring.ResolveOIDC(oidc.Method(rig.provider))
		ops.Ask = func(ctx context.Context, _ string, _ []string, _ func(wiring.OIDCKey) error) wiring.OIDCAnswer {
			asked.Add(1)
			most.Store(max(most.Load(), running.Add(1)))
			defer running.Add(-1)
			if answers.Load() {
				return wiring.OIDCAnswer{Outcome: wiring.OIDCGood, Sent: true, Claims: wiring.OIDCClaims{PreferredUsername: "x"}}
			}
			<-ctx.Done()
			return wiring.OIDCAnswer{Sent: true}
		}
		f := newFixture(t, options{rules: func() account.Rules { return account.Rules{OIDC: wiring.NewOIDC(&ops)} }})
		var sessions []masked.Secret
		for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
			u := mustUser(t, f.mem, name+"@home", userRights)
			sess := liveSession(t, u)
			sess.ViaProvider = true
			_, token := f.principalOf(t, &sess)
			linkIdentity(t, f.mem, u, access.OIDCIdentity{Issuer: oidcIssuer, Subject: name})
			now := time.Now()
			if err := f.mem.SetProviderCheck(t.Context(), account.ProviderCheck{UserID: u.ID, Key: "sealed", SignedInAt: now, GoodAt: now, Tried: true}); err != nil {
				t.Fatal(err)
			}
			sessions = append(sessions, token)
		}
		took := func(i int) time.Duration {
			start := time.Now()
			if _, err := f.authenticate(t.Context(), sessions[i]); err != nil {
				t.Errorf("person %d = %v, want signed in", i, err)
			}
			return time.Since(start)
		}
		for i := range 5 {
			if d := took(i); d != 5*time.Second {
				t.Errorf("person %d waited %v, want 5s", i, d)
			}
			if d := took(i); d != 0 {
				t.Errorf("person %d waited %v more while the question went on, want no more", i, d)
			}
		}
		time.Sleep(time.Minute)
		most.Store(0)
		for i := 5; i < 7; i++ {
			if took(i) != 0 {
				t.Errorf("after five people without an answer person %d waited", i)
			}
			synctest.Wait()
		}
		synctest.Wait()
		if most.Load() != 1 {
			t.Errorf("%d questions at once, want one while the service is away", most.Load())
		}
		u, _, _ := f.mem.UserByUsername(t.Context(), "g@home")
		if rec, _, err := f.mem.ProviderCheckByUserID(t.Context(), u.ID); err != nil || rec.SilentSince.IsZero() || rec.Sent {
			t.Errorf("who had no turn has the record %+v, %v; want the week to have begun, and no key sent", rec, err)
		}
		answers.Store(true)
		time.Sleep(5 * time.Minute)
		took(5)
		synctest.Wait()
		time.Sleep(5 * time.Minute)
		before := asked.Load()
		if took(6); asked.Load() != before+1 {
			t.Error("after an answer the next person is not asked about")
		}
	})
}

// A stop does not wait for a service that does not answer, and what was sent is
// written down.
func TestShutdownDuringAQuestion(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	at := a.now()
	started := make(chan struct{})
	a.during = func(ctx context.Context, _ func(wiring.OIDCKey) error) { close(started); <-ctx.Done() }
	a.answer = wiring.OIDCAnswer{Sent: true}
	u, session, _ := a.managed(t, account.ProviderCheck{Key: "sealed", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
	go func() { _, _ = a.authenticate(t.Context(), session) }()
	<-started
	if err := a.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	rec, found, err := a.mem.ProviderCheckByUserID(t.Context(), u.ID)
	if err != nil || !found || !rec.Sent || rec.SilentSince.IsZero() {
		t.Errorf("the record = %+v, %t, %v; want the key noted as sent, and no answer", rec, found, err)
	}
	a.wait(time.Hour)
	if _, err := a.authenticate(t.Context(), session); err != nil {
		t.Errorf("a request after the stop = %v, want no wait and no refusal", err)
	}
}

// A person whom the service manages and who gets a way in of the app's own is the
// app's from then on, and an app without its service looks at nothing of this.
func TestWhatRestsAndWhatDoesNot(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit  func(t *testing.T, a *scripted, u *access.User)
		rests bool
	}{
		"managed":                             {edit: func(*testing.T, *scripted, *access.User) {}, rests: true},
		"a_password":                          {edit: func(t *testing.T, a *scripted, u *access.User) { u.PasswordHash = seedHash(t, a.hasher, goodPassword) }},
		"an_owner":                            {edit: func(_ *testing.T, _ *scripted, u *access.User) { u.Owner = true }},
		"no_service":                          {edit: func(_ *testing.T, a *scripted, _ *access.User) { a.off.Store(true) }},
		"a_service_not_there_and_no_key_left": {edit: func(_ *testing.T, a *scripted, u *access.User) { a.missing.Store(true) }, rests: true},
		"a_service_not_there_at_the_start":    {edit: func(_ *testing.T, a *scripted, _ *access.User) { a.missing.Store(true) }, rests: true},
		"a_password_asleep_by_the_mode": {edit: func(t *testing.T, a *scripted, u *access.User) {
			u.PasswordHash = seedHash(t, a.hasher, goodPassword)
			if err := a.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatal(err)
			}
		}, rests: true},
		"asks_none": {edit: func(_ *testing.T, a *scripted, _ *access.User) { a.asks.Store(false) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newScripted(t, true, nil)
			u, _, key := a.managed(t, account.ProviderCheck{})
			u = storedUser(t, a.mem, u.ID)
			u.Away = access.AwayRefused
			tc.edit(t, a, u)
			if err := a.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatal(err)
			}
			if _, err := a.authn.Recheck(t.Context(), key.p); (err != nil) != tc.rests {
				t.Errorf("the API key = %v, want it to rest %t", err, tc.rests)
			}
		})
	}
}

// A service that is not there when the app starts, as after a power cut: the week
// begins, nobody is out before, and a question is sent once it is back.
func TestAServiceMissingAtTheStart(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCGood, Sent: true, Claims: wiring.OIDCClaims{PreferredUsername: "alice", Strings: map[string][]string{"groups": {"family"}}}}
	at := a.now()
	u, session, _ := a.managed(t, account.ProviderCheck{Key: "sealed", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
	// use is a request, and the question it brought about, for which nobody waits once
	// one got no answer.
	use := func() error {
		_, err := a.authenticate(t.Context(), session)
		eventually(t, "the end of the question", func() bool { return !account.AsksAbout(a.svc, u.ID) })
		return err
	}
	a.missing.Store(true)
	for range 6 {
		a.wait(24 * time.Hour)
		if err := use(); err != nil {
			t.Fatalf("within the week a request = %v, want signed in", err)
		}
	}
	silence, err := a.svc.ProviderSilence(t.Context(), 3*24*time.Hour)
	if err != nil || silence.People != 1 || len(a.keys) != 0 {
		t.Errorf("ProviderSilence = %+v, %v after %d questions; want one person and no question", silence, err, len(a.keys))
	}
	a.missing.Store(false)
	a.wait(time.Hour)
	if err := use(); err != nil || len(a.keys) != 1 {
		t.Errorf("once the service is back a request = %v after %d questions, want one good one", err, len(a.keys))
	}
	a.missing.Store(true)
	for day := range 8 {
		a.wait(24 * time.Hour)
		if err := use(); err != nil {
			t.Fatalf("on day %d without the service a request = %v", day+1, err)
		}
	}
	if err := use(); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("after a week without the service a request = %v, want signed out", err)
	}
	if got := storedUser(t, a.mem, u.ID).Away; got != access.AwayUnreachable {
		t.Errorf("Away = %q, want unreachable", got)
	}
}

// Google gives a key at the first consent alone: a sign-in after which nobody can
// ask makes that browser's next one ask for consent again.
func TestASignInWithoutAKey(t *testing.T) {
	t.Parallel()
	a := newScripted(t, true, nil)
	a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCGood, Sent: true, Claims: wiring.OIDCClaims{PreferredUsername: "alice", Strings: map[string][]string{"groups": {"family"}}}}
	for _, step := range []struct {
		noKey  bool
		wanted int64
	}{{true, 1}, {false, 1}, {true, 1}} { // the last one still has the key of the one before
		a.noKeys.Store(step.noKey)
		if _, err := complete(t, a.svc, localClient, a.signInFlow(t)); err != nil {
			t.Fatal(err)
		}
		if got := a.wanted.Load(); got != step.wanted {
			t.Errorf("after a sign-in with no key %t the browser was told %d times, want %d", step.noKey, got, step.wanted)
		}
	}
}
