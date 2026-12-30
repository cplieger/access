package account_test

import (
	"context"
	"errors"
	"net/http"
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
)

// stay is an app that asks its login service about people, on a clock the test
// moves.
type stay struct {
	*oidcFixture
	ahead *atomic.Int64 // nanoseconds the clock is ahead
	asked *atomic.Int64 // refreshes the service was sent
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
			if edit != nil {
				edit(r)
			}
		})
	}})
	mustOwner(t, s.mem, "root@home") // the app is set up
	return s
}

func (s *stay) now() time.Time { return time.Now().Add(time.Duration(s.ahead.Load())) }

func (s *stay) wait(d time.Duration) { s.ahead.Add(int64(d)) }

// signIn signs in through the service and waits for the question right after it,
// which tries the key.
func (s *stay) signIn(t *testing.T) (*access.User, access.Secret) {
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
	if got := storedUser(t, s.mem, u.ID).Away; got != "" {
		t.Errorf("Away = %q, want none", got)
	}
	if log := s.withdrawals(t); len(log) != 1 || len(log[0].Event.SessionIDs) != 1 {
		t.Errorf("the log says %+v, want the one session", log)
	}
	asked := s.asked.Load()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), password); err != nil || s.asked.Load() != asked {
		t.Errorf("without a session from the service, a request = %v after %d questions, want none", err, s.asked.Load()-asked)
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
		return err == nil && rec.Tried
	})
	s.rig.idp.Forget()
	s.wait(time.Hour)
	if _, err := s.authenticate(t.Context(), out.Issued.Token); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the session = %v, want signed out", err)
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
}

func newScripted(t *testing.T, asks bool, edit func(*account.Rules)) *scripted {
	t.Helper()
	a := &scripted{}
	a.stay = newStay(t, func(r *account.Rules) {
		if edit != nil {
			edit(r)
		}
		if a.off.Load() {
			r.OIDC = account.OIDCMethod{}
			return
		}
		ops, _ := wiring.ResolveOIDC(r.OIDC)
		ops.Ask = nil
		if asks {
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
func (a *scripted) managed(t *testing.T, rec account.ProviderCheck) (*access.User, access.Secret, minted) {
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
		signedIn, good, asked, silent, from, until time.Duration
		noKey, sent, untried                       bool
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
		"good":                                {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: good, asked: true},
		"good_after_six_days_without":         {rec: ago{signedIn: 90 * day, good: 6 * day, asked: 5 * time.Minute, silent: 6 * day, sent: true}, answer: good, asked: true},
		"refused":                             {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCRefused), asked: true, out: true, rests: true, away: access.AwayRefused},
		"gone":                                {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCGone), asked: true, out: true, rests: true, away: access.AwayRefused},
		"refused_with_an_old_key":             {rec: ago{signedIn: 90 * day, good: 3 * day, asked: 3 * day}, answer: answers(wiring.OIDCRefused), asked: true, lost: true, out: true},
		"refused_with_a_key_sent_before":      {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: time.Hour, silent: time.Hour, sent: true}, answer: answers(wiring.OIDCRefused), asked: true, lost: true},
		"refused_with_a_key_never_tried":      {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, untried: true}, answer: answers(wiring.OIDCRefused), asked: true, lost: true},
		"gone_with_a_key_never_tried":         {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, untried: true}, answer: answers(wiring.OIDCGone), asked: true, lost: true},
		"no_answer":                           {rec: ago{signedIn: 90 * day, good: time.Hour, asked: time.Hour}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"no_answer_for_six_days":              {rec: ago{signedIn: 90 * day, good: 6 * day, asked: 5 * time.Minute, silent: 6 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"no_answer_for_a_week":                {rec: ago{signedIn: 90 * day, good: 8 * day, asked: 5 * time.Minute, silent: 7 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, out: true, rests: true, away: access.AwayUnreachable},
		"no_answer_the_first_time_in_a_month": {rec: ago{signedIn: 90 * day, good: 30 * day, asked: 30 * day}, answer: answers(wiring.OIDCNoAnswer), asked: true, silent: true},
		"asked_four_minutes_ago_in_vain":      {rec: ago{signedIn: 90 * day, good: time.Hour, asked: 4 * time.Minute, silent: time.Hour}, answer: good, silent: true},
		"a_clock_set_back":                    {rec: ago{signedIn: day, good: time.Hour, asked: -3 * day}, answer: good, asked: true},
		"a_key_not_yet_taken":                 {rec: ago{signedIn: time.Hour, good: time.Hour, asked: time.Hour, from: -time.Minute}, answer: good},
		"a_key_that_ran_out_today":            {rec: ago{signedIn: 90 * day, good: 2 * time.Hour, asked: 2 * time.Hour, until: time.Minute}, answer: good},
		"a_key_that_ran_out_yesterday":        {rec: ago{signedIn: 90 * day, good: 25 * time.Hour, asked: 25 * time.Hour, until: day}, answer: good, out: true},
		"no_key":                              {rec: ago{signedIn: 23 * time.Hour, good: 23 * time.Hour, noKey: true}, answer: good},
		"no_key_for_a_day":                    {rec: ago{signedIn: day, good: day, noKey: true}, answer: good, out: true},
		"no_key_for_a_week":                   {rec: ago{signedIn: 7 * day, good: 7 * day, noKey: true}, answer: good, out: true, rests: true, away: access.AwayUnreachable},
		"a_key_nobody_can_open":               {rec: ago{signedIn: day / 2, good: day / 2, asked: time.Hour}, answer: answers(wiring.OIDCUnusable), asked: true, lost: true},
		"the_app_may_not_ask":                 {rec: ago{signedIn: day / 2, good: day / 2, asked: time.Hour}, answer: answers(wiring.OIDCNotSetUp), asked: true, lost: true},
		"no_group_rule":                       {rec: ago{signedIn: 23 * time.Hour, good: time.Hour, asked: time.Hour}, answer: good, noGroups: true, asked: true},
		"no_group_rule_for_a_day":             {rec: ago{signedIn: day, good: time.Hour, asked: time.Hour}, answer: good, noGroups: true, asked: true, out: true},
		"an_app_that_asks_nothing":            {rec: ago{signedIn: 23 * time.Hour, good: 23 * time.Hour}, answer: good, noQuestion: true},
		"an_app_that_asks_nothing_for_a_day":  {rec: ago{signedIn: 30 * day, good: 30 * day}, answer: good, noQuestion: true, out: true},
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
				Key: "sealed", SignedInAt: at(tc.rec.signedIn), GoodAt: at(tc.rec.good), AskedAt: at(tc.rec.asked), SilentSince: at(tc.rec.silent),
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
			if err != nil || found != (tc.away == "") {
				t.Fatalf("the record is there %t, %v; want it gone only with the person", found, err)
			}
			if found && ((after.Key == "") != (tc.lost || tc.rec.noKey) || after.SilentSince.IsZero() == tc.silent && !tc.lost) {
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
	a := newScripted(t, true, nil)
	a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCRefused, Sent: true}
	at := a.now()
	rec := account.ProviderCheck{Key: "old", SignedInAt: at, GoodAt: at.Add(time.Hour), AskedAt: at, Tried: true}
	u, session, _ := a.managed(t, rec)
	var kept, late error
	a.during = func(_ context.Context, keep func(wiring.OIDCKey) error) {
		kept = keep(wiring.OIDCKey{Sealed: "next"})
		newer := account.ProviderCheck{UserID: u.ID, Key: "of a sign-in", SignedInAt: a.now(), GoodAt: a.now(), AskedAt: a.now()}
		if err := a.mem.SetProviderCheck(t.Context(), newer); err != nil {
			t.Error(err)
		}
		late = keep(wiring.OIDCKey{Sealed: "later"})
	}
	if _, err := a.authenticate(t.Context(), session); err != nil {
		t.Errorf("a request = %v, want signed in: the refusal was about the key before the sign-in", err)
	}
	after, _, err := a.mem.ProviderCheckByUserID(t.Context(), u.ID)
	if err != nil || kept != nil || late == nil || after.Key != "of a sign-in" {
		t.Errorf("keep = %v, then %v, the record %+v, %v; want the first kept, the second refused, and the sign-in's key there", kept, late, after, err)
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
		var sessions []access.Secret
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
		if most.Store(0); took(5)+took(6) != 0 {
			t.Error("after five people without an answer somebody waited")
		}
		synctest.Wait()
		if most.Load() != 1 {
			t.Errorf("%d questions at once, want one while the service is away", most.Load())
		}
		answers.Store(true)
		time.Sleep(5 * time.Minute)
		took(5)
		synctest.Wait()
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
		"managed":    {edit: func(*testing.T, *scripted, *access.User) {}, rests: true},
		"a_password": {edit: func(t *testing.T, a *scripted, u *access.User) { u.PasswordHash = seedHash(t, a.hasher, goodPassword) }},
		"an_owner":   {edit: func(_ *testing.T, _ *scripted, u *access.User) { u.Owner = true }},
		"no_service": {edit: func(_ *testing.T, a *scripted, _ *access.User) { a.off.Store(true) }},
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
