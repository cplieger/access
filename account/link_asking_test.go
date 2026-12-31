package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestALinkEveryFiveMinutes: whoever asks again at once gets no second mail, so nobody
// fills a mailbox (OWASP's Forgot Password Cheat Sheet).
func TestALinkEveryFiveMinutes(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	w.link(t)
	for _, after := range []time.Duration{0, 5*time.Minute - time.Second} {
		w.pass(after)
		if got := w.asked(t, "alice@home"); len(got) != 0 {
			t.Errorf("%v later the letters = %+v, want none", after, got)
		}
	}
	w.pass(time.Second)
	w.link(t)
}

// TestAskingWhileManyAsk: a flood of names is dropped, and the page has its answer at once.
func TestAskingWhileManyAsk(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	free := account.FillAsked(w.svc)
	answered := make(chan error, 1)
	go func() { answered <- w.svc.ForgotPassword(t.Context(), clientAt(1), "alice@home") }()
	select {
	case err := <-answered:
		if err != nil {
			t.Errorf("ForgotPassword = %v, want the answer that every name gets", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the page waits for the names before it")
	}
	free()
	w.link(t)
}

// TestWhereAskingIsOffered: the sign-in page has the link once somebody has set the app up,
// while mail goes out and people sign in here.
func TestWhereAskingIsOffered(t *testing.T) {
	t.Parallel()
	offered := func(f *sfFixture) bool {
		t.Helper()
		st, err := f.svc.State(t.Context(), localClient)
		if err != nil {
			t.Fatal(err)
		}
		return st.PasswordLink
	}
	fresh := newSF(t, linkRules(), pwOptions{edit: func(c *account.Config) { c.Mailer = &post{} }})
	if offered(fresh) {
		t.Error("before the first setup it is offered")
	}
	w := newLinkWorld(t, linkRules())
	if !offered(w.sfFixture) {
		t.Error("in an app that sends mail it is not offered")
	}
	w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin})
	if offered(w.sfFixture) {
		t.Error("with mail off it is offered")
	}
	w.set(linkRules())
	if err := w.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
		t.Fatal(err)
	}
	if offered(w.sfFixture) {
		t.Error("where everybody signs in at the login service it is offered")
	}
}

// TestAPanicBehindALink: a link is made apart from the request, where a panic of the app's
// Mailer would end the whole app.
func TestAPanicBehindALink(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	w.post.onHold = func() { panic("the app's own") }
	if got := w.asked(t, "alice@home"); len(got) != 0 {
		t.Errorf("the letters = %+v, want none", got)
	}
	w.post.onHold = nil
	w.pass(5 * time.Minute)
	w.link(t)
}

// TestALinkThatWasNotMade costs nothing of the day's share, and one that a store writes
// twice, since another write came between, is one.
func TestALinkThatWasNotMade(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	w := newLinkWorldWith(t, linkRules(), pwOptions{options: options{store: fs}})
	for range 5 {
		fs.failCall("CreateOneTimeToken")
		if got := w.asked(t, "alice@home"); len(got) != 0 {
			t.Fatalf("with a failing store the letters = %+v, want none", got)
		}
		w.pass(5 * time.Minute)
	}
	fs.reRun(true)
	secret := w.link(t)
	fs.reRun(false)
	w.open(t, secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
}

// TestALinkOpensDuringAFlood: strangers who fail on a name do not keep its person from the
// mail they got.
func TestALinkOpensDuringAFlood(t *testing.T) {
	t.Parallel()
	w := newLinkWorldWith(t, linkRules(), pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }})
	secret := w.link(t)
	if _, err := w.login(t.Context(), clientAt(50), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("a stranger's try = %v, want ErrInvalidCredentials", err)
	}
	w.open(t, secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
}
