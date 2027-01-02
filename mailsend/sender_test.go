package mailsend_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/go/core/masked"
)

// office is a Sender whose mails go to answer, with what it heard.
type office struct {
	*mailsend.Sender
	logs     *capture.Recorder
	use      func() (mailsend.Server, bool) // Config.Server
	answer   func(to string, try int) error
	tries    map[string]int
	sent     []string
	mu       sync.Mutex
	off      bool
	password string
	from     string
}

func open(t *testing.T) *office {
	t.Helper()
	logger, logs := capture.New()
	o := &office{logs: logs, tries: map[string]int{}}
	o.use = func() (mailsend.Server, bool) {
		o.mu.Lock()
		defer o.mu.Unlock()
		return mailsend.Server{Host: "mail.example.org", Username: "notes", Password: masked.NewSecret(o.password), From: o.from}, !o.off
	}
	s, err := mailsend.New(mailsend.Config{Server: o.use, App: "Notes", Pages: mailsend.Pages{Password: "/signin#link=", Invitation: "/signin#invite="}, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	o.Sender = s
	mailsend.Delivering(s, func(_ context.Context, _ *mailsend.Server, m *mailsend.Message) error {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.tries[m.To]++
		if o.answer != nil {
			if err := o.answer(m.To, o.tries[m.To]); err != nil {
				return err
			}
		}
		o.sent = append(o.sent, m.To)
		return nil
	})
	t.Cleanup(func() {
		if err := s.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return o
}

// server is the one in use.
func (o *office) server() *mailsend.Server { s, _ := o.use(); return &s }

// send hands l over as account does.
func (o *office) send(l account.Letter) error {
	send, err := o.Hold(l.Kind)
	if err == nil {
		send(&l)
	}
	return err
}

func (o *office) went() []string { o.mu.Lock(); defer o.mu.Unlock(); return slices.Clone(o.sent) }

func (o *office) tried(to string) int { o.mu.Lock(); defer o.mu.Unlock(); return o.tries[to] }

// locked runs do while no mail is on its way, since answer and Done share what it touches.
func (o *office) locked(do func()) { o.mu.Lock(); defer o.mu.Unlock(); do() }

func why(r mailsend.Reason) error { return &mailsend.Error{Reason: r} }

// TestAMailIsTriedAgain: design-mail.md, "Sending": after 1, 5 and 15 minutes, while
// others go out, and never once what it holds has ended.
func TestAMailIsTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		o.answer = func(to string, try int) error {
			switch {
			case to == "grey@example.org" && try < 4:
				return why(mailsend.ReasonTryLater)
			case to == "never@example.org", to == "code@example.org":
				return why(mailsend.ReasonUnreachable)
			}
			return nil
		}
		var ends sync.Map
		send := func(to string, k account.LetterKind, until time.Duration) {
			l := account.Letter{Kind: k, To: to, Done: func(err error) { ends.Store(to, err) }}
			if until != 0 {
				l.Until = time.Now().Add(until)
			}
			if err := o.send(l); err != nil {
				t.Fatal(err)
			}
		}
		send("grey@example.org", account.LetterPasswordLink, 24*time.Hour)
		send("never@example.org", account.LetterInvitation, 24*time.Hour)
		send("code@example.org", account.LetterAddressCode, 10*time.Minute)
		send("ben@example.org", account.LetterChange, 0)
		synctest.Wait()
		if got := o.went(); !slices.Equal(got, []string{"ben@example.org"}) {
			t.Errorf("at first %q went out, want the one nobody holds up", got)
		}
		time.Sleep(6*time.Minute + time.Second)
		synctest.Wait()
		if n := o.tried("grey@example.org"); n != 3 {
			t.Errorf("%d tries within six minutes, want three", n)
		}
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		if got := o.went(); !slices.Equal(got, []string{"ben@example.org", "grey@example.org"}) {
			t.Errorf("%q went out, want the grey-listed one too", got)
		}
		if n := o.tried("never@example.org"); n != 4 {
			t.Errorf("%d tries of a server that is not there, want four", n)
		}
		if n := o.tried("code@example.org"); n != 3 {
			t.Errorf("%d tries of a code that ends after ten minutes, want three", n)
		}
		for to, want := range map[string]mailsend.Reason{"grey@example.org": "", "never@example.org": mailsend.ReasonUnreachable, "code@example.org": mailsend.ReasonUnreachable} {
			end, told := ends.Load(to)
			err, _ := end.(error)
			e, _ := errors.AsType[*mailsend.Error](err)
			if !told || (want == "") != (err == nil) || want != "" && (e == nil || e.Reason != want) {
				t.Errorf("%s ended with %v (told %t), want %q", to, err, told, want)
			}
		}
	})
}

// TestFailing: an admin hears of a server that takes no mail from the first one it
// refuses for good, and no more once it takes one; a mistyped recipient is not its fault.
func TestFailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		next := why(mailsend.ReasonRecipientRefused)
		o.answer = func(string, int) error { return next }
		one := func() {
			t.Helper()
			if err := o.send(account.Letter{Kind: account.LetterChange, To: "ben@example.org"}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Hour) // and every other try
			synctest.Wait()
		}
		one()
		if _, failing := o.Failing(); failing {
			t.Error("a refused recipient counts against the server")
		}
		o.locked(func() { next = mailsend.AboutRecipient(&mailsend.Error{Reason: mailsend.ReasonTryLater}) })
		one()
		if _, failing := o.Failing(); failing {
			t.Error("a recipient refused for now, again and again, counts against the server")
		}
		o.locked(func() { next = why(mailsend.ReasonSenderRefused) })
		began := time.Now()
		one()
		one()
		if f, failing := o.Failing(); !failing || f.Reason != mailsend.ReasonSenderRefused || !f.Since.Equal(began) || f.Off {
			t.Errorf("Failing = %+v, %t; want the refused sender since the first", f, failing)
		}
		for what, tc := range map[string]struct{ edit, back func() }{
			"mail that is switched off": {func() { o.off = true }, func() { o.off = false }},
			"another server":            {func() { o.from = "other@example.org" }, func() { o.from = "" }},
		} {
			o.locked(tc.edit)
			if _, failing := o.Failing(); failing {
				t.Errorf("%s fails", what)
			}
			o.locked(tc.back)
			if _, failing := o.Failing(); !failing {
				t.Errorf("after %s the old server is well, and nobody tried it", what)
			}
		}
		o.Passed(&mailsend.Server{Host: "other.example.org"})
		if _, failing := o.Failing(); !failing {
			t.Error("a test of another server says that this one is well")
		}
		o.Passed(o.server())
		if _, failing := o.Failing(); failing {
			t.Error("the server fails still after a test of it passed")
		}
		one()
		o.locked(func() { next = nil })
		one()
		if _, failing := o.Failing(); failing {
			t.Error("the server failed still after it took a mail")
		}
	})
}

// TestRoomForWhatMatters: strangers can ask for links, and never keep a code out.
func TestRoomForWhatMatters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		o.answer = func(string, int) error { return why(mailsend.ReasonUnreachable) } // each waits a minute
		took := map[account.LetterKind]int{}
		for _, k := range []account.LetterKind{account.LetterPasswordLink, account.LetterInvitation, account.LetterAddressCode} {
			for range 300 {
				err := o.send(account.Letter{Kind: k, To: "ben@example.org", Until: time.Now().Add(24 * time.Hour)})
				if err == nil {
					took[k]++
				} else if !errors.Is(err, mailsend.ErrBusy) {
					t.Fatal(err)
				}
				synctest.Wait() // it is on its way, or waits for its next try
			}
		}
		if took[account.LetterPasswordLink] != 100 || took[account.LetterInvitation] != 0 || took[account.LetterAddressCode] != 100 {
			t.Errorf("taken %v, want half the room for links, no invitation after them, and the other half for codes", took)
		}
		time.Sleep(time.Hour) // every one has ended
		synctest.Wait()
		// Room that is held counts, and comes back once, whatever is done with it.
		var sends []func(*account.Letter)
		for range 100 {
			send, err := o.Hold(account.LetterPasswordLink)
			if err != nil {
				t.Fatalf("after %d: %v, want the room of those that ended", len(sends), err)
			}
			sends = append(sends, send)
		}
		if _, err := o.Hold(account.LetterInvitation); !errors.Is(err, mailsend.ErrBusy) {
			t.Errorf("with a hundred held = %v, want ErrBusy", err)
		}
		sends[0](nil)
		sends[0](nil)
		if _, err := o.Hold(account.LetterInvitation); err != nil {
			t.Errorf("after one is given back = %v, want its room", err)
		}
		if _, err := o.Hold(account.LetterInvitation); !errors.Is(err, mailsend.ErrBusy) {
			t.Errorf("given back twice it is room for two: %v", err)
		}
	})
}

// TestWhatIsDropped: a mail does not go out once mail is off, nor late; and a hook that
// panics ends nothing.
func TestWhatIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		ends := 0
		send := func(l account.Letter) {
			l.To, l.Done = "ben@example.org", func(err error) {
				if err != nil {
					o.locked(func() { ends++ })
				}
				panic("the app's own")
			}
			if err := o.send(l); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		send(account.Letter{Kind: account.LetterPasswordLink, Until: time.Now()})
		o.locked(func() { o.off = true })
		send(account.Letter{Kind: account.LetterChange})
		got := o.went()
		o.locked(func() {
			if len(got) != 0 || ends != 2 {
				t.Errorf("%q went out and %d were told, want none and both", got, ends)
			}
		})
		if n := o.logs.CountMsg("access.mail.dropped"); n != 2 {
			t.Errorf("%d lines of dropped mails, want two", n)
		}
		o.locked(func() { o.off = false })
		send(account.Letter{Kind: account.LetterChange})
		if got := o.went(); len(got) != 1 {
			t.Errorf("after a panic in the app's hook %q went out, want one", got)
		}
	})
}

// TestShutdown: a mail on its way does not hold the app up, and whoever sent one hears
// once that it is lost.
func TestShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		mailsend.Delivering(o.Sender, func(ctx context.Context, _ *mailsend.Server, _ *mailsend.Message) error {
			<-ctx.Done()
			return why(mailsend.ReasonUnreachable)
		})
		lost := make(chan error, 9)
		l := account.Letter{Kind: account.LetterChange, To: "ben@example.org", Done: func(err error) { lost <- err }}
		late, err := o.Hold(l.Kind)
		if err := errors.Join(err, o.send(l), o.send(l)); err != nil { // one on its way, one that waits
			t.Fatal(err)
		}
		synctest.Wait()
		began := time.Now()
		if err := o.Shutdown(t.Context()); err != nil || time.Since(began) != 0 {
			t.Errorf("Shutdown = %v after %s, want at once", err, time.Since(began))
		}
		if _, err := o.Hold(l.Kind); err == nil {
			t.Error("a sender that is shut down takes a mail")
		}
		late(&l)
		close(lost)
		n := 0
		for err := range lost {
			if n++; err == nil {
				t.Error("a mail that never went out is told as sent")
			}
		}
		if n != 3 {
			t.Errorf("%d were told, want three", n)
		}
	})
}

// TestWords: each kind says what it is, has its secret once, and names the app; a note
// has no link but the app's own address.
func TestWords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		const secret = "0123456789abcdef"
		base := account.Letter{To: "ben@example.org", Origin: "https://notes.example.org", Secret: masked.NewSecret(secret), Until: time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC), At: time.Date(2026, 12, 30, 21, 5, 0, 0, time.UTC)}
		for k, want := range map[account.LetterKind]string{
			account.LetterPasswordLink: "\nhttps://notes.example.org/signin#link=" + secret + "\n",
			account.LetterInvitation:   "\nhttps://notes.example.org/signin#invite=" + secret + "\n",
			account.LetterAddressCode:  "\n" + secret + "\n",
		} {
			l := base
			l.Kind = k
			m := mailsend.Words(o.Sender, &l)
			if strings.Count(m.Text, secret) != 1 || !strings.Contains(m.Text, want) || !strings.Contains(m.Text, "until 31 December 2026, 22:00 UTC") || !strings.Contains(m.Subject, "Notes") || strings.Contains(m.Subject, secret) {
				t.Errorf("%s reads %q\n%s", k, m.Subject, m.Text)
			}
		}
		helped := base
		helped.Kind, helped.By = account.LetterPasswordLink, account.ByAdmin
		if m := mailsend.Words(o.Sender, &helped); strings.Count(m.Text, secret) != 1 || strings.Contains(m.Text, "Somebody asked") || strings.Contains(m.Text, "stays as it is") || !strings.Contains(m.Text, "Your old password works no more") {
			t.Errorf("a link from an admin reads\n%s", m.Text)
		}
		for _, k := range []account.LetterKind{account.LetterNoPassword, account.LetterChange} {
			l := base
			l.Kind, l.Change, l.Browser = k, account.EventPasskeyAdded, "Firefox\r\nBcc: eve@example.org"
			if m := mailsend.Words(o.Sender, &l); strings.Contains(m.Text, secret) || strings.Contains(m.Text, "#") || strings.Contains(m.Text, "\r") || strings.Contains(m.Text, "\nBcc") {
				t.Errorf("%s reads %q\n%s", k, m.Subject, m.Text)
			}
		}
		l := base
		l.Kind, l.Change, l.By = account.LetterChange, account.EventUserRenamed, account.ByAdmin
		if m := mailsend.Words(o.Sender, &l); !strings.Contains(m.Text, "the address of the account was changed, on 30 December 2026, 21:05 UTC, by an admin.") {
			t.Errorf("a note reads\n%s", m.Text)
		}
		for _, k := range account.NotedKinds() {
			l.Change = k
			if m := mailsend.Words(o.Sender, &l); strings.HasPrefix(m.Subject, "Something") {
				t.Errorf("a note about %s says nothing: %s", k, m.Subject)
			}
		}
		l.Kind, l.Origin = account.LetterMore, ""
		if m := mailsend.Words(o.Sender, &l); !strings.Contains(m.Text, "sign in, change your password") || strings.Contains(m.Text, "()") {
			t.Errorf("from an app with no address the last note reads\n%s", m.Text)
		}
	})
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	server := func() (mailsend.Server, bool) { return mailsend.Server{}, false }
	good := mailsend.Config{Server: server, App: "Notes", Pages: mailsend.Pages{Password: "/signin#link="}}
	for name, edit := range map[string]func(*mailsend.Config){
		"no server":                func(c *mailsend.Config) { c.Server = nil },
		"no name":                  func(c *mailsend.Config) { c.App = "" },
		"a name of two lines":      func(c *mailsend.Config) { c.App = "Notes\r\nBcc: eve@example.org" },
		"a page without fragment":  func(c *mailsend.Config) { c.Pages.Password = "/signin?link=" },
		"a page of another host":   func(c *mailsend.Config) { c.Pages.Password = "//evil.example#link=" },
		"an invitation of nothing": func(c *mailsend.Config) { c.Pages.Invitation = "signin" },
	} {
		c := good
		edit(&c)
		if _, err := mailsend.New(c); err == nil {
			t.Errorf("%s: New takes it", name)
		}
	}
}

// TestAnInvitationWithoutAPage is refused before room is held for it: an app that names no
// page for one sends none, and everything else.
func TestAnInvitationWithoutAPage(t *testing.T) {
	t.Parallel()
	s, err := mailsend.New(mailsend.Config{Server: func() (mailsend.Server, bool) { return mailsend.Server{}, false }, App: "Notes", Pages: mailsend.Pages{Password: "/signin#link="}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown(context.Background()) }()
	if _, err := s.Hold(account.LetterInvitation); !errors.Is(err, account.ErrNoPage) {
		t.Errorf("Hold for an invitation = %v, want account.ErrNoPage", err)
	}
	if _, err := s.Hold(account.LetterPasswordLink); err != nil {
		t.Errorf("Hold for a link = %v, want room", err)
	}
}

// TestNoLineNamesAnybody: docs/log-lines.md. The log says what kind of mail failed and
// why, and neither to whom nor what the server said.
func TestNoLineNamesAnybody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		o.answer = func(string, int) error {
			return &mailsend.Error{Reason: mailsend.ReasonRecipientRefused, Reply: 550, Said: "<ben@example.org>: unknown"}
		}
		if err := o.send(account.Letter{Kind: account.LetterPasswordLink, To: "ben@example.org", Secret: masked.NewSecret("0123456789abcdef"), Until: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		lines := o.logs.Records("access.mail.")
		if len(lines) != 1 || lines[0].Level != slog.LevelWarn {
			t.Fatalf("lines = %v, want one", lines)
		}
		lines[0].Attrs(func(a slog.Attr) bool {
			if v := a.Value.String(); strings.Contains(v, "ben") || strings.Contains(v, "0123456789abcdef") {
				t.Errorf("%s = %q", a.Key, v)
			}
			return true
		})
	})
}

// TestARefusedPasswordIsNotTriedOverAndOver: design-mail.md, "Sending". After the first
// refusal nothing goes out for 5 minutes, after the second for 30, and after the third
// until somebody changes the server, the name or the password, or a test passes.
func TestARefusedPasswordIsNotTriedOverAndOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		knocks, right := 0, "right"
		o.password = "old"
		o.answer = func(string, int) error {
			if o.password != right {
				knocks++
				return why(mailsend.ReasonSignInRefused)
			}
			return nil
		}
		ends := 0
		send := func() error {
			return o.send(account.Letter{Kind: account.LetterPasswordLink, To: "ben@example.org", Until: time.Now().Add(24 * time.Hour), Done: func(err error) {
				if err != nil {
					o.locked(func() { ends++ })
				}
			}})
		}
		for minute := range 60 { // somebody asks for a link each minute
			if err := send(); err != nil && !errors.Is(err, mailsend.ErrOff) {
				t.Fatal(err)
			}
			synctest.Wait()
			want := 1
			if minute >= 5 {
				want++
			}
			if minute >= 35 {
				want++
			}
			o.locked(func() {
				if knocks != want {
					t.Fatalf("after %d minutes the server heard the password %d times, want %d", minute, knocks, want)
				}
			})
			time.Sleep(time.Minute)
		}
		if f, failing := o.Failing(); !o.Off() || !failing || !f.Off || f.Reason != mailsend.ReasonSignInRefused {
			t.Errorf("after an hour: off %t, %+v; want it off", o.Off(), f)
		}
		o.locked(func() {
			if ends < 35 { // the one of minute 35 comes as sending is switched off
				t.Errorf("%d were told, want everybody who waited", ends)
			}
		})
		o.locked(func() { o.password = right })
		if err := send(); err != nil {
			t.Errorf("after another password was saved: %v", err)
		}
		synctest.Wait()
		if _, failing := o.Failing(); o.Off() || failing || len(o.went()) != 1 {
			t.Errorf("then off %t, failing %t, %q went out; want one mail and nothing wrong", o.Off(), failing, o.went())
		}
		// The same again, and this time a test passes with what is saved.
		o.locked(func() { o.password, right = "right", "unlocked" })
		for range 3 {
			_ = send()
			time.Sleep(31 * time.Minute)
			synctest.Wait()
		}
		if !o.Off() {
			t.Fatal("three refusals leave it on")
		}
		o.locked(func() { right = "right" })
		o.Passed(&mailsend.Server{Host: "other.example.org"})
		if !o.Off() {
			t.Error("a test of another server lets this one go on")
		}
		o.Passed(o.server())
		if err := send(); err != nil || o.Off() {
			t.Errorf("after a test that passed: %v, off %t", err, o.Off())
		}
		synctest.Wait()
		if n := len(o.went()); n != 2 {
			t.Errorf("%d mails went out in all, want two", n)
		}
	})
}

// TestAnotherServerBeginsAnew: what one server refused does not count against the next,
// and a test that passed lets a mail out that had been tried before.
func TestAnotherServerBeginsAnew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		o.password = "old"
		next := why(mailsend.ReasonSignInRefused)
		o.answer = func(string, int) error { return next }
		send := func(to string) {
			t.Helper()
			if err := o.send(account.Letter{Kind: account.LetterAddressCode, To: to, Until: time.Now().Add(24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		send("ben@example.org")
		time.Sleep(6 * time.Minute) // the second refusal, and thirty minutes of rest
		synctest.Wait()
		o.locked(func() { o.password = "new" })
		time.Sleep(30 * time.Minute) // the first of the new password
		synctest.Wait()
		if n := o.tried("ben@example.org"); n != 3 || o.Off() {
			t.Fatalf("%d tries, off %t; want three and on, since the last was the first of another password", n, o.Off())
		}
		o.locked(func() { next = why(mailsend.ReasonUnreachable) })
		time.Sleep(4*time.Minute + 30*time.Second) // a try of its own, and a minute to wait
		synctest.Wait()
		o.locked(func() { next = why(mailsend.ReasonSignInRefused) })
		time.Sleep(time.Minute) // refused again: thirty minutes
		synctest.Wait()
		o.locked(func() { next = nil })
		time.Sleep(time.Minute)
		o.Passed(o.server())
		synctest.Wait()
		if got := o.went(); len(got) != 1 {
			t.Errorf("after a test that passed %q went out, want the one that waited", got)
		}
	})
}

// TestALetterHeldAsSendingStops goes nowhere, and whoever sent it hears so.
func TestALetterHeldAsSendingStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		o.answer = func(string, int) error { return why(mailsend.ReasonSignInRefused) }
		late, err := o.Hold(account.LetterChange)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.send(account.Letter{Kind: account.LetterChange, To: "ben@example.org"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if !o.Off() {
			t.Fatal("three refusals leave it on")
		}
		if _, err := o.Hold(account.LetterChange); !errors.Is(err, mailsend.ErrOff) {
			t.Errorf("Hold while it is off = %v, want ErrOff", err)
		}
		var end error
		late(&account.Letter{Kind: account.LetterChange, To: "carol@example.org", Done: func(err error) { end = err }})
		synctest.Wait()
		if !errors.Is(end, mailsend.ErrOff) || o.tried("carol@example.org") != 0 {
			t.Errorf("it ended with %v after %d tries, want ErrOff and none", end, o.tried("carol@example.org"))
		}
	})
}
