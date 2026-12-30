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

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/mailsend"
)

// office is a Sender whose mails go to answer, with what it heard.
type office struct {
	*mailsend.Sender
	logs     *capture.Recorder
	answer   func(to string, try int) error
	tries    map[string]int
	sent     []string
	mu       sync.Mutex
	off      bool
	password string
}

func open(t *testing.T) *office {
	t.Helper()
	logger, logs := capture.New()
	o := &office{logs: logs, tries: map[string]int{}}
	server := func() (mailsend.Server, bool) {
		o.mu.Lock()
		defer o.mu.Unlock()
		return mailsend.Server{Host: "mail.example.org", Username: "notes", Password: access.NewSecret(o.password)}, !o.off
	}
	s, err := mailsend.New(t.Context(), mailsend.Config{Server: server, App: "Notes", Pages: mailsend.Pages{Password: "/signin#link=", Invitation: "/signin#invite="}, Logger: logger})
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
			if err := o.Send(l); err != nil {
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
			if err := o.Send(account.Letter{Kind: account.LetterChange, To: "ben@example.org"}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		one()
		if _, failing := o.Failing(); failing {
			t.Error("a refused recipient counts against the server")
		}
		o.locked(func() { next = why(mailsend.ReasonSenderRefused) })
		began := time.Now()
		one()
		time.Sleep(time.Hour)
		one()
		if f, failing := o.Failing(); !failing || f.Reason != mailsend.ReasonSenderRefused || !f.Since.Equal(began) || f.Off {
			t.Errorf("Failing = %+v, %t; want the refused sender since the first", f, failing)
		}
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
				err := o.Send(account.Letter{Kind: k, To: "ben@example.org"})
				if err == nil {
					took[k]++
				} else if !errors.Is(err, mailsend.ErrBusy) {
					t.Fatal(err)
				}
			}
			synctest.Wait()
		}
		if took[account.LetterPasswordLink] < 100 || took[account.LetterPasswordLink] > 101 || took[account.LetterInvitation] != 0 || took[account.LetterAddressCode] < 99 {
			t.Errorf("taken %v, want half the room for links, no invitation after them, and the other half for codes", took)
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
			if err := o.Send(l); err != nil {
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

// TestShutdown: a mail on its way does not hold the app up.
func TestShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		mailsend.Delivering(o.Sender, func(ctx context.Context, _ *mailsend.Server, _ *mailsend.Message) error {
			<-ctx.Done()
			return why(mailsend.ReasonUnreachable)
		})
		if err := o.Send(account.Letter{Kind: account.LetterChange, To: "ben@example.org"}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		began := time.Now()
		if err := o.Shutdown(t.Context()); err != nil || time.Since(began) != 0 {
			t.Errorf("Shutdown = %v after %s, want at once", err, time.Since(began))
		}
		if err := o.Send(account.Letter{Kind: account.LetterChange}); err == nil {
			t.Error("a sender that is shut down takes a mail")
		}
	})
}

// TestWords: each kind says what it is, has its secret once, and names the app; a note
// has no link but the app's own address.
func TestWords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := open(t)
		const secret = "0123456789abcdef"
		base := account.Letter{To: "ben@example.org", Origin: "https://notes.example.org", Secret: access.NewSecret(secret), Until: time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC), At: time.Date(2026, 12, 30, 21, 5, 0, 0, time.UTC)}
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
		"a page without fragment":  func(c *mailsend.Config) { c.Pages.Password = "/signin?link=" },
		"a page of another host":   func(c *mailsend.Config) { c.Pages.Password = "//evil.example#link=" },
		"an invitation of nothing": func(c *mailsend.Config) { c.Pages.Invitation = "signin" },
	} {
		c := good
		edit(&c)
		if _, err := mailsend.New(t.Context(), c); err == nil {
			t.Errorf("%s: New takes it", name)
		}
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
		if err := o.Send(account.Letter{Kind: account.LetterPasswordLink, To: "ben@example.org", Secret: access.NewSecret("0123456789abcdef"), Until: time.Now().Add(time.Hour)}); err != nil {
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
			return o.Send(account.Letter{Kind: account.LetterPasswordLink, To: "ben@example.org", Until: time.Now().Add(24 * time.Hour), Done: func(err error) {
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
		o.Retry()
		if err := send(); err != nil || o.Off() {
			t.Errorf("after Retry: %v, off %t", err, o.Off())
		}
		synctest.Wait()
		if n := len(o.went()); n != 2 {
			t.Errorf("%d mails went out in all, want two", n)
		}
	})
}
