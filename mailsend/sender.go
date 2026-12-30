package mailsend

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/cplieger/access/account"
)

// Send's refusals of a letter.
var (
	// ErrBusy is for want of room.
	ErrBusy = errors.New("mailsend: too many mails wait already")
	// ErrOff is while the server has refused the app's sign-in three times ([Sender.Off]).
	ErrOff = errors.New("mailsend: the mail server refuses the app's sign-in")
)

const (
	maxWaiting = 200
	// maxAsked is how many of them may be links and invitations, which strangers and
	// scripts can ask for: a code or a note always finds room.
	maxAsked = maxWaiting / 2
	tryTime  = 2 * time.Minute
)

// pauses are how long a mail waits after its first, second and third failure.
var pauses = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// knocks are how long nothing goes out after the first and the second time the server
// refused the app's sign-in. After the third, sending is off: whoever stands at the
// sign-in page can cause mails, and a provider locks an account that knocks too often.
var knocks = []time.Duration{5 * time.Minute, 30 * time.Minute}

// Config configures a [Sender].
type Config struct {
	// Server is asked at each mail for the server of that moment; false while mail is
	// off, and then the mail is dropped. It must not block.
	Server func() (Server, bool)
	// Pages is where the app's own pages lie.
	Pages Pages
	// App is the app's name as people read it, "Notes".
	App string
	// Logger is slog.Default() while nil.
	Logger *slog.Logger
}

// Pages are the beginnings of links into the app: a path, and what stands before the
// secret in its fragment, such as "/signin#link=". A fragment reaches no log.
type Pages struct {
	Password   string
	Invitation string
}

// Failure is a mail server that takes no mail.
type Failure struct {
	Since  time.Time
	Reason Reason
	// Off is whether nothing is sent any more until the server, the name or the
	// password is another one, or [Sender.Retry].
	Off bool
}

// Sender sends letters one after the other, and tries again where that helps. What
// waits is in memory alone: a restart forgets it. Make one with [New]; its methods are
// safe for concurrent use.
type Sender struct {
	cfg     Config
	deliver func(context.Context, *Server, *Message) error
	wake    chan struct{}
	done    chan struct{}
	stop    context.CancelFunc
	failing Failure
	refused Server    // the one that refused the app's sign-in
	pause   time.Time // until when nothing goes out for that
	waiting []waiting
	knocked int // how often in a row
	mu      sync.Mutex
	closed  bool
}

// waiting is a letter that has not gone out yet.
type waiting struct {
	next   time.Time
	letter account.Letter
	tries  int
}

// New returns a Sender, which works until ctx ends or [Sender.Shutdown].
func New(ctx context.Context, cfg Config) (*Sender, error) {
	switch {
	case cfg.Server == nil:
		return nil, errors.New("mailsend: nil Config.Server")
	case cfg.App == "" || oneLine(cfg.App) != nil:
		return nil, errors.New("mailsend: Config.App is empty or has a line break")
	case !validPage(cfg.Pages.Password):
		return nil, errors.New("mailsend: Config.Pages.Password is no path with a fragment, such as /signin#link=")
	case !validPage(cfg.Pages.Invitation) && cfg.Pages.Invitation != "":
		return nil, errors.New("mailsend: Config.Pages.Invitation is no path with a fragment, such as /signin#invite=")
	}
	ctx, stop := context.WithCancel(ctx)
	s := &Sender{cfg: cfg, deliver: Deliver, wake: make(chan struct{}, 1), done: make(chan struct{}), stop: stop}
	go s.run(ctx)
	return s, nil
}

func (s *Sender) log() *slog.Logger {
	if s.cfg.Logger != nil {
		return s.cfg.Logger
	}
	return slog.Default()
}

// Send takes l and returns before it has gone out. It refuses it with [ErrBusy] while
// too many wait.
func (s *Sender) Send(l account.Letter) error {
	if l.Kind == account.LetterInvitation && s.cfg.Pages.Invitation == "" {
		return account.ErrNoPage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	asked := func(w waiting) bool { return askedFor(w.letter.Kind) }
	switch {
	case s.closed:
		return errors.New("mailsend: the sender is shut down")
	case s.offFor(s.cfg.Server):
		return ErrOff
	case len(s.waiting) >= maxWaiting, askedFor(l.Kind) && count(s.waiting, asked) >= maxAsked:
		return ErrBusy
	}
	s.waiting = append(s.waiting, waiting{letter: l, next: s.pause})
	s.look()
	return nil
}

// look makes run look at what waits.
func (s *Sender) look() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func askedFor(k account.LetterKind) bool {
	return k == account.LetterPasswordLink || k == account.LetterNoPassword || k == account.LetterInvitation
}

func count[T any](in []T, is func(T) bool) (n int) {
	for i := range in {
		if is(in[i]) {
			n++
		}
	}
	return n
}

// Failing answers since when the server has taken no mail and why, false while it
// takes them. A refused recipient is no fault of the server.
func (s *Sender) Failing() (Failure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failing, !s.failing.Since.IsZero()
}

// Off reports whether nothing is sent, since the server has refused the app's sign-in
// three times and nobody has changed anything since.
func (s *Sender) Off() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offFor(s.cfg.Server)
}

// Retry lets mails go out again, such as after a test that passed.
func (s *Sender) Retry() {
	s.mu.Lock()
	s.forget()
	s.mu.Unlock()
	s.look()
}

// offFor is Off, and forgets the refusals once the server is another one. s.mu is held.
func (s *Sender) offFor(server func() (Server, bool)) bool {
	if s.knocked == 0 {
		return false
	}
	if now, on := server(); on && !now.signsInAs(&s.refused) {
		s.forget()
	}
	return s.knocked > len(knocks)
}

func (s *Sender) forget() {
	s.knocked, s.pause, s.refused = 0, time.Time{}, Server{}
	s.failing.Off = false
	for i := range s.waiting { // those that waited for the pause alone
		if s.waiting[i].tries == 0 {
			s.waiting[i].next = time.Time{}
		}
	}
}

// signsInAs reports whether s is the same account at the same server as o.
func (s *Server) signsInAs(o *Server) bool {
	return s.Host == o.Host && s.Port == o.Port && s.Encryption == o.Encryption && s.Username == o.Username && s.Password.Reveal() == o.Password.Reveal()
}

// Shutdown ends the mail that is on its way, drops those that wait, and returns when
// nothing runs any more, or ctx's error.
func (s *Sender) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Sender) run(ctx context.Context) {
	defer close(s.done)
	for {
		w, wait, some := s.due()
		if some && wait <= 0 {
			s.try(ctx, w)
			continue
		}
		var again <-chan time.Time
		var t *time.Timer
		if some {
			t = time.NewTimer(wait)
			again = t.C
		}
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-again:
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// due takes the letter out that is due first, or says how long that is away.
func (s *Sender) due() (w waiting, wait time.Duration, some bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.waiting) == 0 {
		return waiting{}, 0, false
	}
	first := 0
	for i := range s.waiting {
		if s.waiting[i].next.Before(s.waiting[first].next) {
			first = i
		}
	}
	if wait = time.Until(s.waiting[first].next); wait > 0 {
		return waiting{}, wait, true
	}
	w = s.waiting[first]
	s.waiting = slices.Delete(s.waiting, first, first+1)
	return w, 0, true
}

var (
	errOff  = errors.New("mailsend: mail is switched off")
	errLate = errors.New("mailsend: what the mail holds has ended")
)

// try sends w's letter, or lets it wait for another try where that can help.
func (s *Sender) try(ctx context.Context, w waiting) {
	l := &w.letter
	server, on := s.cfg.Server()
	switch {
	case !on:
		s.end(l, errOff)
		return
	case !l.Until.IsZero() && !time.Now().Before(l.Until):
		s.end(l, errLate)
		return
	}
	m := s.message(l)
	tryCtx, cancel := context.WithTimeout(ctx, tryTime)
	err := s.deliver(tryCtx, &server, &m)
	cancel()
	if ctx.Err() != nil {
		return // shut down: a restart forgets what waits
	}
	failed, _ := errors.AsType[*Error](err)
	if err == nil || failed == nil {
		s.mark(err)
		s.end(l, err)
		return
	}
	if failed.Reason == ReasonSignInRefused {
		s.knock(ctx, w, &server, failed)
		return
	}
	next := time.Now()
	if w.tries < len(pauses) {
		next = next.Add(pauses[w.tries])
	}
	again := !failed.Lasting() && w.tries < len(pauses) && (l.Until.IsZero() || next.Before(l.Until))
	s.log().WarnContext(ctx, "access.mail.failed", "kind", l.Kind, "reason", failed.Reason, "reply", failed.Reply, "tries", w.tries+1, "again", again)
	if again {
		s.mu.Lock()
		s.waiting = append(s.waiting, waiting{letter: *l, tries: w.tries + 1, next: next})
		s.mu.Unlock()
		return
	}
	if failed.Reason != ReasonRecipientRefused {
		s.mark(err)
	}
	s.end(l, err)
}

// mark keeps whether the server takes mails: err is nil once it took one.
func (s *Sender) mark(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.failing = Failure{}
		s.forget()
		return
	}
	reason := ReasonFailed
	if e, ok := errors.AsType[*Error](err); ok {
		reason = e.Reason
	}
	if s.failing.Since.IsZero() {
		s.failing.Since = time.Now()
	}
	s.failing.Reason = reason
}

// knock makes every mail wait once server has refused the app's sign-in, and ends them
// all the third time.
func (s *Sender) knock(ctx context.Context, w waiting, server *Server, failed *Error) {
	s.mark(failed)
	s.mu.Lock()
	s.knocked++
	s.refused = *server
	s.waiting = append(s.waiting, w)
	off := s.knocked > len(knocks)
	var ends []waiting
	if off {
		s.failing.Off = true
		ends, s.waiting = s.waiting, nil
	} else {
		s.pause = time.Now().Add(knocks[s.knocked-1])
		for i := range s.waiting {
			if s.waiting[i].next.Before(s.pause) {
				s.waiting[i].next = s.pause
			}
		}
	}
	s.mu.Unlock()
	detail := "nothing goes out for a while"
	if off {
		detail = "nothing goes out until the mail server's settings are saved with another name or password, or a test passes"
	}
	s.log().ErrorContext(ctx, "access.mail.sign_in_refused", "reply", failed.Reply, "off", off, "detail", detail)
	for i := range ends {
		s.end(&ends[i].letter, failed)
	}
}

// end tells whoever sent l how it went.
func (s *Sender) end(l *account.Letter, err error) {
	switch {
	case err == nil:
		s.log().Info("access.mail.sent", "kind", l.Kind)
	case errors.Is(err, errOff), errors.Is(err, errLate):
		s.log().Warn("access.mail.dropped", "kind", l.Kind, "detail", dropped(err))
	}
	if l.Done == nil {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			s.log().Error("access.mail.hook_panicked", "panic_type", fmt.Sprintf("%T", v))
		}
	}()
	l.Done(err)
}

func dropped(err error) string {
	if errors.Is(err, errOff) {
		return "mail was switched off before it went out"
	}
	return "what it holds had ended before a server took it"
}
