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

// Hold's refusals of a letter.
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
	// password is another one, or [Sender.Passed].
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
	against Server    // which one failing is about
	pause   time.Time // until when nothing goes out, since it refused the app's sign-in
	waiting []waiting
	knocked int // how often in a row it did
	// in is how many letters s has or keeps room for, the one on its way included, and
	// asked how many of them are askedFor.
	in, asked int
	mu        sync.Mutex
	closed    bool
}

// waiting is a letter that has not gone out yet.
type waiting struct {
	next   time.Time
	kind   account.LetterKind // it was held for
	letter account.Letter
	tries  int
}

// New returns a Sender, which works until [Sender.Shutdown].
func New(cfg Config) (*Sender, error) {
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
	ctx, stop := context.WithCancel(context.Background())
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

// Hold is account.Mailer's. It refuses with [ErrBusy] while too many wait, and with
// [ErrOff].
func (s *Sender) Hold(k account.LetterKind) (send func(*account.Letter), err error) {
	if k == account.LetterInvitation && s.cfg.Pages.Invitation == "" {
		return nil, account.ErrNoPage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return nil, errClosed
	case s.offLocked():
		return nil, ErrOff
	case s.in >= maxWaiting, askedFor(k) && s.asked >= maxAsked:
		return nil, ErrBusy
	}
	s.countLocked(k, 1)
	var once sync.Once
	return func(l *account.Letter) { once.Do(func() { s.take(k, l) }) }, nil
}

// take takes l into the room held for k; nil gives that back.
func (s *Sender) take(k account.LetterKind, l *account.Letter) {
	if l == nil {
		s.mu.Lock()
		s.countLocked(k, -1)
		s.mu.Unlock()
		return
	}
	w := waiting{kind: k, letter: *l}
	var late error // since Hold
	s.mu.Lock()
	switch {
	case s.closed:
		late = errClosed
	case s.offLocked():
		late = ErrOff
	default:
		s.waiting = append(s.waiting, w)
		s.look()
	}
	s.mu.Unlock()
	if late != nil {
		s.end(&w, late)
	}
}

func (s *Sender) countLocked(k account.LetterKind, n int) {
	s.in += n
	if askedFor(k) {
		s.asked += n
	}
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

// Failing answers since when the server has taken no mail and why. It is false once the
// server took one, while mail is off, and for another server than the one that failed. A
// refused recipient is no fault of the server.
func (s *Sender) Failing() (Failure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failing
	now, on := s.cfg.Server()
	f.Off = on && s.offLocked()
	if !on || f.Since.IsZero() || !f.Off && !now.same(&s.against) {
		return Failure{}, false
	}
	return f, true
}

// Off reports whether nothing is sent, since the server has refused the app's sign-in
// three times and nobody has changed anything since.
func (s *Sender) Off() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offLocked()
}

// Passed tells s that a test of server went out. Where that is the server in use, nothing
// is wrong with it any more, and what waits goes out.
func (s *Sender) Passed(server *Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now, on := s.cfg.Server(); on && now.same(server) {
		s.failing = Failure{}
		s.forgetLocked()
	}
}

// offLocked is Off, and forgets the refusals once the server is another one.
func (s *Sender) offLocked() bool {
	if s.knocked == 0 {
		return false
	}
	if now, on := s.cfg.Server(); on && !now.signsInAs(&s.against) {
		s.forgetLocked()
	}
	return s.knocked > len(knocks)
}

func (s *Sender) forgetLocked() {
	s.knocked, s.pause = 0, time.Time{}
	s.look()
}

// signsInAs reports whether s is the same account at the same server as o.
func (s *Server) signsInAs(o *Server) bool {
	return s.Host == o.Host && s.Port == o.Port && s.Encryption == o.Encryption && s.Username == o.Username && s.Password.Reveal() == o.Password.Reveal()
}

// same reports whether a mail through s goes as one through o does.
func (s *Server) same(o *Server) bool {
	return s.signsInAs(o) && s.From == o.From && s.Authority == o.Authority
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
	for ctx.Err() == nil {
		w, wait, some := s.due()
		if some && wait <= 0 {
			s.try(ctx, &w)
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
	}
	s.mu.Lock()
	rest := s.waiting
	s.waiting = nil
	s.mu.Unlock()
	for i := range rest {
		s.end(&rest[i], errClosed)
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
	if wait = max(time.Until(s.waiting[first].next), time.Until(s.pause)); wait > 0 {
		return waiting{}, wait, true
	}
	w = s.waiting[first]
	s.waiting = slices.Delete(s.waiting, first, first+1)
	return w, 0, true
}

var (
	errOff    = errors.New("mailsend: mail is switched off")
	errLate   = errors.New("mailsend: what the mail holds has ended")
	errClosed = errors.New("mailsend: the sender is shut down")
)

// try sends w's letter, or lets it wait for another try where that can help.
func (s *Sender) try(ctx context.Context, w *waiting) {
	l := &w.letter
	server, on := s.cfg.Server()
	switch {
	case !on:
		s.end(w, errOff)
		return
	case !l.Until.IsZero() && !time.Now().Before(l.Until):
		s.end(w, errLate)
		return
	}
	m := s.message(l)
	tryCtx, cancel := context.WithTimeout(ctx, tryTime)
	err := s.deliver(tryCtx, &server, &m)
	cancel()
	if err == nil {
		s.took()
		s.end(w, nil)
		return
	}
	if ctx.Err() != nil {
		s.end(w, errClosed)
		return
	}
	failed, is := errors.AsType[*Error](err)
	if !is {
		failed = &Error{Reason: ReasonFailed, Err: err}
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
		s.waiting = append(s.waiting, waiting{kind: w.kind, letter: *l, tries: w.tries + 1, next: next})
		s.mu.Unlock()
		return
	}
	if !failed.OfRecipient() {
		s.mu.Lock()
		s.failLocked(&server, failed.Reason)
		s.mu.Unlock()
	}
	s.end(w, failed)
}

// took keeps that the server takes mails.
func (s *Sender) took() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failing = Failure{}
	s.forgetLocked()
}

// failLocked keeps that server takes no mail, for reason. What another server refused
// counts no more.
func (s *Sender) failLocked(server *Server, reason Reason) {
	if !server.signsInAs(&s.against) {
		s.knocked, s.pause = 0, time.Time{}
	}
	if s.failing.Since.IsZero() || !server.same(&s.against) {
		s.failing.Since = time.Now()
	}
	s.failing.Reason, s.against = reason, *server
}

// knock makes every mail wait once server has refused the app's sign-in, and ends them
// all the third time.
func (s *Sender) knock(ctx context.Context, w *waiting, server *Server, failed *Error) {
	s.mu.Lock()
	s.failLocked(server, failed.Reason)
	s.knocked++
	s.waiting = append(s.waiting, *w)
	off := s.knocked > len(knocks)
	var ends []waiting
	if off {
		ends, s.waiting = s.waiting, nil
	} else {
		s.pause = time.Now().Add(knocks[s.knocked-1])
	}
	s.mu.Unlock()
	detail := "nothing goes out for a while"
	if off {
		detail = "nothing goes out until the mail server's settings are saved with another name or password, or a test passes"
	}
	s.log().ErrorContext(ctx, "access.mail.sign_in_refused", "reply", failed.Reply, "off", off, "detail", detail)
	for i := range ends {
		s.end(&ends[i], failed)
	}
}

// end gives w's room back and tells whoever sent it how it went.
func (s *Sender) end(w *waiting, err error) {
	s.mu.Lock()
	s.countLocked(w.kind, -1)
	s.mu.Unlock()
	l := &w.letter
	switch why := dropped(err); {
	case err == nil:
		s.log().Info("access.mail.sent", "kind", l.Kind)
	case why != "":
		s.log().Warn("access.mail.dropped", "kind", l.Kind, "detail", why)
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

// dropped says why a mail ended without a server's word on it, empty for any other.
func dropped(err error) string {
	switch {
	case errors.Is(err, errOff):
		return "mail was switched off before it went out"
	case errors.Is(err, errLate):
		return "what it holds had ended before a server took it"
	case errors.Is(err, errClosed):
		return "the app stopped before it went out"
	case errors.Is(err, ErrOff):
		return "the mail server refused the app's sign-in too often"
	}
	return ""
}
