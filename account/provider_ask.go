package account

import (
	"context"
	"sync"
	"time"

	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/access/internal/wiring"
)

const (
	// askFor is how long the provider has for an answer, waitFor how long the
	// request that brought the question about waits for it, and saveFor how long
	// the store has for what came of it.
	askFor  = 30 * time.Second
	waitFor = 5 * time.Second
	saveFor = 10 * time.Second
	// manySilent is how many people in a row got no answer when the provider
	// counts as away: then nobody waits, and one question at a time runs.
	manySilent = 5
)

// askers is which people are asked about now, and when each is looked at again.
// It is lost at a stop, and a first look at the store brings it back.
type askers struct {
	start   chan func(stop context.Context)
	due     map[int64]time.Time
	running map[int64]*asking
	silent  map[int64]struct{} // whose last question got no answer, since anybody's did
	denied  time.Time          // since when the provider does not let this app ask; zero while it does
	mu      sync.Mutex
}

// asking is a question that runs. Nobody waits for a quiet one: the one right
// after a sign-in, since they have just been let in, and one that took too long for
// the first who waited.
type asking struct {
	done    chan struct{}
	quiet   bool
	changed bool // set before done closes: something about the person may be another now
}

func newAskers() *askers {
	return &askers{start: make(chan func(context.Context)), due: map[int64]time.Time{}, running: map[int64]*asking{}, silent: map[int64]struct{}{}}
}

// begin answers the question about userID that a request at now waits for, nil for
// none, and whether it has to be started. One that is due far ahead is of a clock
// that has been set back.
func (a *askers) begin(userID int64, now time.Time) (wait *asking, start bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if due := a.due[userID]; now.Before(due) && due.Sub(now) <= askEvery {
		return nil, false
	}
	_, silent := a.silent[userID]
	away := len(a.silent) >= manySilent
	q := a.running[userID]
	if q == nil {
		if away && len(a.running) > 0 {
			return nil, false
		}
		q, start = &asking{done: make(chan struct{})}, true
		a.running[userID] = q
	}
	if silent || away || q.quiet {
		return nil, start
	}
	return q, start
}

// giveUp has nobody else wait for q.
func (a *askers) giveUp(q *asking) {
	a.mu.Lock()
	defer a.mu.Unlock()
	q.quiet = true
}

// afterSignIn makes userID's question due, for nobody to wait for, and reports
// whether it has to be started.
func (a *askers) afterSignIn(userID int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.due, userID)
	if a.running[userID] != nil {
		return false // it was asked with the key before; the next request asks again
	}
	a.running[userID] = &asking{done: make(chan struct{}), quiet: true}
	return true
}

// asked is what came of a question.
type asked struct {
	next    time.Time // when to look again
	code    string    // the provider's error code, for the log, as status is
	status  int
	outcome wiring.OIDCOutcome // of the provider, where it was asked
	asked   bool
	changed bool // it wrote something
}

// end notes at now what came of userID's question.
func (a *askers) end(userID int64, out asked, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case !out.asked:
	case out.outcome == wiring.OIDCNoAnswer:
		a.silent[userID] = struct{}{}
	case out.outcome == wiring.OIDCNotSetUp && !a.denied.IsZero():
		clear(a.silent)
	default:
		clear(a.silent)
		a.denied = time.Time{}
		if out.outcome == wiring.OIDCNotSetUp {
			a.denied = now
		}
	}
	a.due[userID] = out.next
	q := a.running[userID]
	q.changed = out.changed
	close(q.done)
	delete(a.running, userID)
}

func (a *askers) deniedSince() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.denied
}

// stillThere is sessionrule.Still for a request, a KeepAlive or a Recheck of
// userID: ErrAway while what they have rests, and again true once an answer came
// while the request waited, so that it reads its credential anew.
func (s *Service) stillThere(ctx context.Context, userID int64, away bool) (again bool, err error) {
	if away {
		rests, err := read(ctx, s, func(tx Tx) (bool, error) {
			r, err := s.loadRulesIn(ctx, tx)
			if err != nil {
				return false, err
			}
			u, found, err := tx.UserByID(ctx, userID)
			if err != nil || !found {
				return false, err
			}
			return restsIn(ctx, tx, &r, u)
		})
		if err == nil && rests {
			err = sessionrule.ErrAway
		}
		return false, err
	}
	q, start := s.asks.begin(userID, s.now())
	if start && !s.startQuestion(ctx, userID) {
		return false, nil
	}
	if q == nil {
		return false, nil
	}
	limit := time.NewTimer(waitFor)
	defer limit.Stop()
	select {
	case <-q.done:
		return q.changed, nil
	case <-limit.C:
		s.asks.giveUp(q)
	case <-ctx.Done():
	}
	return false, nil
}

// askSoon asks about userID right after a sign-in brought a key, so that the
// first question says whether the key works while the person is there for sure.
func (s *Service) askSoon(ctx context.Context, userID int64, key wiring.OIDCKey) {
	if key.Sealed != "" && s.asks.afterSignIn(userID) {
		s.startQuestion(ctx, userID)
	}
}

// startQuestion has runQuestions run the question about userID, with ctx's values
// and apart from its end, and reports false after Shutdown.
func (s *Service) startQuestion(ctx context.Context, userID int64) bool {
	run := func(stop context.Context) {
		own, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		defer context.AfterFunc(stop, cancel)()
		s.runQuestion(own, userID)
	}
	select {
	case s.asks.start <- run:
		return true
	case <-s.done:
		s.asks.end(userID, asked{}, s.now())
		return false
	}
}

// runQuestions runs each question until ctx ends and the last one has.
func (s *Service) runQuestions(ctx context.Context) {
	var running sync.WaitGroup
	defer running.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case run := <-s.asks.start:
			running.Go(func() { run(ctx) })
		}
	}
}

func (s *Service) runQuestion(ctx context.Context, userID int64) {
	out := asked{next: s.now().Add(askAgain)}
	defer func() {
		if v := recover(); v != nil { // from the app's store or Rules
			s.logger().ErrorContext(ctx, "account: a question to the single sign-on provider panicked and was ended; it is asked again in five minutes", panicAttrs(v)...)
		}
		s.asks.end(userID, out, s.now())
	}()
	got, err := s.askAbout(ctx, userID)
	switch {
	case err == nil:
		out = got
	case ctx.Err() == nil:
		s.askWarn.Log(s.logger(), "account: the store or the rules failed while the single sign-on provider was asked about somebody; it is asked again in five minutes", "user_id", userID, "err_class", errclass.Of(err))
	}
	switch {
	case !out.asked:
	case out.outcome == wiring.OIDCNoAnswer:
		s.askWarn.Log(s.logger(), "account: the single sign-on provider gave no answer about somebody, who stays signed in; it is asked again in five minutes, for a week", "user_id", userID, "status", out.status, "code", out.code)
	case out.outcome == wiring.OIDCNotSetUp:
		s.askWarn.Log(s.logger(), "account: the single sign-on provider does not let this app ask whether people are still there, so they sign in through it every day; allow the app's entry there the grant refresh_token and the scope offline_access", "status", out.status, "code", out.code)
	}
}

// ProviderSilence is what an admin has to hear about a single sign-on provider that
// is asked about people and does not answer.
type ProviderSilence struct {
	// Since is the first of the questions without an answer about whoever has been
	// waited for longest, and People how many there are; zero for none. A week
	// after it their sign-ins from the provider end.
	Since time.Time
	// Denied is since when the provider does not let the app ask at all, as this
	// Service has seen it; zero while it does.
	Denied time.Time
	People int
}

// ProviderSilence answers for how long the provider has said nothing about people,
// once that is at least old. One person alone may be waited for whom the provider
// deleted, and does not say so.
func (s *Service) ProviderSilence(ctx context.Context, old time.Duration) (ProviderSilence, error) {
	if s.closed.Load() {
		return ProviderSilence{}, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (ProviderSilence, error) {
		r, err := s.loadRulesIn(ctx, tx)
		if err != nil || r.oidcOff != nil || r.oidc.Ask == nil {
			return ProviderSilence{}, err
		}
		out := ProviderSilence{Denied: s.asks.deniedSince()}
		out.People, out.Since, err = tx.SilentProviderChecks(ctx, s.now().Add(-old))
		return out, err
	})
}
