package account

import (
	"context"
	"sync"
	"time"

	"github.com/cplieger/access"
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
	// atOnce is how many questions run at the same time. When as many as
	// manySilent people in a row got no answer, the provider counts as away: then
	// nobody waits, and one question at a time runs.
	atOnce     = 16
	manySilent = 5
)

// askers is which people are asked about now, and when each is looked at again.
// It is lost at a stop, and a first look at the store brings it back.
type askers struct {
	start   chan func(stop context.Context)
	stopped chan struct{} // closed once nothing more is started
	slots   chan struct{} // held by each question that is with the provider
	due     map[int64]time.Time
	running map[int64]*asking
	silent  map[int64]struct{} // whose last question got no answer, since anybody's did
	held    map[access.OIDCIdentity]heldKey
	denied  time.Time // since when the provider does not let this app ask; zero while it does
	mu      sync.Mutex
	trying  bool // a question tries whether a provider that is away is back
}

// asking is a question that runs.
type asking struct {
	done    chan struct{}
	changed bool // set before done closes: something about the person may be another now
	old     bool // the person has signed in since, so the next request asks again
}

// heldKey is the key of a sign-in that waits for its person's yes, such as to a
// link, until its cookie runs out.
type heldKey struct {
	until time.Time
	key   wiring.OIDCKey
}

// maxHeld bounds the keys that wait. One more than that is not kept, and its
// person signs in again the next day.
const maxHeld = 1000

func newAskers() *askers {
	return &askers{
		start: make(chan func(context.Context)), stopped: make(chan struct{}), slots: make(chan struct{}, atOnce),
		due: map[int64]time.Time{}, running: map[int64]*asking{}, silent: map[int64]struct{}{}, held: map[access.OIDCIdentity]heldKey{},
	}
}

// begin answers a question about userID to be started for a request at now, nil
// for none, and whether the request waits for it. One that is due far ahead is of
// a clock that has been set back.
func (a *askers) begin(userID int64, now time.Time) (q *asking, wait bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if due := a.due[userID]; a.running[userID] != nil || now.Before(due) && due.Sub(now) <= askEvery {
		return nil, false
	}
	q = &asking{done: make(chan struct{})}
	a.running[userID] = q
	_, silent := a.silent[userID]
	return q, !silent && len(a.silent) < manySilent
}

// again makes userID's question due.
func (a *askers) again(userID int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.due, userID)
	if q := a.running[userID]; q != nil {
		q.old = true
	}
}

// slot waits for the turn of a question, or answers false at once while the
// provider is away and another question tries it.
func (a *askers) slot(ctx context.Context) (release func(), ok bool) {
	a.mu.Lock()
	if len(a.silent) >= manySilent {
		defer a.mu.Unlock()
		if a.trying {
			return nil, false
		}
		a.trying = true
		return func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.trying = false
		}, true
	}
	a.mu.Unlock()
	select {
	case a.slots <- struct{}{}:
		return func() { <-a.slots }, true
	case <-ctx.Done():
		return nil, false
	}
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
	if out.asked {
		a.hear(userID, out.outcome, now)
	}
	q := a.running[userID]
	if q.changed = out.changed; !q.old {
		a.due[userID] = out.next
	}
	close(q.done)
	delete(a.running, userID)
}

func (a *askers) hear(userID int64, outcome wiring.OIDCOutcome, now time.Time) {
	switch outcome {
	case wiring.OIDCNoAnswer:
		a.silent[userID] = struct{}{}
		return
	case wiring.OIDCUnusable: // nothing was sent
		return
	case wiring.OIDCNotSetUp:
		if a.denied.IsZero() {
			a.denied = now
		}
	default:
		a.denied = time.Time{}
	}
	clear(a.silent)
}

func (a *askers) deniedSince() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.denied
}

// hold keeps key of id until its person said yes, or until then.
func (a *askers) hold(id access.OIDCIdentity, key wiring.OIDCKey, now, until time.Time) {
	if key.Sealed == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for other, h := range a.held {
		if !now.Before(h.until) {
			delete(a.held, other)
		}
	}
	if len(a.held) < maxHeld {
		a.held[id] = heldKey{key: key, until: until}
	}
}

// heldOf is the key that hold keeps of id at now, none when there is none.
func (a *askers) heldOf(id access.OIDCIdentity, now time.Time) wiring.OIDCKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	if h := a.held[id]; now.Before(h.until) {
		return h.key
	}
	return wiring.OIDCKey{}
}

// stillThere is sessionrule.Still for a request, a KeepAlive or a Recheck of
// userID: ErrAway while what they have rests, and again true once an answer came
// while the request waited, so that it reads its credential anew. The request that
// brings a question about waits for it, and no other.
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
	return s.usedNow(ctx, userID), nil
}

// usedNow has the provider asked about userID, who uses the app now, when it is time
// to, and reports whether an answer came while the caller waited.
func (s *Service) usedNow(ctx context.Context, userID int64) bool {
	q, wait := s.asks.begin(userID, s.now())
	if q == nil || !s.startQuestion(ctx, userID) || !wait {
		return false
	}
	limit := time.NewTimer(waitFor)
	defer limit.Stop()
	select {
	case <-q.done:
		return q.changed
	case <-limit.C:
	case <-ctx.Done():
	}
	return false
}

// askSoon asks about userID right after a sign-in, so that the first question says
// whether its key works while the person is there for sure. Nobody waits for it.
func (s *Service) askSoon(ctx context.Context, r *opRules, userID int64) {
	if r.oidc.Ask == nil {
		return
	}
	s.asks.again(userID)
	if q, _ := s.asks.begin(userID, s.now()); q != nil {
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
	case <-s.asks.stopped:
		s.asks.end(userID, asked{}, time.Time{})
		return false
	}
}

// runQuestions runs each question until ctx ends and the last one has.
func (s *Service) runQuestions(ctx context.Context) {
	var running sync.WaitGroup
	defer running.Wait()
	defer close(s.asks.stopped)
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
	var out asked
	var now time.Time
	defer func() { s.asks.end(userID, out, now) }()
	defer func() {
		if v := recover(); v != nil { // from the app's store, Rules or clock
			s.logger().ErrorContext(ctx, "account: a question to the single sign-on provider panicked and was ended; it is asked again at the next use", panicAttrs(v)...)
		}
	}()
	now = s.now()
	out.next = now.Add(askAgain)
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
	// Since is when it last said, or began to say nothing, about whoever has been
	// waited for longest, and People how many there are; zero for none. A week
	// after it their sign-ins from the provider end, and their API keys rest.
	Since time.Time
	// Denied is since when the provider does not let the app ask at all, as this
	// Service has seen it; zero while it does.
	Denied time.Time
	People int
}

// ProviderSilence answers about how many people who used the app within the last day
// the provider has said nothing for at least old, and since when. It counts those
// nobody can ask about too, since their key was lost or ran out.
func (s *Service) ProviderSilence(ctx context.Context, old time.Duration) (ProviderSilence, error) {
	if s.closed.Load() {
		return ProviderSilence{}, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (ProviderSilence, error) {
		r, err := s.loadRulesIn(ctx, tx)
		if err != nil || !wiring.OIDCWired(r.OIDC) || r.oidcOff == nil && r.oidc.Ask == nil {
			return ProviderSilence{}, err
		}
		out := ProviderSilence{Denied: s.asks.deniedSince()}
		out.People, out.Since, err = tx.SilentProviderChecks(ctx, s.now().Add(-dayUnasked), s.now().Add(-old))
		return out, err
	})
}
