package account

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/cplieger/access"
)

// address is where a logged change comes from. userAgent is the anonymous
// client's, which an entry with no actor session shows.
type address struct {
	ip        netip.Addr
	userAgent string
}

// addressOf is c's address.
func addressOf(c Client) address { //nolint:gocritic // hugeParam: the request's Client
	return address{ip: c.IP(), userAgent: sanitizeUserAgent(c.UserAgent)}
}

// origin is who makes a logged change and from which address. via is the
// session the change acts through, which every run resolves; nil for none.
// fresh is the sign-in the change needs, which each run judges on that
// session as it reads it.
type origin struct {
	via *presented
	address
	actor Actor
	fresh recency
}

// recency is how recent a sign-in a change needs: within maxAge, by
// access.RequireRecentFullAuth when full, else access.RequireRecentAuth;
// none when maxAge is zero.
type recency struct {
	maxAge time.Duration
	full   bool
}

// recent is o for a change that needs a sign-in within maxAge, judged as
// access.RequireRecentAuth on the session each run resolves.
func (o origin) recent(maxAge time.Duration) origin { //nolint:gocritic // hugeParam: as by
	o.fresh = recency{maxAge: maxAge}
	return o
}

// recentFull is recent judged as access.RequireRecentFullAuth.
func (o origin) recentFull(maxAge time.Duration) origin { //nolint:gocritic // hugeParam: as by
	o.fresh = recency{maxAge: maxAge, full: true}
	return o
}

// judge is p's refusal under f at now, nil when f needs nothing.
func (f recency) judge(p access.Principal, now time.Time) error { //nolint:gocritic // hugeParam: as access.RequireRecentAuth
	switch {
	case f.maxAge == 0:
		return nil
	case f.full:
		return access.RequireRecentFullAuth(p, f.maxAge, now)
	default:
		return access.RequireRecentAuth(p, f.maxAge, now)
	}
}

// presented is a session as a request presented it: its token hash, its ID
// and its user's ID.
type presented struct {
	hash   access.Hash
	id     string
	userID int64
}

// presentedBy is the session a built-in session principal presents, an
// incomplete one included, which resolve then refuses; nil for any other
// actor.
func presentedBy(a Actor) *presented { //nolint:gocritic // hugeParam: as Principal
	p, ok := a.Principal()
	if !ok || !p.IsSession() {
		return nil
	}
	v := &presented{hash: p.SessionTokenHash(), id: p.SessionID}
	if p.User != nil {
		v.userID = p.User.ID
	}
	return v
}

// by is a change a makes, from its principal's request address.
func by(a Actor) origin { //nolint:gocritic // hugeParam: as Principal
	o := origin{actor: a, via: presentedBy(a)}
	if a.kind == actorPrincipal {
		o.ip = a.principal.IP
	}
	return o
}

// byClient is a change a makes from c's address.
func byClient(a Actor, c Client) origin { //nolint:gocritic // hugeParam: as Principal and the request's Client
	return origin{actor: a, address: addressOf(c), via: presentedBy(a)}
}

// throughSession is a change a single sign-on callback makes from c's
// address through the browser session proof names, presented as hash.
func throughSession(c Client, hash access.Hash, proof *sessionProof) origin { //nolint:gocritic // hugeParam: the request's Client
	return origin{address: addressOf(c), via: &presented{hash: hash, id: proof.sessionID, userID: proof.userID}}
}

// writeActor is who one run of a change acts as, as that run read the
// store: for the session its origin presents, the actor rebuilt on the
// stored session and user, with that session; else the origin's actor.
type writeActor struct {
	session *access.Session
	Actor
}

// changeFunc is one run of a change's callback, as w.
type changeFunc func(tx Tx, j *journal, w writeActor) error

// shown is an actor's display data, as an entry snapshots it.
type shown struct{ label, userAgent, keySuffix string }

// journal is one run of a change's Update callback: the entries it adds,
// the actor records they resolve from and the pending sign-ins its write
// ends. Every field is reset per run.
type journal struct {
	ip       netip.Addr
	s        *Service
	sessions map[string]shown
	keys     map[int64]shown
	made     *shown // the session the run created; nil for none
	ua       string // the origin's userAgent
	entries  []LogEntry
	ends     []int64  // users whose pending sign-in the write ends (endsPending)
	tickets  []string // pending tickets the write ends (endsTicket)
}

// change runs fn in one Store.Update as a logged change made by o. Each run
// resolves the session o presents before fn writes and hands fn the actor
// rebuilt on it, which fn decides on, never on the request's copy; a key
// actor is handed as it is, for its operation to re-read under its scope
// (currentKeyActor). When fn returns nil it appends
// fn's entries through the same tx in add order, each snapshot resolved only
// then, and trims their classes to their caps, so a delete in fn never
// blanks an actor and the order of add and created inside fn does not
// matter. After the commit it delivers each entry's Event, Seq set (send),
// for an operation that holds no Service lock and commits nothing else. An
// append or trim error rolls the change back, answered as a store error.
// Work no session or key authorises runs through changeFrom instead.
func (s *Service) change(ctx context.Context, o origin, fn changeFunc) error { //nolint:gocritic // hugeParam: the change's one origin
	var box outbox
	err := s.stage(ctx, &box, o, fn)
	s.send(&box)
	return err
}

// stage is change for an operation that owns box: the committed events
// join box, which the operation's deferred send delivers.
func (s *Service) stage(ctx context.Context, box *outbox, o origin, fn changeFunc) error { //nolint:gocritic // hugeParam: as change
	var out outcome
	return s.commit(ctx, box, o, &out, fn)
}

// commit is stage for a caller whose deferred settles read *out, the
// write's outcome (tracked). Once the store may hold the write, the pending
// sign-ins its last run ended are dropped on every exit, a panic included,
// before the caller's settles run.
func (s *Service) commit(ctx context.Context, box *outbox, o origin, out *outcome, fn changeFunc) error { //nolint:gocritic // hugeParam: as change
	return s.commitFrom(ctx, box, o.address, out, func(tx Tx, j *journal) error {
		w, err := s.resolve(ctx, tx, j, o)
		if err != nil {
			return err
		}
		return fn(tx, j, w)
	})
}

// changeFrom is change for work no session or key authorises, from a: a
// logout by token hash, or a sweep from no address. Its runs resolve no
// actor.
func (s *Service) changeFrom(ctx context.Context, a address, fn func(tx Tx, j *journal) error) error {
	var box outbox
	err := s.stageFrom(ctx, &box, a, fn)
	s.send(&box)
	return err
}

// stageFrom is stage for work no session or key authorises, from a: a
// sign-in, a registration, an invite acceptance, a policy apply.
func (s *Service) stageFrom(ctx context.Context, box *outbox, a address, fn func(tx Tx, j *journal) error) error {
	var out outcome
	return s.commitFrom(ctx, box, a, &out, fn)
}

// commitFrom is stageFrom for a caller whose deferred settles read *out,
// and commit's core.
func (s *Service) commitFrom(ctx context.Context, box *outbox, a address, out *outcome, fn func(tx Tx, j *journal) error) error {
	j := &journal{s: s}
	defer func() {
		if out.held() {
			s.endPending(j)
		}
	}()
	err := s.tracked(ctx, out, func(tx Tx) error {
		j.reset(a.ip)
		j.ua = a.userAgent
		if err := fn(tx, j); err != nil {
			return err
		}
		return j.append(ctx, tx)
	})
	if err == nil {
		box.committed(j.entries)
	}
	return err
}

func (j *journal) reset(ip netip.Addr) {
	j.sessions, j.keys = map[string]shown{}, map[int64]shown{}
	j.made, j.entries, j.ip = nil, nil, ip
	j.ends, j.tickets = nil, nil
}

// endsPending records that the run's write ends userID's pending sign-in.
func (j *journal) endsPending(userID int64) { j.ends = append(j.ends, userID) }

// endsTicket records that the run's write ends the pending ticket t.
func (j *journal) endsTicket(t access.Secret) { j.tickets = append(j.tickets, t.Reveal()) }

// endPending drops the pending sign-ins and tickets j's run ended.
func (s *Service) endPending(j *journal) {
	for _, id := range j.ends {
		s.pending.dropUser(id)
	}
	for _, id := range j.tickets {
		s.pending.drop(id)
	}
}

// resolve is who o's change acts as in this run, read from tx. The
// session o presents must be the one its token hash names, of its user,
// within the Authenticator's timeouts, and that user enabled, else a
// refused ErrSessionGone, so a request in flight across a disable, a role
// change, a deletion, a revocation, a rotation or an expiry writes nothing
// (rule 3.8). Its actor is rebuilt on the stored user and session, which
// the run caches for the journal, and o.fresh is judged on that actor, so a
// sign-in that ages out while the write waits refuses it. Any other actor
// is o's, for its operation to decide.
func (s *Service) resolve(ctx context.Context, tx Tx, j *journal, o origin) (writeActor, error) { //nolint:gocritic // hugeParam: the change's one origin
	v := o.via
	if v == nil {
		return writeActor{Actor: o.actor}, nil
	}
	u, found, err := tx.UserByID(ctx, v.userID)
	switch {
	case err != nil:
		return writeActor{}, err
	case !found || u.ID != v.userID || !u.Enabled:
		return writeActor{}, refuse(ErrSessionGone)
	}
	now := s.now()
	sess, found, err := sessionByHash(ctx, tx, v.hash)
	switch {
	case err != nil:
		return writeActor{}, err
	case !found || sess.ID != v.id || sess.UserID != u.ID || access.ValidateSession(sess, s.authn.Timeouts(), now) != nil:
		return writeActor{}, refuse(ErrSessionGone)
	}
	a := sessionActor(u, sess)
	if p, ok := o.actor.Principal(); ok {
		p.User, p.Method, p.AuthTime, p.StepUpTime = u, sess.AuthMethod, sess.AuthTime, sess.StepUpTime
		p.IdleDeadline, p.AbsoluteDeadline = access.SessionDeadlines(sess, s.authn.Timeouts())
		a = As(p)
	}
	p, _ := a.Principal()
	if freshErr := o.fresh.judge(p, now); freshErr != nil {
		return writeActor{}, refuse(freshErr)
	}
	j.actorSession(sess)
	return writeActor{Actor: a, session: sess}, nil
}

// cacheActor caches an appended entry's session actor's record, as empty
// when the session is gone; a key actor's is cached by currentKeyActor.
func (j *journal) cacheActor(ctx context.Context, tx Tx, a Actor) error { //nolint:gocritic // hugeParam: as Principal
	u, ok := a.user()
	if !ok || a.principal.SessionID == "" {
		return nil
	}
	sessions, err := tx.SessionsByUserID(ctx, u.ID)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(sessions, func(s access.Session) bool { return s.ID == a.principal.SessionID }); i >= 0 {
		j.actorSession(&sessions[i])
	} else {
		j.sessions[a.principal.SessionID] = shown{}
	}
	return nil
}

// add records ev as an entry of this run, stamped now with its class and
// the change's address.
func (j *journal) add(ev Event) { //nolint:gocritic // hugeParam: each event is built for this one call
	j.record(ev, classOf(ev.Kind), "", j.s.stamp())
}

// addDetail is add with a library detail (a LogDetail constant).
func (j *journal) addDetail(ev Event, detail string) { //nolint:gocritic // hugeParam: as add
	j.record(ev, classOf(ev.Kind), detail, j.s.stamp())
}

// record is add with the class, detail and stamp the caller supplies.
func (j *journal) record(ev Event, class LogClass, detail string, at time.Time) { //nolint:gocritic // hugeParam: as add
	j.entries = append(j.entries, LogEntry{At: at, IP: j.ip, Class: class, Detail: detail, Event: ev})
}

// created caches the session fn just wrote as the run's created session,
// whose data every entry with the zero actor takes.
func (j *journal) created(sess *access.Session) {
	j.actorSession(sess)
	c := j.sessions[sess.ID]
	j.made = &c
}

// actorSession caches an actor session fn read itself, before any delete
// of it in the run.
func (j *journal) actorSession(sess *access.Session) {
	j.sessions[sess.ID] = shown{label: sess.Label, userAgent: sess.UserAgent}
}

// errUnlogged is an entry the journal cannot store: a kind with no class,
// or an actor the run never read. Either is a library defect, so the change
// fails and rolls back rather than store an entry without its snapshot.
var errUnlogged = errors.New("account: log entry incomplete")

// append resolves every entry's snapshot, then appends the entries in add
// order, each getting its Seq, and trims their classes.
func (j *journal) append(ctx context.Context, tx Tx) error {
	for i := range j.entries {
		e := &j.entries[i]
		sh, ok := j.snapshot(e.Event.Actor)
		if !ok || e.Class == "" {
			return fmt.Errorf("%w: %s", errUnlogged, e.Event.Kind)
		}
		e.ActorLabel, e.ActorUserAgent, e.ActorKeySuffix = sh.label, sh.userAgent, sh.keySuffix
	}
	for i := range j.entries {
		if err := tx.AppendLog(ctx, &j.entries[i]); err != nil {
			return err
		}
	}
	return j.s.trimLog(ctx, tx, j.entries)
}

// trimLog removes, from each class entries were just appended to, its
// oldest entries beyond the class's cap. Limit is what the class gained:
// New's drain left every class at or under its cap, so that is the most a
// trim can owe, and a request's Update never removes more than it added.
func (s *Service) trimLog(ctx context.Context, tx Tx, entries []LogEntry) error {
	gained := map[LogClass]int{}
	for i := range entries {
		gained[entries[i].Class]++
	}
	for _, class := range LogClasses() {
		if k := gained[class]; k > 0 {
			if _, err := tx.PruneLog(ctx, LogPrune{Class: class, Keep: s.logCap(class), Limit: k}); err != nil {
				return err
			}
		}
	}
	return nil
}

// snapshot is a's cached data: a named session or key by ID, not ok when
// the run never read it, and for the zero actor the run's created session,
// else the anonymous client's user agent. Any other actor has none.
func (j *journal) snapshot(a EventActor) (shown, bool) {
	switch {
	case a.SessionID != "":
		sh, ok := j.sessions[a.SessionID]
		return sh, ok
	case a.KeyID != 0:
		sh, ok := j.keys[a.KeyID]
		return sh, ok
	case a == EventActor{} && j.made != nil:
		return *j.made, true
	case a == EventActor{}:
		return shown{userAgent: j.ua}, true
	default:
		return shown{}, true
	}
}
