package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/cplieger/access"
)

// source is where a change comes from. userAgent is the anonymous
// client's, which an entry with no actor session shows.
type source struct {
	userAgent string
	ip        netip.Addr
}

// from is c's source.
func from(c Client) source {
	return source{ip: c.IP(), userAgent: sanitizeUserAgent(c.UserAgent)}
}

// origin is who makes a change, and its source. recent, when set, is the
// recent sign-in the change asks of a session actor.
type origin struct {
	source
	recent func(access.Principal) error
	actor  Actor
}

// by is a change a makes, from its principal's request address.
func by(a Actor) origin {
	o := origin{actor: a}
	if a.kind == actorPrincipal {
		o.ip = a.principal.IP
	}
	return o
}

// byClient is a change a makes from c's address.
func byClient(a Actor, c Client) origin {
	return origin{actor: a, source: from(c)}
}

// within is o for a change that asks for the sign-in recent (recentAuth or
// recentFullAuth) admits: the one passed before the change can run out while
// it waits for the store.
func (o origin) within(recent func(opRules, access.Principal) error, r opRules) origin {
	o.recent = func(p access.Principal) error { return recent(r, p) }
	return o
}

// shown is an actor's display data, as an entry snapshots it.
type shown struct{ label, userAgent, keySuffix string }

// journal is one run of a change's Update callback: the entries it adds and
// the actor records they resolve from. Every field is reset per run.
type journal struct {
	ip       netip.Addr
	s        *Service
	sessions map[string]shown
	keys     map[int64]shown
	names    map[int64]string // usernames by user ID; whoever deletes a user puts theirs here
	former   map[int64]string // see renames
	made     *shown           // the session the run created; nil for none
	ua       string           // the source's userAgent
	entries  []LogEntry
	unlogged []Event  // events the log does not hold, delivered after entries'
	lowered  []string // the sessions whose caps the run lowered, with no event
	notes    []note
}

// change is changeFrom for a change o's actor makes. Each run first reads a
// session actor's live session: one ended or given a new token since the
// request was verified, or of a user disabled or deleted since, is
// ErrSessionGone, and then a sign-in
// o.recent no longer admits is its refusal. Either authorises no write.
func (s *Service) change(ctx context.Context, o origin, fn func(tx Tx, j *journal) error) error {
	return s.changeFrom(ctx, o.source, func(tx Tx, j *journal) error {
		if err := j.admitSession(ctx, tx, o); err != nil {
			return err
		}
		return fn(tx, j)
	})
}

// changeFrom runs fn in one Store.Update as a change that names no actor of
// its own: a sign-in, a sign-out or a sweep. A provider's callback for a
// signed-in person uses it too and reads their session in fn (proofSession,
// flowSession). When fn returns nil it appends
// fn's entries through the same tx in add order, each snapshot resolved only
// then, and trims their classes to their caps, so a delete in fn never
// blanks an actor and the order of add and created inside fn does not
// matter. After the commit it hands committed each entry's Event, Seq set, in
// Seq order, then the run's unlogged events. An append or trim error rolls the
// change back and is answered like any store error.
func (s *Service) changeFrom(ctx context.Context, src source, fn func(tx Tx, j *journal) error) error {
	j := &journal{s: s}
	err := s.update(ctx, func(tx Tx) error {
		j.reset(src.ip)
		j.ua = src.userAgent
		if err := fn(tx, j); err != nil {
			return err
		}
		return j.append(ctx, tx)
	})
	if err != nil {
		return err
	}
	slices.SortFunc(j.entries, func(a, b LogEntry) int { return cmp.Compare(a.Event.Seq, b.Event.Seq) })
	s.committed(append(j.entries, s.unloggedEntries(ctx, j.unlogged, j.ip)...), j.lowered)
	s.sendNotes(j.notes)
	return nil
}

func (j *journal) reset(ip netip.Addr) {
	j.sessions, j.keys, j.names = map[string]shown{}, map[int64]shown{}, map[int64]string{}
	j.made, j.entries, j.ip = nil, nil, ip
	j.former, j.notes = map[int64]string{}, nil
	j.unlogged, j.lowered = nil, nil
}

// admitSession caches a session actor's record as ownSessionIn finds it,
// and answers its refusal, then o.recent's. Any other actor passes: a key's
// authority is currentKeyActor's.
func (j *journal) admitSession(ctx context.Context, tx Tx, o origin) error {
	p, ok := o.actor.Principal()
	if !ok || !p.IsSession() {
		return nil
	}
	_, sess, err := j.s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return err
	}
	if o.recent != nil {
		if authErr := o.recent(p); authErr != nil {
			return refuse(authErr)
		}
	}
	j.actorSession(sess)
	return nil
}

// cacheActor caches a session actor's record for AppendLog, as empty when
// the session is already gone: an app's own change needs no live session.
func (j *journal) cacheActor(ctx context.Context, tx Tx, a Actor) error {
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

// add records each of evs as an entry of this run, stamped now with its
// class and the change's address.
func (j *journal) add(evs ...Event) {
	for i := range evs {
		j.record(evs[i], classOf(evs[i].Kind), "", j.s.stamp())
	}
}

// addDetail is add with a library detail (a LogDetail constant).
func (j *journal) addDetail(ev Event, detail string) {
	j.record(ev, classOf(ev.Kind), detail, j.s.stamp())
}

// record is add with the class, detail and stamp the caller supplies.
func (j *journal) record(ev Event, class LogClass, detail string, at time.Time) {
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
		var err error
		if e.Username, err = j.username(ctx, tx, e.Event.UserID); err != nil {
			return err
		}
		if e.ActorUsername, err = j.username(ctx, tx, e.Event.Actor.UserID); err != nil {
			return err
		}
	}
	for i := range j.entries {
		if err := tx.AppendLog(ctx, &j.entries[i]); err != nil {
			return err
		}
	}
	var err error
	if j.notes, err = j.notesIn(ctx, tx); err != nil {
		return err
	}
	return j.s.trimLog(ctx, tx, j.entries)
}

// username is what the user whose ID is userID is called now, or was when the
// run deleted them.
func (j *journal) username(ctx context.Context, tx Tx, userID int64) (string, error) {
	name, known := j.names[userID]
	if known || userID == 0 {
		return name, nil
	}
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if found {
		name = u.Username
	}
	j.names[userID] = name
	return name, nil
}

// lastNamed keeps the name u was read with for the run's entries, should
// somebody have deleted u since.
func (j *journal) lastNamed(ctx context.Context, tx Tx, u *access.User) error {
	name, err := j.username(ctx, tx, u.ID)
	if err == nil && name == "" {
		j.names[u.ID] = u.Username
	}
	return err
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
