package account

import (
	"context"
	"net/netip"
	"time"

	"github.com/cplieger/access"
)

// ActivityBy is who made an entry of a person's own log, as far as that person
// is told. It is empty where nobody was signed in yet, and for what access did
// by itself.
type ActivityBy string

// The answers to who made an entry.
const (
	BySelf   ActivityBy = "self"
	ByKey    ActivityBy = "key"    // an API key of theirs
	ByAdmin  ActivityBy = "admin"  // another user, or a key of one
	ByServer ActivityBy = "server" // a command on the server
)

// Activity is one entry about a person's own account. With ByAdmin and ByServer
// its Actor, IP, Detail and the actor's display data are empty: By is all they
// are told of somebody else.
type Activity struct {
	LogEntry
	By ActivityBy
}

// FailedTries is how many tries with one method failed in a row from browsers
// the account does not know, at least: a try that the rate limit answered in the
// password's place is not counted. No entry of the log holds them. A right
// secret of that method from such a browser ends the count, also when its
// sign-in goes no further. A locked method can stand at 0.
type FailedTries struct {
	// WaitUntil is until when a password is not looked at on such a browser, since too
	// many were wrong; zero for no wait.
	WaitUntil time.Time
	LastAt    time.Time // of the last one; zero for a row that stands at 0
	Method    access.Method
	Count     int
	Locked    bool
}

// ActivityPage is one page of a person's own log.
type ActivityPage struct {
	Entries     []Activity
	FailedTries []FailedTries // the methods with any
}

// ActivityFilter narrows Activity as [LogFilter] does SecurityLog.
type ActivityFilter struct {
	Kinds               []EventKind
	AfterSeq, BeforeSeq uint64
	Limit               int
	OldestFirst         bool
}

// Activity returns the entries of the security log about p's own account that
// match f, in SecurityLog's order and page sizes, and the tries that failed. p
// must be a full session (ErrSessionRequired); it needs no right. What p did to
// others is not in it, and neither is an entry of the app's (AppendLog), which is
// about nobody's account. An invalid f is a *LogFilterError.
func (s *Service) Activity(ctx context.Context, p access.Principal, f ActivityFilter) (ActivityPage, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return ActivityPage{}, err
	}
	if _, err := requireSession(p); err != nil {
		return ActivityPage{}, err
	}
	own := LogFilter{Kinds: f.Kinds, AfterSeq: f.AfterSeq, BeforeSeq: f.BeforeSeq, Limit: f.Limit, OldestFirst: f.OldestFirst, UserID: p.User.ID}
	if err := own.check(); err != nil {
		return ActivityPage{}, err
	}
	return read(ctx, s, func(tx Tx) (page ActivityPage, err error) {
		entries, err := readLog(ctx, tx, &own)
		if err != nil {
			return ActivityPage{}, err
		}
		page.Entries = make([]Activity, len(entries))
		for i := range entries {
			page.Entries[i] = activityOf(&entries[i], p.User.ID)
		}
		page.FailedTries, err = s.failedTriesIn(ctx, tx, p.User)
		return page, err
	})
}

// activityOf is e as the user whose ID is userID may read it. An actor with
// their ID and neither session nor key is whoever showed a password or a
// temporary password of theirs, so it is not said to be them.
func activityOf(e *LogEntry, userID int64) Activity {
	a := Activity{LogEntry: *e}
	switch actor := e.Event.Actor; {
	case actor.OutOfBand != "":
		a.By = ByServer
	case actor.UserID == userID && actor.KeyID != 0:
		a.By = ByKey
	case actor.UserID == userID && actor.SessionID != "":
		a.By = BySelf
	case actor != (EventActor{}) && actor.UserID != userID:
		a.By = ByAdmin
	}
	if e.Event.Kind == EventUserCreated {
		a.Event.KeyID = 0 // the key that issued the invite, which is somebody else's
	}
	if e.Event.Kind == EventSessionRevoked && e.Detail == LogDetailSignedInAgain {
		// Whoever signed in on that browser next, perhaps somebody else. Their own
		// signed_in entry says from where.
		a.IP, a.ActorLabel, a.ActorUserAgent = netip.Addr{}, "", ""
	}
	if a.By == ByAdmin || a.By == ByServer {
		a.Event.Actor, a.IP, a.Detail = EventActor{}, netip.Addr{}, ""
		a.ActorLabel, a.ActorUserAgent, a.ActorKeySuffix, a.ActorUsername = "", "", "", ""
	}
	return a
}

func (s *Service) triesOf(rec *FailureCount, m access.Method) FailedTries {
	t := FailedTries{Method: m, Count: rec.Count, Locked: rec.Locked, LastAt: rec.LastAt}
	if m == access.MethodPassword {
		t.WaitUntil = rec.waitUntil(s.now())
	}
	return t
}

func (s *Service) failedTriesIn(ctx context.Context, tx Tx, u *access.User) ([]FailedTries, error) {
	name := failureName(s.failureMAC(), u.ID, u.Username)
	tries := []FailedTries{}
	for _, m := range countedMethods {
		rec, err := failureIn(ctx, tx, FailureRef{Name: name, Method: m})
		if err != nil {
			return nil, err
		}
		if rec.Count > 0 || rec.Locked {
			tries = append(tries, s.triesOf(&rec, m))
		}
	}
	return tries, nil
}
