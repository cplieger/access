package door

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// Session is one browser a person is signed in with.
type Session struct {
	ID       int64     `json:"id"`
	This     bool      `json:"this"` // The one that asks.
	SignedIn time.Time `json:"signed_in"`
	Seen     time.Time `json:"seen"` // When somebody last did something there, to the minute.
	// The address it was last used from; left out when it cannot be told.
	From    string `json:"from,omitempty"`
	Browser string `json:"browser"` // As the browser calls itself.
}

// SessionList is every session of the caller, the newest first.
type SessionList struct {
	Items []Session `json:"items"`
}

type sessionRef struct {
	ID int64 `path:"id" min:"1"`
}

const maxBrowser = 200

// whence is the address and the browser of a request, as they are kept.
func whence(r *http.Request) (from, browser string) {
	if a, ok := api.ClientAddr(r); ok {
		from = a.String()
	}
	browser = strings.ToValidUTF8(r.UserAgent(), "")
	return from, browser[:min(len(browser), maxBrowser)]
}

func (d *Door) sessionsOwn(ctx context.Context, _ none) (SessionList, error) {
	out := SessionList{Items: []Session{}}
	err := d.read(ctx, api.SignedIn, func(tx *bolttable.ReadTx, s *standing) error {
		if s.id == 0 {
			return nil
		}
		ids, err := under(tx, sessionsByPerson, number(s.id))
		if err != nil {
			return err
		}
		for _, id := range ids {
			e, found, err := sessions.Get(tx, id)
			if err != nil {
				return err
			}
			if found && !d.rules.Load().over(&e, e.from(), d.now()) {
				out.Items = append(out.Items, Session{ID: id, This: id == s.session, SignedIn: e.SignedIn, Seen: e.Seen, From: e.From, Browser: e.Browser})
			}
		}
		slices.SortFunc(out.Items, func(a, b Session) int { return b.SignedIn.Compare(a.SignedIn) })
		return nil
	})
	return out, err
}

func (d *Door) sessionEnd(ctx context.Context, in sessionRef) (api.None, error) {
	return api.None{}, d.save(ctx, api.SignedIn, func(c *change) error {
		e, found, err := sessions.Get(c.tx.Read(), in.ID)
		if err != nil {
			return err
		}
		if !found || e.Person != c.id || c.key != 0 {
			return api.Refuse(NoSuchSession, "")
		}
		if _, err := sessions.Delete(c.tx, in.ID); err != nil {
			return err
		}
		c.ends(in.ID, c.rules.over(&e, e.from(), c.now))
		return c.note("signed_out", entry{Person: c.id, Name: c.person.Name})
	})
}

// sessionsEnd ends every session of the caller but the one that asks.
func (d *Door) sessionsEnd(ctx context.Context, _ none) (api.None, error) {
	return api.None{}, d.save(ctx, api.SignedIn, func(c *change) error {
		if c.session == 0 {
			return api.Refuse(NoSession, "")
		}
		if err := c.signOut(c.id, c.session); err != nil {
			return err
		}
		return c.note("signed_out.elsewhere", entry{Person: c.id, Name: c.person.Name})
	})
}

// peopleSignOut ends every session of somebody else, such as one on a lost
// phone. Their password and keys stay.
func (d *Door) peopleSignOut(ctx context.Context, in personRef) (api.None, error) {
	return api.None{}, d.save(ctx, rights.PeopleManage, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		if err := c.signOut(in.ID, 0); err != nil {
			return err
		}
		return c.note("signed_out.everywhere", entry{Person: in.ID, Name: p.Name})
	})
}

// SessionOf is the number of the session behind a call, 0 for a key and the
// server. It stays the same when the person signs in again while signed in,
// so an app can tie something to this browser, such as a permission to send
// messages to it. Options.Ended says when that is over.
func SessionOf(ctx context.Context) int64 {
	c, _ := callerOf(ctx)
	return c.session
}

// Still is what me.alive answers.
type Still struct {
	// Then the sign-in ends if nobody does anything more; null for a key.
	Ends *time.Time `json:"ends"`
}

// Alive says that the person behind a call is still there, so they stay
// signed in. Calls do not say it by themselves: a page also sends some that
// nobody caused. A page says it with me.alive when somebody presses, types
// or opens it; the app says it for what it knows better, such as a film that
// plays, typing in a terminal or an agent at work. Never say it on a timer
// alone: a forgotten page would stay signed in. It asks for no more than one
// save a minute, and it is no proof of who is there.
func (d *Door) Alive(ctx context.Context) error {
	_, err := d.alive(ctx, none{})
	return err
}

func (d *Door) alive(ctx context.Context, _ none) (still Still, err error) {
	var s *standing
	look := func(_ *bolttable.ReadTx, now *standing) error { s = now; return nil }
	if err = d.read(ctx, api.SignedIn, look); err != nil || s.server {
		return still, err
	}
	if s.key != 0 {
		d.used(ctx, api.Request(ctx), s, d.now())
		return still, nil
	}
	if d.now().Sub(s.seen) >= seenEvery {
		from, _ := whence(api.Request(ctx))
		d.noted(ctx, func(tx *bolttable.Tx) error { return d.sessionAlive(tx, s, from) })
	}
	err = d.read(ctx, api.SignedIn, look)
	still.Ends = &s.ends
	return still, err
}

// Holders are the people who may do need now, for a message meant for
// everybody who may. Keys are not asked.
func (d *Door) Holders(ctx context.Context, need string) ([]int64, error) {
	var ids []int64
	err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		return people.Scan(tx, bolttable.Range{}, func(id int64, p *person) (bool, error) {
			if !p.Off && !p.Asleep && d.list.Person(p.Grant.rights()).Holds(need) {
				ids = append(ids, id)
			}
			return true, nil
		})
	})
	return ids, err
}
