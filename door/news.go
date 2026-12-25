package door

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/cplieger/bolttable/v2"
)

// newsLasts is how long the app is told again of what it could not take.
const newsLasts = 7 * 24 * time.Hour

// news is what Options.Ended and Options.SignedOut hear of one save. It is
// written in that save and goes when the app has taken it: else a crash right
// after "sign out everywhere" would leave a lost phone with its messages.
type news struct {
	At   time.Time   `json:"at"`
	Over []int64     `json:"over,omitempty"`
	Out  []signedOut `json:"out,omitempty"`
}

// signedOut is a person signed out everywhere, except in one session.
type signedOut struct {
	Person int64 `json:"person"`
	Except int64 `json:"except,omitempty"`
}

// heard is the news the app has taken and that is still written down.
type heard struct {
	mu  sync.Mutex
	all map[int64]bool
}

func (h *heard) add(id int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.all == nil {
		h.all = map[int64]bool{}
	}
	h.all[id] = true
}

func (h *heard) has(id int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.all[id]
}

func (h *heard) forget(ids []int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range ids {
		delete(h.all, id)
	}
}

// write keeps what the app is to hear of this save.
func (c *change) write(d *Door) error {
	n := news{At: c.now}
	if d.ended != nil {
		n.Over = c.over
	}
	if d.out != nil {
		n.Out = c.out
	}
	if len(n.Over)+len(n.Out) == 0 {
		return nil
	}
	c.news, c.newsID = n, newID()
	return untold.Insert(c.tx, c.newsID, &n)
}

// say tells the app and notes when it has taken all of it.
func (d *Door) say(id int64, n *news) error {
	var errs []error
	if len(n.Over) > 0 && d.ended != nil {
		errs = append(errs, d.ended(n.Over))
	}
	for _, o := range n.Out {
		if d.out != nil {
			errs = append(errs, d.out(o.Person, o.Except))
		}
	}
	err := errors.Join(errs...)
	if err == nil {
		d.heard.add(id)
	}
	return err
}

// sayAgain tells the app what it has not taken, also from before a crash, and
// removes the rest.
func (d *Door) sayAgain(ctx context.Context) error {
	all := map[int64]news{}
	err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		return untold.Scan(tx, bolttable.Range{}, func(id int64, n *news) (bool, error) {
			all[id] = *n
			return true, nil
		})
	})
	if err != nil || len(all) == 0 {
		return err
	}
	var failed error
	var gone []int64
	for id, n := range all {
		if !d.heard.has(id) {
			if deaf := d.say(id, &n); deaf != nil && d.now().Sub(n.At) < newsLasts {
				failed = deaf
				continue
			}
		}
		gone = append(gone, id)
	}
	if len(gone) > 0 {
		err = d.db.Update(ctx, func(tx *bolttable.Tx) error { return removeAll(tx, untold, gone) })
	}
	if err == nil {
		d.heard.forget(gone)
	}
	return errors.Join(failed, err)
}
