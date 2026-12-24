package door

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// The pause after wrong tries. An account takes freeTries, then every
// further one makes it wait, twice as long each time up to longestPause; at
// lastTry the pause has no end. A try counts before it is looked at, so many
// at once win nothing, and one during a pause neither counts nor is looked
// at. What gets in sets the count back.
//
// Nobody is shut out by it: a browser the person used before has a count of
// its own, and a one-time code always works and ends every pause.
const (
	freeTries    = 10
	firstPause   = time.Minute
	longestPause = 12 * time.Hour
	lastTry      = 100
	codeTries    = 10 // wrong second factors, then a one-time code is worthless
)

const (
	browserLasts = 180 * 24 * time.Hour
	browserID    = 16
)

// count is the wrong tries of one account from one known browser, or from
// all unknown ones together.
type count struct {
	Tries int       `json:"tries"`
	Until time.Time `json:"until"`
}

func (n *count) waits(now time.Time) bool { return n.Tries >= lastTry || now.Before(n.Until) }

func (n *count) add(now time.Time) {
	n.Tries++
	if over := n.Tries - freeTries; over >= 0 {
		n.Until = now.Add(min(firstPause<<min(over, 20), longestPause))
	}
}

func (d *Door) browserCookie() access.CookieConfig {
	return d.cookie.Derive("device", http.SameSiteLaxMode)
}

// Cookies are the names of the cookies a Door sets, for the listener that
// must refuse them unencrypted.
func (d *Door) Cookies() []string {
	e := d.enrolCookie()
	return append(d.cookie.Names(), e.CookieName())
}

// browser is the known browser a request comes from, nil when this person
// has not signed in with it since their sign-in changed.
func (d *Door) browser(r *http.Request, id int64, p *person, now time.Time) []byte {
	mark := d.browserMark(r, now)
	if mark == nil || !bytes.Equal(mark[:16], p.browsers(id)) {
		return nil
	}
	return mark[16:]
}

// browserMark is what this browser keeps of the last person who signed in
// with it, nil when it keeps nothing of ours.
func (d *Door) browserMark(r *http.Request, now time.Time) []byte {
	b := d.browserCookie()
	mark, err := d.openUntil(browserPurpose, b.ReadCookie(r), now)
	if err != nil || len(mark) != 16+browserID {
		return nil
	}
	return mark
}

// knownAs reports whether this browser is a known one of the person with a
// name. It looks the person up by what the browser keeps, never by the name,
// so the answer tells nobody which names there are.
func (d *Door) knownAs(ctx context.Context, name string) (known bool, err error) {
	mark := d.browserMark(api.Request(ctx), d.now())
	if mark == nil {
		return false, nil
	}
	id := int64(binary.BigEndian.Uint64(mark)) //nolint:gosec // never negative
	err = d.db.View(ctx, func(tx *bolttable.ReadTx) (err error) {
		p, found, err := people.Get(tx, id)
		known = found && p.Name == name && bytes.Equal(mark[:16], p.browsers(id))
		return err
	})
	return known, err
}

// browsers names the browsers known for a person: raising p.Browsers makes
// all of them unknown.
func (p *person) browsers(id int64) []byte {
	return binary.BigEndian.AppendUint64(number(id), uint64(p.Browsers)) //nolint:gosec // counts up from 0
}

// remember makes the browser of this call a known one.
func (d *Door) remember(ctx context.Context, id int64, p *person, now time.Time) error {
	this := d.browser(api.Request(ctx), id, p, now)
	if this == nil {
		this = access.GenerateWebAuthnHandle()[:browserID] // random bytes
	}
	sealed, err := d.sealUntil(browserPurpose, append(p.browsers(id), this...), now.Add(browserLasts))
	if err != nil {
		return err
	}
	b := d.browserCookie()
	return api.SetCookie(ctx, b.Cookie(sealed, int(browserLasts/time.Second)))
}

// try counts a sign-in with a password before it is looked at. It answers
// the stored password of the account, "" when there is none or it waits. A
// name nobody has costs the same, and so does a pause.
func (d *Door) try(ctx context.Context, name string) (stored string, this tried, err error) {
	err = d.change(ctx, func(c *change) (err error) {
		stored, this, err = d.tryIn(ctx, c, name)
		return err
	})
	return stored, this, err
}

func (d *Door) tryIn(ctx context.Context, c *change, name string) (stored string, this tried, err error) {
	id, p, found, err := find(c.tx.Read(), peopleByName, []byte(name))
	if err != nil {
		return "", this, err
	}
	key := number(id) // 0 for all names nobody has
	if found {
		key = append(key, d.browser(api.Request(ctx), id, &p, c.now)...)
	}
	n, _, err := counts.Get(c.tx.Read(), key)
	if err != nil {
		return "", this, err
	}
	if found && n.waits(c.now) {
		key, found, p.Password = number(0), false, ""
		if n, _, err = counts.Get(c.tx.Read(), key); err != nil {
			return "", this, err
		}
	}
	n.add(c.now)
	if found && n.Tries == freeTries {
		if err := c.note("sign_in.paused", entry{Person: id, Name: p.Name}); err != nil {
			return "", this, err
		}
	}
	return p.Password, tried{key, n.Until}, counts.Put(c.tx, key, &n)
}

// tried is one counted try: whose count, and the pause it began.
type tried struct {
	key   []byte
	until time.Time
}

// takeBack uncounts a try in which nothing was wrong: the password was
// right, and only something more is needed. Otherwise the first half of a
// sign-in after a pause would begin the next one.
func (d *Door) takeBack(ctx context.Context, this tried) error {
	return d.change(ctx, func(c *change) error {
		n, found, err := counts.Get(c.tx.Read(), this.key)
		if err != nil || !found {
			return err
		}
		n.Tries--
		if n.Until.Equal(this.until) { // not a pause a wrong try began meanwhile
			n.Until = time.Time{}
		}
		return counts.Put(c.tx, this.key, &n)
	})
}

// takeBackCode is takeBack for a second factor beside a one-time code.
func (d *Door) takeBackCode(ctx context.Context, digest onetime.Digest) error {
	return d.change(ctx, func(c *change) error {
		row, found, err := codes.Get(c.tx.Read(), digest[:])
		if err != nil || !found || row.Tries == 0 {
			return err
		}
		row.Tries--
		return codes.Put(c.tx, digest[:], &row)
	})
}

// forgetBrowsers makes every browser known for p unknown, and ends every
// pause.
func (c *change) forgetBrowsers(id int64, p *person) error {
	p.Browsers++
	return c.endPauses(id)
}

// arrived sets the count of this browser back.
func (c *change) arrived(d *Door, r *http.Request, id int64, p *person) error {
	_, err := counts.Delete(c.tx, append(number(id), d.browser(r, id, p, c.now)...))
	return err
}

// endPauses ends every pause of a person.
func (c *change) endPauses(id int64) error {
	var all [][]byte
	err := counts.Scan(c.tx.Read(), bolttable.Range{Prefix: number(id)}, func(k []byte, _ *count) (bool, error) {
		all = append(all, k)
		return true, nil
	})
	for _, k := range all {
		if err == nil {
			_, err = counts.Delete(c.tx, k)
		}
	}
	return err
}

// tryCode counts a second factor typed beside a one-time code, before it is
// looked at. After too many no other is looked at.
func (d *Door) tryCode(ctx context.Context, digest onetime.Digest) error {
	gone := false
	err := d.change(ctx, func(c *change) error {
		row, found, err := codes.Get(c.tx.Read(), digest[:])
		if err != nil {
			return err
		}
		if gone = !found || row.Tries >= codeTries; gone {
			return nil // it stays until its day is over: a try on its way may be taken back
		}
		row.Tries++
		return codes.Put(c.tx, digest[:], &row)
	})
	if err == nil && gone {
		err = api.Refuse(WrongSignIn, "")
	}
	return err
}

// peopleWake ends the pauses of somebody who cannot wait, without a code.
func (d *Door) peopleWake(ctx context.Context, in personRef) (api.None, error) {
	return api.None{}, d.save(ctx, rights.PeopleRecover, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.PeopleRecover, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		return errors.Join(c.endPauses(in.ID), c.note("sign_in.pause_ended", entry{Person: in.ID, Name: p.Name}))
	})
}
