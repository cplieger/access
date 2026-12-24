package door

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

const (
	maxName  = 64
	maxShown = 64
)

// Maker is who made something. Both are left out for a command on the
// server.
type Maker struct {
	Person int64 `json:"person,omitempty"`
	Key    int64 `json:"key,omitempty"` // The key that person used.
}

// Person is somebody with an account.
type Person struct {
	ID int64 `json:"id"`
	// What they type to sign in.
	Name string `json:"name"`
	PersonEdit
	Joined   bool      `json:"joined"`  // They have chosen a password, or sign in with the login service.
	Service  bool      `json:"service"` // They sign in with the login service.
	Asleep   bool      `json:"asleep"`  // Since the accounts were restored, until people.wake or a one-time code.
	Made     time.Time `json:"made"`
	MadeBy   Maker     `json:"made_by"`
	Revision int       `json:"revision"` // Goes up with every change.
}

// Tag changes with every save.
func (p Person) Tag() string { return strconv.Itoa(p.Revision) }

// PersonEdit is what can be changed on a person.
type PersonEdit struct {
	// The name others see.
	Shown string `json:"shown" min:"1" max:"64"`
	// Everything, also what later versions add.
	Admin bool     `json:"admin"`
	Holds []string `json:"holds" max:"200"` // Permissions, by name.
	Off   bool     `json:"off"`             // Switched off: neither they nor their keys get in.
}

// NewPerson is somebody to be added.
type NewPerson struct {
	Name  string   `json:"name" min:"1" max:"64"`
	Shown string   `json:"shown,omitempty" max:"64"` // The name when left out.
	Admin bool     `json:"admin,omitempty"`
	Holds []string `json:"holds,omitempty" max:"200"`
}

// NewCode says what a one-time code replaces.
type NewCode struct {
	// Also the second factor. Left out, the person still needs theirs.
	SecondFactor bool `json:"second_factor,omitempty"`
}

// CodeMade is a one-time code. It is shown this once.
type CodeMade struct {
	Person int64 `json:"person"`
	// The person types it in place of a password, and then chooses one.
	Code string    `json:"code"`
	Ends time.Time `json:"ends"`
}

type (
	none      struct{}
	personRef struct {
		ID int64 `path:"id" min:"1"`
	}
	personNew  struct{ Body NewPerson }
	personSave struct {
		ID   int64 `path:"id" min:"1"`
		Read api.IfMatch
		Body PersonEdit
	}
	peoplePage struct{ api.Page }
	codeNew    struct {
		ID   int64 `path:"id" min:"1"`
		Body NewCode
	}
)

func (d *Door) shownPerson(id int64, p *person) Person {
	holds := slices.DeleteFunc(p.Grant.all(), func(n string) bool { _, known := d.list.Lookup(n); return !known })
	slices.Sort(holds)
	return Person{
		ID: id, Name: p.Name, Joined: p.Password != "" || p.Service != (identity{}), Service: p.Service != (identity{}), Asleep: p.Asleep, Made: p.Made, MadeBy: Maker(p.MadeBy), Revision: p.Revision,
		PersonEdit: PersonEdit{Shown: p.Shown, Admin: p.Grant.Admin, Holds: holds, Off: p.Off},
	}
}

// personGrant is names as stored for a person.
func (d *Door) personGrant(admin bool, names []string) grant {
	g := grant{Admin: admin}
	for _, n := range slices.Compact(slices.Sorted(slices.Values(names))) {
		if p, _ := d.list.Lookup(n); p.Grave {
			g.Grave = append(g.Grave, n)
		} else {
			g.Names = append(g.Names, n)
		}
	}
	return g
}

func shownName(s string) (string, error) {
	s, err := access.NormalizeDisplayName(s, maxShown)
	if err != nil {
		return "", field("shown", "invalid")
	}
	return s, nil
}

func (d *Door) peopleList(ctx context.Context, in peoplePage) (api.List[Person], error) {
	all := []Person{}
	err := d.read(ctx, rights.PeopleRead, func(tx *bolttable.ReadTx, _ *standing) error {
		return people.Scan(tx, bolttable.Range{}, func(id int64, p *person) (bool, error) {
			all = append(all, d.shownPerson(id, p))
			return true, nil
		})
	})
	return page(in.Page, all, func(p Person) string { return p.Name }), err
}

func (d *Door) peopleGet(ctx context.Context, in personRef) (out Person, err error) {
	err = d.read(ctx, rights.PeopleRead, func(tx *bolttable.ReadTx, _ *standing) error {
		p, found, err := people.Get(tx, in.ID)
		if err == nil && !found {
			err = api.Refuse(NoPerson, "")
		}
		out = d.shownPerson(in.ID, &p)
		return err
	})
	return out, err
}

func (d *Door) peopleAdd(ctx context.Context, in personNew) (CodeMade, error) {
	return d.addPerson(ctx, rights.PeopleManage, in.Body, func(*change) error { return nil })
}

// peopleFirst makes the first account. On a fresh app only the server is
// admitted, so nobody else reaches it.
func (d *Door) peopleFirst(ctx context.Context, in personNew) (CodeMade, error) {
	in.Body.Admin = true
	return d.addPerson(ctx, rights.PeopleAdmins, in.Body, func(c *change) error {
		if empty, err := noPeople(c.tx.Read()); err != nil {
			return err
		} else if !empty || !c.server {
			return api.Refuse(AlreadySetUp, "")
		}
		return nil
	})
}

func (d *Door) addPerson(ctx context.Context, need string, n NewPerson, first func(*change) error) (made CodeMade, err error) {
	name, err := access.NormalizeUsername(n.Name)
	if err != nil || len(name) > maxName*4 {
		return made, field("name", "invalid")
	}
	if n.Shown == "" {
		n.Shown = n.Name
	}
	if n.Shown, err = shownName(n.Shown); err != nil {
		return made, err
	}
	g := d.personGrant(n.Admin, n.Holds)
	err = d.save(ctx, need, func(c *change) error {
		if err := first(c); err != nil {
			return err
		}
		if err := c.MayGivePerson(g.rights()); err != nil {
			return refused(err, "holds", n.Holds...)
		}
		id := newID()
		err := people.Insert(c.tx, id, &person{Name: name, Shown: n.Shown, Grant: g, Handle: access.GenerateWebAuthnHandle(), MadeBy: c.by(), Made: c.now, Revision: 1})
		if errors.Is(err, bolttable.ErrConflict) {
			return api.Refuse(NameTaken, "")
		}
		if err != nil {
			return err
		}
		if made, err = c.newCode(id, rights.PeopleManage, false); err != nil {
			return err
		}
		return c.note("person.added", entry{Person: id, Name: name})
	})
	return made, err
}

func (d *Door) peopleSave(ctx context.Context, in personSave) (out Person, err error) {
	shown, err := shownName(in.Body.Shown)
	if err != nil {
		return out, err
	}
	g := d.personGrant(in.Body.Admin, in.Body.Holds)
	err = d.save(ctx, rights.PeopleManage, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if string(in.Read) != strconv.Itoa(p.Revision) {
			return api.Refuse(api.Changed, "")
		}
		if err := c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
			return refused(err, "holds")
		}
		if err := c.MayGivePerson(g.rights()); err != nil {
			return refused(err, "holds", in.Body.Holds...)
		}
		if g.Admin && !p.Grant.Admin && (p.Password != "" || p.Service != (identity{})) { // else they have not joined
			if here, _, err := d.getsIn(c.tx.Read(), in.ID, &p); err != nil {
				return err
			} else if !here {
				return api.Refuse(AdminNeedsOwn, "")
			}
		}
		if in.Body.Off && !p.Off {
			if err := c.forgetBrowsers(in.ID, &p); err != nil {
				return err
			}
			if err := errors.Join(c.signOut(in.ID, 0), c.dropCodes(in.ID)); err != nil {
				return err
			}
		}
		p.Shown, p.Grant, p.Off = shown, g, in.Body.Off
		p.Revision++
		if err := people.Put(c.tx, in.ID, &p); err != nil {
			return err
		}
		c.over = append(c.over, in.ID)
		out = d.shownPerson(in.ID, &p)
		return c.note("person.changed", entry{Person: in.ID, Name: p.Name})
	})
	return out, err
}

func (d *Door) peopleRemove(ctx context.Context, in personRef) (api.None, error) {
	return api.None{}, d.save(ctx, rights.PeopleManage, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		if err := errors.Join(c.signOut(in.ID, 0), c.dropCodes(in.ID)); err != nil {
			return err
		}
		theirs, err := under(c.tx.Read(), keysByPerson, number(in.ID))
		if err != nil {
			return err
		}
		for _, k := range theirs {
			if _, err := keys.Delete(c.tx, k); err != nil {
				return err
			}
			c.over = append(c.over, k)
		}
		if err := errors.Join(c.dropPasskeys(in.ID), c.endPauses(in.ID)); err != nil {
			return err
		}
		if _, err := people.Delete(c.tx, in.ID); err != nil {
			return err
		}
		c.over = append(c.over, in.ID)
		return c.note("person.removed", entry{Person: in.ID, Name: p.Name})
	})
}

func (d *Door) peopleCode(ctx context.Context, in codeNew) (made CodeMade, err error) {
	err = d.save(ctx, rights.PeopleRecover, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.PeopleRecover, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		if in.ID == c.id { // it is a change of one's own sign-in, by another door
			if err := d.may(c.standing, rights.OwnSignIn, c.now); err != nil {
				return err
			}
			if err := c.usedUp(); err != nil {
				return err
			}
		}
		if made, err = c.newCode(in.ID, rights.PeopleRecover, in.Body.SecondFactor); err != nil {
			return err
		}
		return c.note("code.made", entry{Person: in.ID, Name: p.Name})
	})
	return made, err
}

// page cuts all, sorted by a unique text, to what p asks for.
func page[T any](p api.Page, all []T, by func(T) string) api.List[T] {
	slices.SortFunc(all, func(a, b T) int {
		if by(a) < by(b) {
			return -1
		}
		return 1
	})
	total := len(all)
	at := 0
	for p.Position != "" && at < total && by(all[at]) <= p.Position {
		at++
	}
	end := min(at+p.Limit, total)
	out := api.List[T]{Items: all[at:end], Total: &total}
	if end < total {
		next := by(all[end-1])
		out.Next = &next
	}
	return out
}
