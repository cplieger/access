package door

import (
	"context"
	"errors"
	"maps"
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
	none       struct{}
	personGone struct {
		ID   int64 `path:"id" min:"1"`
		Body RemovePerson
	}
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
		Shown: p.Shown, Admin: p.Grant.Admin, Holds: holds, Off: p.Off,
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
	err = d.read(ctx, rights.PeopleRead, func(tx *bolttable.ReadTx, _ *standing) (err error) {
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
	err = d.save(ctx, need, func(c *change) (err error) {
		err = first(c)
		if err != nil {
			return err
		}
		if err = c.MayGivePerson(g.rights()); err != nil {
			return refused(err, "holds", n.Holds...)
		}
		id := newID()
		err = people.Insert(c.tx, id, &person{Name: name, Shown: n.Shown, Grant: g, Handle: access.GenerateWebAuthnHandle(), MadeBy: c.by(), Made: c.now, Revision: 1})
		if errors.Is(err, bolttable.ErrConflict) {
			return api.Refuse(NameTaken, "")
		}
		if err != nil {
			return err
		}
		if made, err = c.newCode(id, rights.PeopleManage, false); err != nil {
			return err
		}
		return c.note("person.added", entry{Person: id, Name: name, Gained: gained(grant{}, g)})
	})
	return made, err
}

func (d *Door) peopleSave(ctx context.Context, in personSave) (out Person, err error) {
	shown, err := shownName(in.Body.Shown)
	if err != nil {
		return out, err
	}
	g := d.personGrant(in.Body.Admin, in.Body.Holds)
	err = d.save(ctx, rights.PeopleManage, func(c *change) (err error) {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if string(in.Read) != strconv.Itoa(p.Revision) {
			return api.Refuse(api.Changed, "")
		}
		if err := d.maySave(c, &in, &p, g); err != nil {
			return err
		}
		if in.Body.Off && !p.Off {
			if err := c.shutOut(in.ID, &p); err != nil {
				return err
			}
		}
		was := p.Grant
		p.Shown, p.Grant, p.Off = shown, g, in.Body.Off
		p.Revision++
		if err := people.Put(c.tx, in.ID, &p); err != nil {
			return err
		}
		c.over = append(c.over, in.ID)
		out = d.shownPerson(in.ID, &p)
		return c.note("person.changed", entry{Person: in.ID, Name: p.Name, Gained: gained(was, g), Lost: gained(g, was)})
	})
	return out, err
}

// gained is what a person has with now and had not with before.
func gained(before, now grant) []string {
	more := now.without(before).all()
	if now.Admin && !before.Admin {
		more = append(more, adminWord)
	}
	return more
}

// maySave is nil when the caller may change p as in says, to hold g.
func (d *Door) maySave(c *change, in *personSave, p *person, g grant) error {
	if err := c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
		return refused(err, "holds")
	}
	if err := c.MayGivePerson(g.rights()); err != nil {
		return refused(err, "holds", in.Body.Holds...)
	}
	joined := p.Password != "" || p.Service != (identity{})
	if !g.Admin || p.Grant.Admin || !joined {
		return nil
	}
	here, _, err := d.getsIn(c.tx.Read(), in.ID, p)
	if err == nil && !here {
		err = api.Refuse(AdminNeedsOwn, "")
	}
	return err
}

// KeyThen is what becomes of a key when its person is removed.
type KeyThen string

// What can become of a key.
const (
	KeyEnds            KeyThen = "ends"
	KeyGoesOn          KeyThen = "goes_on"
	KeyGoesOnNewSecret KeyThen = "goes_on_with_new_secret"
)

// Values lists them.
func (KeyThen) Values() []string {
	return []string{string(KeyEnds), string(KeyGoesOn), string(KeyGoesOnNewSecret)}
}

// KeyFate says what becomes of one key.
type KeyFate struct {
	Key int64 `json:"key" min:"1"` // Its number: a name may mean another key by now.
	// A key that goes on belongs to whoever removes the person, and keeps
	// only what it could do. The person may still know its secret, so a new
	// one is better.
	Then KeyThen `json:"then"`
}

// RemovePerson says what becomes of the keys of a person who is removed.
type RemovePerson struct {
	// Each key that is not itself from another key; those follow it.
	Keys []KeyFate `json:"keys,omitempty" max:"500"`
}

// PersonRemoved is what is left of a person.
type PersonRemoved struct {
	// The keys that got a new secret, with those that came from them, each
	// shown this once.
	Secrets []APIKeyMade `json:"secrets"`
}

func (d *Door) peopleRemove(ctx context.Context, in personGone) (out PersonRemoved, err error) {
	out.Secrets = []APIKeyMade{}
	err = d.save(ctx, rights.PeopleManage, func(c *change) (err error) {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err = c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		if out.Secrets, err = d.settleKeys(c, in.ID, in.Body.Keys); err != nil {
			return err
		}
		theirs, err := under(c.tx.Read(), keysByPerson, number(in.ID))
		if err != nil {
			return err
		}
		err = errors.Join(c.signOut(in.ID, 0), c.dropCodes(in.ID), c.dropKeys(theirs), c.dropPasskeys(in.ID), c.endPauses(in.ID))
		if err != nil {
			return err
		}
		if _, err = people.Delete(c.tx, in.ID); err != nil {
			return err
		}
		c.over = append(c.over, in.ID)
		return c.note("person.removed", entry{Person: in.ID, Name: p.Name, Lost: gained(grant{}, p.Grant)})
	})
	return out, err
}

// settleKeys lets the keys of a person go on that shall, for whoever removes
// them. It is refused until every key has been decided on.
func (d *Door) settleKeys(c *change, person int64, fates []KeyFate) ([]APIKeyMade, error) {
	made := []APIKeyMade{}
	theirs, err := under(c.tx.Read(), keysByPerson, number(person))
	if err != nil {
		return made, err
	}
	then := map[int64]KeyThen{}
	for _, f := range fates {
		then[f.Key] = f.Then
	}
	going, open := []int64{}, map[string]string{}
	for _, id := range theirs {
		k, _, err := keys.Get(c.tx.Read(), id)
		if err != nil {
			return made, err
		}
		if len(k.Above) > 0 {
			continue // it follows
		}
		switch then[id] {
		case KeyEnds:
		case KeyGoesOn, KeyGoesOnNewSecret:
			going = append(going, id)
		default:
			open[k.Name] = strconv.FormatInt(id, 10)
		}
	}
	if len(open) > 0 {
		e, names, ids := api.Refuse(HasKeys, ""), slices.Sorted(maps.Keys(open)), []string{}
		for _, n := range names {
			ids = append(ids, open[n])
		}
		e.Detail = map[string]any{detailKeys: names, detailIDs: ids}
		return made, e
	}
	for _, id := range going {
		one, err := d.inherit(c, person, id, then[id] == KeyGoesOnNewSecret)
		if err != nil {
			return made, err
		}
		made = append(made, one.Secrets...)
	}
	return made, nil
}

// inherit is takeOver by whoever removes a person: it needs what taking a key
// over needs.
func (d *Door) inherit(c *change, from, id int64, fresh bool) (APIKeyTaken, error) {
	for _, need := range []string{rights.KeysMake, rights.KeysManage} {
		if err := d.may(c.standing, need, c.now); err != nil {
			return APIKeyTaken{}, err
		}
	}
	to, err := c.keyFor(0)
	if err == nil && to == from {
		err = field("id", "inherits_from_themself")
	}
	if err != nil {
		return APIKeyTaken{}, err
	}
	k, _, err := keys.Get(c.tx.Read(), id)
	if err != nil {
		return APIKeyTaken{}, err
	}
	return d.takeOver(c, id, &k, to, fresh)
}

func (d *Door) peopleCode(ctx context.Context, in codeNew) (made CodeMade, err error) {
	err = d.save(ctx, rights.PeopleRecover, func(c *change) (err error) {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err = c.MayTouch(rights.PeopleRecover, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		if in.ID == c.id { // it is a change of one's own sign-in, by another door
			err = d.may(c.standing, rights.OwnSignIn, c.now)
			if err != nil {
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
