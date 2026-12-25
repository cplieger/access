package door

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// APIKey is what one program may do, without its secrets. It can do what
// stands on its list and its person may do.
type APIKey struct {
	// It stands for the program and stays when the secret changes.
	ID     int64  `json:"id"`
	Person int64  `json:"person"` // Whose key it is.
	Name   string `json:"name"`   // Once in the whole app.
	// What the program sends, the newest first. Two at most: the older one
	// has an end then.
	Secrets []KeySecret `json:"secrets"`
	Off     bool        `json:"off"`    // Switched off, until somebody switches it on. Keys that came from it do not work either.
	Asleep  bool        `json:"asleep"` // Since the accounts were restored, until keys.wake.
	Holds   []string    `json:"holds"`  // Ordinary permissions.
	Grave   []string    `json:"grave"`  // Grave permissions, each chosen by name.
	// When it ends; null when it does not.
	Ends   *time.Time `json:"ends"`
	Made   time.Time  `json:"made"`
	MadeBy Maker      `json:"made_by"` // It stays when somebody takes the key over.
	// The key it came from; it ends with that one and never holds more.
	Above    int64 `json:"above,omitempty"`
	Revision int   `json:"revision"` // Send it as If-Match with a save.
}

// KeySecret is one secret of a key, as far as it can be shown.
type KeySecret struct {
	Hint string    `json:"hint"` // Its first and last characters.
	Made time.Time `json:"made"`
	// Null when it ends with its key.
	Ends *time.Time `json:"ends"`
	// To the minute; null when it was never used.
	Used *time.Time `json:"used"`
	// The address it was last used from; left out when it cannot be told.
	From string `json:"from,omitempty"`
}

// NewAPIKey is a key to be made: one for each program. It names at least one
// permission, in holds or in grave.
type NewAPIKey struct {
	Name  string   `json:"name" min:"1" max:"64"`
	Holds []string `json:"holds,omitempty" max:"200"` // Ordinary permissions.
	Grave []string `json:"grave,omitempty" max:"200"` // Grave permissions. A person confirms them by a fresh sign-in.
	// Left out, it does not end, or ends with the key that makes it.
	Ends *time.Time `json:"ends,omitempty"`
	// Whose key it is. Only a command on the server names somebody; left out
	// there, it is the first admin, who is made with the key if the app has
	// nobody yet.
	Person int64 `json:"person,omitempty"`
}

// KeyEdit is everything about a key that can be changed. What the key held
// and is left out here is taken from it and from every key that came from it.
type KeyEdit struct {
	Name  string   `json:"name" min:"1" max:"64"`
	Holds []string `json:"holds" max:"200"`
	Grave []string `json:"grave" max:"200"`
	// Null: it does not end, or ends with the key it came from.
	Ends *time.Time `json:"ends"`
	Off  bool       `json:"off"`
}

// APIKeyMade is a key with a new secret, which is shown this once.
type APIKeyMade struct {
	Secret string `json:"secret"` // Send it as Authorization: Bearer.
	Key    APIKey `json:"key"`
}

// APIKeySaved is a key as it is now.
type APIKeySaved struct {
	Key APIKey `json:"key"`
	// A new secret, shown this once. The first grave permission brings one:
	// until then the old one could be sent without encryption, so somebody
	// may have read it. Every earlier one has ended.
	Secret string `json:"secret,omitempty"`
}

// NewSecret asks for another secret of a key.
type NewSecret struct {
	// The one that was used last works for one more day, so that nothing
	// breaks. Left out, every one ends at once.
	KeepOld bool `json:"keep_old,omitempty"`
}

// TakeOver makes somebody's key the caller's own.
type TakeOver struct {
	// Whoever knows the old secrets, of this key and of those that came from
	// it, acts in your name from now on. With this they end, and the answer
	// holds new ones.
	NewSecret bool `json:"new_secret,omitempty"`
	// Only a command on the server names somebody.
	Person int64 `json:"person,omitempty"`
}

// APIKeyTaken is a key that belongs to somebody else now.
type APIKeyTaken struct {
	Key APIKey `json:"key"`
	// With new_secret: the key and every key that came from it, each with
	// its new secret, shown this once.
	Secrets []APIKeyMade `json:"secrets"`
}

// APIKeyEnd is what went with a key.
type APIKeyEnd struct {
	Keys []int64 `json:"keys"` // It and every key that came from it.
	// The people these keys had added. They stay.
	People []int64 `json:"people"`
}

type (
	keyNew struct{ Body NewAPIKey }
	keyRef struct {
		ID int64 `path:"id" min:"1"`
	}
	keySave struct {
		ID   int64       `path:"id" min:"1"`
		Read api.IfMatch `from:"revision"`
		Body KeyEdit
	}
	keyRenew struct {
		ID   int64       `path:"id" min:"1"`
		Read api.IfMatch `from:"revision"`
		Body NewSecret
	}
	keyTake struct {
		ID   int64       `path:"id" min:"1"`
		Read api.IfMatch `from:"revision"`
		Body TakeOver
	}
	keyPage struct{ api.Page }
)

func shownKey(id int64, k *key) APIKey {
	out := APIKey{
		ID: id, Person: k.Person, Name: k.Name, Off: k.Off, Asleep: k.Asleep, Made: k.Made, MadeBy: Maker(k.MadeBy), Revision: k.Revision,
		Holds: append([]string{}, k.Grant.Names...), Grave: append([]string{}, k.Grant.Grave...), Ends: unlessZero(k.Ends), Secrets: []KeySecret{},
	}
	for i := range k.Secrets {
		s := &k.Secrets[i]
		out.Secrets = append(out.Secrets, KeySecret{Hint: s.Hint, Made: s.Made, Ends: unlessZero(s.Ends), Used: unlessZero(s.Used), From: s.From})
	}
	if len(k.Above) > 0 {
		out.Above = k.Above[0]
	}
	return out
}

func unlessZero(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// own reports whether k is s's own: a person's own keys, or a key itself
// and what came from it.
func (s *standing) own(id int64, k *key) bool {
	if s.key != 0 {
		return id == s.key || slices.Contains(k.Above, s.key)
	}
	return s.id != 0 && k.Person == s.id
}

func (d *Door) listKeys(ctx context.Context, need string, p api.Page, show func(*standing, int64, *key) bool) (api.List[APIKey], error) {
	all := []APIKey{}
	err := d.read(ctx, need, func(tx *bolttable.ReadTx, s *standing) error {
		return keys.Scan(tx, bolttable.Range{}, func(id int64, k *key) (bool, error) {
			if show(s, id, k) {
				all = append(all, shownKey(id, k))
			}
			return true, nil
		})
	})
	return page(p, all, func(k APIKey) string { return fmt.Sprintf("%016x", k.ID) }), err
}

func (d *Door) keysList(ctx context.Context, in keyPage) (api.List[APIKey], error) {
	return d.listKeys(ctx, rights.KeysManage, in.Page, func(*standing, int64, *key) bool { return true })
}

func (d *Door) keysOwn(ctx context.Context, in keyPage) (api.List[APIKey], error) {
	return d.listKeys(ctx, api.SignedIn, in.Page, (*standing).own)
}

func keyGrant(holds, grave []string) grant {
	sorted := func(names []string) []string { return slices.Compact(slices.Sorted(slices.Values(names))) }
	return grant{Names: sorted(holds), Grave: sorted(grave)}
}

// renew gives k a new secret and answers it. With keepOld the one used last
// works for a day more: the newest may never have reached the program. Every
// other ends. ended reports whether one did.
func (d *Door) renew(k *key, keepOld bool, now time.Time) (shown string, ended bool, err error) {
	s, err := access.GenerateAPIKey(d.prefix)
	if err != nil {
		return "", false, err
	}
	had := len(k.Secrets)
	old := slices.DeleteFunc(slices.Clone(k.Secrets), func(s secret) bool { return s.over(now) })
	k.Secrets = []secret{{Hash: s.Hash.Reveal(), Hint: s.DisplayPrefix + "…" + s.DisplaySuffix, Made: now}}
	if keepOld && len(old) > 0 {
		slices.SortStableFunc(old, func(a, b secret) int { return b.Used.Compare(a.Used) })
		if last := now.Add(oldSecretLasts); old[0].Ends.IsZero() || old[0].Ends.After(last) {
			old[0].Ends = last
		}
		k.Secrets, had = append(k.Secrets, old[0]), had-1
	}
	return s.Plaintext.Reveal(), had > 0, nil
}

func (d *Door) keysMake(ctx context.Context, in keyNew) (made APIKeyMade, err error) {
	name, err := access.NormalizeDisplayName(in.Body.Name, maxShown)
	if err != nil {
		return made, field("name", "invalid")
	}
	if len(in.Body.Holds)+len(in.Body.Grave) == 0 {
		return made, field("holds", "holds_nothing")
	}
	err = d.save(ctx, rights.KeysMake, func(c *change) (err error) {
		row := key{Name: name, Grant: keyGrant(in.Body.Holds, in.Body.Grave), Made: c.now, MadeBy: c.by(), Revision: 1}
		if row.Person, err = c.keyFor(in.Body.Person); err != nil {
			return err
		}
		err = c.descend(&row, in.Body.Ends)
		if err != nil {
			return err
		}
		if err = d.mayGive(c, row.Person, row.Grant); err != nil {
			return refusedKey(err, in.Body.Holds, in.Body.Grave)
		}
		if made.Secret, _, err = d.renew(&row, false, c.now); err != nil {
			return err
		}
		id := newID()
		err = keys.Insert(c.tx, id, &row)
		if errors.Is(err, bolttable.ErrConflict) {
			return api.Refuse(NameTaken, "")
		}
		if err != nil {
			return err
		}
		made.Key = shownKey(id, &row)
		return c.note("key.made", entry{Person: row.Person, Key: id, Name: name, Gained: row.Grant.all()})
	})
	return made, err
}

// keyFor is whose key the caller may make or take over: their own, or on the
// server the one of the person asked for, else of the first admin.
func (c *change) keyFor(asked int64) (int64, error) {
	switch {
	case c.server && asked == 0:
		return c.firstAdmin()
	case c.server:
		return asked, nil
	case asked != 0 && asked != c.id:
		return 0, field("person", "not_yours")
	}
	return c.id, nil
}

// firstAdmin is the oldest admin there is. An app that nobody uses with a
// page gets one with its first key: every key belongs to somebody. A code
// lets them in, should they ever want to.
func (c *change) firstAdmin() (int64, error) {
	var first int64
	var since time.Time
	some := false
	err := people.Scan(c.tx.Read(), bolttable.Range{}, func(id int64, p *person) (bool, error) {
		some = true
		if p.Grant.Admin && !p.Off && !p.Asleep && (first == 0 || p.Made.Before(since)) {
			first, since = id, p.Made
		}
		return true, nil
	})
	if err != nil || first != 0 {
		return first, err
	}
	if some {
		return 0, field("person", "missing")
	}
	first = newID()
	p := person{Name: adminWord, Shown: adminWord, Grant: grant{Admin: true}, Handle: access.GenerateWebAuthnHandle(), Made: c.now, Revision: 1}
	if err := people.Insert(c.tx, first, &p); err != nil {
		return 0, err
	}
	return first, c.note("person.added", entry{Person: first, Name: p.Name, Gained: []string{adminWord}})
}

// descend says when a new key ends and which keys it comes from.
func (c *change) descend(row *key, ends *time.Time) error {
	if c.key != 0 {
		row.Above = append([]int64{c.key}, c.keyRow.Above...)
		if len(row.Above) > pastKeys {
			return field("name", "too_many_generations")
		}
	}
	return row.until(ends, c.keyRow.Ends, c.now)
}

// until gives a key its end, no later than last, the end of the key above it.
func (k *key) until(ends *time.Time, last, now time.Time) error {
	was := k.Ends
	k.Ends = time.Time{}
	if ends != nil {
		k.Ends = ends.UTC()
		if !now.Before(k.Ends) && !k.Ends.Equal(was) {
			return field("ends", "in_the_past")
		}
	}
	switch {
	case last.IsZero():
	case k.Ends.IsZero():
		k.Ends = last
	case k.Ends.After(last):
		return field("ends", "after_the_key_that_makes_it")
	}
	return nil
}

// mayGive is nil when the caller may give g to a key of a person, who holds
// all of it too: the server holds more than they do.
func (d *Door) mayGive(c *change, person int64, g grant) error {
	if err := c.MayGiveKey(g.rights()); err != nil {
		return err
	}
	owner, err := c.somebody(person)
	if err != nil {
		return err
	}
	for _, n := range g.all() {
		if err := d.list.Person(owner.Grant.rights()).MayDo(n); err != nil {
			return err
		}
	}
	return nil
}

// refusedKey is refused, for the list that named the permission.
func refusedKey(err error, holds, grave []string) error {
	if r, ok := errors.AsType[*rights.RefusalError](err); ok && slices.Contains(grave, r.Permission) && !slices.Contains(holds, r.Permission) {
		return refused(err, "grave", grave...)
	}
	return refused(err, "holds", holds...)
}

// keyOf is a key the caller may change, and whether it is theirs, so that
// they may give it more too. For a key that is only what came from it, never
// itself: two keys could else give each other what each holds.
func keyOf(c *change, id int64) (k key, theirs bool, err error) {
	k, found, err := keys.Get(c.tx.Read(), id)
	if err != nil {
		return k, false, err
	}
	switch {
	case !found || k.over(c.now): // ended is ended: no later end brings it back
	case c.server:
		return k, true, nil
	case c.key != 0:
		if slices.Contains(k.Above, c.key) {
			return k, true, nil
		}
	case k.Person == c.id:
		return k, true, nil
	case c.Holds(rights.KeysManage):
		owner, err := c.somebody(k.Person)
		if err == nil {
			err = refused(c.MayTouch(rights.KeysManage, owner.Grant.rights()), "id")
		}
		return k, false, err
	}
	return k, false, api.Refuse(NoKey, "")
}

func (d *Door) keysSave(ctx context.Context, in keySave) (out APIKeySaved, err error) {
	name, err := access.NormalizeDisplayName(in.Body.Name, maxShown)
	if err != nil {
		return out, field("name", "invalid")
	}
	err = d.save(ctx, rights.KeysMake, func(c *change) (err error) {
		k, theirs, err := keyOf(c, in.ID)
		if err != nil {
			return err
		}
		err = k.asRead(in.Read)
		if err != nil {
			return err
		}
		was := k
		k.Name = name
		out, err = d.saveKey(c, in.ID, &was, &k, &in.Body, theirs)
		return err
	})
	return out, err
}

func (d *Door) saveKey(c *change, id int64, was, k *key, in *KeyEdit, theirs bool) (out APIKeySaved, err error) {
	k.Off, k.Grant = in.Off, keyGrant(in.Holds, in.Grave)
	err = d.mayWiden(c, was, k, in, theirs)
	if err != nil {
		return out, err
	}
	if len(was.Grant.Grave) == 0 && len(k.Grant.Grave) > 0 {
		if out.Secret, _, err = d.renew(k, false, c.now); err != nil {
			return out, err
		}
		c.over = append(c.over, id)
	}
	if err := c.putKey(id, was, k); err != nil {
		return out, err
	}
	out.Key = shownKey(id, k)
	return out, c.narrowBelow(id, k, k.Off && !was.Off)
}

// asRead is nil when the key is still as somebody read it.
func (k *key) asRead(read api.IfMatch) error {
	if string(read) != strconv.Itoa(k.Revision) {
		return api.Refuse(api.Changed, "")
	}
	return nil
}

// mayWiden gives k its end, and is nil when the caller may leave the key with
// all it has now. What it held before is no question: a permission the app no
// longer has must not stand in the way of another name.
func (d *Door) mayWiden(c *change, was, k *key, in *KeyEdit, theirs bool) error {
	var above key
	if len(k.Above) > 0 {
		var err error
		if above, _, err = keys.Get(c.tx.Read(), k.Above[0]); err != nil {
			return err
		}
	}
	if err := k.until(in.Ends, above.Ends, c.now); err != nil {
		return err
	}
	later := !was.Ends.IsZero() && (k.Ends.IsZero() || k.Ends.After(was.Ends))
	more := k.Grant.without(was.Grant)
	if !theirs && (later || len(more.all()) > 0) {
		return api.Refuse(NotYourKey, "")
	}
	if len(more.all()) == 0 {
		return nil
	}
	if err := d.mayGive(c, k.Person, more); err != nil {
		return refusedKey(err, in.Holds, in.Grave)
	}
	if len(k.Above) == 0 {
		return nil
	}
	return notHeldAbove(more.without(above.Grant), in)
}

// notHeldAbove refuses what a key would hold and the key it came from does
// not.
func notHeldAbove(left grant, in *KeyEdit) error {
	if len(left.Names) > 0 {
		return field(fmt.Sprintf("holds[%d]", slices.Index(in.Holds, left.Names[0])), "not_held_above")
	}
	if len(left.Grave) > 0 {
		return field(fmt.Sprintf("grave[%d]", slices.Index(in.Grave, left.Grave[0])), "not_held_above")
	}
	return nil
}

// without is what g has and less has not. A grave permission given as an
// ordinary one is not the same.
func (g grant) without(less grant) grant {
	drop := func(all, gone []string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(n string) bool { return slices.Contains(gone, n) })
	}
	return grant{Names: drop(g.Names, less.Names), Grave: drop(g.Grave, less.Grave)}
}

// putKey stores a changed key, ends its connections when it may do less, and
// writes what changed into the log.
func (c *change) putKey(id int64, was, k *key) error {
	k.Revision++
	err := keys.Put(c.tx, id, k)
	if errors.Is(err, bolttable.ErrConflict) {
		return api.Refuse(NameTaken, "")
	}
	if err != nil {
		return err
	}
	gained, lost := k.Grant.without(was.Grant).all(), was.Grant.without(k.Grant).all()
	if len(lost) > 0 || k.Off && !was.Off || k.Person != was.Person {
		c.over = append(c.over, id)
	}
	what := "key.changed"
	switch {
	case k.Person != was.Person || len(k.Above) < len(was.Above):
		what = "key.taken_over"
	case k.Off && !was.Off:
		what = "key.switched_off"
	case !k.Off && was.Off:
		what = "key.switched_on"
	}
	e := entry{Person: k.Person, Key: id, Name: k.Name, Gained: gained, Lost: lost}
	if k.Person != was.Person {
		before, err := c.somebody(was.Person)
		if err != nil {
			return err
		}
		e.WasPerson, e.WasName = was.Person, before.Name
	}
	return c.note(what, e)
}

// narrowBelow takes from every key that came from id what id does not hold
// any more, and time beyond its end. With off their connections end too.
func (c *change) narrowBelow(id int64, k *key, off bool) error {
	below, err := under(c.tx.Read(), keysByAbove, number(id))
	if err != nil {
		return err
	}
	if off {
		c.over = append(c.over, below...)
	}
	for _, b := range below {
		was, _, err := keys.Get(c.tx.Read(), b)
		if err != nil {
			return err
		}
		now := was
		now.Grant = was.Grant.within(k.Grant)
		if !k.Ends.IsZero() && (was.Ends.IsZero() || was.Ends.After(k.Ends)) {
			now.Ends = k.Ends
		}
		if now.Ends.Equal(was.Ends) && len(was.Grant.without(now.Grant).all()) == 0 {
			continue
		}
		if err := c.putKey(b, &was, &now); err != nil {
			return err
		}
	}
	return nil
}

// within is what of g the key above may have given: an ordinary permission
// that has become grave above stays, it does nothing here until it is given
// as grave.
func (g grant) within(above grant) grant {
	keep := func(all, held []string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(n string) bool { return !slices.Contains(held, n) })
	}
	return grant{Names: keep(g.Names, above.all()), Grave: keep(g.Grave, above.Grave)}
}

func (d *Door) keysRenew(ctx context.Context, in keyRenew) (made APIKeyMade, err error) {
	err = d.save(ctx, rights.KeysMake, func(c *change) (err error) {
		k, theirs, err := keyOf(c, in.ID)
		if err != nil {
			return err
		}
		if !theirs { // it would act in somebody else's name
			return api.Refuse(NotYourKey, "")
		}
		err = k.asRead(in.Read)
		if err != nil {
			return err
		}
		k.Revision++
		var ended bool
		if made.Secret, ended, err = d.renew(&k, in.Body.KeepOld, c.now); err != nil {
			return err
		}
		if ended { // something may be connected with it
			c.over = append(c.over, in.ID)
		}
		if err := keys.Put(c.tx, in.ID, &k); err != nil {
			return err
		}
		made.Key = shownKey(in.ID, &k)
		return c.note("key.new_secret", entry{Person: k.Person, Key: in.ID, Name: k.Name})
	})
	return made, err
}

func (d *Door) keysTakeOver(ctx context.Context, in keyTake) (out APIKeyTaken, err error) {
	err = d.save(ctx, rights.KeysMake, func(c *change) (err error) {
		k, _, err := keyOf(c, in.ID)
		if err != nil {
			return err
		}
		err = k.asRead(in.Read)
		if err != nil {
			return err
		}
		to, err := c.keyFor(in.Body.Person)
		if err != nil {
			return err
		}
		out, err = d.takeOver(c, in.ID, &k, to, in.Body.NewSecret)
		return err
	})
	return out, err
}

// takeOver makes a key belong to a person and to no key any more. It keeps
// only what it could do until now, as do the keys that came from it, which go
// along.
func (d *Door) takeOver(c *change, id int64, k *key, to int64, fresh bool) (out APIKeyTaken, err error) {
	out.Secrets = []APIKeyMade{}
	if c.key != 0 {
		return out, api.Refuse(PersonOnly, "")
	}
	owner, err := c.somebody(k.Person)
	if err != nil {
		return out, err
	}
	below, err := under(c.tx.Read(), keysByAbove, number(id))
	if err != nil {
		return out, err
	}
	off, err := k.offAbove(c.tx.Read())
	if err != nil {
		return out, err
	}
	was := *k
	k.Off = k.Off || off // it did not work, so it does not begin to
	k.Person, k.Above, k.Grant = to, nil, d.could(k.Grant, owner.Grant)
	if err := d.mayGive(c, to, k.Grant); err != nil {
		return out, refused(err, "id")
	}
	if err := d.handOver(c, id, &was, k, fresh, &out.Secrets); err != nil {
		return out, err
	}
	for _, b := range below {
		was, _, err := keys.Get(c.tx.Read(), b)
		if err != nil {
			return out, err
		}
		now := was
		now.Person, now.Grant = to, d.could(was.Grant, owner.Grant)
		now.Above = slices.Clone(was.Above[:slices.Index(was.Above, id)+1])
		if err := d.handOver(c, b, &was, &now, fresh, &out.Secrets); err != nil {
			return out, err
		}
	}
	out.Key = shownKey(id, k)
	return out, nil
}

// could is what a key with g can do for its owner today.
func (d *Door) could(g, owner grant) grant {
	a := d.list.Key(g.rights(), owner.rights())
	cannot := func(n string) bool { return !a.Holds(n) }
	return grant{Names: slices.DeleteFunc(slices.Clone(g.Names), cannot), Grave: slices.DeleteFunc(slices.Clone(g.Grave), cannot)}
}

// handOver stores a key that belongs to somebody else now, with a new secret
// if it shall have one.
func (d *Door) handOver(c *change, id int64, was, k *key, fresh bool, made *[]APIKeyMade) error {
	if !fresh {
		return c.putKey(id, was, k)
	}
	shown, _, err := d.renew(k, false, c.now)
	if err != nil {
		return err
	}
	c.over = append(c.over, id)
	if err := c.putKey(id, was, k); err != nil {
		return err
	}
	*made = append(*made, APIKeyMade{Secret: shown, Key: shownKey(id, k)})
	return nil
}

func (d *Door) keysWithdraw(ctx context.Context, in keyRef) (APIKeyEnd, error) {
	return d.withdraw(ctx, rights.KeysManage, in.ID, func(c *change, k *key) error {
		owner, err := c.somebody(k.Person)
		if err != nil {
			return err
		}
		return refused(c.MayTouch(rights.KeysManage, owner.Grant.rights()), "id")
	})
}

func (d *Door) keysWithdrawOwn(ctx context.Context, in keyRef) (APIKeyEnd, error) {
	return d.withdraw(ctx, api.SignedIn, in.ID, func(c *change, k *key) error {
		if !c.own(in.ID, k) {
			return api.Refuse(NoKey, "")
		}
		return nil
	})
}

func (d *Door) withdraw(ctx context.Context, need string, id int64, allowed func(*change, *key) error) (gone APIKeyEnd, err error) {
	err = d.save(ctx, need, func(c *change) (err error) {
		k, found, err := keys.Get(c.tx.Read(), id)
		if err != nil {
			return err
		}
		if !found {
			return api.Refuse(NoKey, "")
		}
		err = allowed(c, &k)
		if err != nil {
			return err
		}
		gone, err = c.endKeys(id)
		return err
	})
	return gone, err
}

// dropKeys removes keys, each with a line in the log.
func (c *change) dropKeys(ids []int64) error {
	for _, id := range ids {
		k, _, err := keys.Get(c.tx.Read(), id)
		if err != nil {
			return err
		}
		if _, err := keys.Delete(c.tx, id); err != nil {
			return err
		}
		if err := c.note("key.withdrawn", entry{Person: k.Person, Key: id, Name: k.Name, Lost: k.Grant.all()}); err != nil {
			return err
		}
	}
	c.over = append(c.over, ids...)
	return nil
}

// endKeys removes a key with every key that came from it, and names the
// people they had added.
func (c *change) endKeys(id int64) (APIKeyEnd, error) {
	below, err := under(c.tx.Read(), keysByAbove, number(id))
	if err != nil {
		return APIKeyEnd{}, err
	}
	gone := APIKeyEnd{Keys: append([]int64{id}, below...), People: []int64{}}
	err = c.dropKeys(append(below, id))
	if err != nil {
		return APIKeyEnd{}, err
	}
	err = people.Scan(c.tx.Read(), bolttable.Range{}, func(id int64, p *person) (bool, error) {
		if p.MadeBy.Key != 0 && slices.Contains(gone.Keys, p.MadeBy.Key) {
			gone.People = append(gone.People, id)
		}
		return true, nil
	})
	return gone, err
}
