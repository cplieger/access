package door

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// APIKey is an API key, without its secret. It can do what stands on its list
// and its person may do.
type APIKey struct {
	ID     int64    `json:"id"`
	Person int64    `json:"person"` // Whose key it is.
	Name   string   `json:"name"`
	Hint   string   `json:"hint"`   // Its first and last characters.
	Asleep bool     `json:"asleep"` // Since the accounts were restored, until keys.wake.
	Holds  []string `json:"holds"`  // Ordinary permissions.
	Grave  []string `json:"grave"`  // Grave permissions, each chosen by name.
	// When it ends; null when it does not.
	Ends *time.Time `json:"ends"`
	// To the minute; null when it was never used.
	Used *time.Time `json:"used"`
	// The address it was last used from; left out when it cannot be told.
	From string    `json:"from,omitempty"`
	Made time.Time `json:"made"`
	// The key that made this one; it ends with it.
	MadeByKey int64 `json:"made_by_key,omitempty"`
}

// NewAPIKey is a key to be made. Its rights never change: to do more, it needs
// another key.
type NewAPIKey struct {
	Name  string   `json:"name" min:"1" max:"64"`
	Holds []string `json:"holds,omitempty" max:"200"` // Ordinary permissions.
	Grave []string `json:"grave,omitempty" max:"200"` // Grave permissions. A person confirms them by a fresh sign-in.
	// Left out, it does not end, or ends with the key that makes it.
	Ends *time.Time `json:"ends,omitempty"`
	// Whose key it is. Only a command on the server names somebody.
	Person int64 `json:"person,omitempty"`
}

// APIKeyMade is a new key with its secret, which is shown this once.
type APIKeyMade struct {
	Secret string `json:"secret"` // Send it as Authorization: Bearer.
	Key    APIKey `json:"key"`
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
	keyPage struct{ api.Page }
)

func shownKey(id int64, k *key) APIKey {
	out := APIKey{ID: id, Person: k.Person, Name: k.Name, Hint: k.Hint, Asleep: k.Asleep, From: k.From, Made: k.Made, Holds: append([]string{}, k.Grant.Names...), Grave: append([]string{}, k.Grant.Grave...)}
	if !k.Ends.IsZero() {
		out.Ends = &k.Ends
	}
	if !k.Used.IsZero() {
		out.Used = &k.Used
	}
	if len(k.Above) > 0 {
		out.MadeByKey = k.Above[0]
	}
	return out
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

func (d *Door) keysMake(ctx context.Context, in keyNew) (made APIKeyMade, err error) {
	name, err := access.NormalizeDisplayName(in.Body.Name, maxShown)
	if err != nil {
		return made, field("name", "invalid")
	}
	g := grant{Names: slices.Compact(slices.Sorted(slices.Values(in.Body.Holds))), Grave: slices.Compact(slices.Sorted(slices.Values(in.Body.Grave)))}
	secret, err := access.GenerateAPIKey(d.prefix)
	if err != nil {
		return made, err
	}
	err = d.save(ctx, rights.KeysMake, func(c *change) (err error) {
		row := key{Name: name, Hash: secret.Hash.Reveal(), Hint: secret.DisplayPrefix + "…" + secret.DisplaySuffix, Grant: g, Made: c.now}
		if row.Person, err = c.keyFor(in.Body.Person); err != nil {
			return err
		}
		err = c.descend(&row, in.Body.Ends)
		if err != nil {
			return err
		}
		if err = d.mayMake(c, &row); err != nil {
			return refusedKey(err, &in.Body)
		}
		id := newID()
		err = keys.Insert(c.tx, id, &row)
		if errors.Is(err, bolttable.ErrConflict) {
			return api.Refuse(NameTaken, "")
		}
		if err != nil {
			return err
		}
		made = APIKeyMade{Secret: secret.Plaintext.Reveal(), Key: shownKey(id, &row)}
		return c.note("key.made", entry{Person: row.Person, Key: id, Name: name})
	})
	return made, err
}

// keyFor is whose key the caller may make: their own, or on the server the
// one of the person asked for.
func (c *change) keyFor(asked int64) (int64, error) {
	switch {
	case c.server && asked == 0:
		return 0, field("person", "missing")
	case c.server:
		return asked, nil
	case asked != 0 && asked != c.id:
		return 0, field("person", "not_yours")
	}
	return c.id, nil
}

// descend says when a new key ends and which keys it comes from. It ends no
// later than the key that makes it.
func (c *change) descend(row *key, ends *time.Time) error {
	if ends != nil {
		row.Ends = ends.UTC()
		if !c.now.Before(row.Ends) {
			return field("ends", "in_the_past")
		}
	}
	if c.key == 0 {
		return nil
	}
	row.Above = append([]int64{c.key}, c.keyRow.Above...)
	if len(row.Above) > pastKeys {
		return field("name", "too_many_generations")
	}
	last := c.keyRow.Ends
	switch {
	case last.IsZero():
	case row.Ends.IsZero():
		row.Ends = last
	case row.Ends.After(last):
		return field("ends", "after_the_key_that_makes_it")
	}
	return nil
}

// mayMake is nil when the caller may give a key what row holds, and the
// person it is for holds that too: the server holds more than they do.
func (d *Door) mayMake(c *change, row *key) error {
	if err := c.MayGiveKey(row.Grant.rights()); err != nil {
		return err
	}
	owner, err := c.somebody(row.Person)
	if err != nil {
		return err
	}
	for _, n := range row.Grant.all() {
		if err := d.list.Person(owner.Grant.rights()).MayDo(n); err != nil {
			return err
		}
	}
	return nil
}

// refusedKey is refused, for the list of in that named the permission.
func refusedKey(err error, in *NewAPIKey) error {
	if r, ok := errors.AsType[*rights.RefusalError](err); ok && slices.Contains(in.Grave, r.Permission) && !slices.Contains(in.Holds, r.Permission) {
		return refused(err, "grave", in.Grave...)
	}
	return refused(err, "holds", in.Holds...)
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
		if gone, err = c.endKeys(id); err != nil {
			return err
		}
		return c.note("key.withdrawn", entry{Person: k.Person, Key: id, Name: k.Name})
	})
	return gone, err
}

// endKeys removes a key with every key that came from it, and names the
// people they had added.
func (c *change) endKeys(id int64) (APIKeyEnd, error) {
	below, err := under(c.tx.Read(), keysByAbove, number(id))
	if err != nil {
		return APIKeyEnd{}, err
	}
	gone := APIKeyEnd{Keys: append([]int64{id}, below...), People: []int64{}}
	err = removeAll(c.tx, keys, gone.Keys)
	if err != nil {
		return APIKeyEnd{}, err
	}
	c.over = append(c.over, gone.Keys...)
	err = people.Scan(c.tx.Read(), bolttable.Range{}, func(id int64, p *person) (bool, error) {
		if p.MadeBy.Key != 0 && slices.Contains(gone.Keys, p.MadeBy.Key) {
			gone.People = append(gone.People, id)
		}
		return true, nil
	})
	return gone, err
}
