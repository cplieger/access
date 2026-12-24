package door

import (
	"context"
	"errors"
	"log/slog"

	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/bolttable/v2/copies"
	"github.com/cplieger/go/api"
)

func storeOptions(log *slog.Logger) bolttable.Options {
	return bolttable.Options{Name: "accounts", Logger: log, Restored: func(_ context.Context, tx *bolttable.Tx) error { return Restored(tx) }}
}

// Store is the accounts file for the app's copies (copies.Set.Stores). It is
// in every copy, and no call brings it back: only RestoreFile does, on the
// server.
func (d *Door) Store() copies.Store {
	return copies.Store{DB: d.db, Name: "accounts.db", ByCommand: true}
}

// RestoreFile puts the accounts of a copy, the file at from, in the place of
// the accounts at path, while the app is stopped. Everybody in them sleeps.
func RestoreFile(ctx context.Context, path, from string, log *slog.Logger) error {
	_, err := bolttable.Restore(ctx, path, from, schema, storeOptions(log))
	return err
}

// Restored prepares an accounts file that was brought back from a copy, or
// from before an update, before it becomes the live one. Every session, code
// and pause goes, and every person and key sleeps: otherwise a key withdrawn
// since, or a password changed because it was stolen, would work again and
// nobody would notice.
//
// A one-time code made on the server wakes its person, and that person wakes
// the others, one by one or all together. The login service is switched off
// until an admin switches it on again.
func Restored(tx *bolttable.Tx) error {
	return errors.Join(
		empty(tx, sessions), empty(tx, codes), empty(tx, counts), empty(tx, spent),
		each(tx, people, func(p *person) { p.Asleep = true; p.Revision++; p.Browsers++ }),
		each(tx, keys, func(k *key) { k.Asleep = true }),
		// A login service that was given up since must not be trusted again,
		// nor let new people in.
		signInRules.Rewrite(tx, func(v *SignInRules) error { v.Service.On = false; return nil }),
	)
}

func empty[K, V any](tx *bolttable.Tx, t *bolttable.Table[K, V]) error {
	var all []K
	err := t.Scan(tx.Read(), bolttable.Range{}, func(k K, _ *V) (bool, error) { all = append(all, k); return true, nil })
	for _, k := range all {
		if err == nil {
			_, err = t.Delete(tx, k)
		}
	}
	return err
}

func each[V any](tx *bolttable.Tx, t *bolttable.Table[int64, V], do func(*V)) error {
	all := map[int64]*V{}
	err := t.Scan(tx.Read(), bolttable.Range{}, func(id int64, v *V) (bool, error) { all[id] = v; return true, nil })
	for id, v := range all {
		if err == nil {
			do(v)
			err = t.Put(tx, id, v)
		}
	}
	return err
}

// sayAsleep tells whoever reads the log of a start after a restore how to
// get back in.
func (d *Door) sayAsleep(ctx context.Context) error {
	n, awake := 0, 0
	err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		return people.Scan(tx, bolttable.Range{}, func(_ int64, p *person) (bool, error) {
			n++
			if !p.Asleep {
				awake++
			}
			return true, nil
		})
	})
	if err == nil && n > 0 && awake == 0 {
		d.log.WarnContext(ctx, "the accounts were restored, so nobody can sign in and no key works yet. On the server: call people.list shows the numbers, call people.code '{\"id\": <number>, \"body\": {\"second_factor\": true}}' answers a one-time code for one person, who then wakes the others. The login service is off until an admin switches it on", "people", n)
	}
	return err
}

// PeopleWoken is how many were woken.
type PeopleWoken struct {
	People int `json:"people"`
	Keys   int `json:"keys"`
}

func (d *Door) peopleRouse(ctx context.Context, in personRef) (api.None, error) {
	return api.None{}, d.save(ctx, rights.PeopleManage, func(c *change) error {
		p, err := c.somebody(in.ID)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.PeopleManage, p.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		p.Asleep = false
		p.Revision++
		if err := people.Put(c.tx, in.ID, &p); err != nil {
			return err
		}
		return c.note("person.woken", entry{Person: in.ID, Name: p.Name})
	})
}

func (d *Door) keysRouse(ctx context.Context, in keyRef) (api.None, error) {
	return api.None{}, d.save(ctx, rights.KeysManage, func(c *change) error {
		k, found, err := keys.Get(c.tx.Read(), in.ID)
		if err != nil {
			return err
		}
		if !found {
			return api.Refuse(NoKey, "")
		}
		owner, err := c.somebody(k.Person)
		if err != nil {
			return err
		}
		if err := c.MayTouch(rights.KeysManage, owner.Grant.rights()); err != nil {
			return refused(err, "id")
		}
		k.Asleep = false
		if err := keys.Put(c.tx, in.ID, &k); err != nil {
			return err
		}
		return c.note("key.woken", entry{Person: k.Person, Key: in.ID, Name: k.Name})
	})
}

// rouseAll wakes everybody and every key. Only an admin may: some of them
// may hold more than anybody else does.
func (d *Door) rouseAll(ctx context.Context, _ none) (out PeopleWoken, err error) {
	err = d.save(ctx, rights.PeopleAdmins, func(c *change) error {
		if err := c.MayGivePerson(rights.Grant{Admin: true}); err != nil {
			return refused(err, "")
		}
		if err := each(c.tx, people, func(p *person) {
			if p.Asleep {
				p.Asleep = false
				p.Revision++
				out.People++
			}
		}); err != nil {
			return err
		}
		if err := each(c.tx, keys, func(k *key) {
			if k.Asleep {
				k.Asleep = false
				out.Keys++
			}
		}); err != nil {
			return err
		}
		return c.note("everybody.woken", entry{})
	})
	return out, err
}
