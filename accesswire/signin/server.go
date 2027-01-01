package signin

import (
	"context"
	"slices"
	"strings"

	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/sqlitestore"
)

// FirstOwner is account.Config.FirstOwner: the first setup saves the name it was
// opened by as the app's address, together with the owner, unless there is one
// already. Opened by a number, or behind a proxy that hides the name, it saves none.
func (s *Set) FirstOwner() account.FirstOwner { return firstOwner{s} }

type firstOwner struct{ s *Set }

func (firstOwner) OwnerCodes() []errcode.Code { return nil }

func (f firstOwner) Save(ctx context.Context, tx account.Tx, first account.FirstSetup) error {
	at := first.Client.Origin
	if at.Scheme() != "https" || at != first.Client.OriginHeader || !isName(at) {
		return nil
	}
	t, ok := accessdb.SQL(tx)
	if !ok {
		return errStore
	}
	_, err := f.s.address.Repair(ctx, t, first.Owner.Username, func(v *Address) error {
		if v.usable().Address == "" { // one that is there outlives the accounts
			v.move(Origin(at.String()))
		}
		return nil
	}, "address")
	return err
}

// move makes to the address and keeps the old one as a further name. What is no
// name goes, since the check would refuse the new address for it.
func (v *Address) move(to Origin) {
	*v = v.usable()
	old := v.Address
	v.Address = to
	v.Aliases = slices.DeleteFunc(v.Aliases, func(a Origin) bool { return a == to })
	if old != "" && old != to {
		v.Aliases = append(v.Aliases, old)
	}
}

// byServer is who a command on the server is, in the history and in the security log.
const byServer = "server"

// SetAddress is the way back from the server, for an app that nobody can open
// under its address any more, or a network that cannot reach its own public
// name: it saves to as the address without a page that was opened by it, empty
// for none, and answers what that takes from people. The old address stays as a
// further name. It refuses what [account.Service.CheckRules] refuses, and a text
// that is no address is an errcode.FieldErrors.
func (s *Set) SetAddress(ctx context.Context, accounts *account.Service, to string) (account.RulesImpact, error) {
	db, err := s.file()
	if err != nil {
		return account.RulesImpact{}, err
	}
	if to != "" && !Origin(to).isAddress() { // Repair says nothing of one that is stored already
		return account.RulesImpact{}, errcode.FieldErrors{{Path: "address", Code: errcode.FieldPattern}}
	}
	var takes account.RulesImpact
	err = db.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
		takes, err = s.moveIn(ctx, tx, accounts, Origin(to))
		return err
	})
	if err != nil {
		return account.RulesImpact{}, err
	}
	if err := s.landed(ctx); err != nil {
		return takes, savedError{err}
	}
	return takes, nil
}

// savedError says to accessadmin that the address is saved, and why the app does not go by
// it yet.
type savedError struct{ err error }

func (e savedError) Error() string {
	return "signin: the address is saved, and the app does not go by it yet: " + e.err.Error()
}
func (e savedError) Unwrap() error { return e.err }
func (savedError) Saved() bool     { return true }

func (s *Set) moveIn(ctx context.Context, tx *sqlitestore.Tx, accounts *account.Service, to Origin) (account.RulesImpact, error) {
	if err := s.catchUp(ctx, tx); err != nil {
		return account.RulesImpact{}, err
	}
	st, err := s.address.Repair(ctx, tx, byServer, func(v *Address) error { v.move(to); return nil }, "address")
	if err != nil {
		return account.RulesImpact{}, err
	}
	factors, err := s.factorsIn(ctx, tx)
	if err != nil {
		return account.RulesImpact{}, err
	}
	provider, err := s.providerIn(ctx, tx)
	if err != nil {
		return account.RulesImpact{}, err
	}
	rules, err := s.rulesOf(st.Value, factors.Value, calls{s, accounts}.counting(provider))
	if err != nil {
		return account.RulesImpact{}, err
	}
	if refused := accounts.CheckRules(ctx, accessdb.In(tx), rules); refused != nil {
		return account.RulesImpact{}, refused
	}
	if len(st.Changed) != 0 {
		if err := appendLog(ctx, tx, accounts, account.OutOfBand(byServer), "address_changed", strings.Join(st.Changed, ", ")); err != nil {
			return account.RulesImpact{}, err
		}
	}
	return accounts.RulesImpact(ctx, accessdb.In(tx), rules)
}
