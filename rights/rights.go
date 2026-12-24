// Package rights decides who may do what, and who may hand out what. An app
// names its permissions once; people and API keys hold them from that one
// list. The package stores nothing and reads nothing: the caller passes what
// is stored now, inside the save that acts on the answer.
package rights

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// Permission is one thing somebody may do.
type Permission struct {
	Name  string // "titles.edit"
	About string // one sentence, shown where rights are given
	// Grave keeps the permission from a key that was not given it as
	// grave, by name, and from an unencrypted request. Only a holder of
	// PeopleAdmins gives it to a person.
	Grave bool
	// Fresh asks a person for a sign-in of the last few minutes. It goes
	// with Grave or PeopleOnly.
	Fresh bool
	// PeopleOnly keeps the permission from every key.
	PeopleOnly bool
}

// The permissions of access itself, in every app's list.
const (
	PeopleRead     = "people.read"
	PeopleManage   = "people.manage"
	PeopleRecover  = "people.recover"
	PeopleAdmins   = "people.admins"
	KeysMake       = "keys.make"
	KeysManage     = "keys.manage"
	SignInSettings = "signin.settings"
	LogRead        = "log.read"
	// OwnSignIn is a person's own password, second factor and passkeys.
	// Every person holds it, and nobody gives it.
	OwnSignIn = "own.signin"
)

func builtIn() []Permission {
	return []Permission{
		{Name: PeopleRead, About: "See who has an account and what they may do."},
		{Name: PeopleManage, About: "Add people, change them, switch them off and delete them.", Grave: true, Fresh: true},
		{Name: PeopleRecover, About: "Give somebody a code to replace a lost password or second factor.", Grave: true, Fresh: true},
		{Name: PeopleAdmins, About: "Give grave permissions, and change people who hold one.", Grave: true, Fresh: true},
		{Name: KeysMake, About: "Make API keys of one's own.", Grave: true, Fresh: true},
		{Name: KeysManage, About: "See and withdraw everybody's API keys.", Grave: true, Fresh: true},
		{Name: SignInSettings, About: "Change how people sign in.", Grave: true, Fresh: true},
		{Name: LogRead, About: "Read the security log."},
		{Name: OwnSignIn, About: "Change one's own password, second factor and passkeys.", Fresh: true, PeopleOnly: true},
	}
}

// List is an app's whole list of permissions.
type List struct {
	byName map[string]Permission
	order  []string
}

var nameForm = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$`)

// NewList is the app's permissions together with access's own. It refuses a
// name that is malformed, doubled or access's, and a missing sentence.
func NewList(app ...Permission) (*List, error) {
	l := &List{byName: map[string]Permission{}}
	for _, p := range slices.Concat(builtIn(), app) {
		_, taken := l.byName[p.Name]
		switch {
		case !nameForm.MatchString(p.Name):
			return nil, fmt.Errorf("rights: permission %q: want words joined by dots, such as titles.edit", p.Name)
		case taken:
			return nil, fmt.Errorf("rights: permission %q is named twice", p.Name)
		case p.Fresh && !p.Grave && !p.PeopleOnly:
			return nil, fmt.Errorf("rights: permission %q is fresh, so it must be grave or people-only", p.Name)
		case p.About == "":
			return nil, fmt.Errorf("rights: permission %q has no sentence", p.Name)
		}
		l.byName[p.Name] = p
		l.order = append(l.order, p.Name)
	}
	return l, nil
}

// All is every permission, access's own first, then the app's in its order.
func (l *List) All() []Permission {
	all := make([]Permission, 0, len(l.order))
	for _, n := range l.order {
		all = append(all, l.byName[n])
	}
	return all
}

// Lookup is the permission of that name.
func (l *List) Lookup(name string) (Permission, bool) {
	p, ok := l.byName[name]
	return p, ok
}

// Grant is what is stored for a person or a key.
type Grant struct {
	// Admin is everything, what later versions add included. Only a person
	// has it.
	Admin bool
	// Names are given permissions; GraveNames those given as grave. The two
	// are apart so that a permission an update makes grave leaves the keys
	// that hold it as an ordinary one.
	Names, GraveNames []string
}

// Actor is who acts, as stored now.
type Actor struct {
	list   *List
	person Grant
	key    *Grant
	server bool
}

// Person is a signed-in person as the actor.
func (l *List) Person(g Grant) Actor { return Actor{list: l, person: g} }

// Key is an API key as the actor; owner is the person it belongs to.
func (l *List) Key(key, owner Grant) Actor { return Actor{list: l, person: owner, key: &key} }

// Server is a command on the server as the actor: it holds everything but
// what is about a person's own sign-in.
func (l *List) Server() Actor { return Actor{list: l, server: true} }

// Holds reports whether a may do what name permits: for a key, what the key
// and its owner both hold. An unknown name is held by nobody.
func (a Actor) Holds(name string) bool {
	if a.list == nil {
		return false
	}
	p, known := a.list.byName[name]
	if a.server {
		return known && !p.PeopleOnly
	}
	if !known || !a.list.personHolds(a.person, p) {
		return false
	}
	return a.key == nil || keyHolds(*a.key, p)
}

func (l *List) personHolds(g Grant, p Permission) bool {
	return p.Name == OwnSignIn || g.Admin || slices.Contains(g.Names, p.Name) || slices.Contains(g.GraveNames, p.Name)
}

// keyHolds never reads g.Admin: a key is not an admin, whatever is stored.
func keyHolds(g Grant, p Permission) bool {
	switch {
	case p.PeopleOnly:
		return false
	case slices.Contains(g.GraveNames, p.Name):
		return true
	default:
		return !p.Grave && slices.Contains(g.Names, p.Name)
	}
}

func (a Actor) admin() bool { return a.server || a.key == nil && a.person.Admin }

// The refusals of the giving and touching rules.
var (
	ErrNotHeld    = errors.New("rights: the actor does not hold this permission")
	ErrAdminOnly  = errors.New("rights: only an admin may do this")
	ErrNotForKeys = errors.New("rights: no key may hold this")
	ErrUnknown    = errors.New("rights: no such permission")
	ErrGrave      = errors.New("rights: a grave permission must be given as one")
	ErrNotGrave   = errors.New("rights: only a grave permission can be given as one")
)

// RefusalError is one refused rule and the permission it is about.
type RefusalError struct {
	Err        error
	Permission string // empty when it is about being an admin
}

func (r *RefusalError) Error() string {
	if r.Permission == "" {
		return r.Err.Error()
	}
	return r.Err.Error() + ": " + r.Permission
}

func (r *RefusalError) Unwrap() error { return r.Err }

func refuse(err error, permission string) error {
	return &RefusalError{Err: err, Permission: permission}
}

// MayDo is nil when a holds name.
func (a Actor) MayDo(name string) error {
	if !a.Holds(name) {
		return refuse(ErrNotHeld, name)
	}
	return nil
}

// MayGivePerson is nil when a may leave a person with g. It is asked with
// the whole grant the person has afterwards, for a new person, a changed one
// and a code alike. a must hold PeopleManage.
func (a Actor) MayGivePerson(g Grant) error {
	if err := a.MayDo(PeopleManage); err != nil {
		return err
	}
	if g.Admin && !a.admin() {
		return refuse(ErrAdminOnly, "")
	}
	if slices.Contains(slices.Concat(g.Names, g.GraveNames), OwnSignIn) {
		return refuse(ErrUnknown, OwnSignIn) // everybody has it already
	}
	return a.within(g)
}

// MayGiveKey is nil when a may make a key with g. Every grave permission
// must stand in GraveNames, so that it was chosen as one.
func (a Actor) MayGiveKey(g Grant) error {
	if g.Admin {
		return refuse(ErrNotForKeys, "")
	}
	if err := a.MayDo(KeysMake); err != nil {
		return err
	}
	for _, n := range slices.Concat(g.Names, g.GraveNames) {
		p, known := a.list.byName[n]
		switch {
		case !known:
			return refuse(ErrUnknown, n)
		case p.PeopleOnly:
			return refuse(ErrNotForKeys, n)
		case !a.Holds(n):
			return refuse(ErrNotHeld, n)
		}
	}
	for _, n := range g.Names {
		if a.list.byName[n].Grave {
			return refuse(ErrGrave, n)
		}
	}
	for _, n := range g.GraveNames {
		if !a.list.byName[n].Grave { // else it would outlive the key above, once it becomes grave
			return refuse(ErrNotGrave, n)
		}
	}
	return nil
}

// MayTouch is nil when a holds doing, PeopleManage or PeopleRecover, and may
// use it on a person who holds g now. A stored permission nobody knows is an
// admin's to touch: another version may know it.
func (a Actor) MayTouch(doing string, g Grant) error {
	if err := a.MayDo(doing); err != nil {
		return err
	}
	if a.admin() {
		return nil
	}
	if g.Admin {
		return refuse(ErrAdminOnly, "")
	}
	return a.within(g)
}

// within is the ceiling both rules share: a holds everything in g, and
// PeopleAdmins too when any of it is grave.
func (a Actor) within(g Grant) error {
	for _, n := range slices.Concat(g.Names, g.GraveNames) {
		p, known := a.list.Lookup(n)
		switch {
		case !known:
			return refuse(ErrUnknown, n)
		case !a.Holds(n):
			return refuse(ErrNotHeld, n)
		case p.Grave && !a.Holds(PeopleAdmins):
			return refuse(ErrNotHeld, PeopleAdmins)
		}
	}
	return nil
}
