package rights_test

import (
	"errors"
	"testing"

	"github.com/cplieger/access/rights"
)

const (
	read = "titles.read"
	wipe = "titles.wipe" // grave
)

func list(t *testing.T, app ...rights.Permission) *rights.List {
	t.Helper()
	if app == nil {
		app = []rights.Permission{{Name: read, About: "r"}, {Name: wipe, About: "w", Grave: true}}
	}
	l, err := rights.NewList(app...)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// universe is small enough to try every set of it against every other.
var universe = []string{read, wipe, rights.PeopleManage, rights.PeopleAdmins, rights.KeysMake}

// grants is every grant over universe, grave names given as grave, with and
// without Admin.
func grants(l *rights.List) []rights.Grant {
	var all []rights.Grant
	for bits := range 1 << len(universe) {
		var g rights.Grant
		for i, n := range universe {
			if bits&(1<<i) == 0 {
				continue
			}
			if p, _ := l.Lookup(n); p.Grave {
				g.GraveNames = append(g.GraveNames, n)
			} else {
				g.Names = append(g.Names, n)
			}
		}
		admin := g
		admin.Admin = true
		all = append(all, g, admin)
	}
	return all
}

type actor struct {
	rights.Actor
	admin bool
}

// actors is every person, and every key of every person.
func actors(l *rights.List, all []rights.Grant) []actor {
	as := []actor{{l.Server(), true}}
	for _, owner := range all {
		as = append(as, actor{l.Person(owner), owner.Admin})
		for _, key := range all { // stored Admin on a key must count for nothing
			as = append(as, actor{l.Key(key, owner), false})
		}
	}
	return as
}

// Whatever an actor gives, the receiver can do nothing the actor cannot.
func TestNobodyGivesMoreThanTheyHold(t *testing.T) {
	l := list(t)
	all := grants(l)
	for _, a := range actors(l, all) {
		for _, g := range all {
			if a.MayGivePerson(g) == nil {
				if !a.Holds(rights.PeopleManage) {
					t.Fatal("gave rights without people.manage")
				}
				if g.Admin && !a.admin {
					t.Fatalf("a non-admin gave admin: %+v", g)
				}
				got := l.Person(g)
				for _, p := range l.All() {
					if p.Name != rights.OwnSignIn && got.Holds(p.Name) && !a.Holds(p.Name) {
						t.Fatalf("a person got %s from an actor without it", p.Name)
					}
				}
			}
			if a.MayGiveKey(g) == nil {
				got := l.Key(g, rights.Grant{Admin: true})
				for _, p := range l.All() {
					if got.Holds(p.Name) && !a.Holds(p.Name) {
						t.Fatalf("a key got %s from an actor without it", p.Name)
					}
				}
			}
		}
	}
}

// Whoever can be touched holds nothing the actor lacks, so taking them over
// wins nothing.
func TestNobodyTouchesAStrongerPerson(t *testing.T) {
	l := list(t)
	all := grants(l)
	for _, a := range actors(l, all) {
		for _, g := range all {
			if a.MayTouch(rights.PeopleManage, g) != nil {
				continue
			}
			if !a.Holds(rights.PeopleManage) {
				t.Fatal("touched somebody without people.manage")
			}
			if g.Admin && !a.admin {
				t.Fatal("a non-admin touched an admin")
			}
			victim := l.Person(g)
			for _, p := range l.All() {
				if p.Name != rights.OwnSignIn && victim.Holds(p.Name) && !a.Holds(p.Name) {
					t.Fatalf("an actor without %s touched somebody who holds it", p.Name)
				}
			}
		}
	}
}

func TestGravePermissionsNeedPeopleAdmins(t *testing.T) {
	l := list(t)
	a := l.Person(rights.Grant{Names: []string{read}, GraveNames: []string{wipe, rights.PeopleManage}})
	for name, g := range map[string]rights.Grant{
		"as grave":    {GraveNames: []string{wipe}},
		"as ordinary": {Names: []string{wipe}},
	} {
		if err := a.MayGivePerson(g); !errors.Is(err, rights.ErrNotHeld) {
			t.Errorf("%s: gave a grave permission without people.admins: %v", name, err)
		}
		if err := a.MayTouch(rights.PeopleManage, g); !errors.Is(err, rights.ErrNotHeld) {
			t.Errorf("%s: touched a holder without people.admins: %v", name, err)
		}
	}
	if err := a.MayGivePerson(rights.Grant{Names: []string{read}}); err != nil {
		t.Errorf("an ordinary permission was refused: %v", err)
	}
}

func TestAKeyIsLimitedByItsOwnerNow(t *testing.T) {
	l := list(t)
	key := rights.Grant{Names: []string{read}, GraveNames: []string{wipe}}
	if a := l.Key(key, rights.Grant{Admin: true}); !a.Holds(read) || !a.Holds(wipe) || a.Holds(rights.LogRead) {
		t.Error("a key of an admin holds something else than its own list")
	}
	if a := l.Key(key, rights.Grant{Names: []string{read}}); !a.Holds(read) || a.Holds(wipe) {
		t.Error("a key kept what its owner lost")
	}
}

func TestAPermissionThatBecomesGraveLeavesKeysButNotPeople(t *testing.T) {
	before := rights.Grant{Names: []string{read}}
	l := list(t, rights.Permission{Name: read, About: "r", Grave: true})
	if l.Key(before, rights.Grant{Admin: true}).Holds(read) {
		t.Error("a key holds a grave permission nobody gave it as grave")
	}
	if !l.Person(before).Holds(read) {
		t.Error("a person lost a permission through an update")
	}
}

func TestAKeyMustBeGivenGraveNamesAsGrave(t *testing.T) {
	l := list(t)
	admin := l.Person(rights.Grant{Admin: true})
	if err := admin.MayGiveKey(rights.Grant{Names: []string{wipe}}); !errors.Is(err, rights.ErrGrave) {
		t.Errorf("a grave permission passed as an ordinary one: %v", err)
	}
	if err := admin.MayGiveKey(rights.Grant{GraveNames: []string{wipe}}); err != nil {
		t.Errorf("a grave permission given as grave was refused: %v", err)
	}
	if err := admin.MayGiveKey(rights.Grant{GraveNames: []string{read}}); !errors.Is(err, rights.ErrNotGrave) {
		t.Errorf("an ordinary permission given as grave: %v", err)
	}
	for _, g := range []rights.Grant{{Admin: true}, {GraveNames: []string{rights.OwnSignIn}}} {
		if err := admin.MayGiveKey(g); !errors.Is(err, rights.ErrNotForKeys) {
			t.Errorf("%+v: got %v", g, err)
		}
	}
}

func TestUnknownNamesDoNothingAndAreGivenByNobody(t *testing.T) {
	l := list(t)
	old := rights.Grant{Names: []string{"gone.thing"}}
	admin := l.Person(rights.Grant{Admin: true})
	if l.Person(old).Holds("gone.thing") || admin.Holds("gone.thing") {
		t.Error("an unknown permission is held")
	}
	if admin.MayGivePerson(old) == nil || admin.MayGiveKey(old) == nil {
		t.Error("an unknown permission was given")
	}
	manager := l.Person(rights.Grant{GraveNames: []string{rights.PeopleManage, rights.PeopleAdmins}})
	if manager.MayTouch(rights.PeopleManage, old) == nil || admin.MayTouch(rights.PeopleManage, old) != nil {
		t.Error("only an admin may touch a holder of an unknown permission")
	}
}

func TestTheZeroActorHoldsNothing(t *testing.T) {
	var nobody rights.Actor
	for _, n := range append(universe, rights.OwnSignIn) {
		if nobody.Holds(n) {
			t.Errorf("nobody holds %s", n)
		}
	}
	for _, g := range []rights.Grant{{}, {Names: []string{read}}, {Admin: true}} {
		if nobody.MayGivePerson(g) == nil || nobody.MayTouch(rights.PeopleManage, g) == nil || nobody.MayGiveKey(g) == nil {
			t.Errorf("nobody may give or touch %+v", g)
		}
	}
}

func TestNewListRefuses(t *testing.T) {
	for name, p := range map[string]rights.Permission{
		"one word":      {Name: "titles", About: "x"},
		"capital":       {Name: "titles.Edit", About: "x"},
		"access's own":  {Name: rights.PeopleManage, About: "x"},
		"no sentence":   {Name: "titles.edit"},
		"empty":         {},
		"fresh alone":   {Name: "titles.edit", About: "x", Fresh: true},
		"trailing line": {Name: "titles.edit\n", About: "x"},
	} {
		if _, err := rights.NewList(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	twice := rights.Permission{Name: "titles.edit", About: "x"}
	if _, err := rights.NewList(twice, twice); err == nil {
		t.Error("doubled name accepted")
	}
}

// A people-only permission stays from every key, also when the store holds it.
func TestNoKeyHoldsAPeopleOnlyPermission(t *testing.T) {
	const own = "titles.sign"
	l := list(t, rights.Permission{Name: own, About: "s", PeopleOnly: true})
	owner := rights.Grant{Admin: true}
	for _, n := range []string{own, rights.OwnSignIn} {
		for _, stored := range []rights.Grant{{Names: []string{n}}, {GraveNames: []string{n}}, {Admin: true}} {
			if l.Key(stored, owner).Holds(n) {
				t.Errorf("a key holds %s through %+v", n, stored)
			}
		}
		if !l.Person(owner).Holds(n) {
			t.Errorf("a person does not hold %s", n)
		}
	}
}

func TestTheServerHoldsAllButWhatIsAPersonsOwn(t *testing.T) {
	l := list(t)
	for _, p := range l.All() {
		if l.Server().Holds(p.Name) == p.PeopleOnly {
			t.Errorf("%s: held %v", p.Name, !p.PeopleOnly)
		}
	}
	if l.Server().Holds("gone.thing") {
		t.Error("the server holds an unknown permission")
	}
	if l.Server().MayGivePerson(rights.Grant{Names: []string{rights.OwnSignIn}}) == nil {
		t.Error("own.signin was given")
	}
	if err := l.Server().MayGivePerson(rights.Grant{Admin: true}); err != nil {
		t.Errorf("the server cannot give admin: %v", err)
	}
}

func TestMakingKeysNeedsItsOwnPermission(t *testing.T) {
	l := list(t)
	g := rights.Grant{Names: []string{read}}
	if err := l.Person(g).MayGiveKey(g); !errors.Is(err, rights.ErrNotHeld) {
		t.Errorf("made a key without keys.make: %v", err)
	}
	maker := rights.Grant{Names: []string{read}, GraveNames: []string{rights.KeysMake}}
	if err := l.Person(maker).MayGiveKey(g); err != nil {
		t.Errorf("keys.make was not enough: %v", err)
	}
	if err := l.Key(g, maker).MayGiveKey(g); !errors.Is(err, rights.ErrNotHeld) {
		t.Errorf("a key without keys.make made a key: %v", err)
	}
}
