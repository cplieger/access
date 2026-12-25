package door_test

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access/door"
	"github.com/cplieger/go/api"
)

func (w *world) keyNow(id int64) door.APIKey {
	w.t.Helper()
	var l api.List[door.APIKey]
	w.call(server, "GET", "/api/keys", nil).ok(&l)
	for _, k := range l.Items {
		if k.ID == id {
			return k
		}
	}
	w.t.Fatalf("no key %d", id)
	return door.APIKey{}
}

// edit changes a key as by.
func (w *world) edit(by visitor, id int64, change func(*door.KeyEdit)) *answer {
	w.t.Helper()
	k := w.keyNow(id)
	e := door.KeyEdit{Name: k.Name, Holds: k.Holds, Grave: k.Grave, Ends: k.Ends, Off: k.Off}
	change(&e)
	return w.call(by, "PUT", "/api/keys/"+itoa(id), e, "If-Match", w.asRead(id))
}

func (w *world) renew(by visitor, id int64, keepOld bool) *answer {
	w.t.Helper()
	return w.call(by, "POST", "/api/keys/"+itoa(id)+"/secret", obj{"keep_old": keepOld}, "If-Match", w.asRead(id))
}

func (w *world) take(by visitor, id int64, b obj) *answer {
	w.t.Helper()
	return w.call(by, "POST", "/api/keys/"+itoa(id)+"/take-over", b, "If-Match", w.asRead(id))
}

// asRead is the If-Match for a key as it is now.
func (w *world) asRead(id int64) string {
	w.t.Helper()
	return strconv.Quote(strconv.Itoa(w.keyNow(id).Revision))
}

func holds(names ...string) func(*door.KeyEdit) {
	return func(e *door.KeyEdit) { e.Holds = append([]string{}, names...) }
}

func grave(names ...string) func(*door.KeyEdit) {
	return func(e *door.KeyEdit) { e.Grave = append([]string{}, names...) }
}

// secretOf is the new secret in an answer, as a visitor.
func secretOf(a *answer) visitor {
	a.w.t.Helper()
	var s door.APIKeySaved
	a.ok(&s)
	return visitor{key: s.Secret}
}

func TestAKeyChangesAndStaysTheSame(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	k, id := w.key(ann, "robot", words("titles.read"), nil)
	w.edit(ann, id, holds("titles.read", "titles.edit")).ok(nil)
	if got := w.holds(k); !slices.Equal(got, words("titles.read titles.edit")) {
		t.Errorf("with the same secret it holds %v", got)
	}
	w.edit(ann, id, func(e *door.KeyEdit) { e.Name = "Robby" }).ok(nil)
	w.edit(ann, id, holds("titles.edit")).ok(nil)
	w.call(k, "GET", "/api/titles", nil).no("permission_needed")
	now := w.keyNow(id)
	if now.Name != "Robby" || now.Person != annID || now.MadeBy != (door.Maker{Person: annID}) || now.Revision != 4 {
		t.Errorf("now it is %+v", now)
	}
	e := door.KeyEdit{Name: "old", Holds: []string{}, Grave: []string{}}
	w.call(ann, "PUT", "/api/keys/"+itoa(id), e, "If-Match", `"3"`).no("changed")
	w.key(ann, "other", words("titles.read"), nil)
	w.edit(ann, id, func(e *door.KeyEdit) { e.Name = "other" }).no("name_taken")
	w.edit(ann, id, holds("titles.wipe")).no("holds[0]:is_grave")
	w.edit(ann, id, holds("titles.none")).no("holds[0]:unknown_permission")
	w.edit(ann, id, func(e *door.KeyEdit) { at := w.now(); e.Ends = &at }).no("ends:in_the_past")
}

// Without encryption a key without grave permissions may have been read.
func TestTheFirstGravePermissionBringsANewSecret(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	first, id := w.key(ann, "robot", words("titles.read"), nil)
	second := secretOf(w.renew(ann, id, true))
	third := secretOf(w.edit(ann, id, grave("titles.wipe")))
	if third.key == "" {
		t.Fatal("no new secret")
	}
	for _, old := range []visitor{first, second} {
		w.call(old, "GET", "/api/me", nil).no("sign_in_needed")
	}
	w.call(third, "DELETE", "/api/titles", nil).ok(nil)
	if again := secretOf(w.edit(ann, id, grave("titles.wipe", "keys.make"))); again.key != "" {
		t.Error("the second grave permission brought another secret")
	}
	w.edit(ann, id, grave()).ok(nil)
	if s := secretOf(w.edit(ann, id, grave("titles.wipe"))); s.key == "" {
		t.Error("it held none in between, and kept its secret")
	}
}

// The answer with the newest secret can get lost: then the one before it is
// what the program still sends.
func TestTheSecretInUseIsKept(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	used, id := w.key(ann, "robot", words("titles.read"), nil)
	read := w.asRead(id)
	w.call(used, "GET", "/api/titles", nil).ok(nil)
	lost := secretOf(w.renew(ann, id, true))
	w.call(ann, "POST", "/api/keys/"+itoa(id)+"/secret", obj{"keep_old": true}, "If-Match", read).no("changed")
	third := secretOf(w.renew(ann, id, true))
	w.call(used, "GET", "/api/titles", nil).ok(nil)
	w.call(third, "GET", "/api/titles", nil).ok(nil)
	w.call(lost, "GET", "/api/titles", nil).no("sign_in_needed")
	w.later(24 * time.Hour)
	w.call(used, "GET", "/api/titles", nil).no("sign_in_needed") // a day from the last time somebody asked
}

// Whoever knew the secret of a key may know those it was given for others.
func TestNewSecretsReachTheKeysBelow(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read", "keys.make")
	agent, id := w.key(bob, "agent", words("titles.read"), words("keys.make"))
	child, childID := w.key(agent, "child", words("titles.read"), nil)
	read := w.asRead(id)
	w.edit(bob, id, func(e *door.KeyEdit) { e.Name = "the agent" }).ok(nil)
	w.call(ann, "POST", "/api/keys/"+itoa(id)+"/take-over", obj{}, "If-Match", read).no("changed")
	var out door.APIKeyTaken
	w.take(ann, id, obj{"new_secret": true}).ok(&out)
	if len(out.Secrets) != 2 || out.Secrets[0].Key.ID != id || out.Secrets[1].Key.ID != childID {
		t.Fatalf("new secrets: %+v", out)
	}
	for _, old := range []visitor{agent, child} {
		w.call(old, "GET", "/api/titles", nil).no("sign_in_needed")
	}
	for _, s := range out.Secrets {
		w.call(visitor{key: s.Secret}, "GET", "/api/titles", nil).ok(nil)
	}
	var l api.List[door.LogLine]
	w.call(ann, "GET", "/api/log?limit=2", nil).ok(&l)
	for _, e := range l.Items {
		if e.What != "key.taken_over" || e.WasPerson != bobID || e.WasName != "bob" || e.ByName != "ann" {
			t.Errorf("the log says %+v", e)
		}
	}
}

func TestTheOldSecretWorksForADay(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	first, id := w.key(ann, "robot", words("titles.read"), nil)
	second := secretOf(w.renew(ann, id, true))
	w.later(24*time.Hour - time.Second)
	w.call(first, "GET", "/api/titles", nil).ok(nil)
	w.call(second, "GET", "/api/titles", nil).ok(nil)
	s := w.keyNow(id).Secrets
	if len(s) != 2 || s[0].Ends != nil || s[1].Ends == nil || s[0].Used == nil || s[1].Used == nil || s[0].Hint == s[1].Hint {
		t.Errorf("the secrets are %+v", s)
	}
	w.endsWatch(first, func() {
		w.later(time.Second)
		w.call(first, "GET", "/api/titles", nil).no("sign_in_needed") // before anybody tidied up
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
	})
	w.call(second, "GET", "/api/titles", nil).ok(nil)
	if n := len(w.keyNow(id).Secrets); n != 1 {
		t.Errorf("%d secrets are left", n)
	}

	ann = w.again(visitor{}, "ann")
	ann = w.again(ann, "ann")
	third := secretOf(w.renew(ann, id, true))
	w.call(third, "GET", "/api/titles", nil).ok(nil)
	fourth := secretOf(w.renew(ann, id, true)) // never more than two
	w.call(second, "GET", "/api/titles", nil).no("sign_in_needed")
	w.call(third, "GET", "/api/titles", nil).ok(nil)
	w.endsWatch(fourth, func() { w.renew(ann, id, false).ok(nil) })
	w.call(third, "GET", "/api/titles", nil).no("sign_in_needed")
}

func TestAKeySwitchedOff(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, id := w.key(ann, "robot", words("titles.read"), words("keys.make people.manage"))
	child, childID := w.key(k, "child", words("titles.read"), nil)
	var code door.CodeMade
	w.call(k, "POST", "/api/people", obj{"name": "bob"}).ok(&code)
	off := func(e *door.KeyEdit) { e.Off = true }
	w.endsWatch(child, func() { w.edit(ann, id, off).ok(nil) })
	w.call(k, "GET", "/api/me", nil).no("sign_in_needed")
	w.call(child, "GET", "/api/me", nil).no("sign_in_needed")
	w.signIn(visitor{}, "bob", code.Code, password("bob")).no("wrong_sign_in") // its codes neither
	w.edit(ann, id, func(e *door.KeyEdit) { e.Off = false }).ok(nil)
	w.call(k, "GET", "/api/me", nil).ok(nil)
	w.call(child, "GET", "/api/titles", nil).ok(nil)
	w.endsWatch(child, func() { w.edit(ann, childID, off).ok(nil) })
	w.call(k, "GET", "/api/me", nil).ok(nil)
}

// What a key loses, every key that came from it loses too, for good.
func TestWhatIsTakenIsTakenBelow(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, id := w.key(ann, "robot", words("titles.read titles.edit"), words("keys.make titles.wipe"))
	child, childID := w.key(k, "child", words("titles.read titles.edit"), words("keys.make titles.wipe"))
	grand, grandID := w.key(child, "grandchild", words("titles.edit"), words("titles.wipe"))
	w.endsWatch(child, func() { w.edit(ann, id, holds("titles.read")).ok(nil) })
	w.edit(ann, id, grave("keys.make")).ok(nil)
	w.edit(ann, id, holds("titles.read", "titles.edit")).ok(nil)
	w.edit(ann, id, grave("keys.make", "titles.wipe")).ok(nil)
	if got := w.holds(child); !slices.Equal(got, words("keys.make titles.read")) {
		t.Errorf("the child holds %v", got)
	}
	if got := w.holds(grand); len(got) != 0 {
		t.Errorf("the grandchild holds %v", got)
	}

	soon := w.now().Add(time.Hour)
	w.edit(ann, id, func(e *door.KeyEdit) { e.Ends = &soon }).ok(nil)
	for _, below := range []int64{childID, grandID} {
		if at := w.keyNow(below).Ends; at == nil || !at.Equal(soon) {
			t.Errorf("a key below ends at %v, want %v", at, soon)
		}
	}
	w.edit(ann, childID, func(e *door.KeyEdit) { e.Ends = nil }).ok(nil)
	if at := w.keyNow(childID).Ends; at == nil || !at.Equal(soon) {
		t.Errorf("the child ends at %v, after the key above it", at)
	}
	late := soon.Add(time.Second)
	w.edit(ann, childID, func(e *door.KeyEdit) { e.Ends = &late }).no("ends:after_the_key_that_makes_it")
	w.edit(ann, grandID, holds("titles.read", "titles.edit")).no("holds[1]:not_held_above") // nor more than it, a person included
	w.edit(ann, grandID, grave("titles.wipe")).no("grave[0]:not_held_above")
	w.edit(ann, grandID, holds("titles.read")).ok(nil)
}

func TestAKeyChangesOnlyWhatCameFromIt(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, id := w.key(ann, "robot", words("titles.read"), words("keys.make keys.manage"))
	_, childID := w.key(k, "child", words("titles.read"), nil)
	_, otherID := w.key(ann, "other", words("titles.read"), nil)
	w.edit(k, childID, holds("titles.read")).ok(nil)
	w.edit(k, childID, holds("titles.read", "titles.edit")).no("more_than_you_hold")
	w.renew(k, childID, false).ok(nil)
	for _, not := range []int64{id, otherID} {
		w.edit(k, not, holds("titles.read")).no("no_such_key")
		w.renew(k, not, false).no("no_such_key")
	}
	w.take(k, childID, obj{}).no("person_only")
}

// A secret acts in the name of its person, so nobody gets one for a key of
// somebody else, and nobody makes such a key stronger.
func TestSomebodyElsesKeyOnlyGetsLess(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read", "titles.edit", "keys.make")
	eve, _ := w.add(ann, "eve", "titles.read", "keys.make")
	mia, _ := w.add(ann, "mia", "titles.read", "keys.make", "keys.manage")
	soon := w.now().Add(time.Hour)
	k, id := w.key(bob, "bob's", words("titles.read"), nil, "ends", soon)

	w.edit(eve, id, holds()).no("no_such_key")
	w.renew(eve, id, false).no("no_such_key")
	w.take(eve, id, obj{}).no("no_such_key")
	w.edit(mia, id, holds()).no("more_than_you_hold") // bob holds more than she does
	w.take(mia, id, obj{}).no("more_than_you_hold")

	w.edit(ann, id, holds("titles.read", "titles.edit")).no("not_your_key")
	w.edit(ann, id, grave("titles.wipe")).no("not_your_key")
	w.edit(ann, id, func(e *door.KeyEdit) { e.Ends = nil }).no("not_your_key")
	w.renew(ann, id, true).no("not_your_key")
	w.edit(ann, id, func(e *door.KeyEdit) { e.Name, e.Off = "bob's old one", true }).ok(nil)
	w.edit(ann, id, func(e *door.KeyEdit) { e.Off = false }).ok(nil)
	w.edit(server, id, holds("titles.read", "titles.edit")).ok(nil)
	w.edit(server, id, grave("titles.wipe")).no("more_than_you_hold") // bob holds it not

	w.save(ann, bobID, func(p *personEdit) { p.Holds = words("titles.read keys.make") }).ok(nil)
	w.take(ann, id, obj{}).ok(nil)
	if got := w.holds(k); !slices.Equal(got, words("titles.read")) { // what it could do on the day
		t.Errorf("taken over it holds %v", got)
	}
	if now := w.keyNow(id); now.Person != annID || now.MadeBy.Person != bobID {
		t.Errorf("taken over it is %+v", now)
	}
	w.call(k, "GET", "/api/titles", nil).ok(nil)
	if w.asker != annID {
		t.Errorf("it acts for %d, want %d", w.asker, annID)
	}
	var taken door.APIKeyTaken
	w.take(ann, id, obj{"new_secret": true}).ok(&taken)
	fresh := visitor{key: taken.Secrets[0].Secret}
	w.call(k, "GET", "/api/titles", nil).no("sign_in_needed")
	w.call(fresh, "GET", "/api/titles", nil).ok(nil)
	w.edit(bob, id, holds()).no("no_such_key")
}

func TestTakingAKeyFromTheKeyThatMadeIt(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	agent, agentID := w.key(ann, "agent", words("titles.read titles.edit"), words("keys.make"))
	widget, widgetID := w.key(agent, "widget", words("titles.read"), words("keys.make"))
	below, belowID := w.key(widget, "below", words("titles.read"), nil)
	gone, _ := w.key(agent, "gone", words("titles.read"), nil)
	w.take(ann, widgetID, obj{}).ok(nil)
	w.call(ann, "DELETE", "/api/keys/"+itoa(agentID), nil).ok(nil)
	w.call(gone, "GET", "/api/titles", nil).no("sign_in_needed")
	w.call(widget, "GET", "/api/titles", nil).ok(nil)
	w.call(below, "GET", "/api/titles", nil).ok(nil)
	if a, b := w.keyNow(widgetID).Above, w.keyNow(belowID).Above; a != 0 || b != widgetID {
		t.Errorf("they came from %d and %d", a, b)
	}
	w.edit(ann, widgetID, holds("titles.read", "titles.edit")).ok(nil) // nothing above it any more
}

// Whoever switched a key off did it for what came from it too.
func TestAKeyTakenFromOneThatIsOffStaysOff(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	agent, agentID := w.key(ann, "agent", words("titles.read"), words("keys.make"))
	widget, widgetID := w.key(agent, "widget", words("titles.read"), nil)
	w.edit(ann, agentID, func(e *door.KeyEdit) { e.Off = true }).ok(nil)
	w.take(ann, widgetID, obj{}).ok(nil)
	w.call(widget, "GET", "/api/titles", nil).no("sign_in_needed")
	w.edit(ann, widgetID, func(e *door.KeyEdit) { e.Off = false }).ok(nil)
	w.call(widget, "GET", "/api/titles", nil).ok(nil)
}

func TestAnEndedKeyDoesNotComeBack(t *testing.T) {
	w := newWorld(t)
	w.first()
	k, id := w.key(server, "robot", words("titles.read"), nil, "ends", w.now().Add(time.Hour))
	w.later(time.Hour) // not yet tidied away
	later := w.now().Add(time.Hour)
	w.edit(server, id, func(e *door.KeyEdit) { e.Ends = &later }).no("no_such_key")
	w.renew(server, id, true).no("no_such_key")
	w.call(k, "GET", "/api/titles", nil).no("sign_in_needed")
}

// A code of a key that belongs to somebody else since then would stand on
// the rights of the person before.
func TestACodeDiesWhenItsKeyIsTakenOver(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	mia, _ := w.add(ann, "mia", "people.manage", "keys.make", "titles.read")
	k, id := w.key(mia, "k", nil, words("people.manage"))
	var made door.CodeMade
	w.call(k, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	w.take(ann, id, obj{}).ok(nil)
	w.signIn(visitor{}, "bob", made.Code, password("bob")).no("wrong_sign_in")
}

func TestRemovingSomebodyWithKeys(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read", "titles.edit", "keys.make")
	path := "/api/people/" + itoa(bobID) + "/remove"
	ends, endsID := w.key(bob, "a", words("titles.read"), nil)
	stays, staysID := w.key(bob, "b", words("titles.read"), words("keys.make"))
	child, childID := w.key(stays, "child", words("titles.read"), nil)
	fresh, freshID := w.key(bob, "c", words("titles.edit"), nil)

	a := w.call(ann, "POST", path, obj{"keys": []obj{{"key": endsID, "then": "ends"}, {"key": childID, "then": "ends"}}})
	a.no("has_keys")
	if got, want := fmt.Sprint(a.Detail["keys"], a.Detail["ids"]), fmt.Sprintf("[b c] [%d %d]", staysID, freshID); got != want {
		t.Errorf("to be decided on: %v", got)
	}
	w.call(bob, "GET", "/api/me", nil).ok(nil) // nothing was done
	all := obj{"keys": []obj{{"key": endsID, "then": "ends"}, {"key": staysID, "then": "goes_on"}, {"key": freshID, "then": "goes_on_with_new_secret"}}}

	mia, _ := w.add(ann, "mia", "titles.read", "titles.edit", "people.manage")
	w.call(mia, "POST", path, all).no("more_than_you_hold") // bob makes keys, she does not
	nia, _ := w.add(ann, "nia", "titles.read", "titles.edit", "people.manage", "people.admins", "keys.make")
	w.call(nia, "POST", path, all).no("permission_needed") // she may take over no key
	k, _ := w.key(ann, "manager", words("titles.read titles.edit"), words("people.manage people.admins keys.make keys.manage"))
	w.call(k, "POST", path, all).no("person_only")

	var out door.PersonRemoved
	w.call(ann, "POST", path, all).ok(&out)
	w.call(ends, "GET", "/api/me", nil).no("sign_in_needed")
	w.call(stays, "GET", "/api/titles", nil).ok(nil)
	w.call(child, "GET", "/api/titles", nil).ok(nil)
	w.call(fresh, "GET", "/api/me", nil).no("sign_in_needed")
	if len(out.Secrets) != 1 || out.Secrets[0].Key.ID != freshID {
		t.Fatalf("new secrets: %+v", out)
	}
	w.call(visitor{key: out.Secrets[0].Secret}, "GET", "/api/me", nil).ok(nil)
	for _, id := range []int64{staysID, childID, freshID} {
		if w.keyNow(id).Person != annID {
			t.Errorf("the key %d belongs to somebody else than who removed the person", id)
		}
	}
}

// An app that nobody opens with a page needs one command: every key belongs
// to somebody, so the first admin is made with it.
func TestTheFirstKeyMakesTheFirstAdmin(t *testing.T) {
	w := newWorld(t)
	w.call(visitor{}, "POST", "/api/keys", obj{"name": "x"}).no("not_set_up")
	k, _ := w.key(server, "robot", words("titles.read"), words("people.manage"))
	w.call(k, "GET", "/api/titles", nil).ok(nil)
	w.call(server, "POST", "/api/people/first", obj{"name": "ann"}).no("already_set_up")
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(w.asker)+"/code", obj{}).ok(&made)
	admin := w.join("admin", made.Code)
	if me := w.me(admin); !me.Admin || me.Person != w.asker {
		t.Errorf("the first one is %+v", me)
	}
	_, second := w.key(server, "second", words("titles.read"), nil)
	if w.keyNow(second).Person != w.asker {
		t.Error("the second key belongs to somebody else")
	}
	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	w.call(server, "POST", "/api/keys", obj{"name": "third", "holds": words("titles.read")}).no("person:missing") // there is somebody, but asleep
}

// A line still says who it was when nobody has that number any more, and
// what came and went.
func TestTheLogKeepsNamesAndRights(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read", "titles.edit", "keys.make")
	k, id := w.key(bob, "robot", words("titles.read"), words("keys.make"))
	w.key(k, "child", nil, words("keys.make"))
	w.edit(bob, id, holds("titles.edit")).ok(nil)
	w.save(ann, bobID, func(p *personEdit) { p.Admin = true }).ok(nil)
	var l api.List[door.LogLine]
	w.call(ann, "GET", "/api/log?limit=3", nil).ok(&l)
	if e := l.Items[0]; e.What != "person.changed" || e.ByName != "ann" || !slices.Equal(e.Gained, words("admin")) || len(e.Lost) != 0 {
		t.Errorf("another admin: %+v", e)
	}
	if e := l.Items[1]; e.What != "key.changed" || e.Name != "robot" || !slices.Equal(e.Gained, words("titles.edit")) || !slices.Equal(e.Lost, words("titles.read")) {
		t.Errorf("a changed key: %+v", e)
	}
	w.call(bob, "DELETE", "/api/me/keys/"+itoa(id), nil).ok(nil)
	var gone api.List[door.LogLine]
	w.call(ann, "GET", "/api/log?limit=2", nil).ok(&gone)
	if a, b := gone.Items[0], gone.Items[1]; a.What != "key.withdrawn" || a.Name != "robot" || !slices.Equal(a.Lost, words("titles.edit keys.make")) || b.What != "key.withdrawn" || b.Name != "child" {
		t.Errorf("a withdrawn key and the one below it: %+v, %+v", a, b)
	}
	if e := l.Items[2]; e.What != "key.made" || e.ByName != "bob" || e.ByKey != "robot" || e.Name != "child" {
		t.Errorf("a key made by a key: %+v", e)
	}
}
