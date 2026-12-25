package door_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
	"github.com/cplieger/access/totp"
)

// What the parts promise together: found by the two readers of the whole.

func (w *world) again(v visitor, name string) visitor {
	w.t.Helper()
	return visitor{cookie: w.signIn(v, name, password(name), "").ok(nil).cookie}
}

func only(s *door.LoginService)      { s.Only = true }
func newPeople(s *door.LoginService) { s.NewPeople = true }

func TestARestoreSwitchesTheLoginServiceOff(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	w.idp("eve", newPeople, accesstest.IdPOptions{})
	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	w.call(visitor{}, "POST", service, obj{}).no("no_login_service")
	if w.rules(server).Service.Issuer == "" || !w.person(id).Asleep {
		t.Error("the settings of the service were lost, or somebody is awake")
	}
}

// "Only the service" holds also while the service cannot be used.
func TestOnlyTheServiceHoldsWhenItCannotBeUsed(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.add(ann, "bob")
	w.idp("somebody", only, accesstest.IdPOptions{})
	w.otherKey()
	for range 12 { // nothing is wrong with it, so it begins no pause
		w.step(obj{"name": "bob", "password": password("bob")}).no("use_login_service")
	}
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"192.168.1.0/24"} }).ok(nil)
	if r := w.rules(server); len(r.Networks) != 1 {
		t.Error("the settings cannot be saved any more")
	}
}

func TestWhoeverIsInCanStillConnect(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, id := w.add(ann, "bob")
	w.idp("bob@service", only, accesstest.IdPOptions{})
	w.signIn(visitor{}, "bob", password("bob"), "").no("use_login_service")
	bob = w.again(bob, "bob")
	if a := w.through(bob, "/api/me/service", nil); a.to != "/" {
		t.Fatalf("connecting led to %q", a.to)
	}
	if me := w.me(w.through(visitor{}, service, obj{}).arrives("/")); me.Person != id {
		t.Errorf("signed in as %+v", me)
	}
	w.idp("bob@service", nil, accesstest.IdPOptions{})
	bob = w.again(visitor{}, "bob")
	bob = w.again(bob, "bob")
	w.setRules(server, func(r *door.SignInRules) { r.Service.Only = true }).ok(nil)
	w.call(bob, "DELETE", "/api/me/service", nil).no("last_way_in")
}

// A code for oneself would be a way to change one's sign-in without being
// asked again.
func TestACodeForOneselfAsksAgain(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	path := "/api/people/" + itoa(id) + "/code"
	w.call(ann, "POST", path, obj{}).ok(nil)
	w.later(10 * time.Minute)
	w.call(ann, "POST", path, obj{"second_factor": true}).no("fresh_sign_in_needed")
	mia, miaID := w.add(server, "mia", "people.recover", "people.admins", "keys.make")
	k, _ := w.key(mia, "k", nil, words("people.recover people.admins keys.make"))
	w.call(k, "POST", "/api/people/"+itoa(miaID)+"/code", obj{}).no("permission_needed")
}

func TestTheLastWayInStays(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	prove := func() { bob = w.through(bob, service, obj{"again": true}).arrives("/") }

	prove()
	var e door.Enrolment
	w.call(bob, "POST", "/api/me/authenticator", nil).ok(&e)
	w.call(bob, "PUT", "/api/me/authenticator", w.enrol("bob", &e)).ok(nil)
	prove()
	d := accesstest.NewPasskeyDevice(t)
	var ask door.PasskeyAsk
	w.call(bob, "POST", "/api/me/passkeys/begin", nil).ok(&ask)
	var k door.Passkey
	w.call(bob, "POST", "/api/me/passkeys", obj{"ticket": ask.Ticket, "response": string(d.Register([]byte(ask.Options)))}).ok(&k)
	prove()
	w.call(bob, "DELETE", "/api/me/service", nil).ok(nil)
	bob = visitor{cookie: w.call(bob, "POST", "/api/sign-in", obj{"passkey": w.touch(d)}).ok(nil).cookie}
	w.call(bob, "DELETE", "/api/me/passkeys/"+itoa(k.ID), nil).no("last_way_in")
}

// Under a new name of the app the old passkeys are worth nothing, so they
// are no reason to give the authenticator app up.
func TestPasskeysOfAnOlderNameDoNotCount(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	ann, _ = w.addPasskey(ann, "ann", accesstest.NewPasskeyDevice(t))
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.address, w.site = "https://new.example", "https://new.example"
	w.open()
	ann = w.again(ann, "ann")
	w.call(ann, "DELETE", "/api/me/authenticator", nil).no("last_way_in")

	// With a password and nothing but an old passkey nobody becomes admin.
	bob, id := w.add(ann, "bob")
	bob, _ = w.addPasskey(bob, "bob", accesstest.NewPasskeyDevice(t))
	bob = w.again(bob, "bob")
	w.call(bob, "DELETE", "/api/me/authenticator", nil).ok(nil)
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.address, w.site = "https://third.example", "https://third.example"
	w.open()
	w.save(server, id, func(p *personEdit) { p.Admin = true }).no("admin_needs_own_sign_in")
}

func TestNobodyBecomesAdminWithoutTheirOwnSignIn(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	admin := func(p *personEdit) { p.Admin = true }
	w.save(ann, made.Person, admin).no("admin_needs_own_sign_in")
	bob = w.through(bob, service, obj{"again": true}).arrives("/")
	w.call(bob, "PUT", "/api/me/password", obj{"password": password("bob")}).ok(nil)
	w.save(ann, made.Person, admin).ok(nil)
}

func TestAServiceWhoseClockIsAhead(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{AuthTimeOffset: 30 * time.Second})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	bob = w.through(bob, service, obj{"again": true}).arrives("/")
	w.call(bob, "PUT", "/api/me/password", obj{"password": password("bob")}).ok(nil)
}

// Whoever joined through the service and sleeps since a restore comes back
// the same way.
func TestJoiningAgainAfterARestore(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	code := "/api/people/" + itoa(made.Person) + "/code"
	w.call(server, "POST", code, obj{"second_factor": true}).ok(&made)
	w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	// A code that replaces it all, used here, ends the connection too.
	w.call(server, "POST", code, obj{"second_factor": true}).ok(&made)
	w.join("bob", made.Code)
	w.through(visitor{}, service, obj{}).fails("not_known_here")
}

func TestSigningSomebodyOutLeavesTheirCode(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, id := w.add(ann, "bob")
	var made door.CodeMade
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/sign-out", nil).ok(nil)
	w.signIn(visitor{}, "bob", made.Code, password("bob")).ok(nil)
}

func TestRefusedNewPasswordsDoNotUseACodeUp(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	b := obj{"name": "ann", "password": made.Code, "new_password": "short", "second_factor": w.code("ann")}
	for range 12 {
		w.step(b).no("new_password:too_short")
	}
	b["new_password"] = password("ann")
	w.step(b).ok(nil)
}

func TestOnesOwnBrowserStaysKnown(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	ann = w.again(ann, "ann")
	a := w.call(ann, "PUT", "/api/me/password", obj{"password": password("ann")}).ok(nil)
	w.wrong(visitor{}, "ann", 10)
	if !w.opens(visitor{browser: a.browser}, "ann") {
		t.Error("the browser that changed the password is unknown afterwards")
	}
}

// A phone that drops the page while its owner is in the authenticator app
// gets the same secret again; whoever else has the code does not.
func TestAnEnrolmentSurvivesAReload(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	b := obj{"name": "bob", "password": made.Code, "new_password": password("bob")}
	first := w.step(b)
	reloaded := w.call(visitor{enrol: first.enrol}, "POST", "/api/sign-in", b).ok(nil)
	if reloaded.Enrolment.Secret != first.Enrolment.Secret || reloaded.Enrolment.Ticket != first.Enrolment.Ticket || !reloaded.Enrolment.Ends.Equal(first.Enrolment.Ends) {
		t.Error("the same browser got another secret")
	}
	if w.step(b).Enrolment.Secret == first.Enrolment.Secret {
		t.Error("another browser got the same secret")
	}
}

// A change of the person ends an enrolment on its way.
func TestAnEnrolmentEndsWithAChange(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	ann = w.again(ann, "ann")
	var e door.Enrolment
	w.call(ann, "POST", "/api/me/authenticator", nil).ok(&e)
	old := w.apps["ann"]
	late := w.enrol("ann", &e)
	w.apps["ann"] = old
	w.call(ann, "PUT", "/api/me/password", obj{"password": password("ann")}).ok(nil)
	ann = w.again(ann, "ann")
	late["code"] = totp.Code(old, totp.Step(w.now()))
	w.call(ann, "PUT", "/api/me/authenticator", late).no("ticket:invalid")
}

func TestARemovedNetworkCountsNoMore(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"192.168.1.0/24"} }).ok(nil)
	w.from = "192.168.1.7"
	w.later(time.Minute)
	w.call(ann, "POST", "/api/me/alive", nil).ok(nil)
	w.later(time.Hour)
	w.call(ann, "GET", "/api/me", nil).ok(nil)
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{} }).ok(nil)
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
}

func TestRemovingSomebodyTellsOfTheirKeys(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, id := w.add(ann, "bob", "titles.read")
	_, key := w.key(server, "k", words("titles.read"), nil, "person", id)
	w.ended = nil
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/remove", obj{"keys": []obj{{"key": key, "then": "ends"}}}).ok(nil)
	if !slices.Contains(w.ended, key) {
		t.Errorf("the app heard %v, not of the key %d", w.ended, key)
	}
}

// Every word for a faulty field says what it means.
func TestEveryFieldCodeIsNamed(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.call(server, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.read"), "ends": w.now()}).no("ends:in_the_past")
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"home"} }).no("networks[0]:no_network")
	if s := w.logged.String(); strings.Contains(s, "does not name this word") {
		t.Error(s)
	}
}

// A passkey being made belongs to one person as they are: neither somebody
// in the same state nor the same person after a change can finish it.
func TestAPasskeyBeingMadeIsOnePersonsAndOfNow(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob")
	tim, _ := w.add(ann, "tim")
	bob, tim = w.again(bob, "bob"), w.again(tim, "tim")
	begin := func(v visitor) obj {
		var ask door.PasskeyAsk
		w.call(v, "POST", "/api/me/passkeys/begin", nil).ok(&ask)
		return obj{"ticket": ask.Ticket, "response": string(accesstest.NewPasskeyDevice(t).Register([]byte(ask.Options)))}
	}
	bobs := begin(bob)
	w.call(tim, "POST", "/api/me/passkeys", bobs).no("enrolment_over")
	w.call(bob, "PUT", "/api/me/password", obj{"password": password("bob")}).ok(nil)
	w.call(w.again(bob, "bob"), "POST", "/api/me/passkeys", bobs).no("enrolment_over")
}

// A service that is switched off is no way in: what is left must be enough.
func TestAServiceSwitchedOffIsNoWayIn(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	bob = w.through(bob, service, obj{"again": true}).arrives("/")
	d := accesstest.NewPasskeyDevice(t)
	var ask door.PasskeyAsk
	w.call(bob, "POST", "/api/me/passkeys/begin", nil).ok(&ask)
	var k door.Passkey
	w.call(bob, "POST", "/api/me/passkeys", obj{"ticket": ask.Ticket, "response": string(d.Register([]byte(ask.Options)))}).ok(&k)
	w.noService()
	bob.cookie = w.call(bob, "POST", "/api/sign-in", obj{"passkey": w.touch(d)}).ok(nil).cookie
	w.call(bob, "DELETE", "/api/me/passkeys/"+itoa(k.ID), nil).no("last_way_in")
}

func TestAReloadWhileAddingAnotherApp(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	ann = w.again(ann, "ann")
	var first, second door.Enrolment
	ann.enrol = w.call(ann, "POST", "/api/me/authenticator", nil).ok(&first).enrol
	w.call(ann, "POST", "/api/me/authenticator", nil).ok(&second)
	if first.Secret != second.Secret {
		t.Error("the same browser got another secret")
	}
}

// A page made for one person sends nothing as another who signed in in the
// next tab: package api compares, with the number the Guard gives.
func TestACallMeantForSomebodyElse(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	bob, _ := w.add(ann, "bob", "titles.read")
	w.call(ann, "GET", "/api/titles", nil, "Api-Caller", "person:"+itoa(id)).ok(nil)
	w.call(bob, "GET", "/api/titles", nil, "Api-Caller", "person:"+itoa(id)).no("other_caller")
}
