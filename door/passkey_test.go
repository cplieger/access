package door_test

import (
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
)

// touch signs in with a device's passkey, up to the answer to send.
func (w *world) touch(d *accesstest.PasskeyDevice) obj {
	w.t.Helper()
	var ask door.PasskeyAsk
	w.call(visitor{}, "POST", "/api/sign-in/passkey", nil).ok(&ask)
	return obj{"ticket": ask.Ticket, "response": string(d.Assert([]byte(ask.Options)))}
}

// addPasskey gives a signed-in person a passkey, after a second sign-in.
func (w *world) addPasskey(v visitor, name string, d *accesstest.PasskeyDevice) (visitor, door.Passkey) {
	w.t.Helper()
	v.cookie = w.signIn(v, name, password(name), "").ok(nil).cookie
	var ask door.PasskeyAsk
	w.call(v, "POST", "/api/me/passkeys/begin", nil).ok(&ask)
	var k door.Passkey
	w.call(v, "POST", "/api/me/passkeys", obj{"ticket": ask.Ticket, "response": string(d.Register([]byte(ask.Options)))}).ok(&k)
	return v, k
}

func TestAPasskeyAloneSignsIn(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	d := accesstest.NewPasskeyDevice(t)
	ann, k := w.addPasskey(ann, "ann", d)
	answer := w.touch(d)
	a := w.step(obj{"passkey": answer}).ok(nil)
	var me door.Me
	w.call(visitor{cookie: a.cookie}, "GET", "/api/me", nil).ok(&me)
	if !a.In || me.Person != id {
		t.Fatalf("signed in as %+v", me)
	}
	w.step(obj{"passkey": answer}).no("wrong_passkey") // an answer works once
	late := w.touch(d)
	w.later(5 * time.Minute)
	w.step(obj{"passkey": late}).no("wrong_passkey")
	w.step(obj{"passkey": w.touch(accesstest.NewPasskeyDevice(t))}).no("wrong_passkey") // registered nowhere
	w.step(obj{"passkey": w.touch(d), "new_password": password("eve")}).no("passkey:stands_alone")
	w.step(obj{"passkey": w.touch(d), "name": "ann"}).no("password:required")

	var l door.PasskeyList
	w.call(ann, "GET", "/api/me/passkeys", nil).ok(&l)
	if len(l.Items) != 1 || l.Items[0].ID != k.ID || l.Items[0].Used == nil {
		t.Errorf("own passkeys: %+v", l)
	}
	if !slices.Contains(w.log(), "signed_in.passkey") {
		t.Error("the log does not say so")
	}
}

func TestAPasskeyOfSomebodySwitchedOffOrRemoved(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, id := w.add(ann, "bob")
	d := accesstest.NewPasskeyDevice(t)
	w.addPasskey(bob, "bob", d)
	w.save(server, id, func(p *personEdit) { p.Off = true }).ok(nil)
	w.step(obj{"passkey": w.touch(d)}).no("wrong_passkey")
	w.call(server, "DELETE", "/api/people/"+itoa(id), nil).ok(nil)
	w.step(obj{"passkey": w.touch(d)}).no("wrong_passkey")
}

// A new person can choose a passkey instead of an app; the password alone
// then asks for it.
func TestJoiningWithAPasskey(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	b := obj{"name": "bob", "password": made.Code}
	e := w.step(b).ok(nil).Enrolment
	d := accesstest.NewPasskeyDevice(t)
	b["new_second_factor"] = obj{"ticket": e.Passkey.Ticket, "response": string(d.Register([]byte(e.Passkey.Options)))}
	needs(t, w.step(b), door.NeedNewPassword) // the passkey just made is not lost over that
	b["new_password"] = password("bob")
	a := w.step(b).ok(nil)
	if !a.In || a.RecoveryCode == "" {
		t.Fatalf("after the passkey: %s", a.raw)
	}
	b = obj{"name": "bob", "password": password("bob")}
	needs(t, w.step(b), door.NeedPasskey)
	b["second_factor"] = "123456"
	w.step(b).no("wrong_second_factor")
	delete(b, "second_factor")
	b["passkey"] = w.touch(d)
	if !w.step(b).ok(nil).In {
		t.Error("password and passkey were not enough")
	}
	// Somebody else's passkey is no second factor for bob.
	other := accesstest.NewPasskeyDevice(t)
	w.addPasskey(ann, "ann", other)
	b["passkey"] = w.touch(other)
	w.step(b).no("wrong_passkey")

	delete(b, "passkey")
	b["second_factor"] = a.RecoveryCode // the device is lost
	needs(t, w.step(b), door.NeedNewSecondFactor)
	if !w.step(obj{"passkey": w.touch(d)}).ok(nil).In {
		t.Error("the passkey went before a new second factor was there")
	}
	b["new_second_factor"] = w.enrol("bob", w.step(b).Enrolment)
	w.step(b).ok(nil)
	w.step(obj{"passkey": w.touch(d)}).no("wrong_passkey")
}

func TestACodeThatReplacesTheSecondFactorTakesThePasskeysToo(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, id := w.add(ann, "bob")
	d := accesstest.NewPasskeyDevice(t)
	w.addPasskey(bob, "bob", d)
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{"second_factor": true}).ok(&made)
	w.join("bob", made.Code)
	w.step(obj{"passkey": w.touch(d)}).no("wrong_passkey")
}

func TestManagingOnesPasskeys(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob")
	d := accesstest.NewPasskeyDevice(t)
	bob, k := w.addPasskey(bob, "bob", d)
	path := "/api/me/passkeys/" + itoa(k.ID)
	w.call(bob, "DELETE", path, nil).no("fresh_sign_in_needed") // adding it used the proof up
	again := func(v visitor, name string) visitor {
		return visitor{cookie: w.signIn(v, name, password(name), "").ok(nil).cookie}
	}
	ann = again(ann, "ann")
	w.call(ann, "DELETE", path, nil).no("no_such_passkey")

	// A ceremony belongs to the person who began it.
	bob = again(bob, "bob")
	var ask door.PasskeyAsk
	w.call(bob, "POST", "/api/me/passkeys/begin", nil).ok(&ask)
	response := string(accesstest.NewPasskeyDevice(t).Register([]byte(ask.Options)))
	w.call(ann, "POST", "/api/me/passkeys", obj{"ticket": ask.Ticket, "response": response}).no("enrolment_over")
	w.call(bob, "DELETE", path, nil).ok(nil)
	w.step(obj{"passkey": w.touch(d)}).no("wrong_passkey")
}

func TestTheOnlySecondFactorStays(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	b := obj{"name": "bob", "password": made.Code, "new_password": password("bob")}
	e := w.step(b).Enrolment
	d := accesstest.NewPasskeyDevice(t)
	b["new_second_factor"] = obj{"ticket": e.Passkey.Ticket, "response": string(d.Register([]byte(e.Passkey.Options)))}
	bob := visitor{cookie: w.step(b).ok(nil).cookie}
	bob.cookie = w.call(bob, "POST", "/api/sign-in", obj{"passkey": w.touch(d)}).ok(nil).cookie
	var l door.PasskeyList
	w.call(bob, "GET", "/api/me/passkeys", nil).ok(&l)
	w.call(bob, "DELETE", "/api/me/passkeys/"+itoa(l.Items[0].ID), nil).no("last_second_factor")
}

// Under another name, or without one, there are no passkeys, and no page is
// offered one.
func TestPasskeysOnlyUnderTheAppsName(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	const address = "https://192.168.1.5:8443"
	w.call(server, "POST", "/api/sign-in/passkey", nil).no("passkeys_unavailable")
	w.elsewhere(address, "POST", "/api/sign-in/passkey", nil).no("passkeys_unavailable")
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	e := w.elsewhere(address, "POST", "/api/sign-in", obj{"name": "bob", "password": made.Code, "new_password": password("bob")}).ok(nil).Enrolment
	if e == nil || e.Passkey != nil || e.Secret == "" {
		t.Errorf("offered at an address: %+v", e)
	}
}

func TestPasskeysOnAnotherPortAndWithoutAName(t *testing.T) {
	w := newWorld(t)
	for address, want := range map[string]string{"https://app.example:8443": "", "https://192.168.1.5:8443": "passkeys_unavailable", "https://[fd00::1]": "passkeys_unavailable"} {
		if err := w.d.Close(); err != nil {
			t.Fatal(err)
		}
		w.address = address
		w.open()
		a := w.elsewhere(address, "POST", "/api/sign-in/passkey", nil)
		if want == "" {
			a.ok(nil)
		} else {
			a.no(want)
		}
	}
}
