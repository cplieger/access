package door_test

import (
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access/door"
)

// wrong tries a wrong password n times.
func (w *world) wrong(v visitor, name string, n int) {
	w.t.Helper()
	for range n {
		w.call(v, "POST", "/api/sign-in", obj{"name": name, "password": password("eve")}).no("wrong_sign_in")
	}
}

// opens reports whether the right password gets past the pause.
func (w *world) opens(v visitor, name string) bool {
	w.t.Helper()
	a := w.call(v, "POST", "/api/sign-in", obj{"name": name, "password": password(name)})
	if a.status != 200 {
		a.no("wrong_sign_in") // a pause says nothing else
		return false
	}
	return true
}

func TestThePauseGrows(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.wrong(visitor{}, "ann", 9)
	for range 5 { // right, only not finished: that does not count
		if !w.opens(visitor{}, "ann") {
			t.Fatal("nine wrong tries were too many")
		}
	}
	w.wrong(visitor{}, "ann", 1)
	for _, pause := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		if w.opens(visitor{}, "ann") {
			t.Fatalf("no pause of %v", pause)
		}
		w.wrong(visitor{}, "ann", 5) // during a pause they do not count
		w.later(pause - time.Second)
		if w.opens(visitor{}, "ann") {
			t.Fatalf("the pause of %v ended early", pause)
		}
		w.later(time.Second)
		if !w.opens(visitor{}, "ann") {
			t.Fatalf("the pause of %v did not end", pause)
		}
		w.wrong(visitor{}, "ann", 1)
	}
	for range 20 {
		w.later(12 * time.Hour)
		w.wrong(visitor{}, "ann", 1)
	}
	w.later(12*time.Hour - time.Second)
	if w.opens(visitor{}, "ann") {
		t.Error("the longest pause is shorter than twelve hours")
	}
	w.later(time.Second)
	if !w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).In {
		t.Error("not in after the pause")
	}
	w.wrong(visitor{}, "ann", 9)
	if !w.opens(visitor{}, "ann") {
		t.Error("getting in did not set the count back")
	}
	if log := w.log(); !slices.Contains(log, "sign_in.paused") {
		t.Errorf("log %v", log)
	}
}

func TestAfterAHundredOnlyACodeHelps(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	for range 100 {
		w.wrong(visitor{}, "ann", 1)
		w.later(12 * time.Hour)
	}
	w.later(1000 * time.Hour)
	if w.opens(visitor{}, "ann") {
		t.Fatal("the pause ended by itself")
	}
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	if !w.signIn(visitor{}, "ann", made.Code, password("ann")).ok(nil).In {
		t.Error("the code did not work during a pause")
	}
	if !w.opens(visitor{}, "ann") {
		t.Error("the pause went on after the code")
	}
}

// Whoever tries passwords from elsewhere does not shut the person out of a
// browser they used before, and that browser has a pause of its own.
func TestAKnownBrowserHasItsOwnCount(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	known := visitor{browser: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).browser}
	w.wrong(visitor{}, "ann", 10)
	if w.opens(visitor{}, "ann") || !w.opens(known, "ann") {
		t.Fatal("the pause of unknown browsers holds for a known one")
	}
	w.add(ann, "bob")
	w.wrong(visitor{}, "bob", 10)
	if w.opens(known, "bob") {
		t.Error("a browser known for ann counts as known for bob")
	}
	w.wrong(known, "ann", 10)
	if w.opens(known, "ann") {
		t.Error("a known browser may try for ever")
	}
	w.call(server, "POST", "/api/people/"+itoa(id)+"/unpause", nil).ok(nil)
	if !w.opens(known, "ann") || !w.opens(visitor{}, "ann") {
		t.Error("people.unpause left a pause")
	}

	// A changed password makes every browser unknown.
	ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
	w.call(ann, "PUT", "/api/me/password", obj{"password": password("somebody new")}).ok(nil)
	w.wrong(visitor{}, "ann", 10)
	if a := w.call(known, "POST", "/api/sign-in", obj{"name": "ann", "password": password("somebody new")}); a.status == 200 {
		t.Error("the browser is still known")
	}
}

// Six digits can be guessed: whoever has the password or a code gets few
// tries at the second factor.
func TestWrongSecondFactorsCount(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	b := obj{"name": "ann", "password": password("ann"), "second_factor": "000000"}
	for range 10 {
		w.step(b).no("wrong_second_factor")
	}
	w.step(b).no("wrong_sign_in")

	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	b = obj{"name": "ann", "password": made.Code, "new_password": password("ann"), "second_factor": "000000"}
	for range 10 {
		w.step(b).no("wrong_second_factor")
	}
	b["second_factor"] = w.code("ann")
	w.step(b).no("wrong_sign_in")
}

// A code typed into a known browser ends the pause of the unknown ones too.
func TestACodeEndsEveryPause(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	known := visitor{browser: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).browser}
	w.wrong(visitor{}, "ann", 10)
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	w.signIn(known, "ann", made.Code, password("ann")).ok(nil)
	if !w.opens(visitor{}, "ann") {
		t.Error("a pause went on after the code")
	}
}

// Right steps of an unfinished sign-in do not use a code up.
func TestRightStepsDoNotUseACodeUp(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	b := obj{"name": "ann", "password": made.Code, "second_factor": w.saved["ann"]}
	for range 15 {
		needs(t, w.step(b), door.NeedNewPassword, door.NeedNewSecondFactor)
	}
	b["new_password"] = password("ann")
	b["new_second_factor"] = w.enrol("ann", w.step(b).Enrolment)
	if !w.step(b).ok(nil).In {
		t.Error("not in")
	}
}

func TestNamesNobodyHasNeverSaySo(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.wrong(visitor{}, "nobody", 120)
	if !w.opens(visitor{}, "ann") {
		t.Error("wrong names stopped a real account")
	}
}
