package door_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
	"github.com/cplieger/bolttable/v2/copies"
	"github.com/cplieger/go/core/sealed"
)

// After a restore nothing old works, until the server lets one person in
// and that person wakes the others.
func TestAfterARestoreEverybodySleeps(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read")
	bobs, bobsID := w.key(server, "bob's", words("titles.read"), nil, "person", bobID)
	device := accesstest.NewPasskeyDevice(t)
	ann, _ = w.addPasskey(ann, "ann", device)
	k, keyID := w.key(ann, "k", words("titles.read"), nil)
	var old door.CodeMade
	w.call(ann, "POST", "/api/people/"+itoa(bobID)+"/code", obj{}).ok(&old)

	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
	w.call(k, "GET", "/api/me", nil).no("sign_in_needed")
	w.signIn(visitor{}, "ann", password("ann"), "").no("wrong_sign_in")
	w.signIn(visitor{}, "bob", old.Code, password("bob")).no("wrong_sign_in")
	w.step(obj{"passkey": w.touch(device)}).no("wrong_passkey")
	if ids, err := w.d.Holders(t.Context(), "titles.read"); err != nil || len(ids) != 0 {
		t.Errorf("sleeping people hold: %v, %v", ids, err)
	}

	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(annID)+"/code", obj{}).ok(&made)
	ann = visitor{cookie: w.signIn(visitor{}, "ann", made.Code, password("new ann")).ok(nil).cookie}
	ann.cookie = w.signIn(ann, "ann", password("new ann"), "").ok(nil).cookie
	w.call(k, "GET", "/api/me", nil).no("sign_in_needed") // her key sleeps on
	if p := w.person(bobID); !p.Asleep || w.person(annID).Asleep {
		t.Errorf("bob asleep: %v", p.Asleep)
	}
	w.call(ann, "POST", "/api/keys/"+itoa(keyID)+"/wake", nil).ok(nil)
	w.call(k, "GET", "/api/titles", nil).ok(nil)
	w.signIn(visitor{}, "bob", password("bob"), "").no("wrong_sign_in")
	w.call(ann, "POST", "/api/keys/"+itoa(bobsID)+"/wake", nil).ok(nil)
	w.call(bobs, "GET", "/api/titles", nil).no("sign_in_needed") // its person sleeps
	w.call(ann, "POST", "/api/people/"+itoa(bobID)+"/wake", nil).ok(nil)
	w.call(bobs, "GET", "/api/titles", nil).ok(nil)
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed") // the old session and the old code are gone for good
	w.signIn(visitor{}, "bob", old.Code, password("bob")).no("wrong_sign_in")
	w.signIn(visitor{}, "bob", password("bob"), "").ok(nil)
}

func TestWakingKeepsToTheRights(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	_, miaID := w.add(ann, "mia", "people.manage", "people.admins", "keys.manage")
	_, keyID := w.key(ann, "k", words("titles.read"), nil)
	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(miaID)+"/code", obj{}).ok(&made)
	mia := w.join("mia", made.Code)
	w.call(mia, "POST", "/api/people/"+itoa(annID)+"/wake", nil).no("more_than_you_hold")
	w.call(mia, "POST", "/api/keys/"+itoa(keyID)+"/wake", nil).no("more_than_you_hold")
	w.call(mia, "POST", "/api/people/wake", nil).no("more_than_you_hold")
	var n door.PeopleWoken
	w.call(server, "POST", "/api/people/wake", nil).ok(&n)
	if n != (door.PeopleWoken{People: 1, Keys: 1}) {
		t.Errorf("woken: %+v", n)
	}
	w.signIn(visitor{}, "ann", password("ann"), "").ok(nil)
}

// Somebody whose second factor is a passkey gets in with a code after a
// restore, while they still sleep.
func TestAPasskeyBesideACodeWakes(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	device := accesstest.NewPasskeyDevice(t)
	var made door.CodeMade
	code := "/api/people/" + itoa(id) + "/code"
	w.call(server, "POST", code, obj{"second_factor": true}).ok(&made)
	b := obj{"name": "ann", "password": made.Code, "new_password": password("ann")}
	e := w.step(b).ok(nil).Enrolment
	b["new_second_factor"] = obj{"ticket": e.Passkey.Ticket, "response": string(device.Register([]byte(e.Passkey.Options)))}
	w.step(b).ok(nil)
	if err := door.Restore(w.d); err != nil {
		t.Fatal(err)
	}
	w.call(server, "POST", code, obj{}).ok(&made)
	b = obj{"name": "ann", "password": made.Code, "new_password": password("ann"), "passkey": w.touch(device)}
	if !w.step(b).ok(nil).In {
		t.Error("not in")
	}
}

// The whole way with real files: a copy, a call that must leave the accounts
// alone, and the restore on the server.
func TestAccountsComeBackOnTheServerOnly(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	set := copies.Set{App: "trial", Version: "1", Folder: t.TempDir(), Stores: []copies.Store{w.d.Store()}}
	made, err := set.Make(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, bobID := w.add(ann, "bob")
	if _, err := set.Place(t.Context(), made.Name); err == nil {
		if waiting, err := set.TakeBack(); err != nil || waiting {
			t.Errorf("the accounts were laid ready by a call: %v, %v", waiting, err)
		}
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := door.RestoreFile(t.Context(), w.path, filepath.Join(set.Path(made.Name), "accounts.db"), w.sealer, nil); err != nil {
		t.Fatal(err)
	}
	w.open()
	if p := w.person(id); !p.Asleep {
		t.Error("ann is awake after a restore")
	}
	w.call(server, "GET", "/api/people/"+itoa(bobID), nil).no("no_such_person")
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
	w.signIn(visitor{}, "ann", password("ann"), "").no("wrong_sign_in")
}

// A dead machine takes its key file along. A copy brings the accounts to a
// new one all the same, second factor and login service included.
func TestACopyNeedsNoOldKey(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	w.idp("eve", newPeople, accesstest.IdPOptions{})
	set := copies.Set{App: "trial", Version: "1", Folder: t.TempDir(), Stores: []copies.Store{w.d.Store()}}
	made, err := set.Make(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(w.path)
	if err != nil || bytes.Contains(live, []byte("open:")) {
		t.Errorf("the live file holds a secret open, or %v", err)
	}
	w.sealer = sealed.NewEphemeral()
	w.path = filepath.Join(t.TempDir(), "accounts.db")
	if err := door.RestoreFile(t.Context(), w.path, filepath.Join(set.Path(made.Name), "accounts.db"), w.sealer, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(w.path); err != nil || bytes.Contains(b, []byte("open:")) {
		t.Errorf("the restored file holds a secret open, or %v", err)
	}
	w.open()
	var code door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&code)
	w.signIn(visitor{}, "ann", code.Code, password("ann")).ok(nil) // with the app she had
	w.setRules(server, func(r *door.SignInRules) { r.Service.On = true }).ok(nil)
	w.through(visitor{}, service, obj{}).arrives("/")
}
