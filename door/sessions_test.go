package door_test

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/door"
	"github.com/cplieger/go/api"
)

func (w *world) sessions(v visitor) []door.Session {
	w.t.Helper()
	var l door.SessionList
	w.call(v, "GET", "/api/me/sessions", nil).ok(&l)
	return l.Items
}

func TestOnesOwnSessions(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob")
	phone := visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}
	all := w.sessions(ann)
	if len(all) != 2 || all[0].This == all[1].This {
		t.Fatalf("sessions: %+v", all)
	}
	other := all[0]
	if other.This {
		other = all[1]
	}
	path := "/api/me/sessions/" + itoa(other.ID)
	w.call(bob, "DELETE", path, nil).no("no_such_session")
	k, _ := w.key(server, "k", words("titles.read"), nil, "person", w.me(ann).Person)
	w.call(k, "DELETE", path, nil).no("no_such_session") // a key ends nobody's session
	w.ended = nil
	w.call(ann, "DELETE", path, nil).ok(nil)
	if !slices.Equal(w.ended, []int64{other.ID}) {
		t.Errorf("the app heard %v, want %d", w.ended, other.ID)
	}
	w.call(phone, "GET", "/api/me", nil).no("sign_in_needed")

	phone.cookie = w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie
	w.call(ann, "DELETE", "/api/me/sessions", nil).ok(nil)
	w.call(phone, "GET", "/api/me", nil).no("sign_in_needed")
	if len(w.sessions(ann)) != 1 || len(w.sessions(bob)) != 1 {
		t.Error("the wrong sessions ended")
	}
	w.later(24 * time.Hour) // not yet tidied away
	ann.cookie = w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie
	if n := len(w.sessions(ann)); n != 1 {
		t.Errorf("%d sessions, one of them over", n)
	}
}

func (w *world) me(v visitor) (m door.Me) {
	w.t.Helper()
	w.call(v, "GET", "/api/me", nil).ok(&m)
	return m
}

func TestSigningSomebodyElseOut(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	mia, _ := w.add(ann, "mia", "people.manage", "titles.read")
	bob, bobID := w.add(ann, "bob", "titles.read")
	w.call(mia, "POST", "/api/people/"+itoa(annID)+"/sign-out", nil).no("more_than_you_hold")
	w.call(mia, "POST", "/api/people/"+itoa(bobID)+"/sign-out", nil).ok(nil)
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed")
	w.signIn(visitor{}, "bob", password("bob"), "").ok(nil)
}

// Signing in again keeps the session: its number, and what is open.
func TestSigningInAgainKeepsTheSession(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	number := w.sessions(ann)[0].ID
	w.endsWatch(ann, func() {
		w.ended = nil
		ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
		if got := w.sessions(ann); len(got) != 1 || got[0].ID != number {
			t.Errorf("sessions after signing in again: %+v, want %d", got, number)
		}
		if door.Living(w.d) != 1 || len(w.ended) != 0 {
			t.Errorf("the open connection ended, the app heard %v", w.ended)
		}
		w.call(ann, "POST", "/api/sign-out", nil).ok(nil)
	})
	if !slices.Contains(w.ended, number) {
		t.Errorf("the app heard %v at the sign-out, not %d", w.ended, number)
	}
}

// The app hears what somebody ended, not what ran out of time.
func TestTheAppHearsWhoLostSomething(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read")
	number := w.sessions(bob)[0].ID
	w.ended = nil
	w.save(ann, bobID, func(p *personEdit) { p.Holds = []string{} }).ok(nil)
	if !slices.Contains(w.ended, bobID) {
		t.Errorf("other rights: heard %v, want the person %d", w.ended, bobID)
	}
	w.ended = nil
	w.call(ann, "POST", "/api/people/"+itoa(bobID)+"/remove", obj{}).ok(nil)
	if !slices.Contains(w.ended, bobID) || !slices.Contains(w.ended, number) {
		t.Errorf("removed: heard %v, want %d and %d", w.ended, bobID, number)
	}
	w.ended = nil
	w.later(8 * 24 * time.Hour)
	if err := door.Tidy(w.d); err != nil {
		t.Fatal(err)
	}
	if len(w.ended) != 0 {
		t.Errorf("heard %v of what only ran out of time", w.ended)
	}
	ann.cookie = w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie
	w.later(25 * time.Hour) // over, not yet tidied away
	w.signIn(ann, "ann", password("ann"), "").ok(nil)
	if len(w.ended) != 0 {
		t.Errorf("heard %v of a session that was over", w.ended)
	}
}

// The app hears of everybody who was signed out everywhere, also when their
// last session ran out long ago, as on a lost phone.
func TestTheAppHearsWhoIsSignedOutEverywhere(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	_, bobID := w.add(ann, "bob", "titles.read")
	w.later(8 * 24 * time.Hour)
	if err := door.Tidy(w.d); err != nil {
		t.Fatal(err)
	}
	ann = w.again(visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}, "ann")
	hears := func(what string, want ...[2]int64) {
		t.Helper()
		if !slices.Equal(w.out, want) {
			t.Errorf("%s: heard %v, want %v", what, w.out, want)
		}
		w.out = nil
	}
	w.out = nil
	bob := "/api/people/" + itoa(bobID)
	here := w.sessions(ann)[0].ID
	w.call(ann, "POST", bob+"/sign-out", nil).ok(nil)
	hears("signed out by an admin", [2]int64{bobID, 0})
	w.save(ann, bobID, func(p *personEdit) { p.Shown = "Bobby" }).ok(nil)
	hears("another name")
	w.save(ann, bobID, func(p *personEdit) { p.Off = true }).ok(nil)
	hears("switched off", [2]int64{bobID, 0})
	w.call(ann, "POST", bob+"/remove", obj{}).ok(nil)
	hears("removed", [2]int64{bobID, 0})
	w.call(ann, "DELETE", "/api/me/sessions", nil).ok(nil)
	hears("all others ended", [2]int64{annID, here})
	w.call(ann, "PUT", "/api/me/password", obj{"password": password("ann two")}).ok(nil)
	hears("another password", [2]int64{annID, here})
	w.call(ann, "PUT", "/api/me/password", obj{"password": "short"}).no("password:too_short")
	hears("a refused change")
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(annID)+"/code", obj{}).ok(&made)
	hears("a code that nobody used yet")
	ann.cookie = w.signIn(visitor{}, "ann", made.Code, password("ann")).ok(nil).cookie
	hears("a code used", [2]int64{annID, 0})
	w.call(ann, "POST", "/api/sign-out", nil).ok(nil)
	hears("signed out here alone")
}

// A full disk or a crash right after "sign out everywhere" must not leave a
// lost phone with its messages: the app is told again until it has heard.
func TestTheAppHearsOfASignOutLater(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read")
	tidy := func() {
		t.Helper()
		if err := door.Tidy(w.d); (err != nil) != (w.deaf != nil) {
			t.Fatalf("tidy: %v", err)
		}
	}
	tidy()
	w.ended, w.out = nil, nil
	number := w.sessions(bob)[0].ID
	w.deaf = errors.New("the disk is full")
	w.call(ann, "POST", "/api/people/"+itoa(bobID)+"/sign-out", nil).ok(nil)
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed") // signed out all the same
	tidy()
	if err := w.d.Close(); err != nil { // and the app starts anew
		t.Fatal(err)
	}
	w.open()
	w.deaf = nil
	for range 2 { // told once more, not twice
		tidy()
		if !slices.Equal(w.out, [][2]int64{{bobID, 0}}) || !slices.Equal(w.ended, []int64{number}) {
			t.Errorf("heard %v and %v, want %d and %d", w.out, w.ended, bobID, number)
		}
	}
	if n := door.Untold(w.d); n != 0 {
		t.Errorf("%d news still written down", n)
	}
	w.deaf = errors.New("never")
	w.call(ann, "POST", "/api/people/"+itoa(bobID)+"/sign-out", nil).ok(nil)
	tidy()
	w.later(8 * 24 * time.Hour)
	_ = door.Tidy(w.d)
	w.deaf = nil
	tidy()
	if n := door.Untold(w.d); n != 0 {
		t.Errorf("%d news still written down after a week", n)
	}
	if w.out = w.out[1:]; len(w.out) != 0 {
		t.Errorf("heard %v after a week", w.out)
	}
}

func TestHolders(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	_, bobID := w.add(ann, "bob", "titles.read")
	_, timID := w.add(ann, "tim", "titles.read")
	w.add(ann, "eve", "titles.edit")
	w.save(ann, timID, func(p *personEdit) { p.Off = true }).ok(nil)
	got, err := w.d.Holders(t.Context(), "titles.read")
	want := []int64{annID, bobID}
	slices.Sort(want)
	slices.Sort(got)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("holders %v, %v, want %v", got, err, want)
	}
}

// Typing in an open connection counts as use, standing open does not.
func TestUseInsideAConnection(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.typing = true
	w.endsWatch(ann, func() {
		for range 3 {
			w.later(29 * time.Minute)
			w.types()
			if err := door.Tidy(w.d); err != nil {
				t.Error(err)
			}
		}
		w.call(ann, "GET", "/api/me", nil).ok(nil)
		w.later(30 * time.Minute)
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
	})
}

// An agent works on while the phone that started it has no connection: the
// app says for the person that they are still there, until they sign out.
func TestAliveAfterTheConnectionHasGone(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.call(ann, "GET", "/api/titles", nil).ok(nil)
	for range 3 {
		w.later(29 * time.Minute)
		if err := w.d.Alive(w.kept); err != nil {
			t.Fatal(err)
		}
	}
	w.call(ann, "GET", "/api/me", nil).ok(nil)
	w.call(ann, "POST", "/api/sign-out", nil).ok(nil)
	if err := w.d.Alive(w.kept); err == nil {
		t.Error("alive after the sign-out")
	}
}

func TestAKeyIsUsedInsideAConnection(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, _ := w.key(ann, "k", words("titles.read"), nil)
	w.typing = true
	w.endsWatch(k, func() {
		w.later(20 * time.Minute)
		w.types()
		var l api.List[door.APIKey]
		w.call(server, "GET", "/api/keys", nil).ok(&l)
		if used := l.Items[0].Secrets[0].Used; used == nil || !used.Equal(w.now()) {
			t.Errorf("last used %v, now is %v", used, w.now())
		}
		w.call(server, "DELETE", "/api/keys/"+itoa(l.Items[0].ID), nil).ok(nil)
	})
}

// An open page hears that people and keys changed, if it may read them.
func TestOpenPagesHearOfPeopleAndKeys(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	all, _ := w.key(ann, "all", words("people.read"), words("keys.manage"))
	some, _ := w.key(ann, "some", words("titles.read"), nil)
	srv := httptest.NewServer(w.bare)
	t.Cleanup(srv.Close)
	listen := func(v visitor) *bufio.Scanner {
		ctx, stop := context.WithTimeout(t.Context(), time.Minute)
		t.Cleanup(stop)
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/changes", nil)
		r.Header.Set("Authorization", "Bearer "+v.key)
		res, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		lines := bufio.NewScanner(res.Body)
		for lines.Scan() && !strings.Contains(lines.Text(), "ready") {
		}
		return lines
	}
	hears := func(lines *bufio.Scanner, what string) bool {
		for lines.Scan() {
			if strings.Contains(lines.Text(), what) {
				return true
			}
		}
		return false
	}
	may, mayNot := listen(all), listen(some)
	w.add(ann, "bob")
	w.key(ann, "new", words("titles.read"), nil)
	if !hears(may, `"people"`) || !hears(may, `"keys"`) {
		t.Error("nobody told the page")
	}
	w.call(ann, "DELETE", "/api/keys/"+itoa(w.keyID(ann, "some")), nil).ok(nil) // ends its stream
	if hears(mayNot, `"people"`) {
		t.Error("told somebody who may not read people")
	}
}

func (w *world) keyID(v visitor, name string) int64 {
	w.t.Helper()
	var l api.List[door.APIKey]
	w.call(v, "GET", "/api/keys", nil).ok(&l)
	for _, k := range l.Items {
		if k.Name == name {
			return k.ID
		}
	}
	w.t.Fatalf("no key %s", name)
	return 0
}
