package door_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/door"
	"github.com/cplieger/go/api"
)

func (w *world) holds(v visitor) []string {
	w.t.Helper()
	var me door.Me
	w.call(v, "GET", "/api/me", nil).ok(&me)
	return me.Holds
}

func (w *world) log() []string {
	w.t.Helper()
	var l api.List[door.LogLine]
	w.call(server, "GET", "/api/log?limit=200", nil).ok(&l)
	var out []string
	for _, e := range l.Items {
		out = append(out, e.What)
	}
	return out
}

func TestAFreshAppAnswersNothingButTheFirstStart(t *testing.T) {
	w := newWorld(t)
	w.call(visitor{}, "GET", "/api/titles", nil).no("not_set_up")
	w.call(visitor{key: "trial_00"}, "POST", "/api/people/first", obj{"name": "eve"}).no("not_set_up")
	w.signIn(visitor{}, "ann", "anything at all, long", "").no("wrong_sign_in")

	ann, _ := w.first()
	if !slices.Contains(w.holds(ann), "titles.wipe") {
		t.Error("the first person is no admin")
	}
	w.call(server, "POST", "/api/people/first", obj{"name": "eve"}).no("already_set_up")
	w.call(ann, "POST", "/api/people/first", obj{"name": "eve"}).no("already_set_up")
}

func TestAccountsSurviveARestart(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, _ := w.key(ann, "k", words("titles.read"), nil)
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	w.call(ann, "GET", "/api/titles", nil).ok(nil)
	w.call(k, "GET", "/api/titles", nil).ok(nil)
	w.signIn(visitor{}, "ann", password("ann"), "").ok(nil)
}

func TestACodeWorksOnceForItsPersonAndADay(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var made door.CodeMade
	add := func(name string) string {
		w.call(ann, "POST", "/api/people", obj{"name": name}).ok(&made)
		return made.Code
	}
	code := add("bob")
	w.signIn(visitor{}, "ann", code, "somebody else's new password").no("wrong_sign_in")
	a := w.signIn(visitor{}, "bob", code, "").ok(nil)
	if a.In || !slices.Equal(a.Needed, []door.SignInNeed{door.NeedNewPassword, door.NeedNewSecondFactor}) {
		t.Fatalf("a code alone: %+v", a)
	}
	w.signIn(visitor{}, "bob", code, "short").no("new_password:too_short")
	w.signIn(visitor{}, "bob", strings.ToLower(strings.ReplaceAll(code, "-", " ")), password("bob")).ok(nil)
	w.signIn(visitor{}, "bob", code, password("eve")).no("wrong_sign_in")

	code = add("tim")
	w.call(server, "POST", "/api/people/"+itoa(made.Person)+"/code", obj{}).ok(nil)
	w.signIn(visitor{}, "tim", code, password("tim")).no("wrong_sign_in") // the newer one counts

	code = add("tom")
	w.later(24 * time.Hour)
	w.signIn(visitor{}, "tom", code, password("tom")).no("wrong_sign_in")
}

// A code is worth nothing once its maker could not make it any more.
func TestACodeDiesWithItsMakersRights(t *testing.T) {
	for name, stop := range map[string]func(w *world, ann visitor, mia, key, bob int64){
		"maker switched off": func(w *world, ann visitor, mia, _, _ int64) {
			w.save(ann, mia, func(p *personEdit) { p.Off = true }).ok(nil)
		},
		"maker removed": func(w *world, ann visitor, mia, key, _ int64) {
			w.call(ann, "POST", "/api/people/"+itoa(mia)+"/remove", obj{"keys": []obj{{"key": key, "then": "ends"}}}).ok(nil)
		},
		"maker lost the right": func(w *world, ann visitor, mia, _, _ int64) {
			w.save(ann, mia, func(p *personEdit) { p.Holds = []string{"titles.read"} }).ok(nil)
		},
		"key withdrawn": func(w *world, ann visitor, _, key, _ int64) {
			w.call(ann, "DELETE", "/api/keys/"+itoa(key), nil).ok(nil)
		},
		"key ended": func(w *world, _ visitor, _, _, _ int64) { w.later(time.Hour) },
		"person became stronger": func(w *world, ann visitor, _, _, bob int64) {
			w.save(ann, bob, func(p *personEdit) { p.Admin = true }).ok(nil)
		},
		"person switched off": func(w *world, ann visitor, _, _, bob int64) {
			w.save(ann, bob, func(p *personEdit) { p.Off = true }).ok(nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			ann, _ := w.first()
			mia, miaID := w.add(ann, "mia", "people.manage", "keys.make", "titles.read")
			k, keyID := w.key(mia, "k", words("titles.read"), words("people.manage"), "ends", w.now().Add(time.Hour))
			var made door.CodeMade
			w.call(k, "POST", "/api/people", obj{"name": "bob", "holds": words("titles.read")}).ok(&made)
			stop(w, ann, miaID, keyID, made.Person)
			w.signIn(visitor{}, "bob", made.Code, password("bob")).no("wrong_sign_in")
		})
	}
}

func TestSignInRefusals(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, id := w.add(ann, "bob", "titles.read")
	w.signIn(visitor{}, "bob", password("ann"), "").no("wrong_sign_in")
	w.signIn(visitor{}, "nobody", password("bob"), "").no("wrong_sign_in")
	w.signIn(visitor{}, "bob", password("bob"), "another new password").no("new_password:not_wanted")
	w.signIn(visitor{}, "BOB", password("bob"), "").ok(nil)
	w.signIn(visitor{plain: true}, "bob", password("bob"), "").no("encryption_needed")
	w.call(ann, "POST", "/api/people", obj{"name": "Bob"}).no("name_taken")
	w.call(ann, "POST", "/api/people", obj{"name": "tom"}).ok(nil)
	w.signIn(visitor{}, "tom", "a password nobody chose", "").no("wrong_sign_in") // not joined

	w.save(ann, id, func(p *personEdit) { p.Off = true }).ok(nil)
	w.signIn(visitor{}, "bob", password("bob"), "").no("wrong_sign_in")
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed")
	var made door.CodeMade
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	w.signIn(visitor{}, "bob", made.Code, password("bob")).no("wrong_sign_in")
	w.signIn(visitor{}, "bob", password("bob"), "another new password").no("wrong_sign_in") // not: right, but switched off
	w.save(ann, id, func(p *personEdit) { p.Off = false }).ok(nil)
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed") // the old session stays ended
	w.signIn(visitor{}, "bob", password("bob"), "").ok(nil)
}

func TestSessionsEnd(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	old := ann
	ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
	w.call(old, "GET", "/api/me", nil).no("sign_in_needed") // signing in again replaced it

	alive := func(within time.Duration) {
		t.Helper()
		var s door.Still
		w.call(ann, "POST", "/api/me/alive", nil).ok(&s)
		if s.Ends == nil || !s.Ends.Equal(w.now().Add(within)) || !w.me(ann).SignInEnds.Equal(*s.Ends) {
			t.Fatalf("it ends at %v, now is %v, want %v later", s.Ends, w.now(), within)
		}
	}
	w.later(29 * time.Minute)
	alive(30 * time.Minute)
	w.later(29 * time.Minute)
	w.call(ann, "GET", "/api/titles", nil).ok(nil)
	w.call(ann, "DELETE", "/api/titles", nil).ok(nil) // a call says nothing about who is there
	w.later(time.Minute)
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
	w.call(ann, "POST", "/api/me/alive", nil).no("sign_in_needed")

	ann.cookie = w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie
	w.from = "192.168.1.7"
	w.setRules(server, func(r *door.SignInRules) { r.Networks, r.LongestDays = []string{"192.168.1.0/24"}, 2 }).ok(nil)
	w.later(29 * time.Minute)
	alive(12 * time.Hour)
	for range 3 { // used without a break, it still ends after the longest time
		w.later(11 * time.Hour)
		alive(12 * time.Hour)
	}
	w.later(11 * time.Hour)
	alive(3*time.Hour + 31*time.Minute)
	w.later(4 * time.Hour)
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
}

// A change that decides who gets in asks for the sign-in once more, also
// right after signing in; then ten minutes of peace. Reading never asks.
func TestSensitiveChangesAskOnceInTenMinutes(t *testing.T) {
	w := newWorld(t)
	w.first()
	ann := visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}
	n := 0
	change := func() *answer {
		n++
		return w.call(ann, "POST", "/api/people", obj{"name": "bob" + itoa(int64(n))})
	}
	change().no("fresh_sign_in_needed")
	if me := w.me(ann); me.FreshUntil != nil {
		t.Errorf("fresh until %v without a second sign-in", me.FreshUntil)
	}
	w.call(ann, "GET", "/api/keys", nil).ok(nil)
	w.checks = "keys.manage"
	w.call(ann, "GET", "/api/titles", nil).no("fresh_sign_in_needed") // the app asked for it by itself
	w.checks = ""
	w.call(ann, "DELETE", "/api/titles", nil).ok(nil) // grave, not fresh
	ann = w.again(ann, "ann")
	until := w.now().Add(10 * time.Minute)
	if me := w.me(ann); me.FreshUntil == nil || !me.FreshUntil.Equal(until) {
		t.Errorf("fresh until %v, want %v", me.FreshUntil, until)
	}
	change().ok(nil)
	w.call(ann, "PUT", "/api/me/password", obj{"password": password("ann two")}).ok(nil)
	w.call(ann, "POST", "/api/me/recovery-code", nil).ok(nil) // one's own sign-in too
	w.later(5 * time.Minute)
	w.call(ann, "POST", "/api/me/alive", nil).ok(nil) // being there proves nothing
	w.later(5*time.Minute - time.Second)
	change().ok(nil)
	w.later(time.Second)
	change().no("fresh_sign_in_needed")
	w.call(ann, "POST", "/api/me/recovery-code", nil).no("fresh_sign_in_needed")
}

func TestChangingOnesPasswordEndsTheOtherSessionsAndCodes(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	other := visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	change := func(pass string) *answer { return w.call(ann, "PUT", "/api/me/password", obj{"password": pass}) }
	change("ann").no("password:too_short")
	change(password("somebody new")).ok(nil)
	w.call(ann, "GET", "/api/me", nil).ok(nil)
	w.call(other, "GET", "/api/me", nil).no("sign_in_needed")
	w.signIn(visitor{}, "ann", made.Code, password("eve")).no("wrong_sign_in")
	w.signIn(visitor{}, "ann", password("ann"), "").no("wrong_sign_in")
	w.signIn(visitor{}, "ann", password("somebody new"), "").ok(nil)
}

// Over the calls: nobody gives what they lack, nor touches somebody stronger.
// Package rights tries every combination; this shows that the calls ask it.
func TestTheCallsKeepToTheRights(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	mia, miaID := w.add(ann, "mia", "people.manage", "people.recover", "keys.make", "keys.manage", "titles.read")
	_, bobID := w.add(ann, "bob", "titles.edit")
	_, timID := w.add(ann, "tim", "titles.read")

	w.call(mia, "POST", "/api/people", obj{"name": "eve", "holds": words("titles.edit")}).no("more_than_you_hold")
	w.call(mia, "POST", "/api/people", obj{"name": "eve", "holds": words("people.manage")}).no("more_than_you_hold")
	w.call(mia, "POST", "/api/people", obj{"name": "eve", "admin": true}).no("more_than_you_hold")
	w.call(ann, "POST", "/api/people", obj{"name": "eve", "holds": words("titles.gone")}).no("holds[0]:unknown_permission")
	for _, id := range []int64{annID, bobID, miaID} {
		w.save(mia, id, func(p *personEdit) { p.Holds, p.Admin = []string{}, false }).no("more_than_you_hold")
		w.call(mia, "POST", "/api/people/"+itoa(id)+"/remove", obj{}).no("more_than_you_hold")
		w.call(mia, "POST", "/api/people/"+itoa(id)+"/code", obj{}).no("more_than_you_hold")
	}
	w.save(mia, timID, func(p *personEdit) { p.Holds = append(p.Holds, "titles.edit") }).no("more_than_you_hold")
	w.save(mia, timID, func(p *personEdit) { p.Shown = "Tim T." }).ok(nil)
	_, annKey := w.key(ann, "k", words("titles.read"), nil)
	w.call(mia, "DELETE", "/api/keys/"+itoa(annKey), nil).no("more_than_you_hold")
	w.call(mia, "DELETE", "/api/me/keys/"+itoa(annKey), nil).no("no_such_key")
	w.call(mia, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.edit")}).no("more_than_you_hold")
	w.call(mia, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.read"), "person": annID}).no("person:not_yours")
}

// Somebody else's session in the same browser proves nothing about the
// person who signs in, nor does an old proof.
func TestOnlyOnesOwnSecondSignInOpensOnesSignIn(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob", "titles.read")
	change := func(v visitor) *answer {
		return w.call(v, "PUT", "/api/me/password", obj{"password": password("somebody new")})
	}
	v := visitor{cookie: w.signIn(bob, "ann", password("ann"), "").ok(nil).cookie}
	w.call(bob, "GET", "/api/me", nil).no("sign_in_needed") // one browser, one session
	change(v).no("fresh_sign_in_needed")
	v.cookie = w.signIn(v, "ann", password("ann"), "").ok(nil).cookie
	w.later(10 * time.Minute)
	change(v).no("fresh_sign_in_needed")
}

func TestASaveNeedsWhatWasRead(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, id := w.add(ann, "bob", "titles.read")
	p := w.person(id)
	w.save(ann, id, func(p *personEdit) { p.Off = true }).ok(nil)
	w.call(ann, "PUT", "/api/people/"+itoa(id), p.PersonEdit, "If-Match", `"`+p.Tag()+`"`).no("changed")
	if !w.person(id).Off {
		t.Error("a save on an old reading switched somebody on again")
	}
}

func TestTheLastAdminStays(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	for name, by := range map[string]visitor{"ann": ann, "server": server} {
		w.save(by, id, func(p *personEdit) { p.Admin = false }).no("last_admin")
		w.save(by, id, func(p *personEdit) { p.Off = true }).no("last_admin")
		w.call(by, "POST", "/api/people/"+itoa(id)+"/remove", obj{}).no("last_admin")
		_ = name
	}
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "ada", "admin": true}).ok(&made)
	w.save(ann, id, func(p *personEdit) { p.Off = true }).no("last_admin") // ada has not joined
	ada := w.join("ada", made.Code)
	w.call(ada, "POST", "/api/people/"+itoa(id)+"/remove", obj{}).ok(nil)
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed")
}

func TestKeysAreMadeByName(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.call(ann, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.wipe")}).no("holds[0]:is_grave")
	w.call(ann, "POST", "/api/keys", obj{"name": "x", "grave": words("titles.read")}).no("grave[0]:is_not_grave")
	w.call(ann, "POST", "/api/keys", obj{"name": "x", "grave": words("own.signin")}).no("grave[0]:not_for_keys")
	w.call(ann, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.read"), "ends": w.now()}).no("ends:in_the_past")
	w.call(ann, "POST", "/api/keys", obj{"name": "x"}).no("holds:holds_nothing")
	w.call(server, "POST", "/api/keys", obj{"name": "x", "holds": words(""), "grave": words("")}).no("holds:holds_nothing")

	bob, bobID := w.add(ann, "bob", "titles.read", "titles.edit", "keys.make")
	k, _ := w.key(bob, "k", words("titles.read titles.edit"), nil)
	w.call(bob, "POST", "/api/keys", obj{"name": "k", "holds": words("titles.read")}).no("name_taken")
	w.call(ann, "POST", "/api/keys", obj{"name": "k", "holds": words("titles.read")}).no("name_taken") // once in the whole app
	w.call(server, "POST", "/api/keys", obj{"name": "x", "grave": words("titles.wipe"), "person": bobID}).no("more_than_you_hold")
	w.save(ann, bobID, func(p *personEdit) { p.Holds = []string{"titles.edit"} }).ok(nil)
	if got := w.holds(k); !slices.Equal(got, words("titles.edit")) {
		t.Errorf("a key holds %v after its person lost titles.read", got)
	}
	if got := w.holds(w.mustKey(ann, "admin's", "titles.read")); !slices.Equal(got, words("titles.read")) {
		t.Errorf("a key of an admin holds %v", got)
	}
}

func (w *world) mustKey(by visitor, name, holds string) visitor {
	w.t.Helper()
	v, _ := w.key(by, name, words(holds), nil)
	return v
}

func TestKeysOfKeys(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	ends := w.now().Add(time.Hour)
	top, topID := w.key(ann, "top", words("titles.read"), words("keys.make people.manage"), "ends", ends)
	w.call(top, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.edit")}).no("more_than_you_hold")
	w.call(top, "POST", "/api/keys", obj{"name": "x", "holds": words("titles.read"), "ends": ends.Add(time.Second)}).no("ends:after_the_key_that_makes_it")
	mid, _ := w.key(top, "mid", words("titles.read"), words("keys.make"))
	low, lowID := w.key(mid, "low", words("titles.read"), nil)
	aside, asideID := w.key(ann, "aside", words("titles.read"), nil)
	var made door.CodeMade
	w.call(top, "POST", "/api/people", obj{"name": "bob"}).ok(&made)

	var l api.List[door.APIKey]
	w.call(mid, "GET", "/api/me/keys", nil).ok(&l)
	if len(l.Items) != 2 {
		t.Errorf("a key sees %d keys, want itself and the one it made", len(l.Items))
	}
	for _, k := range l.Items {
		if k.Ends == nil || !k.Ends.Equal(ends) {
			t.Errorf("%s ends %v, not with the key above", k.Name, k.Ends)
		}
	}
	w.call(low, "DELETE", "/api/me/keys/"+itoa(topID), nil).no("no_such_key")
	w.call(top, "DELETE", "/api/me/keys/"+itoa(asideID), nil).no("no_such_key")

	var gone door.APIKeyEnd
	w.call(ann, "DELETE", "/api/me/keys/"+itoa(topID), nil).ok(&gone)
	if len(gone.Keys) != 3 || !slices.Contains(gone.Keys, lowID) || !slices.Equal(gone.People, []int64{made.Person}) {
		t.Errorf("went with the key: %+v", gone)
	}
	for _, k := range []visitor{top, mid, low} {
		w.call(k, "GET", "/api/me", nil).no("sign_in_needed")
	}
	w.call(aside, "GET", "/api/titles", nil).ok(nil)
}

func TestNothingOfARemovedPersonStays(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, id := w.add(ann, "bob", "titles.read", "keys.make")
	k, key := w.key(bob, "k", words("titles.read"), nil)
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/remove", obj{"keys": []obj{{"key": key, "then": "ends"}}}).ok(nil)
	w.call(k, "GET", "/api/titles", nil).no("sign_in_needed")
	var l api.List[door.APIKey]
	w.call(ann, "GET", "/api/keys", nil).ok(&l)
	if len(l.Items) != 0 {
		t.Errorf("keys left: %+v", l.Items)
	}
}

// What has ended by itself goes: its connections, its row, its name.
func TestWhatEndedIsTidiedUp(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, id := w.key(ann, "k", words("titles.read"), nil, "ends", w.now().Add(20*time.Minute))
	w.endsWatch(k, func() {
		w.later(20 * time.Minute)
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
	})
	w.call(ann, "DELETE", "/api/me/keys/"+itoa(id), nil).no("no_such_key")
	ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
	w.key(ann, "k", words("titles.read"), nil)
	if log := w.log(); !slices.Contains(log, "key.ended") {
		t.Errorf("log %v does not say that the key ended", log)
	}
	w.endsWatch(ann, func() {
		w.later(30 * time.Minute)
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
	})
}

// A refused save ends nobody's connection.
func TestARefusedSaveEndsNothing(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	w.endsWatch(ann, func() {
		w.save(ann, id, func(p *personEdit) { p.Off = true }).no("last_admin")
		if n := door.Living(w.d); n != 1 {
			t.Errorf("%d credentials have a living context, want 1", n)
		}
		w.call(ann, "POST", "/api/sign-out", nil).ok(nil)
	})
}

func TestAnAppLearnsWhoIsBehindACall(t *testing.T) {
	w := newWorld(t)
	ann, id := w.first()
	k, _ := w.key(ann, "k", words("titles.read"), nil)
	for who, v := range map[string]struct {
		visitor
		id int64
	}{"person": {ann, id}, "key": {k, id}, "server": {server, 0}} {
		w.asker = -1
		w.call(v.visitor, "GET", "/api/titles", nil).ok(nil)
		if w.asker != v.id {
			t.Errorf("%s: person %d, want %d", who, w.asker, v.id)
		}
	}
}

func TestKeysEndByThemselves(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	k, _ := w.key(ann, "k", words("titles.read"), nil, "ends", w.now().Add(time.Hour))
	w.later(time.Hour - time.Second)
	w.call(k, "GET", "/api/titles", nil).ok(nil)
	w.later(time.Second)
	w.call(k, "GET", "/api/titles", nil).no("sign_in_needed")
}

// An open connection ends with the credential and with any change of rights.
func TestOpenConnectionsEnd(t *testing.T) {
	for name, stop := range map[string]func(w *world, ann, bob visitor, bobID, key int64){
		"signed out": func(w *world, _, bob visitor, _, _ int64) { w.call(bob, "POST", "/api/sign-out", nil).ok(nil) },
		"rights less": func(w *world, ann, _ visitor, id, _ int64) {
			w.save(ann, id, func(p *personEdit) { p.Holds = []string{} }).ok(nil)
		},
		"removed": func(w *world, ann, _ visitor, id, _ int64) {
			w.call(ann, "POST", "/api/people/"+itoa(id)+"/remove", obj{}).ok(nil)
		},
		"new code used": func(w *world, ann, _ visitor, id, _ int64) {
			var made door.CodeMade
			w.call(ann, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
			w.join("bob", made.Code)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			ann, _ := w.first()
			bob, id := w.add(ann, "bob", "titles.read")
			w.endsWatch(bob, func() { stop(w, ann, bob, id, 0) })
		})
	}
	t.Run("key withdrawn", func(t *testing.T) {
		w := newWorld(t)
		ann, _ := w.first()
		k, id := w.key(ann, "k", words("titles.read"), nil)
		w.endsWatch(k, func() { w.call(ann, "DELETE", "/api/keys/"+itoa(id), nil).ok(nil) })
	})
}

// types makes the open connection count as use.
func (w *world) types() {
	w.t.Helper()
	select {
	case w.typed <- struct{}{}:
	case <-time.After(5 * time.Second):
		w.t.Fatal("the connection has ended")
	}
	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		w.t.Fatal("the connection was not heard")
	}
}

func (w *world) endsWatch(v visitor, stop func()) {
	w.t.Helper()
	done := make(chan *answer, 1)
	go func() { done <- w.call(v, "GET", "/api/watch", nil) }()
	select {
	case <-w.started:
	case a := <-done:
		w.t.Fatalf("not even begun: %s", a.raw)
	}
	select {
	case a := <-done:
		w.t.Fatalf("ended too early: %s", a.raw)
	case <-time.After(20 * time.Millisecond):
	}
	stop()
	select {
	case a := <-done:
		a.no("sign_in_needed")
	case <-time.After(5 * time.Second):
		w.t.Fatal("the connection stayed open")
	}
}

func TestTheLogSaysWhoDidWhat(t *testing.T) {
	w := newWorld(t)
	ann, annID := w.first()
	k, keyID := w.key(ann, "robot", nil, words("people.manage"))
	var made door.CodeMade
	w.call(k, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	w.call(k, "POST", "/api/people", obj{"name": "bob"}).no("name_taken") // a refused save leaves no line
	want := words("person.added key.made signed_in.password signed_in.code second_factor.added person.added")
	if got := w.log(); !slices.Equal(got, want) {
		t.Errorf("log %v, want %v", got, want)
	}
	var l api.List[door.LogLine]
	w.call(ann, "GET", "/api/log?limit=1", nil).ok(&l)
	if e := l.Items[0]; e.By != (door.Maker{Person: annID, Key: keyID}) || e.Person != made.Person || e.Name != "bob" {
		t.Errorf("newest line %+v", e)
	}
	w.call(ann, "GET", "/api/log?limit=5&next="+*l.Next, nil).ok(&l)
	if len(l.Items) != 5 || l.Items[0].What != "key.made" || l.Next != nil {
		t.Errorf("the page after the newest: %+v", l)
	}
	if by := l.Items[4].By; by != (door.Maker{}) {
		t.Errorf("the first person was made by %+v, want the server", by)
	}
}

func TestPermissionsSayWhatYouMayGive(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	mia, _ := w.add(ann, "mia", "people.manage", "keys.make", "titles.read")
	give := func(v visitor) (people, keys []string) {
		var l door.PermissionList
		w.call(v, "GET", "/api/permissions", nil).ok(&l)
		for _, p := range l.Items {
			if p.GivePeople {
				people = append(people, p.Name)
			}
			if p.GiveKeys {
				keys = append(keys, p.Name)
			}
		}
		return people, keys
	}
	p, k := give(mia)
	if !slices.Equal(p, words("titles.read")) || !slices.Equal(k, words("people.manage keys.make titles.read")) {
		t.Errorf("mia may give people %v, keys %v", p, k)
	}
	if p, k = give(ann); slices.Contains(p, "own.signin") || slices.Contains(k, "own.signin") || len(p) != len(k) || len(p) < 10 {
		t.Errorf("an admin may give people %v, keys %v", p, k)
	}
}
