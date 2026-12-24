package door_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/cplieger/access/door"
	"github.com/cplieger/access/puzzle"
)

// A browser nobody signed in with yet has to do some work before a password
// is looked at, whoever the name belongs to.
func TestAnUnknownBrowserSolvesAPuzzle(t *testing.T) {
	w := newWorld(t)
	w.first()
	try := func(v visitor, name, pass, solved string) *answer {
		t.Helper()
		return w.send(v, http.MethodPost, "/api/sign-in", obj{"name": name, "password": pass, "puzzle": solved})
	}
	task := func(a *answer) string {
		t.Helper()
		a.ok(nil)
		if a.In || !slices.Equal(a.Needed, []door.SignInNeed{door.NeedPuzzle}) || a.Puzzle == "" {
			t.Fatalf("want a puzzle and nothing else, got %s", a.raw)
		}
		return a.Puzzle
	}

	var ways door.SignInWays
	w.call(visitor{}, http.MethodGet, "/api/sign-in", nil).ok(&ways)
	solved, err := puzzle.Solve(t.Context(), ways.Puzzle) // the work itself, once
	if err != nil {
		t.Fatal(err)
	}
	a := try(visitor{}, "ann", password("ann"), solved)
	needs(t, a.ok(nil), door.NeedSecondFactor)
	if a.Puzzle == "" {
		t.Error("the next step brings no puzzle")
	}
	task(try(visitor{}, "ann", password("ann"), solved)) // it counts once
	task(try(visitor{}, "ann", password("ann"), "nonsense"))

	// Right or wrong, known or not, a name makes no difference before it.
	for _, name := range []string{"ann", "nobody", "\u202e"} {
		first := task(try(visitor{}, name, "a wrong password", ""))
		try(visitor{}, name, "a wrong password", door.Answer(w.d, first)).no("wrong_sign_in")
	}
	for range 20 { // and none of these is a try that counts
		task(try(visitor{}, "ann", "a wrong password", ""))
	}
	needs(t, try(visitor{}, "ann", password("ann"), door.Answer(w.d, a.Puzzle)).ok(nil), door.NeedSecondFactor)
}

func TestAKnownBrowserAndACodeNeedNoPuzzle(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, bobID := w.add(ann, "bob")
	sent := func(v visitor, b obj) *answer { return w.send(v, http.MethodPost, "/api/sign-in", b).ok(nil) }

	known := visitor{browser: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).browser}
	needs(t, sent(known, obj{"name": "Ann", "password": password("ann")}), door.NeedSecondFactor)
	needs(t, sent(known, obj{"name": "bob", "password": password("bob")}), door.NeedPuzzle) // known for ann alone
	var ways door.SignInWays
	w.call(known, http.MethodGet, "/api/sign-in", nil).ok(&ways)
	if ways.Puzzle != "" {
		t.Error("a known browser is given work")
	}

	var made door.CodeMade
	w.call(server, http.MethodPost, "/api/people/"+itoa(bobID)+"/code", obj{}).ok(&made)
	needs(t, sent(visitor{}, obj{"name": "bob", "password": made.Code}), door.NeedNewPassword, door.NeedSecondFactor)

	// A changed sign-in makes every browser unknown.
	w.call(ann, http.MethodPut, "/api/me/password", obj{"password": password("ann two")}).ok(nil)
	needs(t, sent(known, obj{"name": "ann", "password": password("ann two")}), door.NeedPuzzle)
}
