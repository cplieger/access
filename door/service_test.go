package door_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
	"github.com/cplieger/bolttable/v2/settings"
)

// idp is a login service with one person signed in.
func (w *world) idp(subject string, change func(*door.LoginService), o accesstest.IdPOptions) {
	w.t.Helper()
	o.Now, o.TLS, o.Subject = w.now, true, &subject
	if o.PreferredUsername == nil {
		o.PreferredUsername = &subject
	}
	p := accesstest.NewIdP(w.t, o)
	w.http = p.Client()
	w.setRules(server, func(r *door.SignInRules) {
		r.Service = door.LoginService{On: true, Name: "Our login", Issuer: p.Issuer(), ClientID: p.ClientID(), Secret: settings.NewSecret(p.ClientSecret()), NewPeopleHold: []string{}}
		if change != nil {
			change(&r.Service)
		}
	}).ok(nil)
}

func (w *world) noService() {
	w.t.Helper()
	w.setRules(server, func(r *door.SignInRules) { r.Service.On = false }).ok(nil)
}

// through takes the browser to the service and back.
func (w *world) through(v visitor, path string, body obj) *answer {
	w.t.Helper()
	var g door.ServiceGo
	var b any
	if body != nil {
		b = body
	}
	a := w.call(v, "POST", path, b).ok(&g)
	v.flow = a.flow
	return w.back(v, w.visit(g.URL))
}

// visit is the browser at the service: it answers where that sends it.
func (w *world) visit(at string) string {
	w.t.Helper()
	c := *w.http
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, _ := http.NewRequestWithContext(w.t.Context(), http.MethodGet, at, nil)
	res, err := c.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	res.Body.Close()
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || u.Host != "app.example" {
		w.t.Fatalf("the service sent the browser to %q", res.Header.Get("Location"))
	}
	return u.RequestURI()
}

func (w *world) back(v visitor, path string) *answer {
	w.t.Helper()
	return w.call(v, "GET", path, nil)
}

// fails wants the browser back on the start page with a code.
func (a *answer) fails(code string) {
	a.w.t.Helper()
	if a.to != "/?sign_in="+code || a.cookie != "" {
		a.w.t.Fatalf("%s led to %q with cookie %q, want %s", a.what, a.to, a.cookie, code)
	}
}

func (a *answer) arrives(to string) visitor {
	a.w.t.Helper()
	if a.to != to || a.cookie == "" {
		a.w.t.Fatalf("%s led to %q with cookie %q, want %q signed in", a.what, a.to, a.cookie, to)
	}
	return visitor{cookie: a.cookie}
}

const service = "/api/sign-in/service"

func TestJoiningWithTheLoginService(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob@service", nil, accesstest.IdPOptions{})
	w.through(visitor{}, service, obj{}).fails("not_known_here")

	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob", "holds": words("titles.read")}).ok(&made)
	w.call(visitor{}, "POST", service, obj{"name": "ann", "code": made.Code}).no("wrong_sign_in")
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code, "to": "/titles"}).arrives("/titles")
	if me := w.me(bob); me.Person != made.Person || !me.Service {
		t.Fatalf("joined as %+v", me)
	}
	w.call(visitor{}, "POST", service, obj{"name": "bob", "code": made.Code}).no("wrong_sign_in")
	bob = w.through(visitor{}, service, obj{}).arrives("/")
	w.call(bob, "GET", "/api/titles", nil).ok(nil)

	// One account of the service is one person here.
	w.call(ann, "POST", "/api/people", obj{"name": "tim"}).ok(&made)
	w.through(visitor{}, service, obj{"name": "tim", "code": made.Code}).fails("identity_taken")

	w.save(ann, w.me(bob).Person, func(p *personEdit) { p.Off = true }).ok(nil)
	w.through(visitor{}, service, obj{}).fails("not_known_here")
}

// The service's word for a name is worth nothing: an account of that name
// here belongs to somebody.
func TestNewPeopleFromTheLoginService(t *testing.T) {
	w := newWorld(t)
	w.first()
	let := func(s *door.LoginService) { s.NewPeople = true }
	ann := "ann"
	w.idp("somebody", let, accesstest.IdPOptions{PreferredUsername: &ann})
	w.through(visitor{}, service, obj{}).fails("name_taken")
	w.idp("eve", let, accesstest.IdPOptions{})
	eve := w.through(visitor{}, service, obj{}).arrives("/")
	if me := w.me(eve); me.Admin || me.Name != "eve" || strings.Join(me.Holds, " ") != "own.signin" {
		t.Errorf("a new person came with %+v", me)
	}
	w.call(eve, "GET", "/api/titles", nil).no("permission_needed")
}

// A group decides only who gets an account, and only the settings say what a
// new person may do.
func TestOnlyAGroupOfTheLoginServiceGetsAccounts(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	let := func(s *door.LoginService) {
		s.NewPeople, s.Group, s.NewPeopleHold = true, "titles", []string{"titles.read"}
	}
	for name, groups := range map[string]any{"none": nil, "others": []string{"titles2", "Titles"}, "no_list": 7} {
		w.idp(name, let, accesstest.IdPOptions{Groups: groups})
		w.through(visitor{}, service, obj{}).fails("not_known_here")
	}
	w.idp("eve", func(s *door.LoginService) { s.Group = "titles" }, accesstest.IdPOptions{Groups: []string{"titles"}})
	w.through(visitor{}, service, obj{}).fails("not_known_here") // new people are switched off
	w.idp("eve", let, accesstest.IdPOptions{Groups: []string{"staff", "titles"}})
	eve := w.through(visitor{}, service, obj{}).arrives("/")
	if me := w.me(eve); me.Admin || strings.Join(me.Holds, " ") != "own.signin titles.read" {
		t.Errorf("a new person came with %+v", me)
	}

	// Later the group is no longer asked, and what an admin took stays taken.
	w.save(ann, w.me(eve).Person, func(p *door.PersonEdit) { p.Holds = []string{} }).ok(nil)
	eve = w.through(visitor{}, service, obj{}).arrives("/")
	if me := w.me(eve); strings.Join(me.Holds, " ") != "own.signin" {
		t.Errorf("they came back with %+v", me)
	}
}

// Many services say the name and the groups only in their UserInfo answer.
func TestNewPeopleOfAServiceWithABareIDToken(t *testing.T) {
	w := newWorld(t)
	w.first()
	let := func(s *door.LoginService) { s.NewPeople, s.Group = true, "titles" }
	bare := map[string]any{"preferred_username": nil}
	w.idp("7", let, accesstest.IdPOptions{Claims: bare, UserInfo: map[string]any{"preferred_username": "eve", "groups": []string{"others"}}})
	w.through(visitor{}, service, obj{}).fails("not_known_here")
	w.idp("8", let, accesstest.IdPOptions{Claims: bare, UserInfo: map[string]any{"sub": "9", "preferred_username": "eve", "groups": []string{"titles"}}})
	w.through(visitor{}, service, obj{}).fails("login_service_failed")
	w.idp("10", let, accesstest.IdPOptions{Claims: bare, UserInfo: map[string]any{"preferred_username": "eve", "groups": []string{"titles"}}})
	if me := w.me(w.through(visitor{}, service, obj{}).arrives("/")); me.Name != "eve" {
		t.Errorf("came as %+v", me)
	}
}

func TestWhatNewPeopleMayHold(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.idp("eve", nil, accesstest.IdPOptions{})
	for name, code := range map[string]string{"titles.wipe": "is_grave", "nothing.such": "unknown_permission"} {
		w.setRules(server, func(r *door.SignInRules) {
			r.Service.NewPeople, r.Service.NewPeopleHold = true, []string{"titles.read", name}
		}).no("service.new_people_hold[1]:" + code)
	}

	// The next version of the app calls titles.edit grave.
	w.setRules(server, func(r *door.SignInRules) {
		r.Service.NewPeople, r.Service.NewPeopleHold = true, []string{"titles.edit", "titles.read"}
	}).ok(nil)
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.grown = true
	w.open()
	if me := w.me(w.through(visitor{}, service, obj{}).arrives("/")); strings.Join(me.Holds, " ") != "own.signin titles.read" {
		t.Errorf("a new person came with %+v", me)
	}
}

func TestConnectingOnesAccount(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, bobID := w.add(ann, "bob", "titles.read")
	w.idp("bob@service", nil, accesstest.IdPOptions{})
	first := visitor{cookie: w.signIn(visitor{}, "bob", password("bob"), "").ok(nil).cookie}
	w.call(first, "POST", "/api/me/service", nil).no("fresh_sign_in_needed")

	var g door.ServiceGo
	begun := w.call(bob, "POST", "/api/me/service", nil).ok(&g)
	way := w.visit(g.URL)
	w.back(visitor{cookie: ann.cookie, flow: begun.flow}, way).fails("login_service_failed") // another person's browser
	if a := w.through(bob, "/api/me/service", nil); a.to != "/" {
		t.Fatalf("connecting led to %q", a.to)
	}
	if me := w.me(w.through(visitor{}, service, obj{}).arrives("/")); me.Person != bobID {
		t.Errorf("signed in as %+v", me)
	}
	w.call(bob, "DELETE", "/api/me/service", nil).ok(nil)
	w.through(visitor{}, service, obj{}).fails("not_known_here")
}

// Somebody without a password proves themself again at the service, and
// cannot give that way up.
func TestFreshThroughTheLoginService(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.idp("bob", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob", "holds": words("people.manage people.admins")}).ok(&made)
	bob := w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	bob = w.through(bob, service, obj{}).arrives("/")
	w.call(bob, "GET", "/api/people/1", nil).no("permission_needed")
	w.call(bob, "DELETE", "/api/me/service", nil).no("fresh_sign_in_needed") // a recent sign-in, but not asked for again
	w.later(20 * time.Minute)
	bob = w.through(bob, service, obj{}).arrives("/") // the service lets them through on its old sign-in
	w.call(bob, "POST", "/api/people", obj{"name": "tim"}).no("fresh_sign_in_needed")
	w.call(bob, "DELETE", "/api/me/service", nil).no("fresh_sign_in_needed")
	bob = w.through(bob, service, obj{"again": true}).arrives("/")
	w.call(bob, "POST", "/api/people", obj{"name": "tim"}).ok(nil)
	bob = w.through(bob, service, obj{}).arrives("/") // an ordinary return takes nothing away
	w.call(bob, "DELETE", "/api/me/service", nil).no("last_way_in")

	var g door.ServiceGo // the ten minutes count from the proof at the service, not from the way back
	begun := w.call(bob, "POST", service, obj{"again": true}).ok(&g)
	way := w.visit(g.URL)
	w.later(6 * time.Minute)
	bob = w.back(visitor{cookie: bob.cookie, flow: begun.flow}, way).arrives("/")
	w.later(5 * time.Minute)
	w.call(bob, "POST", "/api/people", obj{"name": "tom"}).no("fresh_sign_in_needed")
	w.call(visitor{}, "POST", service, obj{"again": true}).no("login_service_failed")
	ann = visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}
	w.through(ann, service, obj{"again": true}).fails("login_service_failed") // the service knows this browser as bob
}

// A code for the password alone is no way around the second factor.
func TestACodeForThePasswordDoesNotConnect(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, id := w.add(ann, "bob")
	w.idp("eve", nil, accesstest.IdPOptions{})
	var made door.CodeMade
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/code", obj{}).ok(&made)
	w.call(visitor{}, "POST", service, obj{"name": "bob", "code": made.Code}).no("wrong_sign_in")
	w.call(ann, "POST", "/api/people/"+itoa(id)+"/code", obj{"second_factor": true}).ok(&made)
	w.through(visitor{}, service, obj{"name": "bob", "code": made.Code}).arrives("/")
	w.signIn(visitor{}, "bob", password("bob"), "").no("wrong_sign_in") // the code replaced it all
}

func TestOnlyTheLoginService(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob", "titles.read")
	w.idp("somebody", func(s *door.LoginService) { s.Only = true }, accesstest.IdPOptions{})
	w.signIn(visitor{}, "bob", password("bob"), "").no("use_login_service")
	w.call(bob, "GET", "/api/titles", nil).ok(nil) // who is in stays in
	w.signIn(visitor{}, "ann", password("ann"), "").ok(nil)
	var ways door.SignInWays
	w.call(visitor{}, "GET", "/api/sign-in", nil).ok(&ways)
	ways.Puzzle = ""
	if ways != (door.SignInWays{SetUp: true, Passkeys: true, Service: "Our login", ServiceOnly: true, PasswordMin: 15}) {
		t.Errorf("ways: %+v", ways)
	}
}

func TestAReturnIsTakenOnceAndByItsBrowser(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.idp("eve", func(s *door.LoginService) { s.NewPeople = true }, accesstest.IdPOptions{})
	var g door.ServiceGo
	begun := w.call(visitor{}, "POST", service, obj{}).ok(&g)
	way := w.visit(g.URL)
	w.back(visitor{}, way).fails("login_service_failed")
	w.back(visitor{flow: begun.flow}, way+"&session_state=x").arrives("/") // services add what they like
	w.back(visitor{flow: begun.flow}, way).fails("login_service_failed")

	begun = w.call(visitor{}, "POST", service, obj{}).ok(&g)
	w.back(visitor{flow: begun.flow}, w.visit(g.URL)+"&code=x").fails("login_service_failed") // twice
	w.call(visitor{}, "POST", service, obj{"to": "https://evil.example/"}).ok(&g)             // leads home instead
	if a := w.through(visitor{}, service, obj{"to": "https://evil.example/"}); a.to != "/" {
		t.Errorf("led to %q", a.to)
	}
}

func TestWithoutALoginService(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.call(visitor{}, "POST", service, obj{}).no("no_login_service")
	w.back(visitor{}, service+"/return?code=x&state=y").fails("no_login_service")
	down := func(r *door.SignInRules) {
		r.Service = door.LoginService{On: true, Name: "Down", Issuer: "https://127.0.0.1:1", ClientID: "x", Secret: settings.NewSecret("y"), NewPeopleHold: []string{}}
	}
	w.setRules(server, down).ok(nil) // it is asked at its first use
	w.call(visitor{}, "POST", service, obj{}).no("login_service_down")
	w.signIn(visitor{}, "ann", password("ann"), "").ok(nil)
}

// The first admin, and every other, must get in while the service is down.
func TestAnAdminNeedsTheirOwnSignIn(t *testing.T) {
	w := newWorld(t)
	var made door.CodeMade
	w.call(server, "POST", "/api/people/first", obj{"name": "ann"}).ok(&made)
	w.idp("ann@service", nil, accesstest.IdPOptions{})
	w.call(visitor{}, "POST", service, obj{"name": "ann", "code": made.Code}).no("admin_needs_own_sign_in")
	ann := w.join("ann", made.Code)
	ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
	w.through(ann, "/api/me/service", nil)
	if me := w.me(w.through(visitor{}, service, obj{}).arrives("/")); !me.Admin {
		t.Errorf("signed in as %+v", me)
	}
}

// A way back that fails leaves the browser as it was.
func TestAFailedReturnLeavesTheSession(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	bob, _ := w.add(ann, "bob", "titles.read")
	w.idp("bob@service", nil, accesstest.IdPOptions{})
	again := func() { bob.cookie = w.signIn(bob, "bob", password("bob"), "").ok(nil).cookie }

	again()
	var g door.ServiceGo
	begun := w.call(bob, "POST", "/api/me/service", nil).ok(&g)
	way := w.visit(g.URL)
	again() // another proof is not the one it was begun with
	w.back(visitor{cookie: bob.cookie, flow: begun.flow}, way).fails("login_service_failed")
	w.call(bob, "GET", "/api/me", nil).ok(nil)

	w.later(9 * time.Minute)
	begun = w.call(bob, "POST", "/api/me/service", nil).ok(&g)
	way = w.visit(g.URL)
	w.later(2 * time.Minute) // the proof is older than ten minutes now
	w.back(visitor{cookie: bob.cookie, flow: begun.flow}, way).fails("fresh_sign_in_needed")

	again()
	begun = w.call(bob, "POST", "/api/me/service", nil).ok(&g)
	way = w.visit(g.URL)
	w.later(20 * time.Minute) // it took too long
	w.back(visitor{cookie: bob.cookie, flow: begun.flow}, way).fails("login_service_failed")

	again()
	begun = w.call(bob, "POST", "/api/me/service", nil).ok(&g)
	way = w.visit(g.URL)
	w.idp("bob@service", nil, accesstest.IdPOptions{}) // another service meanwhile
	w.back(visitor{cookie: bob.cookie, flow: begun.flow}, way).fails("login_service_failed")
}

// An admin who takes the login service away takes it away at once, also for
// whoever is on the way.
func TestAServiceTakenAwayLetsNobodyIn(t *testing.T) {
	w := newWorld(t)
	w.first()
	w.idp("eve", func(s *door.LoginService) { s.NewPeople = true }, accesstest.IdPOptions{})
	w.midway = func() {
		w.noService()
	}
	w.through(visitor{}, service, obj{}).fails("login_service_failed")
	if w.midway != nil {
		t.Error("the service was never asked")
	}
}
