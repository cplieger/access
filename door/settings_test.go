package door_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
	"github.com/cplieger/bolttable/v2/settings"
	"github.com/cplieger/go/core/sealed"
)

const rules = "/api/settings/sign-in"

func (w *world) rules(v visitor) (r door.SignInRulesRead) {
	w.t.Helper()
	w.call(v, "GET", rules, nil).ok(&r)
	return r
}

func (w *world) setRules(v visitor, edit func(*door.SignInRules)) *answer {
	w.t.Helper()
	r := w.rules(server)
	edit(&r.SignInRules)
	return w.call(v, "PUT", rules, r.SignInRules, "If-Match", `"`+r.Tag()+`"`)
}

func TestTheSecondFactorSwitch(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	if r := w.rules(ann); !r.SecondFactor || r.IdleThere != 720 || r.IdleElsewhere != 30 || r.LongestDays != 7 {
		t.Fatalf("at the start: %+v", r)
	}
	w.setRules(ann, func(r *door.SignInRules) { r.SecondFactor = false }).ok(nil)
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	if !w.step(obj{"name": "bob", "password": made.Code, "new_password": password("bob")}).ok(nil).In {
		t.Error("a second factor is still asked of somebody new")
	}
	needs(t, w.step(obj{"name": "ann", "password": password("ann")}), door.NeedSecondFactor) // whoever has one keeps it
	ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie
	w.call(ann, "DELETE", "/api/me/authenticator", nil).ok(nil)
	if !w.step(obj{"name": "ann", "password": password("ann")}).ok(nil).In {
		t.Error("the removed app is still asked for")
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	w.setRules(server, func(r *door.SignInRules) {
		if r.SecondFactor {
			t.Error("the switch did not survive a restart")
		}
		r.SecondFactor = true
	}).ok(nil)
	needs(t, w.step(obj{"name": "bob", "password": password("bob")}), door.NeedNewSecondFactor)
}

func TestNamedNetworks(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	for _, bad := range []string{"0.0.0.0/0", "::/0", "192.168.1.7/24", "home"} {
		w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{bad} }).no("networks[0]:no_network")
	}
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"192.168.1.0/24", "8.8.8.0/24"} }).ok(nil)
	if r := w.rules(server); len(r.Public) != 1 || r.Public[0] != "8.8.8.0/24" {
		t.Errorf("not private: %v", r.Public)
	}
	home := func(method, path string, body any) *answer {
		w.from = "192.168.1.7"
		defer func() { w.from = "" }()
		return w.call(ann, method, path, body)
	}
	w.setRules(server, func(r *door.SignInRules) { r.IdleThere = 29 }).no("idle_there:shorter_than_elsewhere")
	home("POST", "/api/me/alive", nil).ok(nil) // within a minute of the sign-in: nothing is saved
	w.later(29 * time.Minute)
	home("POST", "/api/me/alive", nil).ok(nil)
	w.later(11 * time.Hour)
	w.call(ann, "GET", "/api/me", nil).no("sign_in_needed") // the shorter time holds away from home at once
	home("GET", "/api/me", nil).ok(nil)                     // and that ends nothing at home
	home("PUT", "/api/me/password", obj{"password": password("new ann")}).no("fresh_sign_in_needed")
	var r door.SignInRulesRead
	home("GET", rules, nil).ok(&r)
	if r.Here != "192.168.1.0/24" {
		t.Errorf("here is %q", r.Here)
	}
	home("POST", "/api/me/alive", nil).ok(nil)
	w.later(29 * time.Minute)
	w.call(ann, "POST", "/api/me/alive", nil).ok(nil) // last used away from home: the shorter time, also when back
	w.later(30 * time.Minute)
	home("GET", "/api/me", nil).no("sign_in_needed")
}

// An app behind a proxy it was not told about sees no addresses. The shorter
// time is right then, and the log says once why.
func TestTheLogSaysThatAddressesAreHidden(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	said := func() int { return strings.Count(w.logged.String(), "cannot tell where a request comes from") }
	w.me(ann)
	if said() != 0 {
		t.Error("said although no network is named")
	}
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"192.168.1.0/24"} }).ok(nil)
	w.from = "10.0.0.1"
	w.me(ann)
	if said() != 0 {
		t.Error("said although the address is known")
	}
	w.from = ""
	w.me(ann)
	w.me(ann)
	if said() != 1 {
		t.Errorf("said %d times", said())
	}
	if r := w.rules(ann); r.Here != "" {
		t.Errorf("here is %q", r.Here)
	}
}

// Whoever leaves a named network has the shorter time from their next call
// on, also for what they opened there and although it was no sign of life.
func TestLeavingANamedNetwork(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	w.setRules(server, func(r *door.SignInRules) { r.Networks = []string{"192.168.1.0/24"} }).ok(nil)
	w.from = "192.168.1.7"
	w.later(time.Minute)
	w.call(ann, "POST", "/api/me/alive", nil).ok(nil)
	w.later(10 * time.Minute)
	w.from = ""
	w.endsWatch(ann, func() {
		w.later(19 * time.Minute)
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
		w.from = "192.168.1.7"
		if me := w.me(ann); !me.SignInEnds.Equal(w.now().Add(time.Minute)) {
			t.Errorf("back at home it ends at %v, now is %v", me.SignInEnds, w.now())
		}
		w.later(time.Minute)
		if err := door.Tidy(w.d); err != nil {
			t.Error(err)
		}
	})
}

func TestOnlyAnAdminChangesTheLoginService(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	mia, _ := w.add(ann, "mia", "signin.settings", "people.manage", "titles.read")
	p := accesstest.NewIdP(t, accesstest.IdPOptions{Now: w.now, TLS: true})
	w.http = p.Client()
	ours := func(r *door.SignInRules) {
		secret := p.ClientSecret()
		r.Service.On, r.Service.Name, r.Service.Issuer, r.Service.ClientID = true, "Our login", p.Issuer(), p.ClientID()
		r.Service.Secret.Value = &secret
	}
	w.setRules(mia, func(r *door.SignInRules) { r.IdleElsewhere = 6 }).ok(nil)
	w.setRules(mia, ours).no("more_than_you_hold")
	k, _ := w.key(ann, "k", nil, words("signin.settings"))
	w.setRules(k, ours).no("more_than_you_hold") // no key is an admin
	w.setRules(ann, func(r *door.SignInRules) { ours(r); r.Service.Issuer = "http://plain.example" }).no("service.issuer:no_login_service")
	w.setRules(ann, ours).ok(nil)
	r := w.rules(ann)
	if r.Service.Secret.Value != nil || !r.Service.Secret.Set {
		t.Error("the secret can be read, or was not kept")
	}
	w.setRules(mia, func(r *door.SignInRules) { r.IdleElsewhere = 7 }).ok(nil) // the secret is sent back as it was read
	w.setRules(mia, func(r *door.SignInRules) { r.Service.NewPeople = true }).no("more_than_you_hold")
	w.setRules(mia, func(r *door.SignInRules) { r.Service.NewPeopleHold = words("titles.read") }).no("more_than_you_hold")
	w.setRules(mia, func(r *door.SignInRules) { r.Service.Secret = settings.NewSecret("another") }).no("more_than_you_hold")
	w.setRules(mia, func(r *door.SignInRules) { r.Service.Secret.Clear = true }).no("more_than_you_hold")

	var ways door.SignInWays
	w.call(visitor{}, "GET", "/api/sign-in", nil).ok(&ways)
	if ways.Service != "Our login" {
		t.Errorf("ways %+v", ways)
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	w.call(visitor{}, "POST", "/api/sign-in/service", obj{}).ok(nil)
	w.setRules(ann, func(r *door.SignInRules) { r.Service.On = false }).ok(nil)
	w.call(visitor{}, "POST", "/api/sign-in/service", obj{}).no("no_login_service")
}

// A copy of the file alone gives away neither secret, and a new key reads
// both.
func TestSecretsInTheFileAndANewKey(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	p := accesstest.NewIdP(t, accesstest.IdPOptions{Now: w.now, TLS: true})
	w.http = p.Client()
	secret := p.ClientSecret()
	w.setRules(ann, func(r *door.SignInRules) {
		r.Service = door.LoginService{On: true, Name: "Our login", Issuer: p.Issuer(), ClientID: p.ClientID(), Secret: settings.NewSecret(secret), NewPeople: true, NewPeopleHold: []string{}}
	}).ok(nil)
	path := filepath.Join(t.TempDir(), "app.key")
	file, err := sealed.CreateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := door.ChangeKey(t.Context(), w.path, w.sealer, file.Sealer(), nil); err != nil {
		t.Fatal(err)
	}
	if err := file.Change(t.Context(), func(ctx context.Context, both, fresh *sealed.Sealer) error {
		return door.ChangeKey(ctx, w.path, both, fresh, nil)
	}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(w.path)
	if err != nil || bytes.Contains(b, []byte(secret)) || bytes.Contains(b, w.apps["ann"]) {
		t.Errorf("a secret lies open in the file, or %v", err)
	}
	w.sealer = file.Sealer()
	w.open()
	w.signIn(visitor{}, "ann", password("ann"), "").ok(nil)
	w.through(visitor{}, service, obj{}).arrives("/")

	// With a key that opens nothing, the app starts, and an admin gets in
	// through a code.
	w.otherKey()
	w.call(visitor{}, "POST", service, obj{}).no("login_service_down")
}

func TestTryingALoginService(t *testing.T) {
	w := newWorld(t)
	w.first()
	p := accesstest.NewIdP(t, accesstest.IdPOptions{Now: w.now, TLS: true})
	w.http = p.Client()
	r := w.rules(server)
	secret := "x"
	r.Service.On, r.Service.Name, r.Service.Issuer, r.Service.ClientID, r.Service.Secret.Value = true, "Our login", p.Issuer(), "x", &secret
	w.call(server, "POST", rules+"/test", r.SignInRules).ok(nil)
	r.Service.Issuer = "https://127.0.0.1:1"
	w.call(server, "POST", rules+"/test", r.SignInRules).no("login_service_down")
	if w.rules(server).Service.On {
		t.Error("a try was saved")
	}
}

// outward reaches whatever login service the test started last.
type outward struct{ w *world }

func (o outward) RoundTrip(r *http.Request) (*http.Response, error) {
	if o.w.http == nil {
		return http.DefaultTransport.RoundTrip(r)
	}
	if do := o.w.midway; do != nil && r.Method == http.MethodPost { // the exchange of the code
		o.w.midway = nil
		do()
	}
	return o.w.http.Transport.RoundTrip(r)
}
