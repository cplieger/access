package signin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire/signin"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/sqlitestore"
)

// front is an IdP that can be down, or gone from its address.
type front struct {
	*httptest.Server
	idp   *accesstest.IdP
	fault atomic.Int64 // the status it answers with, 0 while it works
	asked atomic.Int64
}

func newFront(t *testing.T, o accesstest.IdPOptions) *front {
	t.Helper()
	f := &front{idp: accesstest.NewIdP(t, o)}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
			f.asked.Add(1)
		}
		if status := f.fault.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		out := must(http.NewRequestWithContext(r.Context(), r.Method, f.idp.Issuer()+r.URL.Path, r.Body))
		out.Header = r.Header.Clone()
		got, err := f.idp.Client().Do(out)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = got.Body.Close() }()
		w.Header().Set("Content-Type", got.Header.Get("Content-Type"))
		w.WriteHeader(got.StatusCode)
		_, _ = w.Write(bytes.ReplaceAll(must(io.ReadAll(got.Body)), []byte(f.idp.Issuer()), []byte(f.URL)))
	}))
	t.Cleanup(f.Close)
	return f
}

func authentik(issuer string) map[string]any {
	return map[string]any{
		"enabled": true, "issuer": issuer, "client_id": accesstest.DefaultIdPClientID, "name": "Authentik", "certificate": "", "groups_claim": "groups",
		"admit": []string{}, "rights": []string{}, "group_rights": []any{}, "new_accounts": false, "sync_rights": false, "check_hourly": true,
	}
}

func (w *world) saveProvider(t *testing.T, value map[string]any, secret string) reply {
	t.Helper()
	body := map[string]any{"value": value}
	if secret != "" {
		body["secrets"] = map[string]any{"client_secret": secret}
	}
	return w.sendBody(t, "owner", at(home), http.MethodPut, "/provider", w.tag(t, "/provider"), asJSON(t, body))
}

func (w *world) testProvider(t *testing.T, who string, value map[string]any, secret string) reply {
	t.Helper()
	w.send(t, who, at(home), http.MethodGet, "/provider", "", nil) // the page is open
	body := map[string]any{"value": value}
	if secret != "" {
		body["secrets"] = map[string]any{"client_secret": secret}
	}
	return w.sendBody(t, who, at(home), http.MethodPost, "/provider/test", "", asJSON(t, body))
}

// shows waits until the sign-in page names the login service as it should: name while
// people can sign in through it, away while it cannot be reached.
func (w *world) shows(t *testing.T, name, away string) {
	t.Helper()
	var st account.State
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if st = must(w.accounts.State(t.Context(), w.client(at(home)))); st.OIDCProvider == name && st.OIDCUnreachable == away {
			return
		}
	}
	t.Fatalf("the sign-in page names %q, and %q as away; want %q and %q", st.OIDCProvider, st.OIDCUnreachable, name, away)
}

// An owner sets the login service up on the page: what it says of people becomes the
// app's rules, and people can sign in through it a moment later.
func TestTheLoginService(t *testing.T) {
	w, f := setUp(t, at(home)), newFront(t, accesstest.IdPOptions{})
	w.shows(t, "", "")
	value := with(authentik(f.URL), map[string]any{
		"admit": []string{"family", "friends"}, "new_accounts": true, "sync_rights": true, "rights": []string{"settings"},
		"group_rights": []any{map[string]any{"group": "admins", "rights": []string{"users"}}},
	})
	if got := w.saveProvider(t, value, accesstest.DefaultIdPClientSecret); got.code != http.StatusOK || len(warned(got)) != 0 {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	w.shows(t, "Authentik", "")
	r := must(w.set.Rules(t.Context(), nil))
	if a := r.OIDCAdmission; a.Claim != "groups" || strings.Join(a.AllowedValues, " ") != "family friends" {
		t.Errorf("who gets in is %+v", a)
	}
	if p := r.Provisioning; !p.Enabled || !p.SyncRights || p.RightsClaim != "groups" || strings.Join(p.Rights, " ") != "settings" || len(p.RightsByValue) != 1 || strings.Join(p.RightsByValue["admins"], " ") != "users" {
		t.Errorf("what they may do is %+v", p)
	}
	asked := f.asked.Load()
	if got := w.saveProvider(t, with(value, map[string]any{"rights": []string{}, "new_accounts": false}), ""); got.code != http.StatusOK {
		t.Fatalf("another save = %d %s", got.code, got.raw)
	}
	if w.shows(t, "Authentik", ""); f.asked.Load() != asked {
		t.Error("a save of who may do what asked the login service anew")
	}
	if got := w.saveProvider(t, with(value, map[string]any{"enabled": false}), ""); got.code != http.StatusOK {
		t.Fatalf("switching it off = %d %s", got.code, got.raw)
	}
	w.shows(t, "", "")
	if r := must(w.set.Rules(t.Context(), nil)); r.OIDCAdmission.Claim != "" || r.Provisioning.Enabled {
		t.Errorf("off, its rules are still there: %+v %+v", r.OIDCAdmission, r.Provisioning)
	}
	if got := w.saveProvider(t, value, ""); got.code != http.StatusOK {
		t.Fatalf("switching it on again = %d %s", got.code, got.raw)
	}
	if w.shows(t, "Authentik", ""); f.asked.Load() == asked {
		t.Error("switched on again, it was not asked anew")
	}
}

func (w *world) conditions(t testing.TB) []health.Condition {
	t.Helper()
	all, err := w.set.Conditions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// A login service that is down takes nobody's other ways in, is named on the page and
// asked again, and a test that works ends the wait.
func TestALoginServiceThatIsDown(t *testing.T) {
	w, f := setUp(t, at(home), func(s *signin.Set) { s.RetryAfter(time.Hour) }), newFront(t, accesstest.IdPOptions{})
	f.fault.Store(http.StatusServiceUnavailable)
	if got := w.saveProvider(t, authentik(f.URL), accesstest.DefaultIdPClientSecret); got.code != http.StatusOK {
		t.Fatalf("a save while it is down = %d %s, want it saved", got.code, got.raw)
	}
	w.shows(t, "", "Authentik")
	if _, err := w.accounts.PasswordLogin(t.Context(), w.client(at(home)), account.Credentials{Username: "owner@example.org", Password: masked.NewSecret(pass)}); err != nil {
		t.Errorf("the owner's sign-in = %v", err)
	}
	if c := w.conditions(t); len(c) != 0 {
		t.Errorf("after a moment the status says %+v, want nothing yet", c)
	}
	w.set.FailingFor(t, 6*time.Minute)
	c := w.conditions(t)
	if len(c) != 1 || c[0].Code != "login_service_unreachable" {
		t.Fatalf("after six minutes the status says %+v", c)
	}
	if why, _ := c[0].Facts.Text("reason"); why != "unreachable" {
		t.Errorf("its reason is %q", why)
	}
	f.fault.Store(0)
	if got := w.testProvider(t, "owner", authentik(f.URL), ""); got.code != http.StatusOK {
		t.Fatalf("the test = %d %s", got.code, got.raw)
	}
	w.shows(t, "Authentik", "")
	if c := w.conditions(t); len(c) != 0 {
		t.Errorf("once it is back the status says %+v", c)
	}
}

// The app asks by itself again until it is there, and goes on counting from the first
// failure when the reason changes.
func TestALoginServiceIsAskedAgain(t *testing.T) {
	w, f := setUp(t, at(home), func(s *signin.Set) { s.RetryAfter(time.Millisecond) }), newFront(t, accesstest.IdPOptions{})
	f.fault.Store(http.StatusServiceUnavailable)
	if got := w.saveProvider(t, authentik(f.URL), ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	w.shows(t, "", "Authentik")
	w.set.FailingFor(t, 6*time.Minute)
	f.fault.Store(http.StatusNotFound)
	for deadline, why := time.Now().Add(20*time.Second), ""; why != "wrong_address"; time.Sleep(time.Millisecond) {
		c := w.conditions(t)
		if len(c) != 1 || time.Now().After(deadline) {
			t.Fatalf("with another reason the status says %+v, want one line, since six minutes ago", c)
		}
		why, _ = c[0].Facts.Text("reason")
	}
	f.fault.Store(0)
	w.shows(t, "Authentik", "")
}

// A save ends the wait too, also one that changes nothing but the time of it.
func TestASaveAsksTheLoginServiceAgain(t *testing.T) {
	w, f := setUp(t, at(home), func(s *signin.Set) { s.RetryAfter(time.Hour) }), newFront(t, accesstest.IdPOptions{})
	f.fault.Store(http.StatusServiceUnavailable)
	w.saveProvider(t, authentik(f.URL), "")
	w.set.FailingFor(t, time.Minute)
	f.fault.Store(0)
	if got := w.saveProvider(t, authentik(f.URL), ""); got.code != http.StatusOK {
		t.Fatalf("the same once more = %d %s", got.code, got.raw)
	}
	w.shows(t, "Authentik", "")
}

// An app that stops while it asks says nothing of the login service.
func TestAnAppThatStopsWhileItAsks(t *testing.T) {
	w := setUp(t, at(home))
	asked := make(chan struct{}, 9)
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	if got := w.saveProvider(t, authentik(slow.URL), ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	<-asked
	if w.stop(); w.set.Fails() {
		t.Error("the login service counts as one that cannot be reached")
	}
}

// A right that an update of the app took away gives nobody anything, and keeps no other
// page from being saved.
func TestARightTheAppHasNoLonger(t *testing.T) {
	w := setUp(t, at(home))
	w.put(t, "provider", `{"enabled":true,"issuer":"https://login.example.org","client_id":"c","name":"Authentik","groups_claim":"groups","new_accounts":true,"rights":["export"],"group_rights":[{"group":"a","rights":["export","settings"]}]}`)
	if got, _ := w.save(t, at(home), "/factors", map[string]any{"second_factor": false, "owner_passwords_only": true, "refuse_breached": false}); got.code != http.StatusOK {
		t.Errorf("a save of the factors = %d %s", got.code, got.raw)
	}
	if got, _ := w.save(t, at(moved), "/address", names(moved, home)); got.code != http.StatusOK {
		t.Errorf("a save of the address = %d %s", got.code, got.raw)
	}
	if _, err := w.set.SetAddress(t.Context(), w.accounts, home); err != nil {
		t.Errorf("SetAddress = %v", err)
	}
	value := w.send(t, "owner", at(home), http.MethodGet, "/provider", "", nil).body["value"].(map[string]any)
	if got := w.saveProvider(t, with(value, map[string]any{"rights": []string{"export", "settings"}}), ""); got.says() != "value.rights[0]=enum" {
		t.Errorf("a save of it with another right = %d %s", got.code, got.says())
	}
}

// through is a whole sign-in through idp: the app sends the browser there, it comes back,
// and during runs in between.
func (w *world) through(t *testing.T, idp *accesstest.IdP, during func()) (account.OIDCOutcome, error) {
	t.Helper()
	rec := httptest.NewRecorder()
	to, err := w.accounts.OIDCStart(w.client(at(home)), rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, home+"/api/auth/oidc/start", http.NoBody), "/")
	if err != nil {
		t.Fatal(err)
	}
	during()
	browser := &http.Client{Transport: idp.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	got, err := browser.Do(must(http.NewRequestWithContext(t.Context(), http.MethodGet, to, http.NoBody)))
	if err != nil {
		t.Fatal(err)
	}
	_ = got.Body.Close()
	back := must(got.Location())
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, back.String(), http.NoBody)
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(c)
	}
	q := back.Query()
	out, _, err := w.accounts.OIDCFinish(t.Context(), w.client(at(home)), access.Principal{}, httptest.NewRecorder(), r, access.OIDCCallback{State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error")})
	return out, err
}

// lastingKeys is how many keys the app keeps to ask the login service again.
func (w *world) lastingKeys(t *testing.T) (n int) {
	t.Helper()
	if err := w.db.Read(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		return tx.QueryRowContext(ctx, "select count(*) from access_provider_checks where sealed <> ''").Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// Somebody comes in through the login service as the page says it: with an account of
// their own, the rights of their groups, and a key for asking again where the page asks
// for one. A save in between ends no sign-in.
func TestASignInThroughTheLoginService(t *testing.T) {
	w, idp := setUp(t, at(home)), accesstest.NewIdP(t, accesstest.IdPOptions{LastingKeys: true, Groups: []string{"family", "admins"}})
	value := with(authentik(idp.Issuer()), map[string]any{
		"admit": []string{"family"}, "new_accounts": true, "sync_rights": true, "rights": []string{"settings"}, "check_hourly": false,
		"group_rights": []any{map[string]any{"group": "admins", "rights": []string{"users"}}},
	})
	save := func(value map[string]any, secret string) {
		t.Helper()
		if got := w.saveProvider(t, value, secret); got.code != http.StatusOK {
			t.Fatalf("the save = %d %s", got.code, got.raw)
		}
		w.shows(t, value["name"].(string), "")
	}
	save(value, "another secret")
	if out, err := w.through(t, idp, func() {}); err == nil {
		t.Errorf("a sign-in with another secret = %+v", out)
	}
	save(value, accesstest.DefaultIdPClientSecret)
	out, err := w.through(t, idp, func() {})
	if err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("the sign-in = %+v, %v", out, err)
	}
	if u := out.SignedIn.User; strings.Join(u.Rights, " ") != "settings users" || u.OIDC.Issuer != idp.Issuer() || u.Owner {
		t.Errorf("who comes in is %+v, want the rights of everybody and of admins", u)
	}
	if _, err := w.through(t, idp, func() { save(with(value, map[string]any{"name": "Home"}), "") }); err != nil {
		t.Errorf("a sign-in with a save in the middle = %v", err)
	}
	if n := w.lastingKeys(t); n != 0 {
		t.Errorf("the app keeps %d keys, want none while it does not ask each hour", n)
	}
	save(with(value, map[string]any{"check_hourly": true}), "")
	if _, err := w.through(t, idp, func() {}); err != nil || w.lastingKeys(t) != 1 {
		t.Errorf("with the hourly look the sign-in = %v, and the app keeps %d keys, want one", err, w.lastingKeys(t))
	}
	save(with(value, map[string]any{"admit": []string{"friends"}}), "")
	if out, err := w.through(t, idp, func() {}); !errors.Is(err, account.ErrNotAdmitted) {
		t.Errorf("somebody of no such group = %+v, %v, want ErrNotAdmitted", out, err)
	}
}

// What the values themselves say is refused at its field, and a login service that is
// off is saved half filled in.
func TestWhatALoginServiceNeeds(t *testing.T) {
	w := setUp(t, at(home))
	good := authentik("https://login.example.org/application/o/notes/")
	for name, tc := range map[string]struct {
		change map[string]any
		want   string // field=code, empty for a save
	}{
		"off_and_empty":               {map[string]any{"enabled": false, "issuer": "", "client_id": "", "name": ""}, ""},
		"no_address":                  {map[string]any{"issuer": ""}, "value.issuer=required"},
		"no_client":                   {map[string]any{"client_id": ""}, "value.client_id=required"},
		"no_name":                     {map[string]any{"name": ""}, "value.name=required"},
		"in_clear":                    {map[string]any{"issuer": "http://login.example.org"}, "value.issuer=pattern"},
		"an_address_with_a_question":  {map[string]any{"issuer": "https://login.example.org/?a=b", "enabled": false}, "value.issuer=pattern"},
		"no_certificate":              {map[string]any{"certificate": "hello"}, "value.certificate=pattern"},
		"a_right_nobody_has":          {map[string]any{"rights": []string{"settings", "fly"}}, "value.rights[1]=enum"},
		"the_same_for_a_group":        {map[string]any{"group_rights": []any{map[string]any{"group": "a", "rights": []string{"fly"}}}}, "value.group_rights[0].rights[0]=enum"},
		"a_group_twice":               {map[string]any{"group_rights": []any{map[string]any{"group": "a", "rights": []string{}}, map[string]any{"group": "a", "rights": []string{}}}}, "value.group_rights[1].group=duplicate"},
		"a_group_twice_in_who_enters": {map[string]any{"admit": []string{"a", "a"}}, "value.admit[1]=duplicate"},
		"accounts_that_can_nothing":   {map[string]any{"new_accounts": true}, "value.rights=required"},
		"rights_anew_without_a_group": {map[string]any{"sync_rights": true, "rights": []string{"settings"}}, ""},
		"users_for_everybody":         {map[string]any{"sync_rights": true, "rights": []string{"users"}}, "value.rights=provider_users_for_everybody"},
		"groups_from_nowhere":         {map[string]any{"groups_claim": "", "admit": []string{"a"}}, "value.groups_claim=required"},
	} {
		t.Run(name, func(t *testing.T) {
			got := w.saveProvider(t, with(good, tc.change), "")
			if tc.want == "" && got.code != http.StatusOK || tc.want != "" && (got.code == http.StatusOK || got.says() != tc.want) {
				t.Errorf("the save = %d %s, want %q", got.code, got.says(), tc.want)
			}
		})
	}
	w.tag(t, "/provider")
	if got := w.send(t, "owner", at(home), http.MethodPost, "/provider/check", "", with(good, map[string]any{"new_accounts": true, "rights": []string{"settings"}})); got.code != http.StatusOK || strings.Join(warned(got), " ") != "provider_admits_everybody <nil>" {
		t.Errorf("accounts for everybody = %d %v, want a warning", got.code, warned(got))
	}
}

// The way back from the login service is under the app's address, so one needs the
// other; and what a change takes from people is counted before it.
func TestALoginServiceNeedsTheAddress(t *testing.T) {
	number := setUp(t, at("https://192.0.2.7"))
	if got := number.saveProvider(t, authentik("https://login.example.org"), ""); got.says() != "value.enabled=provider_needs_address" {
		t.Errorf("in an app without an address = %d %s", got.code, got.says())
	}
	w := setUp(t, at(home))
	if got := w.saveProvider(t, authentik("https://login.example.org"), ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	if got, _ := w.save(t, at("https://192.0.2.7"), "/address", names("", home)); got.says() != "value.address=provider_needs_address" {
		t.Errorf("taking the address away = %d %s", got.code, got.says())
	}
	if got, check := w.save(t, at(moved), "/address", names(moved, home)); got.code != http.StatusOK || !strings.Contains(strings.Join(warned(check), " "), "provider_new_return_address") {
		t.Errorf("another address = %d %v, want it to say that the login service has to learn it", got.code, warned(check))
	}

	kim := &access.User{Username: "kim@example.org", Enabled: true, OIDC: access.OIDCIdentity{Issuer: "https://login.example.org", Subject: "kim"}, CreatedAt: time.Now()}
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.CreateUser(ctx, kim) })
	for name, change := range map[string]map[string]any{"another one": {"issuer": "https://other.example.org"}, "none": {"enabled": false}} {
		w.tag(t, "/provider")
		if got := w.send(t, "owner", at(home), http.MethodPost, "/provider/check", "", with(authentik("https://login.example.org"), change)); strings.Join(warned(got), " ") != "provider_people_locked_out 1" {
			t.Errorf("%s warns of %v, want kim, who comes through it alone", name, warned(got))
		}
	}
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.SetSSOMode(ctx, account.SSOForLinked) })
	for name, body := range map[string]string{
		"it stands":                  "",
		"its address cannot be used": `{"enabled":true,"issuer":"login","client_id":"c","name":"Authentik"}`,
		"nobody knows if it is on":   `{"enabled":"yes","issuer":"https://login.example.org","client_id":"c","name":"Authentik"}`,
	} {
		value := authentik("https://login.example.org")
		if body != "" {
			w.put(t, "provider", body)
			value = w.send(t, "owner", at(home), http.MethodGet, "/provider", "", nil).body["value"].(map[string]any)
		}
		if got := w.saveProvider(t, with(value, map[string]any{"enabled": false}), ""); got.says() != "value.enabled=provider_needed_by_mode" {
			t.Errorf("switching it off while people are sent to it, and %s = %d %s", name, got.code, got.says())
		}
	}
}

// The test says whether the address, the certificate, the client and its secret are
// right, before anybody signs in, and saves nothing.
func TestATestOfTheLoginService(t *testing.T) {
	w := setUp(t, at(home))
	plain, own := accesstest.NewIdP(t, accesstest.IdPOptions{LastingKeys: true, GroupsNeedScope: true, Groups: []string{"family"}}), accesstest.NewIdP(t, accesstest.IdPOptions{TLS: true})
	nobody := httptest.NewServer(http.NotFoundHandler())
	gone := nobody.URL
	empty := httptest.NewServer(http.NotFoundHandler())
	nobody.Close()
	away := accesstest.NewIdP(t, accesstest.IdPOptions{TokenEndpoint: gone + "/token"})
	t.Cleanup(empty.Close)
	for name, tc := range map[string]struct {
		issuer, secret, certificate string
		want                        signin.ProviderOutcome
		finds                       signin.ProviderFinds
	}{
		"right":                {plain.Issuer(), accesstest.DefaultIdPClientSecret, "", "works", signin.ProviderFinds{Groups: true, LastingKey: true}},
		"another_secret":       {plain.Issuer(), "wrong", "", "client_refused", signin.ProviderFinds{Groups: true, LastingKey: true}},
		"nothing_there":        {gone, "x", "", "unreachable", signin.ProviderFinds{}},
		"no_place_for_codes":   {away.Issuer(), "x", "", "unreachable", signin.ProviderFinds{}},
		"another_page":         {empty.URL, "x", "", "wrong_address", signin.ProviderFinds{}},
		"a_slash_too_much":     {plain.Issuer() + "/", "x", "", "wrong_address", signin.ProviderFinds{}},
		"an_unknown_authority": {own.Issuer(), accesstest.DefaultIdPClientSecret, "", "certificate", signin.ProviderFinds{}},
		"a_known_authority":    {own.Issuer(), accesstest.DefaultIdPClientSecret, own.Authority(), "works", signin.ProviderFinds{}},
	} {
		t.Run(name, func(t *testing.T) {
			got := w.testProvider(t, "owner", with(authentik(tc.issuer), map[string]any{"certificate": tc.certificate, "enabled": false}), tc.secret)
			var out signin.ProviderTested
			if err := json.Unmarshal([]byte(got.raw), &out); err != nil || got.code != http.StatusOK {
				t.Fatalf("the test = %d %s", got.code, got.raw)
			}
			if out.Outcome != tc.want || out.Finds != tc.finds || (out.Help == "") != (tc.want == "works") {
				t.Errorf("the test says %+v, want %s and %+v", out, tc.want, tc.finds)
			}
		})
	}
	if read := w.send(t, "owner", at(home), http.MethodGet, "/provider", "", nil); !strings.Contains(read.raw, `"issuer":""`) {
		t.Errorf("after the tests the section is %s, want nothing saved", read.raw)
	}
	for who, want := range map[string]int{"admin": http.StatusForbidden, "owner, old sign-in": http.StatusForbidden, "key": http.StatusForbidden} {
		if got := w.testProvider(t, who, authentik(plain.Issuer()), "x"); got.code != want {
			t.Errorf("%s = %d %s, want %d", who, got.code, got.raw, want)
		}
	}
	if got := w.testProvider(t, "owner", with(authentik(plain.Issuer()), map[string]any{"name": "", "enabled": false}), "x"); got.code != http.StatusBadRequest || got.says() != "value.name=required" {
		t.Errorf("a test without a name = %d %s", got.code, got.says())
	}
	for range 2 {
		w.testProvider(t, "owner", authentik(gone), "x")
	}
	if got := w.testProvider(t, "owner", authentik(gone), "x"); got.code != http.StatusTooManyRequests {
		t.Errorf("the eleventh test of the hour = %d %s, want 429", got.code, got.raw)
	}
}

// A client secret that does not open any more has to be typed again. Until then nobody
// comes in through a login service that was built before.
func TestAClientSecretThatIsLost(t *testing.T) {
	w, f := setUp(t, at(home)), newFront(t, accesstest.IdPOptions{})
	value := authentik(f.URL)
	if got := w.saveProvider(t, value, ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	w.shows(t, "Authentik", "")
	if err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := tx.ExecContext(ctx, "insert into settings_secrets(section, name, binding, text, at) values('provider', 'client_secret', 1, 'does not open', 1)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.put(t, "provider", asJSON(t, value))
	w.shows(t, "", "Authentik")
	for secret, want := range map[string]signin.ProviderOutcome{"": signin.ProviderSecretLost, accesstest.DefaultIdPClientSecret: signin.ProviderWorks} {
		got := w.testProvider(t, "owner", value, secret)
		var out signin.ProviderTested
		if err := json.Unmarshal([]byte(got.raw), &out); err != nil || out.Outcome != want || (out.Help == "") != (want == signin.ProviderWorks) {
			t.Errorf("a test with the secret %q typed = %d %s, want %s", secret, got.code, got.raw, want)
		}
	}
	if got := w.saveProvider(t, value, accesstest.DefaultIdPClientSecret); got.code != http.StatusOK {
		t.Fatalf("typed again = %d %s", got.code, got.raw)
	}
	w.shows(t, "Authentik", "")
}

// An owner who is none any more when the values arrive tests nothing.
func TestATestOfSomebodyWhoWasTheOwner(t *testing.T) {
	w := setUp(t, at(home))
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	w.send(t, "owner", at(home), http.MethodGet, "/provider", "", nil)
	demote := func() {
		w.update(t, func(ctx context.Context, tx account.Tx) error {
			u := *w.owner
			u.Owner = false
			return tx.UpdateUser(ctx, &u)
		})
	}
	got := w.sendFrom(t, "owner", at(home), http.MethodPost, "/provider/test", "", &late{text: strings.NewReader(asJSON(t, map[string]any{"value": authentik(idp.Issuer())})), before: demote})
	if got.code != http.StatusForbidden || got.says() != "auth_right_required" {
		t.Errorf("the test = %d %s, want it refused", got.code, got.raw)
	}
}

// The security log says which key set the login service up, and where its secret went
// for a test. A test that asks nobody leaves no line.
func TestTheLogNamesTheLoginService(t *testing.T) {
	const key = "key, sign-in"
	w := setUp(t, at(home))
	id := w.key(t, key, w.owner.ID, "settings", access.RightSignIn)
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	value := authentik(idp.Issuer() + "/realms/a-name-nobody-reads")
	w.testProvider(t, key, with(value, map[string]any{"name": ""}), "x")
	w.testProvider(t, key, value, "x")
	body := asJSON(t, map[string]any{"value": value, "secrets": map[string]any{"client_secret": "x"}})
	if got := w.sendBody(t, key, at(home), http.MethodPut, "/provider", w.tag(t, "/provider"), body); got.code != http.StatusOK {
		t.Fatalf("the save by a key = %d %s", got.code, got.raw)
	}
	page, err := w.accounts.SecurityLog(t.Context(), w.principal(t, "admin"), account.LogFilter{OldestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := range page.Entries {
		if e := &page.Entries[i]; strings.HasPrefix(string(e.Event.Kind), "signin.") && e.Event.Actor.KeyID == id {
			got = append(got, string(e.Event.Kind)+" "+e.Detail)
		}
	}
	if len(got) != 2 || got[0] != "signin.provider_tested "+idp.Issuer() || !strings.HasPrefix(got[1], "signin.provider_changed ") || !strings.Contains(got[1], "issuer") || strings.Contains(got[1], "realms") {
		t.Errorf("the log has\n%s\nwant the test at %s and the fields of the save", strings.Join(got, "\n"), idp.Issuer())
	}
}

// late is a body before which something happens.
type late struct {
	text   io.Reader
	before func()
}

func (l *late) Read(p []byte) (int, error) {
	if l.before != nil {
		l.before()
		l.before = nil
	}
	return l.text.Read(p)
}

// Its secret is sealed in the file, no answer has it, and the app gives it to what
// filters its log.
func TestTheClientSecretIsNeverShown(t *testing.T) {
	const secret = "made-up-client-secret"
	w := setUp(t, at(home))
	got := w.saveProvider(t, authentik("https://login.example.org"), secret)
	read := w.send(t, "owner", at(home), http.MethodGet, "/provider", "", nil)
	for what, body := range map[string]string{"the save": got.raw, "the read": read.raw, "the file": w.dump(t)} {
		if strings.Contains(body, secret) {
			t.Errorf("%s has the secret: %s", what, body)
		}
	}
	if !strings.Contains(read.raw, `"client_secret":"usable"`) {
		t.Errorf("the read = %s, want it to say that there is a secret", read.raw)
	}
	if s := w.set.Secrets(); len(s) != 1 || s[0].Reveal() != secret {
		t.Errorf("Secrets has %d, want the secret", len(s))
	}
}

// A value that nobody can read any more lets nobody in through the login service, and
// leaves the app its rules.
func TestALoginServiceThatCannotBeRead(t *testing.T) {
	w := setUp(t, at(home))
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.SetSSOMode(ctx, account.SSOForLinked) })
	for name, body := range map[string]string{
		"who gets in":        `{"enabled":true,"issuer":"https://login.example.org","client_id":"c","name":"Authentik","admit":"family","new_accounts":true,"rights":["settings"]}`,
		"whether it is on":   `{"enabled":"yes","issuer":"https://login.example.org","client_id":"c","name":"Authentik"}`,
		"an address of none": `{"enabled":true,"issuer":"login","client_id":"c","name":"Authentik"}`,
	} {
		t.Run(name, func(t *testing.T) {
			w.put(t, "provider", body)
			w.shows(t, "", "Authentik")
			if r := must(w.set.Rules(t.Context(), nil)); r.Provisioning.Enabled || r.OIDCAdmission.Claim != "" {
				t.Errorf("its rules are %+v %+v, want none", r.OIDCAdmission, r.Provisioning)
			}
			if _, err := w.accounts.PasswordLogin(t.Context(), w.client(at(home)), account.Credentials{Username: "owner@example.org", Password: masked.NewSecret(pass)}); err != nil {
				t.Errorf("the owner's sign-in = %v", err)
			}
		})
	}
}

// An app for one person has nothing about other people on the page.
func TestALoginServiceForOnePerson(t *testing.T) {
	w := newWorld(t)
	set := must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Sealer: sealed.New([32]byte{9}), Callback: "/api/auth/oidc/callback", OnePerson: true}))
	_ = set.Breach()
	if _, err := set.Adapter(w.accounts); err == nil || !strings.Contains(err.Error(), "OnePerson") {
		t.Errorf("Adapter of an app for many = %v, want it to name what differs", err)
	}
	for what, cfg := range map[string]signin.Config{
		"a path that is none": {Callback: "callback"},
		"rules of its own":    {Callback: "/callback", Rules: account.Rules{Provisioning: account.Provisioning{Enabled: true}}},
		"an admission":        {Callback: "/callback", Rules: account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"a"}}}},
	} {
		cfg.App, cfg.Title, cfg.ReadRight, cfg.Sealer = "notes", "Notes", "settings", sealed.New([32]byte{9})
		if _, err := signin.New(cfg); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	if _, err := signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Callback: "/callback"}); err == nil {
		t.Error("an app without a Sealer was taken")
	}
}
