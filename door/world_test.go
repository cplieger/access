package door_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access/door"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/api"
	"github.com/cplieger/go/core/sealed"
)

// world is an app with this sign-in, called as a page, a program or the
// server would call it.
type world struct {
	t       *testing.T
	d       *door.Door
	path    string
	a       *api.API
	bare    http.Handler
	server  http.Handler
	mu      sync.Mutex
	at      time.Time
	started chan struct{} // titles.watch runs
	typed   chan struct{} // makes titles.watch count as use, when typing
	typing  bool
	ended   []int64    // what the app heard of last
	out     [][2]int64 // who was signed out everywhere, and the session that stayed
	deaf    error      // the app cannot take such news
	asker   int64      // who called titles.list last
	logged  syncBuffer
	http    *http.Client // reaches the login service
	midway  func()       // runs once, while the login service is asked who somebody is
	sealer  *sealed.Sealer
	address string            // Options.Site, when not https://app.example
	site    string            // of the browser, when it is not the app's name
	from    string            // the address the next requests come from
	apps    map[string][]byte // the authenticator app of each person
	saved   map[string]string // the recovery code each person keeps
	grown   bool              // titles.edit is grave in this version of the app
	checks  string            // the permission titles.list asks for once more, with Check
	kept    context.Context   // of the last call of titles.list, after its end
}

type none struct{}

func newWorld(t *testing.T) *world {
	t.Helper()
	t.Parallel()
	w := &world{t: t, at: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), path: filepath.Join(t.TempDir(), "accounts.db"), started: make(chan struct{}, 9), typed: make(chan struct{}), sealer: sealed.NewEphemeral(), apps: map[string][]byte{}, saved: map[string]string{}}
	w.open()
	t.Cleanup(func() { _ = w.d.Close() })
	return w
}

func (w *world) open() {
	w.t.Helper()
	quiet := slog.New(slog.NewTextHandler(&w.logged, nil))
	changes := api.NewChanges("1.0")
	d, err := door.Open(w.t.Context(), door.Options{
		Path: w.path, App: "trial", Site: cmp.Or(w.address, "https://app.example"), Log: quiet, Now: w.now, Sealer: w.sealer, Client: &http.Client{Transport: outward{w}}, Changes: changes,
		Ended: func(n []int64) error {
			if w.deaf == nil {
				w.ended = append(w.ended, n...)
			}
			return w.deaf
		},
		SignedOut: func(person, except int64) error {
			if w.deaf == nil {
				w.out = append(w.out, [2]int64{person, except})
			}
			return w.deaf
		},
		Permissions: []rights.Permission{
			{Name: "titles.read", About: "See titles."},
			{Name: "titles.edit", About: "Change titles.", Grave: w.grown},
			{Name: "titles.wipe", About: "Remove all titles.", Grave: true},
		},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	ok := func(ctx contextT, _ none) (api.None, error) {
		w.asker = door.PersonOf(ctx)
		w.kept = context.WithoutCancel(ctx)
		if w.checks != "" {
			return api.None{}, w.d.Check(ctx, w.checks)
		}
		return api.None{}, nil
	}
	calls := append(d.Calls(),
		api.Call{Name: "titles.list", Method: "GET", Path: "/api/titles", Needs: "titles.read", About: "x", Handle: api.Do(ok)},
		api.Call{Name: "titles.wipe", Method: "DELETE", Path: "/api/titles", Needs: "titles.wipe", About: "x", Handle: api.Do(ok)},
		api.Call{Name: "titles.watch", Method: "GET", Path: "/api/watch", Needs: "titles.read", About: "x", Hold: 20 * time.Second, Handle: api.Do(func(ctx contextT, _ none) (api.None, error) {
			w.started <- struct{}{}
			for w.typing {
				select {
				case <-ctx.Done():
					return api.None{}, ctx.Err()
				case <-w.typed:
					if err := w.d.Alive(ctx); err != nil {
						return api.None{}, err
					}
					w.started <- struct{}{}
				}
			}
			<-ctx.Done()
			return api.None{}, ctx.Err()
		})})
	a, err := api.New(api.Config{Title: "Trial", Version: "1.0", Permissions: d.Permissions(), Calls: calls, Changes: changes, Guard: d.Guard, GuardCodes: door.GuardCodes(), FieldCodes: door.FieldCodes(), Log: quiet})
	if err != nil {
		w.t.Fatal(err)
	}
	w.d, w.a, w.bare, w.server = d, a, a.Bare(), a.For(d.ServerGuard)
}

func (w *world) now() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.at
}

func (w *world) later(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.at = w.at.Add(d)
}

// visitor is who sends a request.
type visitor struct {
	key, cookie string
	browser     string // the cookie of a known browser
	flow        string // the cookie of a login service on its way
	enrol       string // and of an enrolment
	server      bool
	plain       bool // unencrypted, from the home network
}

type answer struct {
	w      *world
	what   string
	status int
	Code   string `json:"code"`
	Fields []struct{ Path, Code string }
	Detail map[string]any
	door.SignInAnswer
	raw             []byte
	cookie, browser string
	flow, to        string // the login service's cookie, and where a redirect leads
	enrol           string // the cookie of an enrolment on its way
}

// elsewhere is call by a browser that opened the app under another address.
func (w *world) elsewhere(site, method, path string, body any) *answer {
	w.t.Helper()
	w.site = site
	defer func() { w.site = "" }()
	return w.call(visitor{}, method, path, body)
}

// call sends a request. A sign-in that is asked for a puzzle solves it, as
// every page does.
func (w *world) call(v visitor, method, path string, body any, headers ...string) *answer {
	w.t.Helper()
	a := w.send(v, method, path, body, headers...)
	if b, ok := body.(obj); ok && slices.Equal(a.Needed, []door.SignInNeed{door.NeedPuzzle}) {
		b = maps.Clone(b)
		b["puzzle"] = door.Answer(w.d, a.Puzzle)
		a = w.send(v, method, path, b, headers...)
	}
	return a
}

func (w *world) send(v visitor, method, path string, body any, headers ...string) *answer {
	w.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	site := cmp.Or(w.site, "https://app.example")
	r := httptest.NewRequestWithContext(w.t.Context(), method, site+path, bytes.NewReader(b))
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if v.key != "" {
		r.Header.Set("Authorization", "Bearer "+v.key)
	}
	if v.cookie != "" || v.key == "" && !v.server {
		if method == "GET" {
			r.Header.Set("Sec-Fetch-Site", "same-origin") // as every browser does: no Origin to its own site
		} else {
			r.Header.Set("Origin", site)
		}
	}
	if v.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-trial", Value: v.cookie})
	}
	if v.browser != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-trial_device", Value: v.browser})
	}
	if v.enrol != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-trial_enrol", Value: v.enrol})
	}
	if v.flow != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-trial_oidc", Value: v.flow})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	if w.from != "" {
		at := netip.MustParseAddr(w.from)
		r = api.WithClientAddr(r, func() netip.Addr { return at })
	}
	if v.plain {
		r = api.WithUnencrypted(r)
	}
	h := w.bare
	if v.server {
		h = w.server
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	a := &answer{w: w, what: method + " " + path, status: rec.Code, raw: rec.Body.Bytes()}
	if len(a.raw) > 0 && a.status/100 != 3 {
		if err := json.Unmarshal(a.raw, a); err != nil {
			w.t.Fatalf("%s: %v in %s", a.what, err, a.raw)
		}
	}
	a.to = rec.Header().Get("Location")
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-trial_oidc" {
			a.flow = c.Value
		}
		switch c.Name {
		case "__Host-trial":
			a.cookie = c.Value
		case "__Host-trial_enrol":
			a.enrol = c.Value
		case "__Host-trial_device":
			a.browser = c.Value
		}
	}
	if a.status == http.StatusInternalServerError {
		w.t.Fatalf("%s: internal error", a.what)
	}
	return a
}

// ok wants a good answer and reads it into out.
func (a *answer) ok(out any) *answer {
	a.w.t.Helper()
	if a.status >= 300 {
		a.w.t.Fatalf("%s: %d %s", a.what, a.status, a.raw)
	}
	if out != nil {
		if err := json.Unmarshal(a.raw, out); err != nil {
			a.w.t.Fatalf("%s: %v in %s", a.what, err, a.raw)
		}
	}
	return a
}

// no wants a refusal: a code, or path:code for a field.
func (a *answer) no(want string) {
	a.w.t.Helper()
	got := a.Code
	for _, f := range a.Fields {
		got = f.Path + ":" + f.Code
	}
	if a.status < 400 || got != want {
		a.w.t.Fatalf("%s: got %d %s, want %s", a.what, a.status, a.raw, want)
	}
}

type obj = map[string]any

var server = visitor{server: true}

func password(name string) string { return "a long phrase of " + name }

// signIn sends what is known and then, when only that is missing, the second
// factor.
func (w *world) signIn(v visitor, name, pass, fresh string) *answer {
	w.t.Helper()
	b := obj{"name": name, "password": pass}
	if fresh != "" {
		b["new_password"] = fresh
	}
	a := w.call(v, "POST", "/api/sign-in", b)
	switch {
	case slices.Equal(a.Needed, []door.SignInNeed{door.NeedSecondFactor}):
		b["second_factor"] = w.code(strings.ToLower(name))
	case slices.Equal(a.Needed, []door.SignInNeed{door.NeedNewSecondFactor}):
		b["new_second_factor"] = w.enrol(name, a.Enrolment)
	default:
		return a
	}
	a = w.call(v, "POST", "/api/sign-in", b)
	if a.RecoveryCode != "" {
		w.saved[name] = a.RecoveryCode
	}
	return a
}

// code is what the person's app shows next; no code works twice.
func (w *world) code(name string) string {
	w.later(totp.Period)
	return totp.Code(w.apps[name], totp.Step(w.now()))
}

// enrol puts the secret into the person's app.
func (w *world) enrol(name string, e *door.Enrolment) obj {
	w.t.Helper()
	name = strings.ToLower(name)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Secret)
	if err != nil {
		w.t.Fatal(err)
	}
	w.apps[name] = secret
	return obj{"ticket": e.Ticket, "code": w.code(name)}
}

// join uses a code, signs the person in, and once more, so that sensitive
// changes do not ask for ten minutes.
func (w *world) join(name, code string) visitor {
	w.t.Helper()
	return w.again(visitor{cookie: w.signIn(visitor{}, name, code, password(name)).ok(nil).cookie}, name)
}

func (w *world) first() (visitor, int64) {
	w.t.Helper()
	var made door.CodeMade
	w.call(server, "POST", "/api/people/first", obj{"name": "ann"}).ok(&made)
	return w.join("ann", made.Code), made.Person
}

// add makes a person who has joined.
func (w *world) add(by visitor, name string, holds ...string) (visitor, int64) {
	w.t.Helper()
	var made door.CodeMade
	w.call(by, "POST", "/api/people", obj{"name": name, "holds": append([]string{}, holds...)}).ok(&made)
	return w.join(name, made.Code), made.Person
}

func (w *world) key(by visitor, name string, holds, grave []string, more ...any) (visitor, int64) {
	w.t.Helper()
	b := obj{"name": name, "holds": append([]string{}, holds...), "grave": append([]string{}, grave...)}
	for i := 0; i+1 < len(more); i += 2 {
		b[more[i].(string)] = more[i+1]
	}
	var made door.APIKeyMade
	w.call(by, "POST", "/api/keys", b).ok(&made)
	return visitor{key: made.Secret}, made.Key.ID
}

func (w *world) person(id int64) door.Person {
	w.t.Helper()
	var l api.List[door.Person]
	w.call(server, "GET", "/api/people", nil).ok(&l)
	for _, p := range l.Items {
		if p.ID == id {
			return p
		}
	}
	w.t.Fatalf("no person %d", id)
	return door.Person{}
}

// save changes a person as by.
func (w *world) save(by visitor, id int64, edit func(*door.PersonEdit)) *answer {
	w.t.Helper()
	p := w.person(id)
	edit(&p.PersonEdit)
	return w.call(by, "PUT", fmt.Sprint("/api/people/", id), p.PersonEdit, "If-Match", `"`+p.Tag()+`"`)
}

func words(s string) []string { return strings.Fields(s) }

// syncBuffer is a log several goroutines write.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// otherKey starts the app with another key file, the old one being lost.
func (w *world) otherKey() {
	w.t.Helper()
	if err := w.d.Close(); err != nil {
		w.t.Fatal(err)
	}
	w.sealer = sealed.NewEphemeral()
	if d, err := door.Open(w.t.Context(), door.Options{Path: w.path, App: "trial", Sealer: w.sealer}); err == nil {
		_ = d.Close()
		w.t.Fatal("the app started with a key its accounts do not belong to")
	}
	if err := door.LostKey(w.t.Context(), w.path, w.sealer, nil); err != nil {
		w.t.Fatal(err)
	}
	w.open()
}
