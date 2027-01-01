package accesswire_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// The rights the fixture's rows name in their Scope.
const (
	rightRead  = "read"
	rightWrite = "write"
	rightAdmin = "admin"
)

// fixtureRights is the fixture app's list.
var fixtureRights = []account.Right{
	{Name: rightWrite, Label: "Write", Allows: "Change an item."},
	{Name: rightRead, Label: "Read", Allows: "See the items."},
	{Name: rightAdmin, Label: "Administer", Allows: "Change the app."},
}

// agentHeader carries the custom verifier's credential: "ok" grants its
// principal, which names the right read, and "bypass" one that names the
// bypass's Method, which a custom verifier may return.
const agentHeader = "X-Agent"

type agentVerifier struct{}

func (agentVerifier) Verify(_ context.Context, r *http.Request) (access.Principal, bool, error) {
	switch r.Header.Get(agentHeader) {
	case "ok":
		return access.Principal{User: &access.User{ID: 900, Username: "agent", Owner: true, Enabled: true}, Method: "agent", Rights: []string{rightRead}}, true, nil
	case "bypass":
		return access.Principal{User: &access.User{ID: 901, Username: "posing", Owner: true, Enabled: true}, Method: access.MethodBypass, Rights: []string{rightRead}}, true, nil
	}
	return access.Principal{}, false, nil
}

// setup is how newFixture builds its Guard.
type setup struct {
	rules         func() account.Rules
	edit          func(*account.Config)
	bypass        bool                   // the Authenticator's bypass hook answers true
	defaultLogger bool                   // Config.Logger is nil
	forwarded     bool                   // the client resolver takes X-Forwarded-For from any peer
	plainKeys     bool                   // access.Config.PlainKeys takes every client
	maxHolds      int                    // access.Config.MaxHolds
	store         accesstest.DirectStore // nil for a MemStore
}

// audited is one event Config.Audit received, with the request it was
// handed and that request's method and path.
type audited struct {
	req          *http.Request
	method, path string
	event        access.AuditEvent
}

// served is what a row's handler saw.
type served struct {
	person   map[string]error // Person's answer for each of fixture.askPerson
	p        httpwire.Principal
	row      string
	ap       access.Principal // accesswire.Principal's second read, after the first was changed
	accessOK bool
}

// fixture is an account service over a MemStore holding alice, the owner,
// and bob, who has read, with a session of each kind and keys of each set of
// rights,
// and a Guard over it serving fixtureTable.
type fixture struct {
	store     accesstest.DirectStore
	authn     *access.Authenticator
	accounts  *account.Service
	guard     *accesswire.Guard
	api       *httpwire.API
	ran       *served
	askPerson []string                  // the actions each handler asks the Guard's Person about, at once, so -race sees shared state
	ask       func(ctx context.Context) // what a handler asks beside
	logs      *syncBuffer
	tokens    map[string]string // credential name to its session token or key secret
	sessions  map[string]string // credential name to its session ID
	keys      map[string]int64  // credential name to its key ID
	audits    []audited
	mu        sync.Mutex
	alice     int64
	bob       int64
}

func newFixture(t *testing.T, s setup) *fixture {
	t.Helper()
	ctx := t.Context()
	if s.store == nil {
		s.store = accesstest.Direct(accesstest.NewMemStore())
	}
	f := &fixture{store: s.store, logs: &syncBuffer{}, tokens: map[string]string{}, sessions: map[string]string{}, keys: map[string]int64{}}
	alice := &access.User{Username: "alice", Owner: true, Enabled: true}
	bob := &access.User{Username: "bob", Rights: []string{rightRead}, Enabled: true}
	for _, u := range []*access.User{alice, bob} {
		if err := f.store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	f.alice, f.bob = alice.ID, bob.ID
	now := time.Now()
	f.addSession(t, "admin", f.alice, now, time.Time{})
	f.addSession(t, "admin stale", f.alice, now.Add(-time.Hour), time.Time{})
	f.addSession(t, "admin stepped", f.alice, now.Add(-time.Hour), now)
	f.addSession(t, "user", f.bob, now, time.Time{})
	f.addSession(t, "user stale", f.bob, now.Add(-time.Hour), time.Time{})
	f.addKey(t, "key read", rightRead)
	f.addKey(t, "key all", rightRead, rightWrite, rightAdmin, access.RightUsers, access.RightAPIKeys)
	f.addKey(t, "key none")
	f.addKeyOf(t, f.bob, "user key all", rightRead, rightWrite, rightAdmin)
	logger := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := access.Config{Verifier: agentVerifier{}, MaxHolds: s.maxHolds, Logger: logger, Cookie: access.CookieConfig{Name: "accesswire_session"}}
	if s.bypass {
		cfg.Bypass = func() bool { return true }
	}
	if s.forwarded {
		cfg.ClientAddr = forwardedClient
	}
	if s.plainKeys {
		cfg.PlainKeys = func(access.ClientAddr) bool { return true }
	}
	var err error
	if f.authn, err = access.New(f.store, cfg); err != nil {
		t.Fatal(err)
	}
	f.accounts = newService(t, f.store, f.authn, s.rules, s.edit, logger)
	gcfg := accesswire.Config{Accounts: f.accounts, Audit: f.recordAudit, Logger: logger}
	if s.defaultLogger {
		gcfg.Logger = nil
	}
	if f.guard, err = accesswire.New(gcfg); err != nil {
		t.Fatal(err)
	}
	f.api = f.serve(t)
	return f
}

func newService(t *testing.T, store accesstest.DirectStore, authn *access.Authenticator, rules func() account.Rules, edit func(*account.Config), logger *slog.Logger) *account.Service {
	t.Helper()
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatal(err)
	}
	lcfg := ratelimit.DefaultConfig()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	if rules == nil {
		rules = func() account.Rules { return account.Rules{} }
	}
	cfg := account.Config{
		Store: store, Policy: account.RightsPolicy{}, Authenticator: authn, Hasher: hasher, Limiter: limiter,
		Rules: func(context.Context, account.Tx) (account.Rules, error) { return rules(), nil }, Logger: logger, Rights: fixtureRights,
	}
	if edit != nil {
		edit(&cfg)
	}
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return svc
}

// addSession stores a session of user signed in at authTime, stepped up
// at stepUp (zero for never) and last active a minute ago, so a request
// that counts as activity writes it.
func (f *fixture) addSession(t *testing.T, name string, user int64, authTime, stepUp time.Time) {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	id := fmt.Sprintf("%032x", len(f.sessions)+1)
	s := &access.Session{ID: id, UserID: user, TokenHash: hash, AuthMethod: access.MethodPassword, CreatedAt: authTime, LastActivity: time.Now().Add(-time.Minute), AuthTime: authTime, StepUpTime: stepUp}
	if err := f.store.CreateSession(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	f.tokens[name], f.sessions[name] = token.Reveal(), id
}

// addKey stores alice's key with rights.
func (f *fixture) addKey(t *testing.T, name string, rights ...string) {
	t.Helper()
	f.addKeyOf(t, f.alice, name, rights...)
}

func (f *fixture) addKeyOf(t *testing.T, user int64, name string, rights ...string) {
	t.Helper()
	g, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	k := &access.Key{UserID: user, Label: name, Rights: rights, KeyHash: g.Hash, KeyPrefix: g.DisplayPrefix, KeySuffix: g.DisplaySuffix, CreatedAt: time.Now()}
	if err := f.store.CreateAPIKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	f.tokens[name], f.keys[name] = g.Plaintext.Reveal(), k.ID
}

// addRotatedKey stores alice's key with rights inside a rotation's
// overlap: its current secret never used, and its previous secret, the
// credential "<name> previous", verifying for another hour.
func (f *fixture) addRotatedKey(t *testing.T, name string, rights ...string) {
	t.Helper()
	var g [2]access.GeneratedKey
	for i := range g {
		var err error
		if g[i], err = access.GenerateAPIKey("ak_"); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	k := &access.Key{
		UserID: f.alice, Label: name, Rights: rights, KeyHash: g[0].Hash, KeyPrefix: g[0].DisplayPrefix, KeySuffix: g[0].DisplaySuffix,
		CreatedAt: now.Add(-time.Hour), PreviousHash: g[1].Hash, PreviousUntil: now.Add(time.Hour),
	}
	if err := f.store.CreateAPIKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	f.tokens[name], f.tokens[name+" previous"], f.keys[name] = g[0].Plaintext.Reveal(), g[1].Plaintext.Reveal(), k.ID
}

// storedKey is the stored key whose current secret is the credential name.
func (f *fixture) storedKey(t *testing.T, name string) *access.Key {
	t.Helper()
	k, found, err := f.store.APIKeyByHash(t.Context(), access.APIKeyHash(f.tokens[name]))
	if err != nil || !found {
		t.Fatalf("APIKeyByHash(%s) = %v, %v", name, found, err)
	}
	return k
}

// onlyRequestHeader names, as "<method> <path>", the one request
// forwardedClient reads X-Forwarded-For from, so a test proves the
// resolver was handed that request and no copy of it with another method
// or path.
const onlyRequestHeader = "X-Only-Request"

// forwardedClient is a resolver for an app behind a trusted proxy, which
// takes the client from X-Forwarded-For whatever the peer, from the request
// onlyRequestHeader names when it is set.
func forwardedClient(r *http.Request) access.ClientAddr {
	ca := access.ClientAddr{Secure: r.TLS != nil}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		ca.Peer = ap.Addr().Unmap()
	}
	if only := r.Header.Get(onlyRequestHeader); only == "" || only == r.Method+" "+r.URL.Path {
		ca.Forwarded, _ = netip.ParseAddr(r.Header.Get("X-Forwarded-For"))
	}
	return ca
}

func (f *fixture) recordAudit(r *http.Request, e access.AuditEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, audited{req: r, method: r.Method, path: r.URL.Path, event: e})
}

// credential is one way a request presents itself.
type credential struct {
	apply func(f *fixture, r *http.Request)
	name  string
	plain bool // sent over http
}

func cookie(name string) credential {
	return credential{name: name, apply: func(f *fixture, r *http.Request) {
		c := f.authn.Cookie()
		r.AddCookie(&http.Cookie{Name: c.CookieName(), Value: f.tokens[name]})
	}}
}

func bearer(name string) credential {
	return credential{name: name, apply: func(f *fixture, r *http.Request) { r.Header.Set("Authorization", "Bearer "+f.tokens[name]) }}
}

// credentials are the fixture's credentials, in the column order of
// tableWant.
var credentials = []credential{
	{name: "none", apply: func(*fixture, *http.Request) {}},
	cookie("admin"), cookie("admin stale"), cookie("user"), cookie("user stale"),
	bearer("key read"), bearer("key all"), bearer("key none"),
	{name: "key invalid", apply: func(_ *fixture, r *http.Request) { r.Header.Set("Authorization", "Bearer ak_test-key-unknown") }},
	{name: "session gone", apply: func(f *fixture, r *http.Request) {
		c := f.authn.Cookie()
		r.AddCookie(&http.Cookie{Name: c.CookieName(), Value: "no-such-session"})
	}},
	{name: "agent", apply: func(_ *fixture, r *http.Request) { r.Header.Set(agentHeader, "ok") }},
	{name: "mixed", apply: func(f *fixture, r *http.Request) {
		cookie("admin").apply(f, r)
		bearer("key all").apply(f, r)
	}},
	{name: "plain", plain: true, apply: func(f *fixture, r *http.Request) { cookie("admin").apply(f, r) }},
}

func credentialNamed(name string) credential {
	for _, c := range credentials {
		if c.name == name {
			return c
		}
	}
	panic("no credential " + name)
}

// areas describes the area of each of eps, as httpwire.Derive requires.
func areas(eps []httpwire.Endpoint) []httpwire.Area {
	var out []httpwire.Area
	for _, ep := range eps {
		name, _, _ := strings.Cut(ep.Name, ".")
		if !slices.ContainsFunc(out, func(a httpwire.Area) bool { return a.Name == name }) {
			out = append(out, httpwire.Area{Name: name, Description: "The " + name + " rows."})
		}
	}
	return out
}

// row is one fixtureTable row.
type row struct {
	name, path string
	access     httpwire.Access
}

var (
	sessionOnly = []string{accesswire.SchemeSession}
	keyOnly     = []string{accesswire.SchemeKey}
	both        = []string{accesswire.SchemeSession, accesswire.SchemeKey}
)

// rows has a row of every Access shape the Guard decides differently.
var rows = []row{
	{"open.get", "/open", httpwire.Access{Class: httpwire.Public}},
	{"me.get", "/me", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly}},
	{"me.recent", "/me/recent", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, RecentAuth: httpwire.RecentStepUp}},
	{"me.full", "/me/full", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, RecentAuth: httpwire.RecentFullSignIn}},
	{"me.passive", "/me/passive", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, Passive: true}},
	{"me.keyed", "/me/keyed", httpwire.Access{Class: httpwire.Session, Schemes: keyOnly}},
	{"security.get", "/security", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true}},
	{"roles.get", "/roles", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true, Scope: rightAdmin}},
	{"reports.get", "/reports", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, Scope: rightAdmin}},
	{"address.get", "/address", httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true, RecentAuth: httpwire.RecentFullSignIn, Scope: access.RightOwner}},
	{"feed.get", "/feed", httpwire.Access{Class: httpwire.Key, Schemes: keyOnly}},
	{"feed.recent", "/feed/recent", httpwire.Access{Class: httpwire.Key, Schemes: keyOnly, RecentAuth: httpwire.RecentStepUp}},
	{"feed.cookie", "/feed/cookie", httpwire.Access{Class: httpwire.Key, Schemes: sessionOnly}},
	{"exports.get", "/exports", httpwire.Access{Class: httpwire.Key, Schemes: keyOnly, Scope: rightWrite}},
	{"exports.cookie", "/exports/cookie", httpwire.Access{Class: httpwire.Key, Schemes: sessionOnly, Scope: rightWrite}},
	{"items.get", "/items", httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightRead}},
	{"items.admin", "/items/admin", httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightAdmin}},
	{"keys.permit", "/keys/permit", httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightAdmin, RecentAuth: httpwire.RecentStepUp}},
	{"jobs.get", "/jobs", httpwire.Access{Class: httpwire.Scoped, Schemes: keyOnly, Scope: rightWrite}},
	{"drafts.get", "/drafts", httpwire.Access{Class: httpwire.Scoped, Schemes: sessionOnly, Scope: rightWrite}},
}

// serve builds the API of rows with the fixture's Guard, each handler
// recording what it saw into f.ran.
func (f *fixture) serve(t *testing.T) *httpwire.API {
	t.Helper()
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes()}
	var bs []httpwire.Binding
	for _, rw := range rows {
		table.Endpoints = append(table.Endpoints, httpwire.Endpoint{
			Name: rw.name, Method: http.MethodGet, Path: rw.path, Summary: "Read " + rw.name, Description: "Reads " + rw.name + ".", Access: rw.access,
		})
		bs = append(bs, httpwire.Bind(rw.name, f.handler(rw.name)))
	}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, bs,
		httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	return api
}

type call = httpwire.Call[httpwire.None, httpwire.None, httpwire.None, httpwire.None]

func (f *fixture) handler(name string) httpwire.Handler[httpwire.None, httpwire.None, httpwire.None, httpwire.None, httpwire.None] {
	return func(ctx context.Context, _ call) (httpwire.None, error) {
		first, ok := accesswire.Principal(ctx)
		if ok {
			first.User.Username += "!"
			if len(first.Rights) > 0 {
				first.Rights[0] = "changed"
			}
		}
		again, _ := accesswire.Principal(ctx)
		f.ran = &served{row: name, p: httpwire.PrincipalOf(ctx), ap: again, accessOK: ok, person: map[string]error{}}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, action := range f.askPerson {
			wg.Go(func() {
				err := f.guard.Person(ctx, action)
				mu.Lock()
				defer mu.Unlock()
				f.ran.person[action] = err
			})
		}
		wg.Wait()
		if f.ask != nil {
			f.ask(ctx)
		}
		return httpwire.None{}, nil
	}
}

// do serves c's request on the row at path and answers the recording.
func (f *fixture) do(t *testing.T, path string, c credential) *httptest.ResponseRecorder {
	t.Helper()
	scheme := "https"
	if c.plain {
		scheme = "http"
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, scheme+"://example.com/api"+path, http.NoBody)
	c.apply(f, r)
	f.ran = nil
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, r)
	return rec
}

// gated is t's context marked as passed by an httpserver gate whose
// cross-origin check covers api's credential names, which httpwire
// requires of every write to a table with a cookie scheme.
func gated(t *testing.T, api *httpwire.API) context.Context {
	return httpserver.WithTestAuthorityCovering(t.Context(), "example.com", api.Table().CredentialNames())
}

// syncBuffer is a log sink safe for the gate's and the service's
// goroutines.
type syncBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// refusals are the lines the guard wrote on a call that holds its connection.
func (b *syncBuffer) refusals() []string {
	return slices.DeleteFunc(strings.Split(b.String(), "\n"), func(l string) bool {
		return !strings.Contains(l, "access.hold.unavailable")
	})
}

func (b *syncBuffer) contains(s string) bool { return strings.Contains(b.String(), s) }

// rulesSwitch answers the default Rules until bad is set, then Rules
// whose RecentAuth checkRules refuses.
type rulesSwitch struct{ bad atomic.Bool }

func (s *rulesSwitch) rules() account.Rules {
	if s.bad.Load() {
		return account.Rules{RecentAuth: time.Second}
	}
	return account.Rules{}
}
