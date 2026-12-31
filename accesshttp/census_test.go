package accesshttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// censusMark is the context key every census request carries, so the
// recording store counts that request's account store calls and no sweep's.
type censusMark struct{}

var errStubbed = errors.New("census: operation reached")

// credential is what a census principal presents.
type credential int

const (
	credNone credential = iota
	credStale
	credSession
	credKey
	credAgent
	credBypass
)

// censusPrincipal is one row of the census matrix.
type censusPrincipal struct {
	send   func(r *http.Request)
	name   string
	rights []string // a key's rights
	kind   credential
	fault  errcode.Code // what the Authenticator refuses a fault principal with
	recent bool         // a session inside RecentAuth
	admin  bool         // the principal's user is an admin
	public bool         // a fault refused on a public route too
}

// guardAnswer is the census cell for p on d: the code the guard refuses
// with, or "" when p passes it.
func (p *censusPrincipal) guardAnswer(d *Descriptor) errcode.Code {
	if d.Class == ClassPublic && !p.public {
		return ""
	}
	if p.fault != "" {
		return p.fault
	}
	if d.Class == ClassKey && p.kind == credKey {
		return ""
	}
	if d.Class == ClassKey && p.kind != credNone && p.kind != credStale {
		return access.CodeKeyRequired
	}
	keyClass := d.Class == ClassKeyRight || d.Class == ClassRecentOrKeyRight
	switch p.kind {
	case credNone:
		return access.CodeAuthRequired
	case credStale:
		return access.CodeSessionExpired
	case credSession:
		switch d.Class {
		case ClassSession, ClassKeyRight:
			return ""
		case ClassRecentAuth, ClassRecentOrKeyRight:
			if p.recent {
				return ""
			}
			return access.CodeRecentAuthRequired
		default:
		}
	case credKey:
		if keyClass && slices.Contains(p.rights, d.Right) {
			return ""
		}
		if keyClass {
			return access.CodeRightRequired
		}
	default:
		if keyClass {
			return access.CodePersonRequired
		}
	}
	return access.CodePersonRequired
}

// census is a handler whose operations it counts and, while stub is set,
// stubs with fault (errStubbed when nil), over a store that counts each
// census request's account calls. faults are principals the Authenticator
// refuses, outside the matrix.
type census struct {
	*env
	store      *countingStore
	fault      atomic.Pointer[error]
	lastOp     atomic.Pointer[string]
	principals []censusPrincipal
	faults     []censusPrincipal
	reached    atomic.Int64
	stub       atomic.Bool
}

// principal is the census principal named name.
func (c *census) principal(t testing.TB, name string) *censusPrincipal {
	t.Helper()
	i := slices.IndexFunc(c.principals, func(p censusPrincipal) bool { return p.name == name })
	if i < 0 {
		t.Fatalf("no census principal %s", name)
	}
	return &c.principals[i]
}

// agentVerifier is a custom verifier in marotte's agent-key shape: an
// X-Agent header grants root its comma-separated rights. X-Agent-Fault
// "refused" makes it refuse the credential, and "down" fail as its store
// would.
type agentVerifier struct{ e *env }

func (v agentVerifier) Verify(ctx context.Context, r *http.Request) (access.Principal, bool, error) {
	switch r.Header.Get("X-Agent-Fault") {
	case "refused":
		return access.Principal{}, false, &access.InvalidCredentialError{Method: "agent", Err: access.ErrAccountDisabled}
	case "down":
		return access.Principal{}, false, fmt.Errorf("%w: agent store", access.ErrAuthBackend)
	default:
	}
	sent, ok := r.Header["X-Agent"]
	if !ok {
		return access.Principal{}, false, nil
	}
	u, found, err := v.e.mem.UserByUsername(ctx, "root@home")
	if err != nil || !found {
		return access.Principal{}, false, err
	}
	rights := strings.FieldsFunc(sent[0], func(r rune) bool { return r == ',' })
	return access.Principal{User: u, Method: "agent", Rights: rights}, true, nil
}

var censusRights = adminRights

// newCensus builds a census env; bypass grants every request the bypass
// principal.
func newCensus(t *testing.T, bypass bool) *census {
	t.Helper()
	c := &census{store: &countingStore{mark: censusMark{}}}
	c.env = newEnv(t, envOptions{
		edit: func(cfg *account.Config) {
			c.store.wrap(cfg.Store)
			cfg.Store = c.store
		},
		authn: func(e *env, cfg *access.Config) {
			cfg.Verifier = agentVerifier{e}
			if bypass {
				cfg.Bypass = func() bool { return true }
			}
		},
		wrap: func(_ *env, s *account.Service) accountAPI {
			return stubAccount{accountAPI: s, answer: func(op string) (bool, error) {
				c.reached.Add(1)
				c.lastOp.Store(&op)
				if f := c.fault.Load(); f != nil {
					return c.stub.Load(), *f
				}
				return c.stub.Load(), errStubbed
			}}
		},
	})
	if bypass {
		c.principals = []censusPrincipal{{name: "bypass", kind: credBypass, admin: true, send: func(*http.Request) {}}}
		return c
	}
	c.createUser(t, "root@home", adminRights)
	c.createUser(t, "alice@home", userRights)
	c.createUser(t, "kim@home", adminRights)
	cookie := func(ck *http.Cookie) func(*http.Request) { return func(r *http.Request) { r.AddCookie(ck) } }
	minted := 0
	key := func(username string, rights ...string) func(*http.Request) {
		minted++
		k := c.mintKey(t, username, account.NewKey{Label: username + " " + strconv.Itoa(minted), Rights: rights})
		return func(r *http.Request) { withBearer(r, k.Plaintext) }
	}
	agent := func(rights string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Agent", rights) }
	}
	kimKey := key("kim@home", access.RightUsers)
	mixedCookie, mixedKey := cookie(c.storedSession(t, "root@home", 0, 0)), key("root@home", censusRights...)
	kim := c.user(t, "kim@home")
	kim.Rights = userRights
	if err := c.mem.UpdateUser(t.Context(), kim); err != nil {
		t.Fatalf("UpdateUser(kim): %v", err)
	}
	c.principals = []censusPrincipal{
		{name: "none", kind: credNone, send: func(*http.Request) {}},
		{name: "stale_session", kind: credStale, admin: true, send: cookie(c.storedSession(t, "root@home", 48*time.Hour, 48*time.Hour))},
		{name: "full_session", kind: credSession, admin: true, send: cookie(c.storedSession(t, "root@home", time.Hour, 0))},
		{name: "recent_session", kind: credSession, admin: true, recent: true, send: cookie(c.storedSession(t, "root@home", 0, 0))},
		{name: "user_recent_session", kind: credSession, recent: true, send: cookie(c.storedSession(t, "alice@home", 0, 0))},
		{name: "admin_key_every_right", kind: credKey, admin: true, rights: adminRights, send: key("root@home", adminRights...)},
		{name: "admin_key_read", kind: credKey, admin: true, rights: []string{"read"}, send: key("root@home", "read")},
		{name: "users_key_of_a_plain_user", kind: credKey, rights: nil, send: kimKey},
		{name: "admin_key_users", kind: credKey, admin: true, rights: []string{access.RightUsers}, send: key("root@home", access.RightUsers)},
		{name: "admin_key_api_keys", kind: credKey, admin: true, rights: []string{access.RightAPIKeys}, send: key("root@home", access.RightAPIKeys)},
		{name: "agent_no_right", kind: credAgent, admin: true, send: agent("")},
		{name: "agent_every_right", kind: credAgent, admin: true, send: agent(strings.Join(censusRights, ","))},
	}
	fault := func(how string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Agent-Fault", how) }
	}
	c.faults = []censusPrincipal{
		{name: "unknown_key", fault: access.CodeKeyInvalid, send: func(r *http.Request) { withBearer(r, masked.NewSecret("not-a-key")) }},
		{name: "agent_refused", fault: access.CodeAuthRequired, send: fault("refused")},
		{name: "agent_store_down", fault: access.CodeAccountsUnavailable, send: fault("down")},
		{name: "plain_request", fault: access.CodeHTTPSRequired, send: func(r *http.Request) { r.TLS = nil }},
		{name: "cookie_and_key", fault: access.CodeMixedCredentials, public: true, send: func(r *http.Request) { mixedCookie(r); mixedKey(r) }},
	}
	return c
}

// storedSession writes a full session for name straight into the store,
// signed in authAge ago and last active activeAge ago, and returns its
// cookie.
func (e *env) storedSession(t testing.TB, name string, authAge, activeAge time.Duration) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now.Add(-activeAge), LastActivity: now.Add(-activeAge), AuthTime: now.Add(-authAge), MultiFactor: true,
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return e.cookie(token)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// censusPathValue is a well-formed path value for rt that names nothing
// stored, so an admin's write past the policy finds no target.
func censusPathValue(t testing.TB, rt Route) string {
	switch specNamed(t, rt.Name).pathID {
	case pathSession, pathBrowser, pathInvite:
		return strings.Repeat("ab", hexIDLen/2)
	default:
		return "999999"
	}
}

// censusBody is a body rt decodes: its request type's golden fixture,
// less setup_choice, which a Service with no FirstOwner refuses.
func censusBody(t testing.TB, rt Route) string {
	t.Helper()
	if rt.Request == nil {
		return ""
	}
	for _, f := range fixtures() {
		if f.name == rt.Request.Name() {
			if v, ok := f.value.(SetupPasswordRequest); ok {
				v.SetupChoice = nil
				return jsonBody(t, v)
			}
			return jsonBody(t, f.value)
		}
	}
	t.Fatalf("no fixture for %s", rt.Request.Name())
	return ""
}

// serve sends p's request on rt and returns the response, the Errors it
// recorded and the account store calls it made.
func (c *census) serve(t *testing.T, rt Route, p *censusPrincipal, body string) (w *httptest.ResponseRecorder, errs []access.Error, calls int64) {
	t.Helper()
	r := requestFor(rt, censusPathValue(t, rt), body)
	p.send(r)
	r = r.WithContext(context.WithValue(r.Context(), censusMark{}, true))
	errsBefore, callsBefore := len(c.errs.all()), c.store.calls.Load()
	w = do(rt, r)
	return w, c.errs.all()[errsBefore:], c.store.calls.Load() - callsBefore
}

// TestCensusMatrix is the census: every principal against every route,
// A refused cell runs over the
// real Service and answers its guard code with no account store call and no
// operation called, so a guard that lets it through to account, which
// refuses most of them with the same code and some before any store read,
// fails. A passing cell reaches its operation, stubbed so no cell writes,
// except on the admin reads, whose real policy answers
// admin and non-admin apart.
func TestCensusMatrix(t *testing.T) {
	descriptors := func(t *testing.T) {
		e := newEnv(t, envOptions{})
		named := engineFiles(e.h.Routes())
		for _, f := range fixtures() {
			named[f.name+".json"] = true
		}
		routes := e.h.Routes()
		if len(routes) != len(specs) {
			t.Errorf("%d routes, %d specs", len(routes), len(specs))
		}
		for _, rt := range routes {
			if rt.Handler == nil || !slices.Contains([]Class{ClassPublic, ClassSession, ClassRecentAuth, ClassKey, ClassKeyRight, ClassRecentOrKeyRight}, rt.Class) {
				t.Errorf("%s: handler %v, class %q", rt.Name, rt.Handler != nil, rt.Class)
			}
			for _, typ := range []string{typeName(rt.Request), typeName(rt.Response)} {
				if typ != "" && !named[typ+".json"] {
					t.Errorf("%s: no fixture for %s", rt.Name, typ)
				}
			}
		}
	}
	t.Run("every_descriptor_has_a_route_fixture_and_class", descriptors)
	envs := []*census{newCensus(t, false), newCensus(t, true)}
	for i, rt := range envs[0].h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			for _, c := range envs {
				for j := range c.principals {
					t.Run(c.principals[j].name, func(t *testing.T) { c.cell(t, c.h.Routes()[i], &c.principals[j]) })
				}
			}
		})
	}
}

func typeName(t reflect.Type) string {
	if t == nil {
		return ""
	}
	return t.Name()
}

// cell runs one census cell.
func (c *census) cell(t *testing.T, rt Route, p *censusPrincipal) {
	want := p.guardAnswer(&rt.Descriptor)
	viaPolicy := want == "" && rt.Class == ClassKeyRight && rt.Right == access.RightUsers
	c.stub.Store(want == "" && !viaPolicy)
	defer c.stub.Store(false)
	reachedBefore := c.reached.Load()
	w, errs, calls := c.serve(t, rt, p, censusBody(t, rt))
	reached := c.reached.Load() > reachedBefore
	switch {
	case want != "":
		if len(errs) != 1 || errs[0].Code != want || w.Code != access.NewError(want, "", nil).Status {
			t.Errorf("status %d, errors %+v, want %s", w.Code, errs, want)
		}
		if calls != 0 || reached {
			t.Errorf("the refused request made %d account store calls (operation called: %v)", calls, reached)
		}
	case viaPolicy && !p.admin:
		if len(errs) != 1 || errs[0].Code != access.CodeRightRequired {
			t.Errorf("status %d, errors %+v, want auth_right_required from the policy", w.Code, errs)
		}
	case viaPolicy && (rt.Method == http.MethodDelete || rt.Name == "authAdminUserFactors" || rt.Name == "authAdminUserBrowsers"):
		if len(errs) != 1 || errs[0].Code != access.CodeNotFound {
			t.Errorf("status %d, errors %+v, want an admin's not_found for what is missing", w.Code, errs)
		}
	case viaPolicy:
		if w.Code != http.StatusOK || len(errs) != 0 {
			t.Errorf("status %d, errors %+v, want an admin's data", w.Code, errs)
		}
	case !reached && rt.Name != "authRights" && rt.Name != "authWellKnownChangePassword": // they read the Config alone
		t.Errorf("status %d, errors %+v; the request never reached its operation", w.Code, errs)
	default:
	}
}

// TestCensusUserNamingAdminRoutes is the census's policy-before-existence
// cells: a non-admin's recent session on each user-naming admin route, for
// an existing and a missing ID with the same body, and, a key with
// users naming an admin, all answer a 403 alike
// and write nothing.
func TestCensusUserNamingAdminRoutes(t *testing.T) {
	c := newCensus(t, false)
	root := c.user(t, "root@home")
	rootID := c.userID(t, "root@home")
	unchanged := jsonBody(t, UserUpdateRequest{Rights: &root.Rights, Enabled: &root.Enabled})
	bodies := map[string]func(id string) string{
		"authAdminUserUpdate":  func(string) string { return unchanged },
		"authAdminUsersDelete": func(id string) string { return `{"users":[` + id + `]}` },
	}
	userSession := &c.principals[slices.IndexFunc(c.principals, func(p censusPrincipal) bool { return p.name == "user_recent_session" })]
	usersKey := &c.principals[slices.IndexFunc(c.principals, func(p censusPrincipal) bool { return p.name == "admin_key_users" })]
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			rt := c.route(t, name)
			send := func(p *censusPrincipal, id string) (*httptest.ResponseRecorder, access.Error) {
				r := requestFor(rt, id, body(id))
				p.send(r)
				before := len(c.errs.all())
				w := do(rt, r)
				errs := c.errs.all()[before:]
				if len(errs) != 1 || w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "username") {
					t.Fatalf("id %s: status %d, errors %+v, body %q; want a 403 and no UserView", id, w.Code, errs, w.Body.String())
				}
				return w, access.Error{Code: errs[0].Code, Detail: errs[0].Detail, Reason: errs[0].Reason, Status: errs[0].Status}
			}
			existing, existingErr := send(userSession, rootID)
			missing, missingErr := send(userSession, "999999")
			if !reflect.DeepEqual(existingErr, missingErr) || existing.Code != missing.Code || existing.Body.String() != missing.Body.String() {
				t.Errorf("existing %d %+v %q, missing %d %+v %q; want identical answers", existing.Code, existingErr, existing.Body, missing.Code, missingErr, missing.Body)
			}
			send(usersKey, rootID)
		})
	}
	if r := c.user(t, "root@home"); !r.May(access.RightUsers) || !r.Enabled || len(c.liveTokens(t)) != 0 {
		t.Errorf("root %+v, %d live tokens; want nothing written", r, len(c.liveTokens(t)))
	}
}
