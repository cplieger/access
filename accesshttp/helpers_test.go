package accesshttp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

const (
	testOrigin   = "https://app.example.com"
	testRPID     = "app.example.com"
	testPassword = "correct-horse-battery-staple-9" // gitleaks:allow (test fixture password)
)

// env is a Handler over a real Service on a MemStore, with what a test reads
// back: every Error the ErrorWriter got, every AuditEvent and the logs.
type env struct {
	mem     accesstest.DirectStore
	authn   *access.Authenticator
	svc     *account.Service
	h       *Handler
	hasher  *access.Hasher
	limiter *ratelimit.Limiter
	logs    *capture.Recorder
	errs    *recorded[access.Error]
	audits  *recorded[access.AuditEvent]
	// rp is what Rules.Passkeys resolves to; nil turns passkeys off mid-test.
	rp atomic.Pointer[webauthn.RelyingParty]
	// provider is what Rules.OIDC resolves to; nil is OIDC off.
	provider atomic.Pointer[oidc.Provider]
	// idp is the IdP useIdP last started, which notLinkedCookie signs in at.
	idp *accesstest.IdP
	// around, when set, wraps the handler of every route route returns.
	around func(Route) http.Handler
	// sealer is Config.TOTP.Sealer under envOptions.totp.
	sealer *sealed.Sealer
}

type envOptions struct {
	edit func(*account.Config)
	// authn edits the Authenticator's config, the zero Config otherwise.
	authn func(e *env, c *access.Config)
	// rules edits the Rules every operation reads.
	rules func(*account.Rules)
	// limits edits the limiter's config, DefaultConfig otherwise.
	limits func(*ratelimit.Config)
	// writer replaces the ErrorWriter, which by default writes the status
	// and nothing else.
	writer func(e *env) access.ErrorWriter
	// wrap substitutes the account the Handler calls.
	wrap func(e *env, s *account.Service) accountAPI
	// store wraps the MemStore both the Authenticator and the Service use.
	store func(accesstest.DirectStore) account.Store
	// handler edits the Handler's config last, after writer.
	handler func(*Config)
	// mem is the MemStore, a new one when nil, so a rebuilt env can share
	// an earlier env's store.
	mem accesstest.DirectStore
	// passkeys sets the relying party for testOrigin.
	passkeys bool
	// totp wires TOTP with env.sealer.
	totp bool
	// owner stores root, the owner, before account.New, as a completed
	// setup leaves it.
	owner bool
}

// fastParams is OWASP's lightest Argon2id row, so a test hashes quickly at
// the floor NewHasher enforces.
var fastParams = access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// hashWait bounds a busy hash, so holdBudget's refusals come fast.
const hashWait = 50 * time.Millisecond

type recorded[T any] struct {
	items []T
	mu    sync.Mutex
}

func (r *recorded[T]) add(v T) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, v)
}

// all is every item recorded so far, oldest first. It shares the record's
// array, so a census env that reads it per request copies nothing: read it,
// never write through it.
func (r *recorded[T]) all() []T {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clip(r.items)
}

var auditKinds = sync.OnceValue(AuditKinds)

var seeded struct {
	texts map[string][]string
	mu    sync.Mutex
}

// seedHash is text hashed at h's parameters, often a seed another fixture
// made, so it may share that seed's salt and take no budget share:
// derivations are most of a fixture's set-up under -race.
func seedHash(t testing.TB, h *access.Hasher, text string) access.Hash {
	t.Helper()
	seeded.mu.Lock()
	for _, s := range seeded.texts[text] {
		if hash := access.NewHash(s); !h.NeedsRehash(hash) {
			seeded.mu.Unlock()
			return hash
		}
	}
	seeded.mu.Unlock()
	hash, err := h.Hash(t.Context(), text)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	seeded.mu.Lock()
	defer seeded.mu.Unlock()
	if seeded.texts == nil {
		seeded.texts = map[string][]string{}
	}
	seeded.texts[text] = append(seeded.texts[text], hash.Reveal())
	return hash
}

// appRights is the app's list in these tests: one right of its own beside the
// shared ones that access asks for.
var appRights = []account.Right{
	{Name: access.RightView},
	{Name: "read", Label: "Read reports", Allows: "Open the reports."},
	{Name: access.RightUsers},
	{Name: access.RightAPIKeys},
}

// plainRights are what these tests create and invite people with, userRights
// those of a user who also makes keys, and adminRights every one but view.
var (
	plainRights = []string{"read"}
	userRights  = []string{"read", access.RightAPIKeys}
	adminRights = []string{"read", access.RightUsers, access.RightAPIKeys}
)

func newEnv(t testing.TB, o envOptions) *env {
	t.Helper()
	e := &env{mem: o.mem, errs: &recorded[access.Error]{}, audits: &recorded[access.AuditEvent]{}}
	if e.mem == nil {
		e.mem = accesstest.Direct(accesstest.NewMemStore())
	}
	var store account.Store = e.mem
	if o.store != nil {
		store = o.store(e.mem)
	}
	var acfg access.Config
	if o.authn != nil {
		o.authn(e, &acfg)
	}
	authn, err := access.New(account.AuthStore(store), acfg)
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	e.authn = authn
	hasher, err := access.NewHasher(access.HasherConfig{Params: fastParams, Wait: hashWait})
	if err != nil {
		t.Fatalf("access.NewHasher: %v", err)
	}
	e.hasher = hasher
	lcfg := ratelimit.DefaultConfig()
	if o.limits != nil {
		o.limits(&lcfg)
	}
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	e.limiter = limiter
	if o.passkeys {
		rp, rpErr := webauthn.New(webauthn.RPConfig{ID: testRPID, DisplayName: "Example", Origins: []string{testOrigin}})
		if rpErr != nil {
			t.Fatalf("webauthn.New: %v", rpErr)
		}
		e.rp.Store(rp)
	}
	if o.owner {
		e.createUser(t, "root@home", adminRights)
	}
	logger, logs := capture.New()
	e.logs = logs
	cfg := account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Rights:        appRights,
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			r := account.Rules{
				Passkeys: webauthn.Method(e.rp.Load()), OIDC: oidc.Method(e.provider.Load()),
				SetupTokenRequired: func(context.Context, account.Client) bool { return false },
			}
			if o.rules != nil {
				o.rules(&r)
			}
			return r, nil
		},
		Logger:     logger,
		FailureKey: []byte("accesshttp-test-failure-key-32by"),
	}
	if o.totp {
		e.sealer = sealed.NewEphemeral()
		cfg.TOTP = account.TOTPConfig{Sealer: e.sealer, Issuer: "Example"}
	}
	if o.edit != nil {
		o.edit(&cfg)
	}
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("account.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	e.svc = svc
	var acct accountAPI = svc
	if o.wrap != nil {
		acct = o.wrap(e, svc)
	}
	writer := access.ErrorWriter(func(w http.ResponseWriter, _ *http.Request, er access.Error) {
		e.errs.add(er)
		w.WriteHeader(er.Status)
	})
	if o.writer != nil {
		writer = o.writer(e)
	}
	hcfg := Config{
		Errors: writer,
		Audit: func(_ *http.Request, ev access.AuditEvent) {
			if served(ev.Kind) && !slices.Contains(auditKinds(), ev.Kind) {
				t.Errorf("audit kind %q is not one AuditKinds lists", ev.Kind)
			}
			e.audits.add(ev)
		},
		Logger:     logger,
		Prefix:     "/api/auth",
		OIDCPrefix: "/api/auth/oidc",
		SignInPath: "/signin",
	}
	if o.handler != nil {
		o.handler(&hcfg)
	}
	h, err := newHandler(hcfg, acct)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	e.h = h
	return e
}

// served reports a kind whose audit name is a route's in specs, not one a
// test built for itself.
func served(kind string) bool {
	i := strings.LastIndexByte(kind, '.')
	for j := range specs {
		if i > 0 && cmp.Or(specs[j].audit, specs[j].name) == kind[:i] {
			return true
		}
	}
	return false
}

// route returns the mounted route named name, its handler wrapped in
// around when set.
func (e *env) route(t testing.TB, name string) Route {
	t.Helper()
	for _, rt := range e.h.Routes() {
		if rt.Name == name {
			if e.around != nil {
				rt.Handler = e.around(rt)
			}
			return rt
		}
	}
	t.Fatalf("no route %s", name)
	return Route{}
}

// request builds a same-origin request for rt with a JSON body (none when
// body is empty) and the given cookies, its {id} 1.
func request(rt Route, body string, cookies ...*http.Cookie) *http.Request {
	return requestFor(rt, "1", body, cookies...)
}

// requestFor is request with id as rt's {id} path value.
func requestFor(rt Route, id, body string, cookies ...*http.Cookie) *http.Request {
	return requestAt(testOrigin, strings.ReplaceAll(rt.Path, "{id}", id), rt, body, cookies...)
}

// requiredQueries is the query a route answers bad_query without,
// which every request requestAt builds for it carries.
var requiredQueries = map[string]string{"authAdminSSOReadiness": "mode=for_linked"}

// requestAt is a same-origin request for rt to path on origin.
func requestAt(origin, path string, rt Route, body string, cookies ...*http.Cookie) *http.Request {
	if q, ok := requiredQueries[rt.Name]; ok && !strings.Contains(path, "?") {
		path += "?" + q
	}
	r := httptest.NewRequest(rt.Method, origin+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// do serves r on rt mounted at its Path on a ServeMux, as an app mounts
// it, so the handler reads its path values, and returns the response.
func do(rt Route, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	mux.Handle(rt.Path, rt.Handler)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// jsonBody marshals v or fails the test.
// fieldsText is e's refused fields as "path:code", space-separated.
func fieldsText(e access.Error) string {
	parts := make([]string, len(e.Fields))
	for i, f := range e.Fields {
		parts[i] = f.Path + ":" + string(f.Code)
	}
	return strings.Join(parts, " ")
}

func jsonBody(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

// createUser stores a user with testPassword straight into the store, so
// no Rules (a breach check that is down) refuse the fixture.
func (e *env) createUser(t testing.TB, name string, rights []string) {
	t.Helper()
	hash := seedHash(t, e.hasher, testPassword)
	now := time.Now()
	// root stands for the owner account.New marks at start.
	owner := name == "root@home" && slices.Contains(rights, access.RightUsers)
	u := &access.User{Username: name, PasswordHash: hash, Rights: slices.Clone(rights), Enabled: true, Owner: owner, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now}
	if err := e.mem.CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
}

// errPendingAnswer is completed's refusal of a pending answer.
var errPendingAnswer = errors.New("test: the sign-in answered a pending sign-in")

// completed is a password sign-in's SignedIn, and errPendingAnswer for a
// pending one.
func completed(out account.LoginResult, err error) (account.SignedIn, error) {
	if err == nil && out.Pending != nil {
		return account.SignedIn{}, errPendingAnswer
	}
	return out.SignedIn, err
}

// sessionCookie signs name in directly through the Service and returns its
// session cookie.
func (e *env) sessionCookie(t testing.TB, name string) *http.Cookie {
	t.Helper()
	out, err := completed(e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: name, Password: masked.NewSecret(testPassword)}))
	if err != nil {
		t.Fatalf("PasswordLogin: %v", err)
	}
	cfg := e.authn.Cookie()
	return &http.Cookie{Name: cfg.CookieName(), Value: out.Token.Reveal()}
}

// provedTwoFactors marks every session of name as one whose sign-in proved
// two factors, so it outlives the second-factor rule turning on.
func (e *env) provedTwoFactors(t testing.TB, name string) {
	t.Helper()
	sessions, err := e.mem.SessionsByUserID(t.Context(), e.user(t, name).ID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	for _, s := range sessions {
		next := s
		next.MultiFactor = true
		if err := e.mem.RotateSession(t.Context(), account.Rotation{ID: s.ID, UserID: s.UserID, ExpectHash: s.TokenHash, Next: next}); err != nil {
			t.Fatalf("RotateSession: %v", err)
		}
	}
}

// specNamed returns the spec named name.
func specNamed(t testing.TB, name string) *routeSpec {
	t.Helper()
	for i := range specs {
		if specs[i].name == name {
			return &specs[i]
		}
	}
	t.Fatalf("no spec %s", name)
	return nil
}

// unwireOIDC makes c.Rules answer what it answered without single sign-on.
func unwireOIDC(c *account.Config) {
	was := c.Rules
	c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
		r, err := was(ctx, tx)
		r.OIDC = account.OIDCMethod{}
		return r, err
	}
}
