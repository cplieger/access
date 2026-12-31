package account_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// testFailureKey is a fixed 32-byte failure key.
var testFailureKey = []byte("account-test-failure-key-32bytes")

// testHTTPSOrigin is the Rules.HTTPSOrigin of every test that declares one.
const testHTTPSOrigin = "https://grelot.example"

// fixture is one Service over a MemStore, with the collaborators a test
// reads back.
type fixture struct {
	mem    accesstest.DirectStore
	authn  *access.Authenticator
	svc    *account.Service
	events *eventLog
	logs   *capture.Recorder
	cfg    account.Config
}

// options adjust a fixture before New.
type options struct {
	events   *eventLog // OnEvent's log; a new one when nil
	timeouts func() access.SessionTimeouts
	rules    func() account.Rules
	edit     func(*account.Config)
	ctx      context.Context
	hook     func(ctx context.Context) // Hooks.BetweenSessionCalls
	hooks    account.Hooks
	store    *faultStore // the Store when set, over its own MemStore
	cookie   string      // the session cookie's base name; empty is the default
}

// newFixture builds a Service and shuts it down at cleanup. Built inside a
// synctest bubble, the Service's sweep and every clock run on the bubble's
// time.
func newFixture(t testing.TB, o options) *fixture {
	t.Helper()
	f := &fixture{mem: accesstest.Direct(accesstest.NewMemStore()), events: o.events}
	var store account.Store = f.mem
	if o.store != nil {
		f.mem, store = o.store.mem, o.store
	}
	if f.events == nil {
		f.events = &eventLog{}
	}
	authn, err := access.New(account.AuthStore(f.mem), access.Config{TimeoutSource: o.timeouts, Cookie: access.CookieConfig{Name: o.cookie}})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	f.authn = authn
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatalf("access.NewHasher: %v", err)
	}
	lcfg := ratelimit.DefaultConfig()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	var logger *slog.Logger
	logger, f.logs = capture.New()
	rules := o.rules
	if rules == nil {
		rules = func() account.Rules { return account.Rules{} }
	}
	f.cfg = account.Config{
		Store:         store,
		Policy:        account.RightsPolicy{},
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		Rules:         answering(rules),
		OnEvent:       f.events.record,
		Logger:        logger,
		FailureKey:    slices.Clone(testFailureKey),
		Rights:        appRights,
	}
	if o.edit != nil {
		o.edit(&f.cfg)
	}
	ctx := o.ctx
	if ctx == nil {
		ctx = t.Context()
	}
	hooks := o.hooks
	if o.hook != nil {
		hooks.BetweenSessionCalls = o.hook
	}
	svc, err := account.NewWithHooks(ctx, f.cfg, hooks)
	if err != nil {
		t.Fatalf("account.New: %v", err)
	}
	f.svc = svc
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return f
}

// storeHandle is another Store value over the same records, as another
// process opening the same database holds.
type storeHandle struct{ account.Store }

// otherProcess is cfg as another process over cfg.Store's records builds
// it, a restart included: a Store value and an Authenticator of its own.
func otherProcess(t testing.TB, cfg account.Config) account.Config {
	t.Helper()
	cfg.Store = &storeHandle{Store: cfg.Store}
	return ownAuthenticator(t, cfg)
}

// ownAuthenticator is cfg with an Authenticator of its own over cfg.Store,
// with cfg's cookie and timeouts.
func ownAuthenticator(t testing.TB, cfg account.Config) account.Config {
	t.Helper()
	authn, err := access.New(account.AuthStore(cfg.Store), access.Config{Cookie: cfg.Authenticator.Cookie(), TimeoutSource: cfg.Authenticator.Timeouts})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	cfg.Authenticator = authn
	return cfg
}

// eventLog records every event OnEvent receives.
type eventLog struct {
	events []account.Event
	mu     sync.Mutex
}

func (l *eventLog) record(ev account.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
}

func (l *eventLog) all() []account.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// warnings counts the records logged at WARN.
func warnings(rec *capture.Recorder) int {
	n := 0
	for _, r := range rec.Records("") {
		if r.Level == slog.LevelWarn {
			n++
		}
	}
	return n
}

// errorLogs counts the records logged at ERROR.
func errorLogs(rec *capture.Recorder) int {
	n := 0
	for _, r := range rec.Records("") {
		if r.Level == slog.LevelError {
			n++
		}
	}
	return n
}

// recordText is r's message and each attribute as key=value, one string a
// test searches.
func recordText(r slog.Record) string {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" " + a.String())
		return true
	})
	return b.String()
}

// appRights is the app's list in these tests: two rights of its own beside
// the shared ones that access itself asks for.
var appRights = []account.Right{
	{Name: access.RightView},
	{Name: "read", Label: "Read reports", Allows: "Open the reports."},
	{Name: "write", Label: "Write reports", Allows: "Change the reports."},
	{Name: access.RightUsers},
	{Name: access.RightAPIKeys},
}

// userRights are the rights of a user who manages nobody, and adminRights
// every right but an owner's, in the list's order.
var (
	userRights  = []string{"read", "write", access.RightAPIKeys}
	adminRights = []string{"read", "write", access.RightUsers, access.RightAPIKeys}
)

// plainRights are what a sign-up gives and what these tests invite and create
// people with, and usersKey the rights of a key that may do so: it gives only
// what it has.
var (
	plainRights = []string{"read", "write"}
	usersKey    = []string{"read", "write", access.RightUsers}
)

// onlyUsers is what a change between userRights and adminRights gives or takes.
var onlyUsers = []string{access.RightUsers}

// mustUser stores a user.
func mustUser(t *testing.T, s account.Store, name string, rights []string) *access.User {
	t.Helper()
	u := &access.User{Username: name, Rights: slices.Clone(rights), Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now()}
	if err := accesstest.Direct(s).CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

// mustOwner stores an enabled admin carrying the owner flag.
func mustOwner(t *testing.T, s account.Store, name string) *access.User {
	t.Helper()
	u := &access.User{Username: name, Rights: adminRights, Enabled: true, Owner: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now()}
	if err := accesstest.Direct(s).CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

// sessionPrincipal stores a session of u signed in at authTime and returns
// the principal the Authenticator grants for it.
func (f *fixture) sessionPrincipal(t *testing.T, u *access.User, authTime time.Time) access.Principal {
	t.Helper()
	return f.sessionPrincipalAt(t, u, time.Now(), authTime)
}

// sessionPrincipalAt is sessionPrincipal for a session last used at now, the
// Service's own clock where the test moves it.
func (f *fixture) sessionPrincipalAt(t testing.TB, u *access.User, now, authTime time.Time) access.Principal {
	t.Helper()
	sess := &access.Session{
		ID: newSessionID(t), UserID: u.ID,
		AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: authTime,
	}
	p, _ := f.principalOf(t, sess)
	return p
}

// cookies is the cookie of each session a fixture stored, by the hash it is
// stored under.
var cookies sync.Map // access.HashKey to masked.Secret

// cookieOf is the cookie p's session was stored with, zero for no session.
func cookieOf(p *access.Principal) masked.Secret {
	cookie, _ := cookies.Load(p.SessionTokenHash().Key())
	token, _ := cookie.(masked.Secret)
	return token
}

// principalOf stores sess under a fresh token, as a sign-in that met the
// second-factor rule wrote it, and returns the principal the Authenticator
// grants for it, and the token.
func (f *fixture) principalOf(t testing.TB, sess *access.Session) (access.Principal, masked.Secret) {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	cookies.Store(hash.Key(), token)
	sess.TokenHash, sess.MultiFactor = hash, true
	if err := f.mem.CreateSession(t.Context(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	p, err := f.authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate(session): %v", err)
	}
	return p, token
}

// authenticate runs the Authenticator on a request carrying token as its
// session cookie.
func (f *fixture) authenticate(ctx context.Context, token masked.Secret) (access.Principal, error) {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", http.NoBody)
	cookie := f.authn.Cookie()
	req.AddCookie(&http.Cookie{Name: cookie.CookieName(), Value: token.Reveal()})
	return f.authn.Authenticate(req)
}

// principal is the principal the Authenticator grants for a session token.
func (f *fixture) principal(t testing.TB, token masked.Secret) access.Principal {
	t.Helper()
	pr, err := f.authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return pr
}

// plainPrincipalOf stores sess and returns the principal the Authenticator
// grants for it, marked plain as an app's own Principal without Secure is:
// Authenticate refuses every plain request itself.
func (f *fixture) plainPrincipalOf(t testing.TB, sess *access.Session) access.Principal {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	cookies.Store(hash.Key(), token)
	sess.TokenHash = hash
	if err := f.mem.CreateSession(t.Context(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	cookie := f.authn.Cookie()
	req.AddCookie(&http.Cookie{Name: cookie.CookieName(), Value: token.Reveal()})
	p, err := f.authn.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate(session): %v", err)
	}
	p.Secure = false
	return p
}

// keyPrincipal stores a key of u carrying rights and returns the principal
// the Authenticator grants for it.
func (f *fixture) keyPrincipal(t *testing.T, u *access.User, rights ...string) access.Principal {
	t.Helper()
	p, _ := f.keyPrincipalFor(t, f.authn, u, time.Time{}, nil, rights...)
	return p
}

func (f *fixture) keyPrincipalFor(t *testing.T, authn *access.Authenticator, u *access.User, expires time.Time, lineage []int64, rights ...string) (access.Principal, access.Key) {
	t.Helper()
	g, err := access.GenerateAPIKey("")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	key := &access.Key{
		UserID: u.ID, KeyHash: g.Hash, KeyPrefix: g.DisplayPrefix, KeySuffix: g.DisplaySuffix,
		Rights: rights, CreatedAt: time.Now(), ExpiresAt: expires, LineageIDs: slices.Clone(lineage),
	}
	if err := f.mem.CreateAPIKey(t.Context(), key); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if authn == nil {
		return access.Principal{}, *key
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+g.Plaintext.Reveal())
	p, err := authn.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate(key): %v", err)
	}
	return p, *key
}

// bypassPrincipal is the principal an Authenticator in bypass grants.
func (f *fixture) bypassPrincipal(t *testing.T) access.Principal {
	t.Helper()
	authn, err := access.New(f.mem, access.Config{Bypass: func() bool { return true }, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatalf("access.New(bypass): %v", err)
	}
	p, err := authn.Authenticate(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody))
	if err != nil {
		t.Fatalf("Authenticate(bypass): %v", err)
	}
	return p
}

// customVerifier grants every request one app-synthesised principal.
type customVerifier struct{ p access.Principal }

func (v customVerifier) Verify(context.Context, *http.Request) (access.Principal, bool, error) {
	return v.p, true, nil
}

func (f *fixture) customPrincipal(t *testing.T, method access.Method, keyID int64, rights ...string) access.Principal {
	t.Helper()
	agent := access.Principal{User: &access.User{ID: 900, Username: "agent", Rights: adminRights, Enabled: true}, Method: method, KeyID: keyID, Rights: rights}
	authn, err := access.New(f.mem, access.Config{Verifier: customVerifier{p: agent}})
	if err != nil {
		t.Fatalf("access.New(verifier): %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	req.Header.Set("Authorization", "Bearer agent-credential")
	p, err := authn.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate(custom): %v", err)
	}
	return p
}

var sessionIDs struct {
	mu sync.Mutex
	n  int
}

// newSessionID is a unique 32-hex session ID, in creation order.
func newSessionID(t testing.TB) string {
	t.Helper()
	sessionIDs.mu.Lock()
	defer sessionIDs.mu.Unlock()
	sessionIDs.n++
	return sessionIDFor(sessionIDs.n)
}

func sessionIDFor(n int) string {
	const digits = "0123456789abcdef"
	b := []byte("00000000000000000000000000000000")
	for i := len(b) - 1; n > 0; i-- {
		b[i] = digits[n%16]
		n /= 16
	}
	return string(b)
}

// revokedEntries is every session_revoked entry s holds.
func revokedEntries(t *testing.T, s account.Store) []account.LogEntry {
	t.Helper()
	var out []account.LogEntry
	for _, e := range logOf(t, s) {
		if e.Event.Kind == account.EventSessionRevoked {
			out = append(out, e)
		}
	}
	return out
}
