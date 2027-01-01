package conformance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/core/urlform"
)

const (
	// rpID is a name httptest's certificate holds, so the TLS server is
	// reached under it and passkeys work on its origin.
	rpID     = "example.com"
	origin   = "https://" + rpID
	password = "correct-horse-battery-staple-9" // gitleaks:allow (test fixture password)
)

// What people may do in the suite's app: read, make keys, manage users.
var (
	plainRights = []string{"read"}
	userRights  = []string{"read", access.RightAPIKeys}
	adminRights = []string{"read", access.RightUsers, access.RightAPIKeys}
	everyRight  = append(slices.Clone(adminRights), access.RightSignIn, access.RightBackups) // on an owner's key
)

// policy is one of the two shapes a Service is built in.
type policy struct {
	make account.Policy
	name string
}

var policies = []policy{
	{name: "single_owner", make: account.SingleOwnerPolicy{}},
	{name: "multi_user", make: account.RightsPolicy{}},
}

// quiet drops the log lines a world's warnings and refusals write.
var quiet = slog.New(slog.DiscardHandler)

// fastParams is OWASP's lightest Argon2id row, the floor NewHasher keeps.
var fastParams = access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// world is one app: a Service over a MemStore, its accesshttp routes on a
// mux as an app mounts them, served over TLS.
type world struct {
	mem     accesstest.DirectStore
	authn   *access.Authenticator
	svc     *account.Service
	h       *accesshttp.Handler
	srv     *httptest.Server
	client  *http.Client
	sealer  *sealed.Sealer
	hasher  *access.Hasher
	letters letters
	// provider is what Rules.OIDC resolves to; nil is single sign-on off.
	provider atomic.Pointer[oidc.Provider]
	idp      *accesstest.IdP
	// later edits the Rules from the moment turnOn stores it.
	later atomic.Pointer[func(*account.Rules)]
}

type options struct {
	// rules edits the Rules every operation reads.
	rules func(*account.Rules)
	// owner stores root, the owner, before account.New.
	owner bool
	// bypass is what Config.Bypass answers.
	bypass bool
}

// letters is a Mailer that keeps them for the test.
type letters chan account.Letter

func (p letters) Hold(account.LetterKind) (func(*account.Letter), error) {
	return func(l *account.Letter) {
		if l != nil {
			p <- *l
		}
	}, nil
}

func newWorld(t testing.TB, pol policy, o options) *world {
	t.Helper()
	w := &world{mem: accesstest.Direct(accesstest.NewMemStore()), sealer: sealed.NewEphemeral(), letters: make(letters, 16)}
	authn, err := access.New(w.mem, access.Config{Bypass: func() bool { return o.bypass }, Logger: quiet})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	w.authn = authn
	hasher, err := access.NewHasher(access.HasherConfig{Params: fastParams, Wait: time.Second})
	if err != nil {
		t.Fatalf("access.NewHasher: %v", err)
	}
	w.hasher = hasher
	lcfg := ratelimit.DefaultConfig()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	rp, err := webauthn.New(webauthn.RPConfig{ID: rpID, DisplayName: "Example", Origins: []string{origin}})
	if err != nil {
		t.Fatalf("webauthn.New: %v", err)
	}
	if o.owner {
		w.createUser(t, "root@home", adminRights, true)
	}
	svc, err := account.New(t.Context(), account.Config{
		Store: w.mem, Policy: pol.make, Authenticator: authn, Hasher: hasher, Limiter: limiter,
		TOTP: account.TOTPConfig{Sealer: w.sealer, Issuer: "Example"}, Mailer: w.letters,
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			r := account.Rules{
				Passkeys: webauthn.Method(rp), OIDC: oidc.Method(w.provider.Load()),
				SetupTokenRequired: func(context.Context, account.Client) bool { return false },
			}
			if o.rules != nil {
				o.rules(&r)
			}
			if f := w.later.Load(); f != nil {
				(*f)(&r)
			}
			return r, nil
		},
		Rights: []account.Right{
			{Name: "read", Label: "Read", Allows: "Read everything."},
			{Name: access.RightUsers},
			{Name: access.RightAPIKeys},
			{Name: access.RightSignIn},
			{Name: access.RightBackups},
		},
		Logger: quiet,
	})
	if err != nil {
		t.Fatalf("account.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	w.svc = svc
	h, err := accesshttp.New(accesshttp.Config{
		Account: svc, Errors: writeError,
		Logger: quiet, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", SignInPath: "/signin",
		Pages: accesshttp.AccountPages{ChangePassword: "/account/password"},
	})
	if err != nil {
		t.Fatalf("accesshttp.New: %v", err)
	}
	w.h = h
	mux := http.NewServeMux()
	for path, handler := range accesshttp.ByPath(h.Routes()) {
		mux.Handle(path, handler) // the README's mount
	}
	w.srv = httptest.NewTLSServer(mux)
	t.Cleanup(w.srv.Close)
	w.client = w.srv.Client()
	tr := w.client.Transport.(*http.Transport).Clone()
	addr := w.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	w.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return w
}

// writeError is the envelope configuration.md shows: code, detail, reason
// and fields at the top level.
func writeError(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Code   errcode.Code       `json:"code"`
		Detail string             `json:"detail"`
		Reason string             `json:"reason,omitempty"`
		Fields []access.FieldView `json:"fields,omitempty"`
	}{e.Code, e.Detail, e.Reason, access.FieldViews(e.Fields)})
}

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

// createUser stores a user with password straight into the store.
func (w *world) createUser(t testing.TB, name string, rights []string, owner bool) {
	t.Helper()
	hash := seedHash(t, w.hasher, password)
	now := time.Now()
	u := &access.User{Username: name, PasswordHash: hash, Rights: rights, Enabled: true, Owner: owner, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now}
	if err := w.mem.CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
}

// user is name as stored.
func (w *world) user(t testing.TB, name string) *access.User {
	t.Helper()
	u, found, err := w.mem.UserByUsername(t.Context(), name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%s) = %v, %v", name, found, err)
	}
	return u
}

// session writes a password session for name signed in authAge ago and
// returns its token.
func (w *world) session(t testing.TB, name string, authAge time.Duration) masked.Secret {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: randomHex(t), UserID: w.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now.Add(-authAge), MultiFactor: true,
	}
	if err := w.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

// key mints a key for name out of band.
func (w *world) key(t testing.TB, name string, in account.NewKey) account.CreatedKey {
	t.Helper()
	k, err := w.svc.CreateAPIKey(t.Context(), account.OutOfBand("conformance"), w.user(t, name).ID, in)
	if err != nil {
		t.Fatalf("CreateAPIKey(%s): %v", name, err)
	}
	return k
}

// cred is what one request presents: a session cookie, a Bearer key or
// nothing.
type cred struct {
	session masked.Secret
	key     masked.Secret
}

func sessionCred(token masked.Secret) cred { return cred{session: token} }
func keyCred(key masked.Secret) cred       { return cred{key: key} }

// principal is what the Authenticator grants c.
func (w *world) principal(t testing.TB, c cred) access.Principal {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/", http.NoBody)
	w.present(r, c)
	p, err := w.authn.Authenticate(r)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return p
}

// client is the account.Client of a browser on the RP's origin over TLS.
func client() account.Client {
	origin, err := urlform.ParseOrigin("https://" + rpID)
	if err != nil {
		panic(err)
	}
	return account.Client{Secure: true, Host: rpID, Origin: origin}
}

func (w *world) cookieName() string {
	cfg := w.authn.Cookie()
	return cfg.CookieName()
}

func (w *world) present(r *http.Request, c cred) {
	if c.session.Reveal() != "" {
		r.AddCookie(&http.Cookie{Name: w.cookieName(), Value: c.session.Reveal()})
	}
	if c.key.Reveal() != "" {
		r.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	}
}

// route is the mounted route named name.
func (w *world) route(t testing.TB, name string) accesshttp.Route {
	t.Helper()
	for _, rt := range w.h.Routes() {
		if rt.Name == name {
			return rt
		}
	}
	t.Fatalf("no route %s", name)
	return accesshttp.Route{}
}

// answer is one HTTP response, read whole.
type answer struct {
	header http.Header
	body   []byte
	status int
}

// refusal is answer's error body.
type refusal struct {
	Code   errcode.Code `json:"code"`
	Reason string       `json:"reason"`
}

func (a answer) code() errcode.Code {
	var r refusal
	if a.status < 400 || json.Unmarshal(a.body, &r) != nil {
		return ""
	}
	return r.Code
}

func (a answer) decode(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(a.body, v); err != nil {
		t.Fatalf("status %d body %s: %v", a.status, a.body, err)
	}
}

// call sends name's route as a same-origin browser request, with id as its
// path value and body as its JSON body (none when empty).
func (w *world) call(t testing.TB, name, id, body string, c cred) answer {
	t.Helper()
	r := w.request(t, name, id, body)
	w.present(r, c)
	return w.send(t, r)
}

// request is a same-origin request for name's route, with id as its path
// value and body as its JSON body (none when empty).
func (w *world) request(t testing.TB, name, id, body string) *http.Request {
	t.Helper()
	rt := w.route(t, name)
	path := rt.Path
	if i := strings.IndexByte(path, '{'); i >= 0 {
		path = path[:i] + id + path[strings.IndexByte(path, '}')+1:]
	}
	if name == "authAdminSSOReadiness" {
		path += "?mode=for_linked"
	}
	var rd io.Reader = http.NoBody
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(t.Context(), rt.Method, origin+path, rd)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return r
}

func (w *world) send(t testing.TB, r *http.Request) answer {
	t.Helper()
	resp, err := w.client.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", r.Method, r.URL.Path, err)
	}
	defer resp.Body.Close()
	a := answer{status: resp.StatusCode, header: resp.Header}
	if err := a.read(resp); err != nil {
		t.Fatalf("read %s: %v", r.URL.Path, err)
	}
	return a
}

func (a *answer) read(resp *http.Response) error {
	b, err := io.ReadAll(resp.Body)
	a.body = b
	return err
}

// sessionFrom is the session cookie a's response set.
func (w *world) sessionFrom(t testing.TB, a answer) masked.Secret {
	t.Helper()
	resp := http.Response{Header: a.header}
	for _, c := range resp.Cookies() {
		if c.Name == w.cookieName() && c.Value != "" {
			return masked.NewSecret(c.Value)
		}
	}
	t.Fatalf("status %d body %s: no session cookie", a.status, a.body)
	return masked.Secret{}
}

// authenticates reports whether c is a credential the Authenticator grants.
func (w *world) authenticates(t testing.TB, c cred) bool {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/", http.NoBody)
	w.present(r, c)
	_, err := w.authn.Authenticate(r)
	return err == nil
}

func jsonOf(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

// randomHex is a session ID's form: 32 lowercase hex digits.
func randomHex(t testing.TB) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}
