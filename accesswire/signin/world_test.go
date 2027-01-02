package signin_test

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/signin"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/core/urlform"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
)

const (
	home  = "https://notes.example.org"
	moved = "https://pages.example.net"
	pass  = "a long and good password"
)

// world is an app with its accounts and the settings of its sign-in in one file,
// behind the real guard.
type world struct {
	stop     func() // ends that the app follows its settings
	db       *sqlitestore.DB
	set      *signin.Set
	accounts *account.Service
	authn    *access.Authenticator
	api      *httpwire.API
	tokens   map[string]string
	hint     map[string]string // the account header each page has seen
	named    []signin.Address
	landed   []signin.Origin // the address at each Config.Landed
	stuck    error           // what Config.Landed answers
	owner    *access.User
	puts     int
	admitted chan struct{} // gets a value for each request the guard has let in
}

// noticing is the guard, and says when it has decided.
type noticing struct {
	*accesswire.Guard
	w *world
}

func (n noticing) Admit(r *http.Request, row string, a httpwire.Access, holds bool) httpwire.Admission {
	out := n.Guard.Admit(r, row, a, holds)
	select {
	case n.w.admitted <- struct{}{}:
	default:
	}
	return out
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// opened is where a request comes from: the name in the browser and the Host the
// app gets, which are one but behind a proxy that hides the name.
type opened struct{ browser, host string }

func at(origin string) opened { return opened{origin, strings.TrimPrefix(origin, "https://")} }

// newWorld is an app whose owner has turned the second factor for everybody off,
// and newApp one as it is at first.
func newWorld(t *testing.T) *world { return buildWorld(t, &signin.Factors{}) }

func newApp(t *testing.T) *world { return buildWorld(t, nil) }

func buildWorld(t *testing.T, saved *signin.Factors, prepare ...func(*signin.Set)) *world {
	t.Helper()
	ctx := t.Context()
	w := &world{tokens: map[string]string{}, hint: map[string]string{}, admitted: make(chan struct{}, 1)}
	w.set = must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Pages: mailsend.Pages{Password: "/signin#link="}, Callback: "/api/auth/oidc/callback", Sealer: sealed.New([32]byte{9}), Named: func(a signin.Address) { w.named = append(w.named, a) }, Landed: func(context.Context) error {
		w.landed = append(w.landed, w.named[len(w.named)-1].Address)
		return w.stuck
	}}))
	for _, do := range prepare {
		do(w.set)
	}
	files := must(sqlitestore.Create(ctx, sqlitestore.Config{Dir: t.TempDir(), Version: "1", Files: []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{accessdb.Part(), w.set.Part()}}}}))
	t.Cleanup(func() { _ = files.Close(context.Background()) })
	w.db = must(files.DB("app"))
	if saved != nil {
		if err := w.db.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error { return w.set.SaveFactors(ctx, tx, *saved) }); err != nil {
			t.Fatal(err)
		}
	}
	w.stop = sync.OnceFunc(must(w.set.Open(ctx, w.db)))
	t.Cleanup(w.stop)
	t.Cleanup(func() { _ = w.set.Shutdown(context.Background()) })
	store := accessdb.New(w.db)
	w.authn = must(access.New(account.AuthStore(store), access.Config{
		Cookie: access.CookieConfig{Name: "notes"}, TimeoutSource: w.set.Timeouts,
		ActivityThrottle: time.Minute, // or the guard would write at each request, and wait behind a held write
	}))
	limiter := must(ratelimit.New(ctx, ratelimit.DefaultConfig()))
	w.accounts = must(account.New(ctx, account.Config{
		Store: store, Policy: account.RightsPolicy{}, Authenticator: w.authn, Hasher: must(access.NewHasher(access.HasherConfig{})), Limiter: limiter,
		Rights: []account.Right{{Name: "settings"}, {Name: access.RightUsers}, {Name: access.RightSignIn}}, Rules: w.set.Rules, Mailer: w.set.Mailer(), Breach: w.set.Breach(), FirstOwner: w.set.FirstOwner(), TOTP: account.TOTPConfig{Sealer: sealed.NewEphemeral(), Issuer: "Notes"},
	}))
	t.Cleanup(func() { _ = w.accounts.Shutdown(context.Background()); _ = limiter.Shutdown(context.Background()) })
	w.api = must(w.table(must(w.set.Adapter(w.accounts))))
	return w
}

// table is the app's API with every row of adapter.
func (w *world) table(adapter *httpwire.Adapter) (*httpwire.API, error) {
	guard := must(accesswire.New(accesswire.Config{Accounts: w.accounts}))
	var mount []string
	for i := range adapter.Endpoints {
		mount = append(mount, adapter.Endpoints[i].Name)
	}
	return httpwire.New(&httpwire.Table{
		Prefix: "/api", Catalog: must(httpwire.NewCatalog(accesswire.Specs())), Schemes: guard.Schemes(), Adapters: []httpwire.AdapterUse{{Adapter: adapter, Mount: mount}},
	}, nil, httpwire.WithGuard(noticing{guard, w}), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(must(httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{}))),
		httpwire.WithSealer(sealed.New([32]byte{7})), httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
}

// setUp is newWorld after a first setup from the page at.
func setUp(t *testing.T, from opened, prepare ...func(*signin.Set)) *world {
	t.Helper()
	w := buildWorld(t, &signin.Factors{}, prepare...)
	w.setUpFrom(t, from)
	w.enter(t, "owner elsewhere", w.owner, time.Now())
	w.enter(t, "owner, old sign-in", w.owner, time.Now().Add(-time.Hour))
	w.enter(t, "admin", w.person(t, "admin@example.org", "settings", access.RightUsers), time.Now())
	w.key(t, "key", w.owner.ID, "settings", access.RightUsers)
	w.key(t, "key, sign-in", w.owner.ID, "settings", access.RightSignIn)
	return w
}

func (w *world) key(t *testing.T, name string, user int64, rights ...string) (id int64) {
	t.Helper()
	key := must(access.GenerateAPIKey("no_"))
	w.update(t, func(ctx context.Context, tx account.Tx) error {
		k := &access.Key{UserID: user, Label: name + strconv.Itoa(len(w.tokens)), Rights: rights, KeyHash: key.Hash, KeyPrefix: key.DisplayPrefix, KeySuffix: key.DisplaySuffix, CreatedAt: time.Now()}
		defer func() { id = k.ID }()
		return tx.CreateAPIKey(ctx, k)
	})
	w.tokens[name] = key.Plaintext.Reveal()
	return id
}

// setUpFrom is the first setup from the page from, which signs its owner in.
func (w *world) setUpFrom(t *testing.T, from opened) {
	t.Helper()
	token, err := w.accounts.IssueSetupToken(t.Context(), account.OutOfBand("test"), 0)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.accounts.SetupWithPassword(t.Context(), w.client(from), account.SetupPassword{Username: "owner@example.org", Password: masked.NewSecret(pass), Token: token})
	if err != nil {
		t.Fatal(err)
	}
	w.owner, w.tokens["owner"] = out.SignedIn.User, out.SignedIn.Token.Reveal()
	w.settle(t)
}

// codeFor is the code of now of the secret an app showed as text.
func codeFor(t *testing.T, text masked.Secret) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	return totp.Code(secret, totp.Step(time.Now()))
}

// principal is who a session signs in as.
func (w *world) principal(t *testing.T, who string) access.Principal {
	t.Helper()
	c := w.authn.Cookie()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, home, http.NoBody)
	r.AddCookie(&http.Cookie{Name: c.CookieName(), Value: w.tokens[who]})
	p, err := w.authn.Authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (*world) client(from opened) account.Client {
	scheme, _, _ := strings.Cut(cmp.Or(from.browser, home), "://")
	host, _ := urlform.ParseOrigin(scheme + "://" + from.host)
	page, _ := urlform.ParseOrigin(from.browser)
	return account.Client{Host: from.host, Origin: host, OriginHeader: page, Secure: true}
}

// follows reports whether the app goes by what has been saved.
func (w *world) follows(t *testing.T) bool {
	t.Helper()
	want := w.saved(t)
	r, err := w.set.Rules(t.Context(), nil)
	return err == nil && r.HTTPSOrigin == want.HTTPSOrigin && slices.Equal(r.Origins, want.Origins) && r.RequireSecondFactor == want.RequireSecondFactor && r.OwnerPasswordsOnly == want.OwnerPasswordsOnly && r.Breach == want.Breach
}

// settle waits for it, after the first setup, which nothing waits for.
func (w *world) settle(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !w.follows(t); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the app does not go by what has been saved")
		}
	}
}

// saved is the rules in the file, read as a write reads them, and stored their
// address.
func (w *world) saved(t *testing.T) (out account.Rules) {
	t.Helper()
	w.update(t, func(ctx context.Context, tx account.Tx) (err error) {
		out, err = w.set.Rules(ctx, tx)
		return err
	})
	return out
}

// put writes body into the file as the section, as no page would, and waits until
// the app goes by it.
func (w *world) put(t *testing.T, section, body string) {
	t.Helper()
	w.puts++ // each has a tag of its own, or the app sees no change
	if err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		if _, err := tx.ExecContext(ctx, "insert into settings_sections(name, body, tag, was, mark, who, at) values(?1, ?2, ?3, '', '', 'test', 1) on conflict do update set body = ?2, tag = ?3", section, body, strings.Repeat(string(rune('a'+w.puts)), 26)); err != nil {
			return err
		}
		_, err := tx.Changed(ctx, "settings."+section)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.settle(t)
}

func (w *world) stored(t *testing.T) string { t.Helper(); return w.saved(t).HTTPSOrigin }

func (w *world) update(t *testing.T, do func(context.Context, account.Tx) error) {
	t.Helper()
	if err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error { return do(ctx, accessdb.In(tx)) }); err != nil {
		t.Fatal(err)
	}
}

func (w *world) person(t *testing.T, name string, rights ...string) *access.User {
	t.Helper()
	u := &access.User{Username: name, Rights: rights, Enabled: true, CreatedAt: time.Now()}
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.CreateUser(ctx, u) })
	return u
}

// confirm makes u's address a confirmed one, and gives u a password.
func (w *world) confirm(t *testing.T, u *access.User) {
	t.Helper()
	u.ConfirmedAt = time.Now()
	if u.PasswordHash.IsZero() {
		u.PasswordHash = access.NewHash("a hash nobody has the password of")
	}
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.UpdateUser(ctx, u) })
}

// forgetMail takes the section "mail" back to what it was before anybody saved it.
func (w *world) forgetMail(t *testing.T) {
	t.Helper()
	if err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		for _, table := range []string{"settings_sections where name", "settings_secrets where section"} {
			if _, err := tx.ExecContext(ctx, "delete from "+table+" = 'mail'"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (w *world) passkey(t *testing.T, u *access.User, rp string) {
	t.Helper()
	w.update(t, func(ctx context.Context, tx account.Tx) error {
		return tx.CreatePasskey(ctx, &access.PasskeyCredential{UserID: u.ID, CredentialID: fmt.Appendf(nil, "%s at %s", u.Username, rp), PublicKey: []byte{1}, RPID: rp, CreatedAt: time.Now()})
	})
}

// enter signs u in as who, with a full sign-in at.
func (w *world) enter(t *testing.T, who string, u *access.User, at time.Time) {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	w.tokens[who] = token.Reveal()
	w.update(t, func(ctx context.Context, tx account.Tx) error {
		return tx.CreateSession(ctx, &access.Session{ID: fmt.Sprintf("%032x", len(w.tokens)), UserID: u.ID, TokenHash: hash, AuthMethod: access.MethodPassword, CreatedAt: at, LastActivity: time.Now(), AuthTime: at})
	})
}

type reply struct {
	body map[string]any
	raw  string
	code int
}

// says is what an answer refuses at its fields, or the answer's own code.
func (r reply) says() string {
	var out []string
	switch fields := r.body["fields"].(type) {
	case map[string]any:
		for at, f := range fields {
			out = append(out, fmt.Sprintf("%s=%v", at, f.(map[string]any)["code"]))
		}
	case []any:
		for _, f := range fields {
			m := f.(map[string]any)
			out = append(out, fmt.Sprintf("%v=%v", m["path"], m["code"]))
		}
	}
	if len(out) == 0 {
		return fmt.Sprint(r.body["code"])
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (w *world) send(t *testing.T, who string, from opened, method, path, tag string, value any) reply {
	t.Helper()
	body := ""
	if value != nil {
		body = string(must(json.Marshal(map[string]any{"value": value})))
	}
	return w.sendBody(t, who, from, method, path, tag, body)
}

func (w *world) sendBody(t *testing.T, who string, from opened, method, path, tag, body string) reply {
	t.Helper()
	return w.sendFrom(t, who, from, method, path, tag, strings.NewReader(body))
}

// sendFrom reads the body when the app does.
func (w *world) sendFrom(t *testing.T, who string, from opened, method, path, tag string, body io.Reader) reply {
	t.Helper()
	ctx := httpserver.WithTestAuthorityCovering(context.Background(), from.host, httpserver.CredentialNames{EveryWrite: true})
	r := httptest.NewRequestWithContext(ctx, method, "https://"+from.host+"/api/signin"+path, body)
	if text, is := body.(*strings.Reader); !is || text.Len() > 0 {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from.browser)
	}
	if tag != "" {
		r.Header.Set("If-Match", `"`+tag+`"`)
	}
	if strings.HasPrefix(who, "key") {
		r.Header.Set("Authorization", "Bearer "+w.tokens[who])
	} else if who != "" {
		c := w.authn.Cookie()
		r.AddCookie(&http.Cookie{Name: c.CookieName(), Value: w.tokens[who]})
	}
	if h := w.hint[who]; h != "" && method != http.MethodGet && !strings.HasPrefix(who, "key") {
		r.Header.Set("Account-Expect", h)
	}
	rec := httptest.NewRecorder()
	w.api.ServeHTTP(rec, r)
	if h := rec.Header().Get("Account-Hint"); h != "" {
		w.hint[who] = h
	}
	out := reply{code: rec.Code, raw: rec.Body.String()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

// tag opens the section in every page and answers its tag.
func (w *world) tag(t *testing.T, section string) string {
	t.Helper()
	got := w.send(t, "admin", at(home), http.MethodGet, section, "", nil)
	if got.code != http.StatusOK {
		t.Fatalf("GET %s = %d %v", section, got.code, got.body)
	}
	for _, who := range []string{"owner", "owner elsewhere", "owner, old sign-in"} {
		w.send(t, who, at(home), http.MethodGet, section, "", nil)
	}
	return got.body["tag"].(string)
}

// save saves as the owner from a page, and answers the check before it too.
func (w *world) save(t *testing.T, from opened, section string, value any) (saved, check reply) {
	t.Helper()
	tag := w.tag(t, section)
	check = w.send(t, "owner", from, http.MethodPost, section+"/check", "", value)
	saved = w.send(t, "owner", from, http.MethodPut, section, tag, value)
	if !w.follows(t) {
		t.Errorf("the save was answered %d before the app went by it", saved.code)
	}
	return saved, check
}

// behind asks as who, after the guard has let it in and while another write, end, has the
// store.
func (w *world) behind(t *testing.T, who string, end func(context.Context, account.Tx) error, ask func() reply) reply {
	t.Helper()
	w.send(t, who, at(home), http.MethodGet, "/stay", "", nil) // or the guard notes the use of a key, and waits too
	<-w.admitted
	held, let, done := make(chan struct{}), make(chan struct{}), make(chan reply)
	go func() {
		_ = w.db.Save(context.Background(), func(ctx context.Context, tx *sqlitestore.Tx) error {
			close(held)
			<-let
			return end(ctx, accessdb.In(tx))
		})
	}()
	<-held
	go func() { done <- ask() }()
	<-w.admitted
	close(let)
	return <-done
}

// fortnight is a save of 14 days as who.
func (w *world) fortnight(t *testing.T, who string) func() reply {
	t.Helper()
	tag := w.tag(t, "/stay")
	return func() reply {
		return w.send(t, who, at(home), http.MethodPut, "/stay", tag, map[string]any{"trusted_days": 14, "other_ms": 3_600_000})
	}
}

func names(address string, aliases ...string) map[string]any {
	return map[string]any{"address": address, "aliases": append([]string{}, aliases...)}
}

// dump is every row of the file, but for what each request may touch.
func (w *world) dump(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := w.db.Read(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		tables, err := sqlitestore.All(ctx, tx, func(r *sql.Rows) (s string, err error) { err = r.Scan(&s); return s, err }, "select name from sqlite_schema where type = 'table' and (name like 'access_%' or name like 'settings_%') order by name")
		if err != nil {
			return err
		}
		for _, n := range tables {
			if err := sqlitestore.Each(ctx, tx, func(r *sql.Rows) error {
				cols, err := r.Columns()
				if err != nil {
					return err
				}
				row, into := make([]any, len(cols)), make([]any, len(cols))
				for i := range row {
					into[i] = &row[i]
				}
				if err := r.Scan(into...); err != nil {
					return err
				}
				for i, c := range cols {
					if c != "last_activity" && c != "last_ip" {
						fmt.Fprintf(&b, "%s.%s=%v ", n, c, row[i])
					}
				}
				b.WriteByte('\n')
				return nil
			}, "select * from "+n); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
