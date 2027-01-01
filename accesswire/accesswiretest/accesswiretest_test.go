package accesswiretest_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/accesswiretest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/httpwire/httpwiretest"
)

// vocabulary is the list of rights the kit is built with, which a row's Scope
// names.
var vocabulary = []account.Right{
	{Name: "write", Label: "Write", Allows: "Change an item."},
	{Name: "read", Label: "Read", Allows: "See the items."},
}

// rowsArea describes the area every endpoint row is in.
var rowsArea = []httpwire.Area{{Name: "rows", Description: "The kit's rows."}}

type call = httpwire.Call[httpwire.None, httpwire.None, httpwire.None, httpwire.None]

// ran is what a row's handler saw.
type ran struct {
	row string
	p   httpwire.Principal
	ap  access.Principal
	ok  bool // accesswire.Principal's
}

// kit is an API of rows served by the kit's Guard.
type kit struct {
	guard *accesswire.Guard
	api   *httpwire.API
	ran   *ran
	rows  []httpwire.Endpoint
}

func newKit(t *testing.T, guard *accesswire.Guard, rows []httpwire.Endpoint) *kit {
	t.Helper()
	k := &kit{guard: guard, rows: rows}
	schemes := guard.Schemes()
	if slices.ContainsFunc(rows, func(ep httpwire.Endpoint) bool {
		return slices.Contains(ep.Access.Schemes, accesswire.SetupScheme().Name)
	}) {
		schemes = append(schemes, accesswire.SetupScheme())
	}
	table := &httpwire.Table{Catalog: catalog(t), Prefix: "/api", Schemes: schemes, Areas: rowsArea, Endpoints: rows}
	bs := make([]httpwire.Binding, 0, len(rows))
	for _, ep := range rows {
		bs = append(bs, httpwire.Bind(ep.Name, func(ctx context.Context, _ call) (httpwire.None, error) {
			ap, ok := accesswire.Principal(ctx)
			k.ran = &ran{row: ep.Name, p: httpwire.PrincipalOf(ctx), ap: ap, ok: ok}
			return httpwire.None{}, nil
		}))
	}
	var err error
	k.api, err = httpwire.New(table, bs, append(options(t), httpwire.WithGuard(guard))...)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// options are the API options every kit table is served with, but the
// guard.
func options(t *testing.T) []httpwire.Option {
	t.Helper()
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{Burst: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return []httpwire.Option{
		httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }),
	}
}

func catalog(t *testing.T) *httpwire.Catalog {
	t.Helper()
	c, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// do serves ep as c over HTTPS, on a request a gate covering the table's
// credential names passed, with the Account-Expect hint on a write.
func (k *kit) do(t *testing.T, ep *httpwire.Endpoint, c httpwiretest.Credential, hint string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := httpserver.WithTestAuthorityCovering(t.Context(), "example.com", k.api.Table().CredentialNames())
	r := c.Apply(httptest.NewRequestWithContext(ctx, ep.Method, "https://example.com/api"+ep.Path, http.NoBody))
	if ep.Method != http.MethodGet && hint != "" {
		r.Header.Set("Account-Expect", strconv.Quote(hint))
	}
	k.ran = nil
	rec := httptest.NewRecorder()
	k.api.ServeHTTP(rec, r)
	return rec
}

func endpoint(i int, method string, a httpwire.Access) httpwire.Endpoint {
	return httpwire.Endpoint{
		Name: fmt.Sprintf("rows.r%d", i), Method: method, Path: fmt.Sprintf("/r%d", i),
		Summary: "Row " + strconv.Itoa(i), Description: "Serves row " + strconv.Itoa(i) + ".", Access: a,
	}
}

// derivable is every Access httpwire.Derive accepts on a GET row of a
// table holding the schemes it names, up to the Scope's value: in the
// vocabulary or outside it.
func derivable(t *testing.T, g *accesswire.Guard) []httpwire.Access {
	t.Helper()
	cat := catalog(t)
	var out []httpwire.Access
	for _, class := range []httpwire.Class{httpwire.Public, httpwire.Session, httpwire.Key, httpwire.Scoped} {
		for _, schemes := range [][]string{nil, {accesswire.SchemeSession}, {accesswire.SchemeKey}, {accesswire.SchemeSession, accesswire.SchemeKey}} {
			for _, scope := range []string{"", "read", "write"} {
				for flags := range 12 {
					a := httpwire.Access{Class: class, Schemes: schemes, Scope: scope, RecentAuth: httpwire.Recency(flags % 3), PersonOnly: flags&4 != 0, Passive: flags&8 != 0}
					var named []httpwire.Scheme
					for _, s := range g.Schemes() {
						if slices.Contains(schemes, s.Name) {
							named = append(named, s)
						}
					}
					tb := &httpwire.Table{Catalog: cat, Schemes: named, Areas: rowsArea, Endpoints: []httpwire.Endpoint{endpoint(0, http.MethodGet, a)}}
					if _, err := httpwire.Derive(tb, g.Codes); err == nil {
						out = append(out, a)
					}
				}
			}
		}
	}
	return out
}

// kitRows is a GET row of every derivable Access and of a setup's call, then four writes: a
// PersonOnly one listing key_rotate with RecentAuth and one without, a
// PersonOnly one listing admin_account, which a step-up by a code passes,
// and a Session one listing key_rotate, whose handler would decide the
// action itself.
func kitRows(t *testing.T, g *accesswire.Guard) []httpwire.Endpoint {
	t.Helper()
	accesses := derivable(t, g)
	checkCoverage(t, accesses)
	rows := make([]httpwire.Endpoint, 0, len(accesses)+5)
	for i, a := range accesses {
		rows = append(rows, endpoint(i, http.MethodGet, a))
	}
	rows = append(rows, endpoint(len(rows), http.MethodGet, accesswire.SetupAccess()))
	session := []string{accesswire.SchemeSession}
	for _, w := range []struct {
		action string
		a      httpwire.Access
	}{
		{"key_rotate", httpwire.Access{Class: httpwire.Session, Schemes: session, PersonOnly: true, RecentAuth: httpwire.RecentStepUp}},
		{"key_rotate", httpwire.Access{Class: httpwire.Session, Schemes: session, PersonOnly: true}},
		{"admin_account", httpwire.Access{Class: httpwire.Session, Schemes: session, PersonOnly: true}},
		{"key_rotate", httpwire.Access{Class: httpwire.Session, Schemes: session}},
	} {
		ep := endpoint(len(rows), http.MethodPost, w.a)
		ep.PersonActions = []string{w.action}
		rows = append(rows, ep)
	}
	return rows
}

// TestExpect serves every kitRows row as every credential of the kit
// through httpwire.New with the kit's Guard, and holds each answer to
// Expect: a refusal at access's status with no row run, or the row run as
// the credential's principal, its shape holding exactly the credential's
// scopes.
func TestExpect(t *testing.T) {
	guard := accesswiretest.Guard(t, vocabulary)
	creds := accesswiretest.Credentials(t, vocabulary)
	kinds := map[httpwiretest.CredentialKind]bool{}
	for _, c := range creds {
		kinds[c.Kind] = true
	}
	if len(kinds) != 6 {
		t.Fatalf("credentials of %d kinds, want all six to hold Expect with", len(kinds))
	}
	k := newKit(t, guard, kitRows(t, guard))
	hints := map[string]string{}
	for i := range k.rows {
		ep := &k.rows[i]
		for _, c := range creds {
			t.Run(ep.Name+" as "+c.Name, func(t *testing.T) {
				rec := k.do(t, ep, c, hints[c.Name])
				want := accesswiretest.Expect(ep, c)
				if want != "" {
					checkRefused(t, k, rec, want)
					return
				}
				checkRan(t, k, ep, c, rec)
				if k.ran != nil && k.ran.p.Kind() == httpwire.ShapeSession {
					hints[c.Name] = k.ran.p.Hint()
				}
			})
		}
	}
}

// TestAccessMatrix runs httpwiretest.AccessMatrix over kitRows with the
// kit's Guard, Credentials and Expect, as an app's test does.
func TestAccessMatrix(t *testing.T) {
	guard := accesswiretest.Guard(t, vocabulary)
	table := &httpwire.Table{Catalog: catalog(t), Prefix: "/api", Schemes: append(guard.Schemes(), accesswire.SetupScheme()), Areas: rowsArea, Endpoints: kitRows(t, guard)}
	httpwiretest.AccessMatrix(t, table, guard, accesswiretest.Credentials(t, vocabulary), accesswiretest.Expect, options(t)...)
}

// checkCoverage fails t unless the derivable Accesses hold every class,
// each flag and each Scoped scheme set, so a Derive probe refusing for an
// unrelated reason cannot leave TestExpect with nothing to hold.
func checkCoverage(t *testing.T, accesses []httpwire.Access) {
	t.Helper()
	seen := map[string]bool{}
	for _, a := range accesses {
		seen[fmt.Sprint("class ", a.Class)] = true
		seen[fmt.Sprint("recent ", a.RecentAuth)] = true
		seen[fmt.Sprint("person ", a.PersonOnly)] = true
		seen[fmt.Sprint("passive ", a.Passive)] = true
		seen[fmt.Sprint("scope ", a.Scope)] = true
		if a.Class == httpwire.Scoped {
			seen[fmt.Sprint("scoped ", a.Schemes)] = true
		}
	}
	for _, want := range []string{
		fmt.Sprint("class ", httpwire.Public), fmt.Sprint("class ", httpwire.Session), fmt.Sprint("class ", httpwire.Key), fmt.Sprint("class ", httpwire.Scoped),
		fmt.Sprint("recent ", httpwire.RecentStepUp), fmt.Sprint("recent ", httpwire.RecentFullSignIn), "person true", "passive true", "scope ", "scope read", "scope write",
		"scoped [session]", "scoped [key]", "scoped [session key]",
	} {
		if !seen[want] {
			t.Errorf("no derivable Access has %s", want)
		}
	}
}

func checkRefused(t *testing.T, k *kit, rec *httptest.ResponseRecorder, want errcode.Code) {
	t.Helper()
	env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("answered %d with no envelope: %v; Expect gives %s", rec.Code, err, want)
	}
	if env.Code != want || rec.Code != accesswire.Specs()[want].Status {
		t.Errorf("answered %d %s, Expect gives %d %s", rec.Code, env.Code, accesswire.Specs()[want].Status, want)
	}
	if k.ran != nil {
		t.Errorf("the row ran for a request Expect refuses")
	}
}

func checkRan(t *testing.T, k *kit, ep *httpwire.Endpoint, c httpwiretest.Credential, rec *httptest.ResponseRecorder) {
	t.Helper()
	if k.ran == nil || k.ran.row != ep.Name {
		t.Fatalf("answered %d %s without running the row; Expect admits it", rec.Code, rec.Body.String())
	}
	kind, scopes := httpwire.ShapeAnonymous, []string(nil)
	if ep.Access.Class != httpwire.Public {
		kind, scopes = httpwire.ShapeSession, slices.Sorted(slices.Values(c.Scopes))
		if c.Kind == httpwiretest.Key {
			kind = httpwire.ShapeKey
		}
	}
	s := k.guard.Shape(k.ran.p)
	if k.ran.p.Kind() != kind || s.Principal != kind || !slices.Equal(s.Scopes, scopes) {
		t.Errorf("ran as kind %d with shape %d %q; want kind %d with scopes %q", k.ran.p.Kind(), s.Principal, s.Scopes, kind, scopes)
	}
}

// accounts are the kit's accounts, by username.
var accounts = map[string]struct {
	may   bool // it may do what each right names
	owner bool
}{"owner": {true, true}, "admin": {true, false}, "user": {false, false}}

// TestCredentials holds the kit's credential set to its fixture: one with
// no credential, an owner's, an admin's and a user's session each past its
// recent sign-in, stepped up by a code since and signed in in full within
// it, an admin's key with every right, one with none and an expired
// one, and a user's key with every right, each admitted as the account it
// names with the rights that count for it, and each Apply adding its
// credential to a copy of its request.
func TestCredentials(t *testing.T) {
	guard := accesswiretest.Guard(t, vocabulary)
	creds := accesswiretest.Credentials(t, vocabulary)
	k := newKit(t, guard, []httpwire.Endpoint{
		endpoint(0, http.MethodGet, httpwire.Access{Class: httpwire.Session, Schemes: []string{accesswire.SchemeSession}}),
		endpoint(1, http.MethodGet, httpwire.Access{Class: httpwire.Key, Schemes: []string{accesswire.SchemeKey}}),
	})
	kinds := map[httpwiretest.CredentialKind]int{}
	users := map[string]map[httpwiretest.CredentialKind]bool{} // username to its sessions' kinds
	held := map[string][]string{}                              // a key credential's name to the user and the rights of its key
	names := map[string]bool{}
	for _, c := range creds {
		kinds[c.Kind]++
		if names[c.Name] || c.Name == "" {
			t.Errorf("credential name %q is empty or repeated", c.Name)
		}
		names[c.Name] = true
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/api/me", http.NoBody)
		if got := c.Apply(r); got == r || len(r.Header) != 0 {
			t.Errorf("%s: Apply changed its request: %v", c.Name, r.Header)
		}
		switch c.Kind {
		case httpwiretest.Session, httpwiretest.SessionStepUp, httpwiretest.SessionRecent:
			k.do(t, &k.rows[0], c, "")
			if k.ran == nil || !k.ran.ok {
				t.Errorf("%s: not admitted on a Session row", c.Name)
				continue
			}
			u := k.ran.ap.User
			name := strings.TrimSuffix(u.Username, "@home")
			if want := accounts[name]; !strings.HasPrefix(c.Name, name+" ") || u.May("read") != want.may || u.May("write") != want.may || u.Owner != want.owner {
				t.Errorf("%s: admitted as %s, rights %v, owner %v; want the account it names, %+v", c.Name, u.Username, u.Rights, u.Owner, want)
			}
			if users[name] == nil {
				users[name] = map[httpwiretest.CredentialKind]bool{}
			}
			users[name][c.Kind] = true
			var want []string
			if accounts[name].may {
				want = []string{"read", "write"}
			}
			if accounts[name].owner {
				want = []string{"backups", "owner", "read", "sign_in", "write"}
			}
			if !slices.Equal(c.Scopes, want) || !slices.Equal(guard.Shape(k.ran.p).Scopes, want) {
				t.Errorf("%s: Scopes %q and the Guard passes %q, want %q", c.Name, c.Scopes, guard.Shape(k.ran.p).Scopes, want)
			}
		case httpwiretest.Key:
			k.do(t, &k.rows[1], c, "")
			if k.ran == nil || !k.ran.ok {
				t.Errorf("%s: not admitted on a Key row", c.Name)
				continue
			}
			var want []string
			if c.Name == "key, every right" {
				want = []string{"read", "write"}
			}
			if !slices.Equal(c.Scopes, want) || !slices.Equal(guard.Shape(k.ran.p).Scopes, want) {
				t.Errorf("%s: Scopes %q and the Guard passes %q, want %q", c.Name, c.Scopes, guard.Shape(k.ran.p).Scopes, want)
			}
			held[c.Name] = append([]string{k.ran.ap.User.Username}, slices.Sorted(slices.Values(k.ran.ap.Rights))...)
		case httpwiretest.None, httpwiretest.KeyInvalid:
		}
	}
	want := map[httpwiretest.CredentialKind]int{httpwiretest.None: 1, httpwiretest.Session: 3, httpwiretest.SessionStepUp: 3, httpwiretest.SessionRecent: 3, httpwiretest.Key: 3, httpwiretest.KeyInvalid: 1}
	for kind, n := range want {
		if kinds[kind] != n {
			t.Errorf("%d credentials of kind %d, want %d", kinds[kind], kind, n)
		}
	}
	for name := range accounts {
		if !users[name][httpwiretest.Session] || !users[name][httpwiretest.SessionStepUp] || !users[name][httpwiretest.SessionRecent] {
			t.Errorf("no session of each kind for the %s account", name)
		}
	}
	if len(users) != len(accounts) {
		t.Errorf("sessions of %d accounts %v, want an owner, an admin and a user", len(users), users)
	}
	wantHeld := map[string][]string{
		"key, every right": {"admin@home", "read", "write"}, "key, no right": {"admin@home"}, "user's key, every right": {"user@home", "read", "write"},
	}
	if !reflect.DeepEqual(held, wantHeld) {
		t.Errorf("each key's user and rights = %q, want %q", held, wantHeld)
	}
}

// TestKitRefusesAList: rights account.New refuses fail the test that asked.
func TestKitRefusesAList(t *testing.T) {
	bare := []account.Right{{Name: "read"}}
	if !fails(t, func(tb testing.TB) { accesswiretest.Guard(tb, bare) }) {
		t.Error("Guard took a right without a label")
	}
}

// fatalTB records a Fatal and ends its goroutine, as testing.T does.
type fatalTB struct {
	testing.TB
	failed bool
}

func (f *fatalTB) Fatal(...any) {
	f.failed = true
	runtime.Goexit()
}

func (f *fatalTB) Fatalf(string, ...any) {
	f.failed = true
	runtime.Goexit()
}

// fails reports whether fn called Fatal or Fatalf on the TB it was given.
func fails(t *testing.T, fn func(testing.TB)) bool {
	tb := &fatalTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(tb)
	}()
	<-done
	return tb.failed
}
