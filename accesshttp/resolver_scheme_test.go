package accesshttp

import (
	"bytes"
	"crypto/tls"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// clientResolution stands in for httpserver.ClientResolution, with the
// fields of it the mapping reads: core imports no fleet library.
type clientResolution struct {
	IP, Peer            netip.Addr
	PeerTrusted         bool
	Forwarded           bool
	UntrustedForwarding bool
	ForwardingSeen      bool
	ForwardedHTTPS      bool
}

// clientAddr is the mapping docs/configuration.md documents, with
// httpserver.ClientResolution read as clientResolution;
// TestResolverExampleIsDocumented keeps the two equal.
func clientAddr(r *http.Request, res clientResolution) access.ClientAddr {
	c := access.ClientAddr{Peer: res.Peer, Secure: r.TLS != nil}
	switch {
	case res.Forwarded:
		c.Forwarded, c.Secure = res.IP, res.ForwardedHTTPS
	case res.PeerTrusted && res.ForwardingSeen:
		c.Secure = res.ForwardedHTTPS
	case res.PeerTrusted: // a neighbour of the proxy, calling for itself
	case !res.UntrustedForwarding && !res.ForwardingSeen:
		c.Direct = true
	}
	return c
}

var (
	proxyPeer = netip.MustParseAddr("192.0.2.1")
	clientIP  = netip.MustParseAddr("203.0.113.9")
)

// RFC 7239 §5.4 and RFC 9110 §4.2: a request is https when the client's own
// hop used TLS, which only the proxy facing the client can say, in the
// X-Forwarded-Proto it sets. For a trusted peer the documented mapping reads
// that scheme alone, whatever the proxy's own hop to the app used; a
// missing or ambiguous scheme is plain. A trusted peer that sent no header a
// proxy writes is no proxy, so its own hop decides. Each resolution is what
// httpserver.ResolveClient answers for the request named: its
// ForwardedHTTPS holds only for exactly one field holding the one token
// https.
func TestProxySchemeDecidesSecure(t *testing.T) {
	t.Parallel()
	trusted := clientResolution{IP: clientIP, Peer: proxyPeer, PeerTrusted: true, Forwarded: true, ForwardingSeen: true}
	httpsClient := trusted
	httpsClient.ForwardedHTTPS = true
	noClient := clientResolution{IP: proxyPeer, Peer: proxyPeer, PeerTrusted: true, ForwardingSeen: true}
	neighbour := clientResolution{IP: proxyPeer, Peer: proxyPeer, PeerTrusted: true}
	untrusted := clientResolution{IP: proxyPeer, Peer: proxyPeer, UntrustedForwarding: true, ForwardingSeen: true}
	schemeOnly := clientResolution{IP: proxyPeer, Peer: proxyPeer, ForwardingSeen: true}
	direct := clientResolution{IP: clientIP, Peer: clientIP}
	for _, tc := range []struct {
		name   string
		tls    bool
		res    clientResolution
		want   bool
		direct bool
	}{
		{"http_client_tls_upstream", true, trusted, false, false},
		{"https_client_plain_upstream", false, httpsClient, true, false},
		{"https_client_tls_upstream", true, httpsClient, true, false},
		{"no_client_http_tls_upstream", true, noClient, false, false},
		{"no_scheme_tls_upstream", true, trusted, false, false},
		{"scheme_list_tls_upstream", true, trusted, false, false},
		{"two_fields_tls_upstream", true, trusted, false, false},
		{"neighbour_over_tls", true, neighbour, true, false},
		{"neighbour_plain", false, neighbour, false, false},
		{"untrusted_peer_over_tls", true, untrusted, true, false},
		{"untrusted_peer_plain", false, untrusted, false, false},
		{"untrusted_scheme_alone_over_tls", true, schemeOnly, true, false},
		{"direct_tls", true, direct, true, true},
		{"direct_plain", false, direct, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "http://app.example.com/", http.NoBody)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			got := clientAddr(r, tc.res)
			if got.Secure != tc.want || got.Direct != tc.direct {
				t.Errorf("%+v (TLS to the app %t): Secure %t, Direct %t; want %t, %t", tc.res, tc.tls, got.Secure, got.Direct, tc.want, tc.direct)
			}
		})
	}
}

// RFC 9110 sec. 4.2.2: a request the client sent over "http" crossed the
// network in clear. Through a trusted proxy that reaches the app over TLS
// and says X-Forwarded-Proto: http, the documented mapping reads it plain,
// so a sign-in is refused before its body is read and the temporary
// password it carried is neither verified nor spent.
func TestProxySchemeRefusesPlainSignIn(t *testing.T) {
	t.Parallel()
	resolver := func(_ *env, c *access.Config) {
		c.Cookie = access.CookieConfig{Name: "app_session"}
		c.ClientAddr = func(r *http.Request) access.ClientAddr {
			return clientAddr(r, clientResolution{IP: clientIP, Peer: proxyPeer, PeerTrusted: true, Forwarded: true})
		}
	}
	e := newEnv(t, envOptions{authn: resolver})
	e.createUser(t, "root@home", access.RoleAdmin)
	e.createUser(t, "alice@home", access.RoleUser)
	alice := e.user(t, "alice@home")
	issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	rt := e.route(t, "authLoginPassword")
	r := requestAt(testOrigin, rt.Path, rt, jsonBody(t, LoginRequest{Username: "alice@home", Password: issued.Password.Reveal()}))
	r.Header.Set("X-Forwarded-Proto", "http")
	if r.TLS == nil {
		t.Fatal("the request reached the app without TLS, want the proxy's TLS hop")
	}
	held, _, err := e.mem.TemporaryPasswordByUserID(t.Context(), alice.ID)
	if err != nil {
		t.Fatalf("TemporaryPasswordByUserID: %v", err)
	}
	before := len(e.errs.all())
	w := do(rt, r)
	e.requireStatus(t, w, http.StatusForbidden)
	if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Code != access.CodeHTTPSRequired || errs[0].Reason != "" {
		t.Errorf("errors = %+v, want one auth_https_required with no reason", errs)
	}
	if rec, found, err := e.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !found || !rec.Hash.Equal(held.Hash) {
		t.Errorf("alice's temporary password after a plain entry: found %t, %v; want it untouched", found, err)
	}
}

// The resolver example in docs/configuration.md is clientAddr, so the
// mapping the tests above pin is the one an app copies; docs/migration-v7.md
// points at it and repeats no older form.
func TestResolverExampleIsDocumented(t *testing.T) {
	t.Parallel()
	const old = "r.TLS != nil || res.ForwardedHTTPS"
	tested := funcSource(t, "resolver_scheme_test.go", nil, "clientAddr")
	doc := readDoc(t, "../docs/configuration.md")
	start := strings.Index(doc, "```go\nfunc clientAddr(")
	if start < 0 {
		t.Fatal("docs/configuration.md holds no go block starting func clientAddr(")
	}
	block, _, _ := strings.Cut(doc[start+len("```go\n"):], "```")
	block = strings.ReplaceAll(block, "httpserver.ClientResolution", "clientResolution")
	if documented := funcSource(t, "configuration.md", "package p\n\n"+block, "clientAddr"); documented != tested {
		t.Errorf("docs/configuration.md's clientAddr is\n%s\nwant the tested\n%s", documented, tested)
	}
	for _, path := range []string{"../docs/configuration.md", "../docs/migration-v7.md"} {
		if strings.Contains(readDoc(t, path), old) {
			t.Errorf("%s still maps Secure as %s", path, old)
		}
	}
}

func readDoc(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// funcSource is the gofmt form of the function name declared in src, or in
// the file at path when src is nil (parser.ParseFile's rule).
func funcSource(t *testing.T, path string, src any, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name {
			var b bytes.Buffer
			if err := format.Node(&b, fset, fn); err != nil {
				t.Fatalf("format %s in %s: %v", name, path, err)
			}
			return b.String()
		}
	}
	t.Fatalf("%s declares no func %s", path, name)
	return ""
}
