package accesstest

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The ID-token signing algorithms IdPOptions.Algorithm accepts. The IdP
// advertises only the two it signs with keys from its JWKS; AlgNone and
// AlgHS256 produce tokens a correct relying party refuses.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgNone  = "none"
	AlgHS256 = "HS256"
)

// The defaults NewIdP fills for an empty field of IdPOptions, and the user
// claims every ID token carries.
//
//nolint:revive // IdP is the usual spelling of identity provider, as in OpenID Connect Core 1.0 section 1.2.
const (
	DefaultIdPClientID     = "accesstest-client"
	DefaultIdPClientSecret = "accesstest-secret"
	DefaultIdPSubject      = "accesstest-subject"
	DefaultIdPEmail        = "accesstest@example.com"
	DefaultIdPUsername     = "accesstest"
	defaultIDTokenLifetime = 5 * time.Minute
)

const (
	idpKeyIDRS256    = "accesstest-rs256"
	idpKeyIDES256    = "accesstest-es256"
	maxTokenFormBody = 64 << 10
	pkceS256         = "S256"
	// maxAgeCeiling is the largest max_age, in seconds, a time.Duration
	// holds; a larger value means the same "never too old".
	maxAgeCeiling = math.MaxInt64 / int64(time.Second)
)

// The OAuth error codes the IdP answers with (RFC 6749 sections 4.1.2.1 and
// 5.2; login_required is OpenID Connect Core 1.0 section 3.1.2.6).
const (
	errInvalidRequest          = "invalid_request"
	errUnsupportedResponseType = "unsupported_response_type"
	errLoginRequired           = "login_required"
	errInvalidClient           = "invalid_client"
	errInvalidGrant            = "invalid_grant"
	errUnsupportedGrantType    = "unsupported_grant_type"
)

// claimGroups is the groups claim, and the scope GroupsNeedScope ties it to.
const claimGroups = "groups"

// What a lasting key is asked for and given by.
const (
	scopeOffline = "offline_access" // OpenID Connect Core 1.0 section 11
	grantRefresh = "refresh_token"  // RFC 6749 section 6
)

// IdPEndpoint shapes the responses of one IdP endpoint, for tests of a
// relying party's outbound-HTTP bounds.
//
//nolint:revive // IdP is the usual spelling of identity provider, as in OpenID Connect Core 1.0 section 1.2.
type IdPEndpoint struct {
	// Delay is waited, in wall time whatever IdPOptions.Now says, before the
	// response is written. The wait ends early when the request's context
	// ends or the IdP closes, so a hung endpoint never blocks the test's
	// cleanup.
	Delay time.Duration
	// BodyBytes, when larger than the response's JSON, pads the JSON with
	// trailing spaces to exactly this many bytes, so the body stays valid
	// JSON and only a size cap refuses it.
	BodyBytes int
	// Streamed sends the response with no Content-Length, so a client
	// learns the body's length only by reading it (chunked transfer coding,
	// RFC 9112 section 7.1).
	Streamed bool
}

// IdPOptions configures NewIdP. Every zero value is the default, and each
// other field changes one thing about what the IdP serves. NewIdP copies
// every value, so a later write to the options, or to a slice or string
// they point at, never reaches the running IdP.
//
//nolint:revive // IdP is the usual spelling of identity provider, as in OpenID Connect Core 1.0 section 1.2.
type IdPOptions struct {
	// Now is the IdP's clock for iat, exp, auth_time and max_age; nil is
	// time.Now.
	Now func() time.Time
	// Nonce, when non-nil, is the nonce claim, an empty string included;
	// nil echoes the authorize request's nonce, and omits the claim when the
	// request carried none.
	Nonce *string
	// Subject, when non-nil, is the sub claim, an empty string included; nil
	// is DefaultIdPSubject.
	Subject *string
	// PreferredUsername, when non-nil, is the preferred_username claim, an
	// empty string included; nil is DefaultIdPUsername.
	PreferredUsername *string
	// EmailVerified, when non-nil, is written as the email_verified claim
	// as given, so a string "true" tests a relying party's tolerance; nil
	// is the boolean true. NewIdP fails the test when it does not encode as
	// JSON.
	EmailVerified any
	// Groups, when non-nil, is written as the groups claim as given, such
	// as a string, a []string or a json.RawMessage of another shape; nil
	// omits the claim. NewIdP fails the test when it does not encode as
	// JSON.
	Groups any
	// GroupsNeedScope sends the groups claim only to a request for the scope
	// groups, which discovery then lists, as Authelia does.
	GroupsNeedScope bool
	// LastingKeys lists the scope offline_access and gives whoever asks for it a
	// refresh token, another one at each use (RFC 6749 section 6). A used and an
	// unknown one are invalid_grant.
	LastingKeys bool
	// Refresh, when non-nil, answers each refresh; own is the IdP's own answer.
	Refresh func(w http.ResponseWriter, r *http.Request, own http.Handler)
	// UserInfoHandler, when non-nil, answers the UserInfo endpoint in place of
	// the IdP, which still counts the request (IdP.UserInfoRequests).
	UserInfoHandler http.HandlerFunc
	// AtUserInfo names the claims the ID token leaves out, so that only the
	// UserInfo endpoint answers them, as Authelia does with email,
	// email_verified, preferred_username and groups. That endpoint answers every
	// claim about the person either way (OpenID Connect Core 1.0 section 5.3.2).
	AtUserInfo []string
	// Claims, when non-nil, are further ID-token claims, each written as
	// given in place of any claim of its name the options above set; iss,
	// iat, exp and auth_time stay the IdP's. NewIdP fails the test when one
	// does not encode as JSON.
	Claims map[string]any
	// URL, when non-empty, is the issuer in place of the listener's URL and,
	// less any final "/", the base of every endpoint
	// (OpenID Connect Discovery 1.0 section 4.1). It is https with a DNS host
	// name (RFC 1123 section 2.1), an optional port and path, and no query,
	// fragment or userinfo; NewIdP fails the test on any other. The IdP then
	// serves HTTPS for that host, reached only by a client that dials
	// IdP.Addr for URL's host and port and trusts IdP.RootCAs, as IdP.Client
	// does.
	URL string
	// IssuerClaim, when non-empty, is the ID token's iss claim in place of
	// the issuer; discovery's issuer and the authorization response's iss
	// stay the issuer.
	IssuerClaim string
	// AuthorizedParty, when non-empty, is the azp claim; empty omits it.
	AuthorizedParty string
	// Algorithm is the ID token's alg header, one of the Alg constants;
	// empty is AlgRS256. AlgHS256 signs with ClientSecret, AlgNone writes
	// an empty signature.
	Algorithm string
	// ClientID is the one client /authorize and /token accept, and the
	// default aud; empty is DefaultIdPClientID.
	ClientID string
	// ClientSecret authenticates ClientID at /token; empty is
	// DefaultIdPClientSecret.
	ClientSecret string
	// AuthorizationEndpoint, TokenEndpoint, JWKSURI and UserInfoEndpoint, when
	// non-empty, are advertised by discovery as given instead of the IdP's own
	// endpoints.
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
	UserInfoEndpoint      string
	// Audience, when non-nil, is the aud claim: one entry is written as a
	// string, any other count as an array. Nil is ClientID as a string.
	Audience []string
	// Discovery, JWKS and Token shape those endpoints' responses.
	Discovery IdPEndpoint
	JWKS      IdPEndpoint
	Token     IdPEndpoint
	// Lifetime is exp minus iat; zero is five minutes, and a negative value
	// issues a token that expired before it was issued.
	Lifetime time.Duration
	// AuthTimeOffset is added to the auth_time the IdP would write, so a
	// negative value backdates the sign-in.
	AuthTimeOffset time.Duration
	// OmitAuthTime leaves auth_time out of the ID token, even after a
	// max_age request, whose token OpenID Connect Core 1.0 section 2
	// requires it in.
	OmitAuthTime bool
	// TLS serves the IdP over HTTPS for its listener's address, which only
	// a client trusting IdP.RootCAs, such as IdP.Client, trusts; false
	// serves plain HTTP on loopback unless URL is set.
	TLS bool
}

// IdP is an OpenID Connect provider on an httptest server for one client and
// one user, signed in at NewIdP. /authorize approves each valid request at
// once, honours prompt and max_age (OpenID Connect Core 1.0 section 3.1.2.1),
// takes PKCE as S256 only (RFC 7636), and answers a bad client_id or
// redirect_uri with 400, not a redirect. IdPs share their keys until a
// RotateKey, so a token one issues verifies against another's JWKS.
//
//nolint:revive // IdP is the usual spelling of identity provider, as in OpenID Connect Core 1.0 section 1.2.
type IdP struct {
	t     testing.TB
	srv   *httptest.Server
	done  chan struct{}
	cfg   *idpConfig
	codes map[string]idpGrant
	// tokens are the access tokens issued and what each was granted, and lasting
	// the refresh tokens that were not used yet.
	tokens, lasting map[string]idpGrant
	changed         map[string]json.RawMessage // what Change says of the person now
	client          *http.Client
	ca              *x509.Certificate
	login           time.Time
	issuer          string
	addr            netip.AddrPort
	auth            []url.Values
	// keys is the JWKS in order of creation; the IdP signs with the newest
	// key of its algorithm.
	keys     []idpKey
	rotation int
	asked    int // UserInfo requests
	mu       sync.Mutex
}

// idpConfig is IdPOptions frozen by NewIdP. Handlers read it without the
// lock, so nothing writes it after NewIdP returns, and it shares no slice,
// map or pointer with the caller's options.
type idpConfig struct {
	now                   func() time.Time
	claims                map[string]json.RawMessage
	refresh               func(http.ResponseWriter, *http.Request, http.Handler)
	userInfoHandler       http.HandlerFunc
	atUserInfo            []string
	url                   string
	urlHost               string
	issuerClaim           string
	dialAddr              string
	pathPrefix            string
	algorithm             string
	clientID              string
	clientSecret          string
	authorizationEndpoint string
	tokenEndpoint         string
	jwksURI               string
	userInfoEndpoint      string
	discovery             IdPEndpoint
	jwks                  IdPEndpoint
	token                 IdPEndpoint
	lifetime              time.Duration
	authTimeOffset        time.Duration
	omitAuthTime          bool
	groupsNeedScope       bool
	lastingKeys           bool
}

type idpGrant struct {
	authTime    time.Time
	redirectURI string
	nonce       string
	challenge   string
	noGroups    bool
	lasting     bool
}

// idpKey is one JWKS key: rsa for AlgRS256, ec for AlgES256.
type idpKey struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	kid string
	alg string
}

// Key generation dominates an IdP's start-up, RSA under -race especially,
// so every IdP of a test binary starts with one shared key per algorithm.
var sharedSigningKeys = sync.OnceValues(func() ([]idpKey, error) {
	rk, err := newSigningKey(AlgRS256, idpKeyIDRS256)
	if err != nil {
		return nil, err
	}
	ek, err := newSigningKey(AlgES256, idpKeyIDES256)
	if err != nil {
		return nil, err
	}
	return []idpKey{rk, ek}, nil
})

func newSigningKey(alg, kid string) (idpKey, error) {
	k := idpKey{kid: kid, alg: alg}
	var err error
	if alg == AlgRS256 {
		k.rsa, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		k.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return k, err
}

// NewIdP starts an IdP for the test and closes it at the test's cleanup. It
// fails the test on an unknown IdPOptions.Algorithm, a URL outside its
// rule, or an EmailVerified or Groups value that does not encode as JSON.
//
//nolint:revive // IdP is the usual spelling of identity provider (OpenID Connect Core 1.0 section 1.2).
func NewIdP(t testing.TB, opts IdPOptions) *IdP {
	t.Helper()
	cfg, err := freezeOptions(&opts)
	if err != nil {
		t.Fatalf("accesstest: %v", err)
	}
	keys, err := sharedSigningKeys()
	if err != nil {
		t.Fatalf("accesstest: IdP keys: %v", err)
	}
	p := &IdP{t: t, cfg: cfg, keys: slices.Clone(keys), done: make(chan struct{}), codes: map[string]idpGrant{}, tokens: map[string]idpGrant{}, lasting: map[string]idpGrant{}, login: cfg.now()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.endpoint(cfg.discovery, p.discovery))
	mux.HandleFunc("GET /jwks", p.endpoint(cfg.jwks, p.jwks))
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		own := p.endpoint(cfg.token, p.token)
		if cfg.refresh != nil && r.PostFormValue("grant_type") == grantRefresh {
			cfg.refresh(w, r, own)
			return
		}
		own(w, r)
	})
	mux.HandleFunc("GET /userinfo", p.userInfo)
	p.srv = httptest.NewUnstartedServer(http.StripPrefix(cfg.pathPrefix, mux))
	secure := opts.TLS || cfg.url != ""
	scheme := "http"
	if secure {
		scheme = "https"
	}
	addr, err := netip.ParseAddrPort(p.srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("accesstest: IdP listener: %v", err)
	}
	p.addr = addr
	p.issuer = cmp.Or(cfg.url, scheme+"://"+addr.String())
	if secure {
		ca, leaf, err := newServerCertificate(cfg.urlHost, addr.Addr())
		if err != nil {
			t.Fatalf("accesstest: IdP certificate: %v", err)
		}
		p.ca = ca
		p.srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
		p.srv.StartTLS()
	} else {
		p.srv.Start()
	}
	p.client = p.newClient()
	t.Cleanup(func() {
		close(p.done)
		p.client.CloseIdleConnections()
		p.srv.Close()
	})
	return p
}

// newServerCertificate mints a CA of the IdP's own and a leaf it issues for
// dnsName, or for ip when dnsName is empty. The validity spans every clock a
// test may set, ending at RFC 5280 section 4.1.2.5's "no well-defined
// expiration date", since crypto/tls checks it against the wall clock while
// IdPOptions.Now may run anywhere.
func newServerCertificate(dnsName string, ip netip.Addr) (ca *x509.Certificate, leaf tls.Certificate, err error) {
	notBefore, notAfter := time.Unix(0, 0), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "accesstest IdP CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if dnsName != "" {
		leafTmpl.DNSNames = []string{dnsName}
	} else {
		leafTmpl.IPAddresses = []net.IP{ip.AsSlice()}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	return ca, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, nil
}

// newClient builds Client from Addr and RootCAs alone, so a caller's own
// client built from the same two values reaches the IdP exactly as Client
// does.
func (p *IdP) newClient() *http.Client {
	listener := p.addr.String()
	var d net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.cfg.dialAddr != "" && strings.EqualFold(addr, p.cfg.dialAddr) {
				addr = listener
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	if roots := p.RootCAs(); roots != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr}
}

func freezeOptions(o *IdPOptions) (*idpConfig, error) {
	switch o.Algorithm {
	case "", AlgRS256, AlgES256, AlgNone, AlgHS256:
	default:
		return nil, fmt.Errorf("unknown IdP algorithm %q", o.Algorithm)
	}
	u, err := parseIssuerURL(o.URL)
	if err != nil {
		return nil, err
	}
	cfg := &idpConfig{
		now:                   o.Now,
		url:                   o.URL,
		urlHost:               strings.ToLower(u.Hostname()),
		issuerClaim:           o.IssuerClaim,
		pathPrefix:            strings.TrimSuffix(u.Path, "/"),
		algorithm:             cmp.Or(o.Algorithm, AlgRS256),
		clientID:              cmp.Or(o.ClientID, DefaultIdPClientID),
		clientSecret:          cmp.Or(o.ClientSecret, DefaultIdPClientSecret),
		authorizationEndpoint: o.AuthorizationEndpoint,
		tokenEndpoint:         o.TokenEndpoint,
		jwksURI:               o.JWKSURI,
		userInfoEndpoint:      o.UserInfoEndpoint,
		refresh:               o.Refresh,
		lastingKeys:           o.LastingKeys,
		userInfoHandler:       o.UserInfoHandler,
		atUserInfo:            slices.Clone(o.AtUserInfo),
		discovery:             o.Discovery,
		jwks:                  o.JWKS,
		token:                 o.Token,
		lifetime:              cmp.Or(o.Lifetime, defaultIDTokenLifetime),
		authTimeOffset:        o.AuthTimeOffset,
		omitAuthTime:          o.OmitAuthTime,
		groupsNeedScope:       o.GroupsNeedScope,
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if o.URL != "" {
		cfg.dialAddr = net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "443"))
	}
	claims, err := frozenClaims(o, cfg.clientID)
	if err != nil {
		return nil, err
	}
	cfg.claims = claims
	return cfg, nil
}

// parseIssuerURL applies IdPOptions.URL's rule. An empty URL is the zero URL.
func parseIssuerURL(raw string) (*url.URL, error) {
	if raw == "" {
		return &url.URL{}, nil
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, fmt.Errorf("IdP URL %q: %w", raw, err)
	case u.Scheme != "https" || u.Host == "" || strings.HasSuffix(u.Host, ":"):
		return nil, fmt.Errorf("IdP URL %q is not an https URL with a host", raw)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#"):
		return nil, fmt.Errorf("IdP URL %q carries userinfo, a query or a fragment", raw)
	}
	if !isDNSName(u.Hostname()) {
		return nil, fmt.Errorf("IdP URL %q has a host that is not a DNS name", raw)
	}
	return u, nil
}

// isDNSName applies RFC 1123 section 2.1's host name syntax: labels of 1 to
// 63 letters, digits and inner hyphens (RFC 1035 section 2.3.1), at most 253
// characters (RFC 1035 section 2.3.4), and a top label not all digits
// (RFC 3696 section 2), which also refuses every IP address.
func isDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	if slices.ContainsFunc(labels, func(l string) bool { return !isLDHLabel(l) }) {
		return false
	}
	return strings.TrimLeft(labels[len(labels)-1], "0123456789") != ""
}

func isLDHLabel(l string) bool {
	const ldh = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
	return l != "" && len(l) <= 63 && l[0] != '-' && l[len(l)-1] != '-' && strings.Trim(l, ldh) == ""
}

// frozenClaims encodes every claim that is the same in each ID token. The
// encoding is the deep copy: it is the one form that copies whatever an
// any-typed knob holds.
func frozenClaims(o *IdPOptions, clientID string) (map[string]json.RawMessage, error) {
	set := map[string]any{
		"sub":                DefaultIdPSubject,
		"aud":                clientID,
		"email":              DefaultIdPEmail,
		"email_verified":     true,
		"preferred_username": DefaultIdPUsername,
	}
	if o.Nonce != nil {
		set["nonce"] = *o.Nonce
	}
	if o.Subject != nil {
		set["sub"] = *o.Subject
	}
	if o.PreferredUsername != nil {
		set["preferred_username"] = *o.PreferredUsername
	}
	if len(o.Audience) == 1 {
		set["aud"] = o.Audience[0]
	} else if o.Audience != nil {
		set["aud"] = o.Audience
	}
	if o.AuthorizedParty != "" {
		set["azp"] = o.AuthorizedParty
	}
	if o.EmailVerified != nil {
		set["email_verified"] = o.EmailVerified
	}
	if o.Groups != nil {
		set[claimGroups] = o.Groups
	}
	maps.Copy(set, o.Claims)
	out := make(map[string]json.RawMessage, len(set))
	for name, v := range set {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("IdP claim %s: %w", name, err)
		}
		out[name] = b
	}
	return out, nil
}

// Issuer returns the IdP's issuer, IdPOptions.URL when set and its
// listener's URL otherwise; it is the base of every default endpoint.
func (p *IdP) Issuer() string { return p.issuer }

// ClientID returns the one client ID the IdP accepts.
func (p *IdP) ClientID() string { return p.cfg.clientID }

// ClientSecret returns ClientID's secret.
func (p *IdP) ClientSecret() string { return p.cfg.clientSecret }

// Client returns an HTTP client for the IdP, built from Addr and RootCAs
// alone: it trusts RootCAs and, under IdPOptions.URL, dials Addr for URL's
// host and port. A test whose own outbound client must reach the IdP builds
// it from the same two values.
func (p *IdP) Client() *http.Client { return p.client }

// Addr returns the address the IdP listens on.
func (p *IdP) Addr() netip.AddrPort { return p.addr }

// RootCAs returns a new pool holding only the CA, the IdP's own, that issued
// the certificate it serves, on each call, so a write to it reaches neither
// the IdP nor Client; it is nil when the IdP serves plain HTTP.
func (p *IdP) RootCAs() *x509.CertPool {
	if p.ca == nil {
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.ca)
	return roots
}

// Authority is the CA of RootCAs as PEM, for an app whose owner types it; empty when the
// IdP serves plain HTTP.
func (p *IdP) Authority() string {
	if p.ca == nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}))
}

// RotateKey adds a signing key for IdPOptions.Algorithm under a new kid and
// signs every later ID token with it. The JWKS serves it beside the keys
// before it until RetireOldKeys. Under AlgNone or AlgHS256, which sign with
// no JWKS key, it fails the test.
func (p *IdP) RotateKey() {
	p.t.Helper()
	alg := p.jwksAlgorithm("RotateKey")
	key, err := newSigningKey(alg, "")
	if err != nil {
		p.t.Fatalf("accesstest: RotateKey: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rotation++
	key.kid = fmt.Sprintf("accesstest-%s-%d", strings.ToLower(alg), p.rotation+1)
	p.keys = append(p.keys, key)
}

// RetireOldKeys removes from the JWKS every key but the one the IdP signs
// with, so a relying party that reads the JWKS afterwards refuses a token
// under any other kid. Under AlgNone or AlgHS256 it fails the test.
func (p *IdP) RetireOldKeys() {
	p.t.Helper()
	p.jwksAlgorithm("RetireOldKeys")
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = []idpKey{p.signingKey()}
}

// jwksAlgorithm returns the IdP's algorithm, failing the test as op when no
// JWKS key signs it.
func (p *IdP) jwksAlgorithm(op string) string {
	p.t.Helper()
	alg := p.cfg.algorithm
	if alg != AlgRS256 && alg != AlgES256 {
		p.t.Fatalf("accesstest: %s: algorithm %s signs with no JWKS key", op, alg)
	}
	return alg
}

// signingKey is the newest key of the IdP's algorithm, the zero key under
// AlgNone or AlgHS256, which sign without one; p.mu is held.
func (p *IdP) signingKey() idpKey {
	for _, k := range slices.Backward(p.keys) {
		if k.alg == p.cfg.algorithm {
			return k
		}
	}
	return idpKey{}
}

// Authorizations returns a copy of the query of every /authorize request
// received so far, refused ones included, in arrival order.
func (p *IdP) Authorizations() []url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]url.Values, len(p.auth))
	for i, q := range p.auth {
		out[i] = cloneValues(q)
	}
	return out
}

func cloneValues(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, v := range q {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// omitEmpty returns q without its empty values, and without a parameter
// left with none: RFC 6749 sections 3.1 and 3.2 treat a parameter sent
// without a value as omitted.
func omitEmpty(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, v := range q {
		if v = slices.DeleteFunc(slices.Clone(v), func(s string) bool { return s == "" }); len(v) > 0 {
			out[k] = v
		}
	}
	return out
}

// repeated reports whether a parameter appears more than once, which
// RFC 6749 section 3.1 forbids in a request.
func repeated(q url.Values) bool {
	for _, v := range q {
		if len(v) > 1 {
			return true
		}
	}
	return false
}

type jsonHandler func(r *http.Request) (status int, body any)

func (p *IdP) endpoint(ep IdPEndpoint, h jsonHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ep.Delay > 0 {
			timer := time.NewTimer(ep.Delay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			case <-p.done:
				return
			}
		}
		status, v := h(r)
		body, err := json.Marshal(v)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if pad := ep.BodyBytes - len(body); pad > 0 {
			body = append(body, bytes.Repeat([]byte{' '}, pad)...)
		}
		w.Header().Set("Content-Type", "application/json")
		if !ep.Streamed {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		if ep.Streamed {
			// net/http computes a Content-Length for a body written in full
			// before the handler returns; headers sent first commit to none.
			_ = http.NewResponseController(w).Flush()
		}
		_, _ = w.Write(body)
	}
}

func (p *IdP) discovery(*http.Request) (status int, body any) {
	base := strings.TrimSuffix(p.issuer, "/")
	return http.StatusOK, map[string]any{
		"issuer":                                         p.issuer,
		"authorization_endpoint":                         cmp.Or(p.cfg.authorizationEndpoint, base+"/authorize"),
		"token_endpoint":                                 cmp.Or(p.cfg.tokenEndpoint, base+"/token"),
		"jwks_uri":                                       cmp.Or(p.cfg.jwksURI, base+"/jwks"),
		"userinfo_endpoint":                              cmp.Or(p.cfg.userInfoEndpoint, base+"/userinfo"),
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{AlgRS256, AlgES256},
		"code_challenge_methods_supported":               []string{pkceS256},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post"},
		"scopes_supported":                               p.scopes(),
		"authorization_response_iss_parameter_supported": true,
	}
}

func (p *IdP) scopes() []string {
	scopes := []string{"openid", "email", "profile"}
	if p.cfg.groupsNeedScope {
		scopes = append(scopes, claimGroups)
	}
	if p.cfg.lastingKeys {
		scopes = append(scopes, scopeOffline)
	}
	return scopes
}

// Change makes every later answer about the person state claims in place of
// what it stated of them so far, and no more of a claim whose value is nil.
func (p *IdP) Change(claims map[string]any) {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.changed == nil {
		p.changed = map[string]json.RawMessage{}
	}
	for name, v := range claims {
		raw, err := json.Marshal(v)
		if err != nil {
			p.t.Fatalf("accesstest: Change: %v", err)
		}
		if v == nil {
			raw = nil
		}
		p.changed[name] = raw
	}
}

// Forget ends every refresh token, as when the person was switched off.
func (p *IdP) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.lasting)
}

// claimsOf are the claims about the person now.
func (p *IdP) claimsOf(g *idpGrant) map[string]json.RawMessage {
	claims := maps.Clone(p.cfg.claims)
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, v := range p.changed {
		if claims[name] = v; v == nil {
			delete(claims, name)
		}
	}
	if g.noGroups {
		delete(claims, claimGroups)
	}
	return claims
}

func (p *IdP) jwks(*http.Request) (status int, body any) {
	p.mu.Lock()
	keys := slices.Clone(p.keys)
	p.mu.Unlock()
	out := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		switch {
		case k.rsa != nil:
			out = append(out, map[string]string{"kty": "RSA", "use": "sig", "alg": k.alg, "kid": k.kid, "n": b64(k.rsa.N.Bytes()), "e": b64(big.NewInt(int64(k.rsa.E)).Bytes())})
		case k.ec != nil:
			pub, err := k.ec.PublicKey.Bytes()
			if err != nil {
				return http.StatusInternalServerError, map[string]string{"error": err.Error()}
			}
			// Bytes is the uncompressed point 0x04 || X || Y (SEC 1, section 2.3.3).
			out = append(out, map[string]string{"kty": "EC", "use": "sig", "alg": k.alg, "kid": k.kid, "crv": "P-256", "x": b64(pub[1:33]), "y": b64(pub[33:65])})
		}
	}
	return http.StatusOK, map[string]any{"keys": out}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// authRequest is one /authorize request, parsed and checked once by
// parseAuthorize; grant reads nothing else.
type authRequest struct {
	scopes      []string
	redirect    *url.URL
	prompt      map[string]bool
	redirectURI string
	state       string
	nonce       string
	challenge   string
	errCode     string
	maxAge      time.Duration
	hasMaxAge   bool
}

func (p *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	p.auth = append(p.auth, cloneValues(q))
	p.mu.Unlock()
	req, ok := p.parseAuthorize(q)
	if !ok {
		http.Error(w, "accesstest: unknown client_id or redirect_uri", http.StatusBadRequest)
		return
	}
	back := req.redirect.Query()
	if req.state != "" {
		back.Set("state", req.state)
	}
	back.Set("iss", p.issuer)
	if req.errCode == "" {
		var code string
		code, req.errCode = p.grant(&req)
		if code != "" {
			back.Set("code", code)
		}
	}
	if req.errCode != "" {
		back.Set("error", req.errCode)
	}
	req.redirect.RawQuery = back.Encode()
	http.Redirect(w, r, req.redirect.String(), http.StatusFound)
}

// parseAuthorize reports false when the request cannot be answered by a
// redirect: the client_id is not the IdP's or the redirect_uri is not one
// absolute, fragment-free URI (RFC 6749 sections 3.1.2 and 4.1.2.1). Any
// other fault is set as errCode, for the redirect to carry.
func (p *IdP) parseAuthorize(q url.Values) (authRequest, bool) {
	var req authRequest
	q = omitEmpty(q)
	if len(q["client_id"]) != 1 || q.Get("client_id") != p.cfg.clientID || len(q["redirect_uri"]) != 1 {
		return req, false
	}
	req.redirectURI = q.Get("redirect_uri")
	redirect, err := url.Parse(req.redirectURI)
	if err != nil || !redirect.IsAbs() || strings.Contains(req.redirectURI, "#") {
		return req, false
	}
	req.redirect = redirect
	req.state, req.nonce = q.Get("state"), q.Get("nonce")
	req.errCode = req.parseParams(q)
	return req, true
}

// parseParams returns the error code of the first fault in q, or "". Of
// prompt's set, none beside another value is a fault; consent, select_account
// and unknown values are approved as given
// (OpenID Connect Core 1.0 section 3.1.2.1 lets an OP ignore an unknown
// value).
func (req *authRequest) parseParams(q url.Values) string {
	switch {
	case repeated(q), !q.Has("response_type"):
		return errInvalidRequest
	case q.Get("response_type") != "code":
		return errUnsupportedResponseType
	}
	req.scopes = strings.Fields(q.Get("scope"))
	req.prompt = map[string]bool{}
	for v := range strings.FieldsSeq(q.Get("prompt")) {
		req.prompt[v] = true
	}
	if req.prompt["none"] && len(req.prompt) > 1 {
		return errInvalidRequest
	}
	if q.Has("max_age") {
		var ok bool
		if req.maxAge, ok = parseMaxAge(q.Get("max_age")); !ok {
			return errInvalidRequest
		}
		req.hasMaxAge = true
	}
	if q.Has("code_challenge") || q.Has("code_challenge_method") {
		req.challenge = q.Get("code_challenge")
		if q.Get("code_challenge_method") != pkceS256 || !isS256Challenge(req.challenge) {
			return errInvalidRequest
		}
	}
	return ""
}

func parseMaxAge(v string) (time.Duration, bool) {
	n, err := strconv.ParseUint(v, 10, 64)
	switch {
	case errors.Is(err, strconv.ErrSyntax):
		return 0, false
	case err != nil || n > uint64(maxAgeCeiling):
		// ParseUint refuses a sign and every non-digit, so err here is
		// strconv.ErrRange: digits beyond uint64.
		return time.Duration(maxAgeCeiling) * time.Second, true
	}
	return time.Duration(n) * time.Second, true
}

// isS256Challenge reports whether c can be an S256 code_challenge: the
// unpadded base64url of a SHA-256 digest (RFC 7636 section 4.2).
func isS256Challenge(c string) bool {
	sum, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return err == nil && len(sum) == sha256.Size
}

// signInAgain applies OpenID Connect Core 1.0 section 3.1.2.1: prompt=login,
// and a max_age the sign-in at login has outlived; max_age=0 is
// prompt=login.
func (req *authRequest) signInAgain(now, login time.Time) bool {
	return req.prompt["login"] || req.hasMaxAge && (req.maxAge == 0 || now.Sub(login) > req.maxAge)
}

// grant issues a code for a checked request. A prompt=none request that
// needs a sign-in gets login_required, since none forbids the sign-in
// itself (OpenID Connect Core 1.0 section 3.1.2.1).
func (p *IdP) grant(req *authRequest) (code, errCode string) {
	now := p.cfg.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if req.signInAgain(now, p.login) {
		if req.prompt["none"] {
			return "", errLoginRequired
		}
		p.login = now
	}
	code = rand.Text()
	p.codes[code] = idpGrant{
		authTime:    p.login,
		redirectURI: req.redirectURI,
		nonce:       req.nonce,
		challenge:   req.challenge,
		noGroups:    p.cfg.groupsNeedScope && !slices.Contains(req.scopes, claimGroups),
		lasting:     p.cfg.lastingKeys && slices.Contains(req.scopes, scopeOffline),
	}
	return code, ""
}

func (p *IdP) token(r *http.Request) (status int, body any) {
	r.Body = http.MaxBytesReader(nil, r.Body, maxTokenFormBody)
	err := r.ParseForm()
	r.PostForm = omitEmpty(r.PostForm)
	if err != nil || repeated(r.PostForm) {
		return http.StatusBadRequest, oauthError(errInvalidRequest)
	}
	if refused, code := p.authenticateClient(r); code != "" {
		return refused, oauthError(code)
	}
	var g idpGrant
	var ok bool
	switch grant := r.PostForm.Get("grant_type"); {
	case grant == "authorization_code":
		g, ok = p.redeem(p.codes, r.PostForm.Get("code"))
		ok = ok && g.redirectURI == r.PostForm.Get("redirect_uri") && g.verifierMatches(r.PostForm.Get("code_verifier"))
	case grant == grantRefresh && p.cfg.lastingKeys:
		g, ok = p.redeem(p.lasting, r.PostForm.Get(grantRefresh))
	default:
		return http.StatusBadRequest, oauthError(errUnsupportedGrantType)
	}
	if !ok {
		return http.StatusBadRequest, oauthError(errInvalidGrant)
	}
	idToken, err := p.idToken(&g)
	if err != nil {
		return http.StatusInternalServerError, oauthError("server_error")
	}
	access := rand.Text()
	answer := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(defaultIDTokenLifetime / time.Second),
		"id_token":     idToken,
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens[access] = g
	if g.lasting {
		next := rand.Text()
		p.lasting[next] = g
		answer[grantRefresh] = next
	}
	return http.StatusOK, answer
}

// userInfo answers every claim about the person to the bearer of an access
// token the IdP issued (OpenID Connect Core 1.0 section 5.3), and another
// request with 401 (RFC 6750 section 3.1).
func (p *IdP) userInfo(w http.ResponseWriter, r *http.Request) {
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	p.asked++
	g, issued := p.tokens[bearer]
	p.mu.Unlock()
	switch {
	case !ok || !issued:
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "invalid_token", http.StatusUnauthorized)
		return
	case p.cfg.userInfoHandler != nil:
		p.cfg.userInfoHandler(w, r)
		return
	}
	claims := p.claimsOf(&g)
	for _, aboutTheToken := range []string{"aud", "azp", "nonce", "amr", "acr"} {
		delete(claims, aboutTheToken)
	}
	p.endpoint(IdPEndpoint{}, func(*http.Request) (int, any) { return http.StatusOK, claims })(w, r)
}

// UserInfoRequests is how many requests the UserInfo endpoint has had.
func (p *IdP) UserInfoRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

func oauthError(code string) map[string]string {
	return map[string]string{"error": code}
}

// authenticateClient accepts exactly one of client_secret_basic, whose
// credentials are form-encoded before the base64 step
// (RFC 6749 section 2.3.1), and client_secret_post; two methods at once are
// invalid_request (RFC 6749 section 2.3). It returns the status and error
// code of a refusal, or an empty code.
func (p *IdP) authenticateClient(r *http.Request) (status int, code string) {
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if user, pass, ok := r.BasicAuth(); ok {
		if r.PostForm.Has("client_secret") {
			return http.StatusBadRequest, errInvalidRequest
		}
		var errID, errSecret error
		id, errID = url.QueryUnescape(user)
		secret, errSecret = url.QueryUnescape(pass)
		if errID != nil || errSecret != nil {
			return http.StatusUnauthorized, errInvalidClient
		}
	}
	if id != p.cfg.clientID || !hmac.Equal([]byte(secret), []byte(p.cfg.clientSecret)) {
		return http.StatusUnauthorized, errInvalidClient
	}
	return http.StatusOK, ""
}

func (p *IdP) redeem(from map[string]idpGrant, code string) (idpGrant, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := from[code]
	delete(from, code)
	return g, ok
}

// verifierMatches applies RFC 7636 section 4.6 to a verifier of section
// 4.1's form; a grant with no challenge takes no verifier.
func (g *idpGrant) verifierMatches(verifier string) bool {
	if g.challenge == "" {
		return verifier == ""
	}
	if !isCodeVerifier(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return b64(sum[:]) == g.challenge
}

// isCodeVerifier checks RFC 7636 section 4.1: 43 to 128 characters of
// ALPHA, DIGIT, "-", ".", "_" and "~".
func isCodeVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range []byte(v) {
		if !unreserved(c) {
			return false
		}
	}
	return true
}

func unreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0
}

func (p *IdP) idToken(g *idpGrant) (string, error) {
	now := p.cfg.now()
	claims := map[string]any{}
	for name, v := range p.claimsOf(g) {
		claims[name] = v
	}
	for _, name := range p.cfg.atUserInfo {
		delete(claims, name)
	}
	claims["iss"] = cmp.Or(p.cfg.issuerClaim, p.issuer)
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(p.cfg.lifetime).Unix()
	if _, fixed := p.cfg.claims["nonce"]; !fixed && g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	if !p.cfg.omitAuthTime {
		claims["auth_time"] = g.authTime.Add(p.cfg.authTimeOffset).Unix()
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return p.sign(payload)
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ"`
}

func (p *IdP) sign(payload []byte) (string, error) {
	hdr := jwsHeader{Alg: p.cfg.algorithm, Typ: "JWT"}
	p.mu.Lock()
	key := p.signingKey()
	p.mu.Unlock()
	hdr.Kid = key.kid
	hb, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	input := b64(hb) + "." + b64(payload)
	sig, err := p.signature(hdr.Alg, &key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64(sig), nil
}

// signature signs a JWS signing input per RFC 7518 section 3; ES256 is the
// fixed-width R || S, not ASN.1.
func (p *IdP) signature(alg string, key *idpKey, input []byte) ([]byte, error) {
	digest := sha256.Sum256(input)
	switch alg {
	case AlgRS256:
		return rsa.SignPKCS1v15(rand.Reader, key.rsa, crypto.SHA256, digest[:])
	case AlgES256:
		r, s, err := ecdsa.Sign(rand.Reader, key.ec, digest[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	case AlgHS256:
		mac := hmac.New(sha256.New, []byte(p.cfg.clientSecret))
		mac.Write(input)
		return mac.Sum(nil), nil
	case AlgNone:
		return nil, nil
	}
	return nil, fmt.Errorf("accesstest: unknown IdP algorithm %q", alg)
}
