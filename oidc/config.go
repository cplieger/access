package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/oidc/internal/bodycap"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jwk"
	"github.com/cplieger/go/masked"
	"golang.org/x/oauth2"
)

// Config is a Provider's settings. Every optional field's zero value is its
// default.
type Config struct {
	// HTTPClient is the client for discovery, JWKS and token calls; nil
	// means one over a copy of http.DefaultTransport with Proxy nil, which
	// dials the provider directly. The provider uses a copy: a zero Timeout
	// becomes 10s, and the transport is wrapped so a response body past 1
	// MiB is refused, whatever length it declares. A negative Timeout is
	// refused. Jar and the transport's dialer and TLS settings are kept as
	// given. No call follows a redirect, so CheckRedirect is never asked.
	HTTPClient *http.Client
	// Now is the clock for the ID token's time claims, a flow's start, and
	// the key set's age and refetch gate; nil means time.Now. The flow
	// cookie's lapse reads the real clock, as go/sealed's Seal and Open do.
	Now func() time.Time
	// Logger receives the key set's WARNs; nil means slog.Default() at
	// each call.
	Logger       *slog.Logger
	ClientSecret masked.Secret
	IssuerURL    string
	ClientID     string
	RedirectURL  string
	// Name is the provider's display name, which sign-in screens show, as
	// in "Continue with Authelia". It is required: Validate refuses one
	// access.NormalizeDisplayName refuses at 64 code points, and the
	// provider keeps its enforced form.
	Name string
	// Scopes is the requested scope list, which must include "openid"; nil
	// means openid, profile and email.
	Scopes []string
}

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// scopeOpenID is the scope every OpenID Connect request carries (OpenID
// Connect Core 1.0 §3.1.2.1).
const scopeOpenID = "openid"

var defaultScopes = []string{scopeOpenID, "profile", "email"}

// maxNameRunes bounds Config.Name's enforced form, in code points.
const maxNameRunes = 64

// Validate requires an https issuer and redirect URL, except http on a
// loopback host, each absolute with a host and no userinfo or fragment,
// and the issuer with no query (OpenID Connect Discovery 1.0 section 3); a
// client ID; a Name; a Scopes list that includes "openid" when one is given;
// a non-negative HTTPClient.Timeout; and a largest flow that seals and fits
// its cookie. It makes no request. Every refusal matches ErrConfigInvalid,
// and NewProvider refuses no other config with it.
func (c Config) Validate() error { //nolint:gocritic // hugeParam: a value receiver keeps it callable on a non-addressable config
	_, err := c.checked()
	return err
}

// checked is c as NewProvider keeps it, its Name enforced and its defaults
// filled, or Validate's refusal.
func (c Config) checked() (Config, error) { //nolint:gocritic // hugeParam: returns a checked copy, leaving c the caller's
	if err := checkSettingURL("IssuerURL", c.IssuerURL, true); err != nil {
		return Config{}, err
	}
	if c.ClientID == "" {
		return Config{}, fmt.Errorf("%w: ClientID is required", ErrConfigInvalid)
	}
	if err := checkSettingURL("RedirectURL", c.RedirectURL, false); err != nil {
		return Config{}, err
	}
	name, err := access.NormalizeDisplayName(c.Name, maxNameRunes)
	if err != nil {
		return Config{}, fmt.Errorf("%w: Name: %w", ErrConfigInvalid, err)
	}
	c.Name = name
	if c.Scopes != nil && !slices.Contains(c.Scopes, scopeOpenID) {
		return Config{}, fmt.Errorf("%w: Scopes must include %q", ErrConfigInvalid, scopeOpenID)
	}
	if c.HTTPClient != nil && c.HTTPClient.Timeout < 0 {
		return Config{}, fmt.Errorf("%w: HTTPClient.Timeout must not be negative", ErrConfigInvalid)
	}
	c = c.withDefaults()
	if err := checkFlowFits(&c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// withDefaults is c with the Scopes and Now NewProvider uses when they are
// unset.
func (c Config) withDefaults() Config { //nolint:gocritic // hugeParam: returns a filled copy, leaving c the caller's
	c.Scopes = slices.Clone(c.Scopes)
	if c.Scopes == nil {
		c.Scopes = slices.Clone(defaultScopes)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

func checkSettingURL(field, raw string, issuer bool) error {
	if raw == "" {
		return fmt.Errorf("%w: %s is required", ErrConfigInvalid, field)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil, u.Host == "", u.User != nil:
		return fmt.Errorf("%w: %s must be an absolute URL with a host and no userinfo", ErrConfigInvalid, field)
	case u.Scheme != schemeHTTPS && (u.Scheme != schemeHTTP || !discovery.LoopbackHost(u.Hostname())):
		return fmt.Errorf("%w: %s must use https, or http on a loopback host", ErrConfigInvalid, field)
	case strings.Contains(raw, "#"):
		return fmt.Errorf("%w: %s must not carry a fragment", ErrConfigInvalid, field)
	case issuer && strings.Contains(raw, "?"):
		return fmt.Errorf("%w: %s must not carry a query", ErrConfigInvalid, field)
	}
	return nil
}

// Provider is an OpenID Connect provider discovered by NewProvider. It is
// immutable; an app swaps its pointer when settings change.
type Provider struct {
	keys     *discovery.KeySet
	endpoint oauth2.Endpoint
	algs     []jwk.Alg
	binding  []byte
	cfg      Config
}

// NewProvider refuses a cfg that fails Validate, then fetches discovery and the
// JWK Set through cfg's client, following no redirect; no error names a URL. It
// fails with an *access.OIDCDiscoveryError when either could not be fetched or
// answered other than 200, and with access.ErrOIDCProviderInvalid when the
// provider answered with a body past 1 MiB, a document that is not one JSON
// object, names another issuer, has no accepted algorithm or, naming the field,
// an endpoint outside the https rule (http only under a loopback http issuer),
// or a JWK Set that is malformed or holds no usable key.
func NewProvider(ctx context.Context, cfg Config) (*Provider, error) { //nolint:gocritic // hugeParam: by value, so the caller's config stays its own while NewProvider fills defaults
	cfg, err := cfg.checked()
	if err != nil {
		return nil, err
	}
	cfg.HTTPClient = providerClient(cfg.HTTPClient)
	doc, err := discovery.Fetch(ctx, cfg.HTTPClient, cfg.IssuerURL)
	if err != nil {
		return nil, providerFailure(err)
	}
	keys, err := discovery.NewKeySet(ctx, cfg.HTTPClient, cfg.IssuerURL, doc, cfg.Now, cfg.Logger)
	if err != nil {
		return nil, providerFailure(err)
	}
	return &Provider{
		keys:     keys,
		algs:     doc.Algs,
		endpoint: oauth2.Endpoint{AuthURL: doc.AuthorizationEndpoint, TokenURL: doc.TokenEndpoint},
		binding:  bindingOf(&cfg),
		cfg:      cfg,
	}, nil
}

// providerFailure is err from discovery under access.ErrOIDCProviderInvalid
// when the provider answered with what discovery refuses, else err, the
// *access.OIDCDiscoveryError of a provider that could not be reached.
func providerFailure(err error) error {
	if errors.Is(err, discovery.ErrDocument) || errors.Is(err, discovery.ErrKeys) {
		return fmt.Errorf("%w: %w", access.ErrOIDCProviderInvalid, err)
	}
	return err
}

// Issuer returns cfg.IssuerURL, the issuer every ID token this provider
// verifies carries.
func (p *Provider) Issuer() string { return p.cfg.IssuerURL }

// LogValue prints the issuer and client ID.
func (p *Provider) LogValue() slog.Value {
	return slog.GroupValue(slog.String("issuer", p.cfg.IssuerURL), slog.String("client_id", p.cfg.ClientID))
}

// Format writes LogValue's fields for every verb fmt routes to it, so a
// Provider prints no field of its config.
func (p *Provider) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "oidc.Provider{issuer=%s client_id=%s}", p.cfg.IssuerURL, p.cfg.ClientID)
}

// oauth2Config builds the per-call client config without the secret; only
// finish's code exchange sets it.
func (p *Provider) oauth2Config() oauth2.Config {
	return oauth2.Config{
		ClientID:    p.cfg.ClientID,
		RedirectURL: p.cfg.RedirectURL,
		Endpoint:    p.endpoint,
		Scopes:      p.cfg.Scopes,
	}
}

// defaultHTTPTimeout is the Timeout a client without one gets; tests shorten
// it through export_test.go.
var defaultHTTPTimeout = 10 * time.Second

// providerClient copies given, so the caller's client is never mutated, and
// caps every response body it reads (bodycap.Transport).
func providerClient(given *http.Client) *http.Client {
	c := &http.Client{}
	if given != nil {
		*c = *given
	}
	if c.Timeout == 0 {
		c.Timeout = defaultHTTPTimeout
	}
	next := c.Transport
	switch {
	case given == nil:
		next = directTransport(http.DefaultTransport)
	case next == nil:
		next = http.DefaultTransport
	}
	c.Transport = bodycap.Transport{Next: next}
	return c
}

// directTransport copies base with no proxy; a base that is no *http.Transport
// (an app replaced http.DefaultTransport) gives a zero Transport, which has none.
func directTransport(base http.RoundTripper) *http.Transport {
	t, ok := base.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	t = t.Clone()
	t.Proxy = nil
	return t
}
