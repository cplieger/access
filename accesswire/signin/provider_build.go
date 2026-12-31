package signin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
)

const (
	firstRetry = 5 * time.Second
	lastRetry  = 15 * time.Minute
	buildTime  = 20 * time.Second
	// unreachedShown is how long a login service cannot be reached before an admin
	// hears of it, so that a server that starts everything at once raises nothing.
	unreachedShown = 5 * time.Minute
)

// loginService is what the section "provider" makes of an app: the provider that
// stands for the values of now, built in the background and kept.
type loginService struct {
	one      *settings.Section[OwnProvider] // of an app for one person, else nil
	many     *settings.Section[Provider]
	keys     *sealed.Sealer // for the lasting keys
	flows    *sealed.Sealer // outlives each provider, so a rebuild ends no sign-in under way
	wanted   atomic.Pointer[wantedProvider]
	built    atomic.Pointer[builtProvider]
	failing  atomic.Pointer[providerFailure]
	wake     chan struct{}
	callback string
	tests    turnstile
	first    time.Duration // the wait after the first try
}

// providerKey is the values a provider stands for.
type providerKey struct {
	issuer, client, name, redirect, certificate string
	secret                                      [32]byte
	hourly                                      bool
}

type wantedProvider struct {
	config oidc.Config
	key    providerKey
	// cannot is why no provider can stand for it, empty while one may.
	cannot ProviderOutcome
}

type builtProvider struct {
	provider *oidc.Provider
	key      providerKey
}

type providerFailure struct {
	since  time.Time
	reason ProviderOutcome
}

func newLoginService(cfg *Config) *loginService {
	l := &loginService{callback: cfg.Callback, keys: cfg.Sealer, flows: sealed.NewEphemeral(), wake: make(chan struct{}, 1), first: firstRetry}
	if l.keys.KeyIDs().Current == "" { // the app's key is away: ask with nothing that is stored, and keep nothing
		l.keys = sealed.NewEphemeral()
	}
	secrets := []settings.Secret{{Name: secretClient, For: []string{"issuer", "client_id"}}}
	if cfg.OnePerson {
		l.one = &settings.Section[OwnProvider]{Name: sectionProvider, Local: true, Default: defaultOwnProvider, Secrets: secrets, Check: func(f settings.Findings, v OwnProvider) { w := v.whole(); checkProvider(f, &w) }}
		return l
	}
	l.many = &settings.Section[Provider]{Name: sectionProvider, Local: true, Default: defaultProvider, Secrets: secrets, Check: func(f settings.Findings, v Provider) { checkProvider(f, &v) }}
	return l
}

func (l *loginService) definition() settings.Definition {
	if l.one != nil {
		return l.one
	}
	return l.many
}

// storedProvider is the section as a file has it, with its secret.
type storedProvider struct {
	tag    string
	secret masked.Secret
	is     settings.SecretState
	Provider
	broken bool // it has a value that this version does not take
}

func (l *loginService) stored(ctx context.Context, q sqlitestore.Queryer) (storedProvider, error) {
	if l.one != nil {
		return storedIn(ctx, q, l.one, OwnProvider.whole)
	}
	return storedIn(ctx, q, l.many, func(v Provider) Provider { return v })
}

func storedIn[T any](ctx context.Context, q sqlitestore.Queryer, section *settings.Section[T], whole func(T) Provider) (storedProvider, error) {
	st, err := section.Stored(ctx, q)
	if err != nil {
		return storedProvider{}, err
	}
	secret, is, err := section.Secret(ctx, q, secretClient)
	if err != nil {
		return storedProvider{}, err
	}
	out := storedProvider{Provider: whole(st.Value), tag: st.Tag, secret: secret, is: is}
	lost := func(f errcode.Field) bool { return f.Path == "enabled" || f.Path == "body" }
	if out.broken = len(st.Invalid) > 0 && (out.Enabled || slices.ContainsFunc(st.Invalid, lost)); out.broken {
		// The login service is there and lets nobody in: were it gone, an app that takes
		// its people from it alone would have no rules any more.
		out.Provider = Provider{Issuer: out.Issuer, Name: out.Name, Enabled: true}
	}
	return out, nil
}

// want is what v asks for with secret, for an app at address.
func (l *loginService) want(s *Set, v *Provider, secret masked.Secret, address Origin) *wantedProvider {
	w := &wantedProvider{
		config: oidc.Config{
			IssuerURL: string(v.Issuer), ClientID: string(v.ClientID), ClientSecret: secret, Name: string(v.Name),
			RedirectURL: string(address) + l.callback, FlowSealer: l.flows, Logger: s.cfg.Logger, HTTPClient: clientFor(v.Certificate),
		},
		key: providerKey{issuer: string(v.Issuer), client: string(v.ClientID), name: string(v.Name), redirect: string(address) + l.callback, certificate: string(v.Certificate), secret: secret.Key(), hourly: v.CheckHourly},
	}
	if v.CheckHourly {
		w.config.LastingKeys = l.keys
	}
	return w
}

// clientFor is a client that trusts authority alone, or nil for what every browser
// trusts.
func clientFor(authority PEM) *http.Client {
	if authority == "" {
		return nil
	}
	own, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		own = &http.Transport{}
	}
	t := own.Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	t.TLSClientConfig.RootCAs.AppendCertsFromPEM([]byte(authority))
	return &http.Client{Transport: t}
}

// readProvider puts into next what q has of the section.
func (s *Set) readProvider(ctx context.Context, q sqlitestore.Queryer, next *state) error {
	if s.login == nil {
		return nil
	}
	v, err := s.login.stored(ctx, q)
	if err != nil {
		return err
	}
	next.provider, next.tags[4] = v.Provider, v.tag
	if !v.Enabled {
		return nil
	}
	next.wanted = s.login.want(s, &v.Provider, v.secret, next.address.Address)
	switch {
	case v.broken:
		next.wanted.cannot = ProviderUnreadable
	case v.is == settings.Again:
		next.wanted.cannot = ProviderSecretLost
	case next.address.Address == "":
		next.wanted.cannot = ProviderNoAddress
	}
	return nil
}

// providerIn is the login service that q has, off for an app without the section.
func (s *Set) providerIn(ctx context.Context, q sqlitestore.Queryer) (*Provider, error) {
	if s.login == nil {
		return &Provider{}, nil
	}
	v, err := s.login.stored(ctx, q)
	return &v.Provider, err
}

// goBy makes the login service follow what the settings say now.
func (l *loginService) goBy(w *wantedProvider) {
	if w == nil {
		l.built.Store(nil) // switched on again, it is asked anew
	}
	if l.wanted.Swap(w) != w { // a save, also one of the same values
		l.again()
	}
}

// again ends a wait before the next try.
func (l *loginService) again() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// standing is the provider that stands for w, nil until one does.
func (l *loginService) standing(w *wantedProvider) *oidc.Provider {
	if b := l.built.Load(); b != nil && b.key == w.key && w.cannot == "" {
		return b.provider
	}
	return nil
}

// run builds the provider the settings ask for, and tries again until it could: after
// five seconds at first and a quarter of an hour in the end, for as long as they ask
// for the same.
func (l *loginService) run(ctx context.Context, s *Set) {
	for wait := l.first; ; {
		select {
		case <-l.wake: // for what is read below
		default:
		}
		var next <-chan time.Time
		switch w := l.wanted.Load(); {
		case w == nil, l.standing(w) != nil:
			l.failing.Store(nil)
		case l.build(ctx, s, w):
		default:
			next = time.After(wait)
			wait = min(2*wait, lastRetry)
		}
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
			wait = l.first
		case <-next:
		}
	}
}

func (l *loginService) build(ctx context.Context, s *Set, w *wantedProvider) bool {
	reason := w.cannot
	if reason == "" {
		within, cancel := context.WithTimeout(ctx, buildTime)
		defer cancel()
		p, err := oidc.NewProvider(within, w.config)
		if err == nil {
			l.built.Store(&builtProvider{provider: p, key: w.key})
			if f := l.failing.Swap(nil); f != nil {
				s.log().Info("access.oidc.provider_reached", "issuer", w.key.issuer, "since", f.since)
			}
			return true
		}
		if ctx.Err() != nil {
			return false // the app stops
		}
		reason = outcomeOf(err)
	}
	was := l.failing.Load()
	if was == nil || was.reason != reason {
		f := &providerFailure{since: time.Now(), reason: reason}
		if was != nil {
			f.since = was.since
		}
		l.failing.Store(f)
		s.log().Warn("access.oidc.provider_unreachable", "issuer", w.key.issuer, "reason", string(reason), "detail", "nobody can sign in through the login service until it can be reached; the app tries again by itself")
	}
	return false
}

// outcomeOf is why a provider could not be built.
func outcomeOf(err error) ProviderOutcome {
	if _, is := errors.AsType[*tls.CertificateVerificationError](err); is {
		return ProviderCertificate
	}
	de, is := errors.AsType[*access.OIDCDiscoveryError](err)
	switch {
	case is && de.Status == 0:
		return ProviderUnreachable
	case is && de.Status >= http.StatusInternalServerError:
		return ProviderUnreachable
	case is, errors.Is(err, access.ErrOIDCProviderInvalid), errors.Is(err, oidc.ErrConfigInvalid):
		return ProviderWrongAddress
	}
	return ProviderUnreachable
}
