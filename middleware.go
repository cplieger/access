package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cplieger/access/internal/bearer"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/holds"
	"github.com/cplieger/access/internal/nilcheck"
	"github.com/cplieger/access/internal/rightlist"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/go/core/slogx"
	"github.com/cplieger/go/core/textsafe"
)

// AuthenticatorStore is the store [New] takes: the session, user and API-key
// reads, the session activity write and the key touch RecordUse makes.
type AuthenticatorStore interface {
	SessionReader
	SessionActivityUpdater
	SessionSettler
	UserReader
	APIKeyReader
	APIKeyToucher
}

// newLimited lets each WARN that could come with every request through once a minute.
func newLimited() *slogx.Limited { return slogx.NewLimited(time.Minute, 2) }

// Authenticator resolves an HTTP request to a [Principal].
// Create with [New].
type Authenticator struct {
	// warn limits the WARN of Authenticate about an unlisted proxy, and the one about a
	// key that manages, sent in clear.
	warn     *slogx.Limited
	sessions *sessionVerifier
	keys     *apiKeyVerifier
	holds    holds.Registry
	// chain is sessions, Config.Verifier if set, then keys, which refuses
	// every Bearer value it cannot find, so nothing after it would see a
	// Bearer credential.
	chain []verifyStep
	cfg   Config
	// bypassOn is the bypass hook's answer on the last request that asked
	// it, so each off-to-on edge warns once.
	bypassOn atomic.Bool
	// rights is the names of the app's list (rightlist.Set); nil until then.
	rights atomic.Pointer[[]string]
	// still asks whether a user's login service still lets them in, installed
	// through sessionrule.Still; nil until then.
	still atomic.Pointer[func(ctx context.Context, userID int64, away bool) (again bool, err error)]
}

func init() {
	rightlist.Set = func(authn any, names []string) {
		names = slices.Clone(names)
		authenticatorOf("rightlist.Set", authn).rights.Store(&names)
	}
	rightlist.Known = func(authn any, right string) bool {
		return authenticatorOf("rightlist.Known", authn).knowsRight(right)
	}
}

// knowsRight reports whether a row may ask for right: one of the app's list, or
// one that people have without a list.
func (a *Authenticator) knowsRight(right string) bool {
	return right == RightOwner || right == RightSignIn || right == RightBackups || a.listsRight(right)
}

func (a *Authenticator) listsRight(right string) bool {
	known := a.rights.Load()
	return known == nil || slices.Contains(*known, right)
}

// New builds the one session configuration (cookie, timeouts, throttle) and
// the chain: the session verifier, cfg.Verifier if set, then the API-key
// verifier. Every zero field of cfg means its default (see [Config]). It
// refuses, before building any verifier, a nil store, a store or cfg.Verifier
// holding a nil pointer, map, slice, func or chan, a negative timeout,
// throttle or hold cap, a hold recheck outside 1s to 15s, a throttle not below
// the idle timeout, a Realm holding '"', '\'
// or a control character, and a Cookie [CookieConfig.Validate] refuses, so a
// miswired app fails at startup. It WARNs once on the default cookie name.
func New(store AuthenticatorStore, cfg Config) (*Authenticator, error) {
	if nilcheck.Is(store) {
		return nil, errors.New("access: New: nil AuthenticatorStore")
	}
	cfg, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	a := &Authenticator{cfg: cfg, warn: newLimited()}
	a.sessions = &sessionVerifier{store: store, cfg: &a.cfg, now: time.Now, warn: newLimited()}
	a.keys = &apiKeyVerifier{store: store, cfg: &a.cfg, now: time.Now, warn: newLimited()}
	a.chain = []verifyStep{a.sessions.verify}
	if cfg.Verifier != nil {
		a.chain = append(a.chain, external(cfg.Verifier))
	}
	a.chain = append(a.chain, addrless(a.keys))
	if cfg.Cookie.baseName() == defaultCookieName {
		// RFC 6265 §8.5: browsers send a host's cookies to every port on it.
		a.cfg.log().Warn("access.cookie.default_name", "cookie", defaultCookieName, "detail", "give the cookie a name of this app's own, or two apps on one host overwrite each other's session")
	}
	if cfg.Bypass != nil {
		a.cfg.log().Info("access.bypass.installed", "detail", "requests go around the sign-in only while the hook reports true")
	}
	return a, nil
}

// verifyStep is one verifier of the chain, given the one resolver answer
// Authenticate read for r: a verifier that resolved again could read a
// different transport than the one Authenticate stamps on the principal.
type verifyStep func(ctx context.Context, r *http.Request, ca ClientAddr) (Principal, bool, error)

// addrless runs v, which reads no client address, as a chain step.
func addrless(v CredentialVerifier) verifyStep {
	return func(ctx context.Context, r *http.Request, _ ClientAddr) (Principal, bool, error) {
		return v.Verify(ctx, r)
	}
}

// there is p, read anew when an answer of the login service about its user came
// meanwhile, or the refusal of a user it lets in no more. It looks again after
// that, since the answer may have been a no.
func (a *Authenticator) there(ctx context.Context, p Principal) (Principal, error) {
	still := a.still.Load()
	for range 2 {
		if still == nil || p.source != sourceSession && p.source != sourceAPIKey || p.User.Owner || p.User.OIDC.IsZero() && p.User.Away == "" {
			return p, nil
		}
		again, err := (*still)(ctx, p.User.ID, p.User.Away != "")
		switch {
		case errors.Is(err, sessionrule.ErrAway) && p.source == sourceAPIKey:
			return Principal{}, keyRefusal(p.KeyID, ErrAccountDisabled, failreason.ProviderWithdrew)
		case errors.Is(err, sessionrule.ErrAway):
			return Principal{}, failreason.Wrap(errSessionGone, failreason.ProviderWithdrew)
		case err != nil:
			return Principal{}, fmt.Errorf("%w: %w", ErrAuthBackend, err)
		case !again:
			return p, nil
		}
		if p, err = a.reread(ctx, &p); err != nil {
			return Principal{}, err
		}
	}
	return p, nil
}

// reread is the principal of p's session or API key as the store has it now.
func (a *Authenticator) reread(ctx context.Context, p *Principal) (Principal, error) {
	if p.source == sourceAPIKey {
		return a.keys.recheck(ctx, p)
	}
	return a.sessions.recheck(ctx, p)
}

// external is addrless for the app's own verifier. What it grants is its own
// principal, also where it hands back one a built-in verifier made earlier:
// that one's rights are of then, and its session or key may be gone.
func external(v CredentialVerifier) verifyStep {
	verify := addrless(v)
	return func(ctx context.Context, r *http.Request, ca ClientAddr) (Principal, bool, error) {
		p, ok, err := verify(ctx, r, ca)
		p.source = sourceExternal
		return p, ok, err
	}
}

// syntheticAdminUser is the VALUE bypassPrincipal copies. It is deliberately
// not a *User: handing every bypassed request one shared pointer makes the
// granted principal process-global mutable state, so a consumer that
// annotates "its" user (an audit field) silently rewrites the principal every
// later bypassed request receives.
var syntheticAdminUser = User{
	ID:       0,
	Username: "admin",
	Owner:    true,
	Enabled:  true,
}

// Authenticate runs the chain on r and returns the first [Principal] granted,
// with IP and Secure from [Authenticator.ClientAddr] and copies of User and
// Rights; else the first [ErrUnauthenticated] a verifier returned, or bare
// ErrUnauthenticated, and any other verifier error at once. A nil or disabled
// User, or an empty Method, is an [*InvalidCredentialError]. A plain request
// gets [ErrHTTPSRequired] (logging a WARN when it claims https), but for an API key that
// [Config.PlainKeys] lets in, then one
// carrying more than one credential [ErrMixedCredentials], before the bypass. It writes a session's
// activity but no key use, which the caller records with [Authenticator.RecordUse].
func (a *Authenticator) Authenticate(r *http.Request) (Principal, error) {
	since := a.holds.Now()
	p, err := a.authenticate(r)
	if err != nil {
		return Principal{}, err
	}
	p.since = since
	return p, nil
}

func (a *Authenticator) authenticate(r *http.Request) (Principal, error) {
	ca := a.ClientAddr(r)
	a.warnUnlistedProxy(r, ca)
	if !ca.Secure {
		return a.plainKey(r, ca)
	}
	if bearer.Mixed(r, a.cfg.Cookie.CookieName()) {
		return Principal{}, ErrMixedCredentials
	}
	if a.bypassed() {
		return bypassPrincipal(ca.IP(), ca.Secure), nil
	}

	ctx := r.Context()
	var unusable error
	for _, verify := range a.chain {
		p, ok, err := verify(ctx, r, ca)
		if err == nil && ok {
			p, err = a.there(ctx, p)
		}
		switch {
		case err == nil:
		case errors.Is(err, ErrInvalidCredential), errors.Is(err, ErrAuthBackend):
			// Checked before ErrUnauthenticated: an error matching both
			// must stop the chain, so it never falls through to a weaker
			// credential.
			return Principal{}, err
		case errors.Is(err, ErrUnauthenticated):
			if unusable == nil {
				unusable = err
			}
			continue
		default:
			return Principal{}, err
		}
		if !ok {
			continue
		}
		p.IP, p.Secure = ca.IP(), ca.Secure
		return a.grant(p)
	}
	if unusable != nil {
		return Principal{}, unusable
	}
	return Principal{}, ErrUnauthenticated
}

// plainKey authenticates r, a plain request, by its API key where Config.PlainKeys lets
// ca send one, and refuses every other before it reads anything.
func (a *Authenticator) plainKey(r *http.Request, ca ClientAddr) (Principal, error) {
	if !a.plainKeyOf(r, ca) {
		return Principal{}, ErrHTTPSRequired
	}
	p, _, err := a.keys.Verify(r.Context(), r)
	if err == nil {
		p, err = a.there(r.Context(), p)
	}
	if err != nil {
		return Principal{}, err
	}
	p.IP = ca.IP()
	granted, err := a.grant(p)
	if errors.Is(err, ErrKeyNeedsHTTPS) { // only the script sees the refusal
		a.warn.Log(r.Context(), a.cfg.log(), slog.LevelWarn, "clear", "access.api_key.sent_in_clear", "key_id", p.KeyID, "peer", ca.IP(), "detail", "an API key that may manage people, API keys or backups, or set up the sign-in, came over plain HTTP; delete it and make a new one")
	}
	return granted, err
}

// TakesPlainKey reports whether [Authenticator.Authenticate] reads r although it came over
// plain HTTP: it carries one Bearer credential and no cookie of access, and
// [Config.PlainKeys] lets its client send it so. False over HTTPS. A guard that refuses
// plain requests before it reads a credential asks this first.
func (a *Authenticator) TakesPlainKey(r *http.Request) bool {
	ca := a.ClientAddr(r)
	return !ca.Secure && a.plainKeyOf(r, ca)
}

// plainKeyOf is TakesPlainKey of a plain request of ca's.
func (a *Authenticator) plainKeyOf(r *http.Request, ca ClientAddr) bool {
	_, ok := textsafe.BearerCredential(r.Header)
	return ok && a.cfg.PlainKeys != nil && !a.anyCookie(r) && a.cfg.PlainKeys(ca)
}

// anyCookie reports whether r, which has a Bearer credential, carries a cookie of access
// beside it.
func (a *Authenticator) anyCookie(r *http.Request) bool {
	return slices.ContainsFunc(a.cfg.Cookie.Names(), func(name string) bool { return bearer.Mixed(r, name) })
}

// Recheck re-validates p for a long-lived connection and returns it with
// its deadlines re-read, writing no activity. A session principal re-reads
// its session and user, a key principal its key and user, a bypass principal
// asks Config.Bypass again (bare [ErrUnauthenticated] once it reports false),
// and a custom verifier's goes to Config.Verifier when it implements
// [Rechecker]; a
// Rechecker's ok false with a nil error, and any principal no verifier can
// recheck, is [ErrNotRecheckable]. Its errors and its refusal of a granted
// principal are Authenticate's.
func (a *Authenticator) Recheck(ctx context.Context, p Principal) (Principal, error) {
	var (
		q   Principal
		ok  = true
		err error
	)
	switch p.source {
	case sourceSession, sourceAPIKey:
		if q, err = a.reread(ctx, &p); err == nil {
			q, err = a.there(ctx, q)
		}
	case sourceBypass:
		if !a.bypassed() {
			return Principal{}, ErrUnauthenticated
		}
		q = bypassPrincipal(p.IP, p.Secure)
	case sourceExternal:
		rc, custom := a.cfg.Verifier.(Rechecker)
		if !custom {
			return Principal{}, ErrNotRecheckable
		}
		q, ok, err = rc.Recheck(ctx, p)
		q.source = sourceExternal
	}
	if err != nil {
		return Principal{}, err
	}
	if !ok {
		return Principal{}, ErrNotRecheckable
	}
	q.IP, q.Secure, q.since = p.IP, p.Secure, p.since
	return a.grant(q)
}

// KeepAlive counts now as a use of p's session, for a use no request of the
// person shows: a film that plays, a command they wait for. Your app decides
// what counts, and may call it as often as it likes: it writes at most about
// once a minute. reason names the use in a debug line. It answers the refusal
// Authenticate would give a session that has ended, which it never brings
// back. It is no sign-in and no step-up, so [RequireRecentAuth] reads the same
// after it. A key, the bypass and a custom verifier's principal have no idle
// limit: for them it does nothing.
func (a *Authenticator) KeepAlive(ctx context.Context, p Principal, reason string) error {
	if p.source != sourceSession {
		return nil
	}
	if err := a.sessions.keepAlive(ctx, &p, reason); err != nil {
		return err
	}
	_, err := a.there(ctx, p)
	return err
}

// warnUnlistedProxy logs when ca is not Secure but r's first
// X-Forwarded-Proto token is https: the likely cause is a TLS proxy missing
// from the resolver's trusted set.
func (a *Authenticator) warnUnlistedProxy(r *http.Request, ca ClientAddr) {
	if ca.Secure {
		return
	}
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if !strings.EqualFold(strings.TrimSpace(first), "https") {
		return
	}
	a.warn.Log(r.Context(), a.cfg.log(), slog.LevelWarn, "proxy", "access.proxy.untrusted", "peer", ca.Peer, "detail", "a request says that it came over HTTPS; if its peer is your TLS proxy, add it to the trusted proxies")
}

// grant refuses p if no request may act as it, and otherwise returns it
// with its User and Rights copied: a verifier or store may hand every
// request the same pointer or slice, and without the copies one handler's
// change would reach the next. A session's and a key's rights are cut to those
// of the app's list.
func (a *Authenticator) grant(p Principal) (Principal, error) {
	if err := refuseGrant(&p); err != nil {
		return Principal{}, err
	}
	if p.source == sourceAPIKey && !p.Secure && slices.ContainsFunc(p.Rights, opensTheApp) {
		return Principal{}, ErrKeyNeedsHTTPS
	}
	p.User = p.User.Clone()
	p.Rights = slices.Clone(p.Rights)
	if p.source == sourceSession || p.source == sourceAPIKey {
		unknown := func(right string) bool { return !a.listsRight(right) }
		p.User.Rights, p.Rights = slices.DeleteFunc(p.User.Rights, unknown), slices.DeleteFunc(p.Rights, unknown)
	}
	return p, nil
}

// opensTheApp reports whether a key with right can let somebody else in, or end what
// would undo that, so that it never crosses a network in clear.
func opensTheApp(right string) bool {
	return right == RightUsers || right == RightAPIKeys || right == RightSignIn || right == RightBackups
}

// bypassPrincipal is the principal a bypassed request acts as, its User a
// deep copy per call: User holds a slice.
func bypassPrincipal(ip netip.Addr, secure bool) Principal {
	return Principal{User: syntheticAdminUser.Clone(), Method: MethodBypass, IP: ip, Secure: secure, source: sourceBypass}
}

// bypassed asks the Config.Bypass hook, if any, and warns on each off-to-on
// edge of its answer.
func (a *Authenticator) bypassed() bool {
	if a.cfg.Bypass == nil {
		return false
	}
	if a.cfg.Bypass() {
		if !a.bypassOn.Swap(true) {
			a.cfg.log().Warn("access.bypass.active", "detail", "matching requests act as an admin without a sign-in; never do this where others can reach the app")
		}
		return true
	}
	// Loaded first so the common off path writes no shared cache line.
	if a.bypassOn.Load() {
		a.bypassOn.Store(false)
	}
	return false
}

// refuseGrant returns the refusal of a granted principal no request may act
// as, or nil.
func refuseGrant(p *Principal) error {
	switch {
	case p.User == nil, !p.User.Enabled:
		return failreason.Wrap(&InvalidCredentialError{Method: p.Method, Err: ErrAccountDisabled}, failreason.AccountDisabled)
	case p.Method == "":
		return &InvalidCredentialError{Method: p.Method}
	default:
		return nil
	}
}

// Cookie returns the session cookie configuration the session verifier
// reads.
func (a *Authenticator) Cookie() CookieConfig { return a.cfg.Cookie }

// Timeouts returns the session timeouts in force now: under an
// account.Service the ones it last applied (see [Config].TimeoutSource),
// else the Config.TimeoutSource value, each non-positive field replaced by
// the static configured one.
func (a *Authenticator) Timeouts() SessionTimeouts { return a.sessions.applied() }

// maxRedirectURILength is the largest path, in bytes, ValidateRedirectURI
// returns.
const maxRedirectURILength = 2048

// ValidateRedirectURI returns uri when it is a safe relative path of at most
// 2048 bytes holding no ASCII control byte (0x00 to 0x1F, 0x7F) anywhere, its
// fragment included, and "/" otherwise.
func ValidateRedirectURI(uri string) string {
	if uri == "/" || len(uri) > maxRedirectURILength {
		return "/"
	}
	if len(uri) < 2 || uri[0] != '/' || uri[1] == '/' || uri[1] == '\\' {
		return "/"
	}
	if strings.Contains(uri, "://") {
		return "/"
	}
	if strings.Contains(uri, "\\") {
		return "/"
	}
	// url.Parse refuses control bytes only before the '#'.
	if strings.ContainsFunc(uri, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "/"
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return "/"
	}
	return uri
}

// MethodAvailability describes the authentication methods one user keeps
// after a removal: what can sign in now and remains, not what is held. A
// caller removing a passkey who passes the held passkey count counts the
// removed passkey as remaining. The three method signals would otherwise sit
// as adjacent same-typed bool parameters, where a silent swap flips which
// method counts as remaining. The zero value reports no method available, so
// [CanDisableMethod] refuses every removal; an omitted field undercounts the
// remaining methods and can only make the answer more conservative.
type MethodAvailability struct {
	// PasskeyCount is the number of the user's passkeys, leaving out one
	// being removed.
	PasskeyCount int
	// HasPassword reports whether the user has a password set.
	HasPassword bool
	// OIDCEnabled reports whether OIDC login is enabled server-wide.
	OIDCEnabled bool
	// OIDCLinked reports whether the user has a linked OIDC identity.
	OIDCLinked bool
}

// CanDisableMethod reports whether the user keeps at least one way to sign in
// after removing method, given avail as the availability after that removal
// (see [MethodAvailability]). The password and OIDC signals of the method
// being removed are ignored; PasskeyCount counts whatever the method, so a
// passkey removal is allowed while another passkey remains.
func CanDisableMethod(method Method, avail MethodAvailability) bool {
	remaining := 0
	if method != MethodPassword && avail.HasPassword {
		remaining++
	}
	if avail.PasskeyCount > 0 {
		remaining++
	}
	if method != MethodOIDC && avail.OIDCEnabled && avail.OIDCLinked {
		remaining++
	}
	return remaining > 0
}
