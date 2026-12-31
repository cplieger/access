package access

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/cplieger/access/internal/nilcheck"
)

// DefaultIdleTimeout and DefaultTrustedIdleTimeout are what a zero
// Config.IdleTimeout and Config.TrustedIdleTimeout mean.
const (
	DefaultIdleTimeout        = 30 * time.Minute
	DefaultTrustedIdleTimeout = 7 * 24 * time.Hour
)

// DefaultMaxHolds is what a zero Config.MaxHolds means: one browser session
// keeps a stream open in 16 tabs, while one stolen credential holds no more
// connections than that.
const DefaultMaxHolds = 16

// DefaultHoldRecheck is what a zero Config.HoldRecheck means and the most it
// may be: the standard's 15-second bound on a held request's recheck (rule
// 2.10), so one ends within 15 seconds of a change access raises nothing for.
const DefaultHoldRecheck = 15 * time.Second

// DefaultRealm is what an empty Config.Realm means.
const DefaultRealm = "access"

// Config configures an [Authenticator]. Every zero value is the default: a
// nil Logger is slog.Default() at call time, a nil Bypass is none, a nil
// TimeoutSource is the static timeouts, a nil ClientAddr is the default
// resolver, a nil Verifier is none, the zero Cookie is the default session
// cookie, an empty Realm is [DefaultRealm], zero IdleTimeout and
// TrustedIdleTimeout are [DefaultIdleTimeout] and
// [DefaultTrustedIdleTimeout], a zero ActivityThrottle writes activity on
// every request, and zero MaxHolds and HoldRecheck are
// [DefaultMaxHolds] and [DefaultHoldRecheck].
type Config struct {
	// Logger receives the warnings and debug lines.
	Logger *slog.Logger
	// Realm is the realm of every challenge [Authenticator.Challenge] writes.
	// [New] refuses one holding '"', '\' or a control character, so it
	// quotes as it is.
	Realm string
	// Bypass reports whether authentication is bypassed. While it returns
	// true, [Authenticator.Authenticate] grants [MethodBypass] to every
	// secure request, with its own copy of a synthetic owner whose ID is 0,
	// which names no stored user and who has every right, and [Authenticator.Recheck] asks it
	// again for that principal.
	// [New] logs one Info line when it is set; each request that finds it on
	// after one that found it off, the first included, logs a WARN.
	Bypass func() bool
	// TimeoutSource is read on every verification and must not block. Each
	// non-positive field falls back to IdleTimeout or TrustedIdleTimeout, and
	// ActivityThrottle's clamp applies to both. With no
	// account.Service a value applies whole at once. Under one, a value that
	// differs from the policy the Service applied applies once the Service's
	// write recording it commits: a lowered value lowers every live session's
	// IdleCap and ends the sessions it expires in that write,
	// and a raised one reaches only sessions created after it.
	TimeoutSource func() SessionTimeouts
	// ClientAddr is the app's one client resolver, served by
	// [Authenticator.ClientAddr]. It is asked once per request
	// [Authenticator.ResolveClient] returned, as every gate and accesshttp
	// request is; on any other request each Authenticate and ClientAddr asks
	// it again. Nil treats no peer as a proxy: Peer is r.RemoteAddr's
	// address, unmapped, Secure is r.TLS != nil, and Direct is false when
	// Forwarded, X-Forwarded-For, X-Real-IP or X-Forwarded-Proto is present.
	ClientAddr func(*http.Request) ClientAddr
	// PlainKeys reports whether an API key may come over plain HTTP from the client c, as
	// one does that a script or a widget at home sends, which often cannot trust the app's
	// own certificate. An app passes account.Locality's Local, which takes clients of the
	// home network alone. It is asked of a plain request that carries one Bearer credential
	// and none of the app's cookies, and then only an API key is taken, one that may manage
	// neither people nor API keys (else [ErrKeyNeedsHTTPS]). Nil takes none.
	PlainKeys func(c ClientAddr) bool
	// Verifier runs between the built-in session and API-key verifiers. The
	// API-key verifier refuses every Bearer value it cannot find, so a
	// Verifier for another Bearer credential answers ok false and a nil error
	// for every value not its own. It may grant an app-synthesised User with
	// no stored row: non-nil, enabled and with a non-empty Method, never
	// looked up in the store, and refused by every account operation that
	// needs a stored user, because IsSession() is false.
	Verifier CredentialVerifier
	// Cookie is the session cookie, checked by [CookieConfig.Validate].
	Cookie CookieConfig
	// IdleTimeout is how long a session may sit unused. A session in use has
	// no fixed end; account.Rules.SessionCaps gives one session an end.
	IdleTimeout time.Duration
	// TrustedIdleTimeout is IdleTimeout for a session on a device the person
	// called trusted at the sign-in (Session.TrustedDevice).
	TrustedIdleTimeout time.Duration
	// ActivityThrottle is how old a key's stored LastUsedAt must be before a
	// request writes it again through [APIKeyToucher.TouchAPIKey]; a key's
	// first use, LastUsedAt zero, is written whatever the throttle. A
	// session's activity is written once its stored LastActivity is the
	// lesser of it and half the session's idle limit old (that limit lowered
	// by its IdleCap), so a session in use never expires between two writes. [New] refuses a
	// negative throttle and one at or above either idle timeout.
	ActivityThrottle time.Duration
	// MaxHolds is the most requests one credential may hold open at once
	// through [Authenticator.Hold]: one session, one key whichever of its
	// secrets is presented, one custom verifier's method and user, or the
	// bypass, which every bypassed request shares. [New] refuses a negative
	// cap.
	MaxHolds int
	// HoldRecheck is how often [Authenticator.Hold] checks each held request
	// again, at most the shortest keepalive the app's streams send. [New]
	// refuses one under a second or over [DefaultHoldRecheck].
	HoldRecheck time.Duration
}

// resolve returns cfg with its defaults filled in, or the reason [New]
// refuses it.
func (cfg Config) resolve() (Config, error) {
	if cfg.Verifier != nil && nilcheck.Is(cfg.Verifier) {
		return Config{}, errors.New("access: New: nil Verifier")
	}
	if err := cfg.Cookie.Validate(); err != nil {
		return Config{}, err
	}
	cfg.Realm = cmp.Or(cfg.Realm, DefaultRealm)
	if !quotable(cfg.Realm) {
		return Config{}, fmt.Errorf("access: realm %q holds a quote, a backslash or a control character", cfg.Realm)
	}
	cfg.IdleTimeout = cmp.Or(cfg.IdleTimeout, DefaultIdleTimeout)
	cfg.TrustedIdleTimeout = cmp.Or(cfg.TrustedIdleTimeout, DefaultTrustedIdleTimeout)
	cfg.MaxHolds = cmp.Or(cfg.MaxHolds, DefaultMaxHolds)
	cfg.HoldRecheck = cmp.Or(cfg.HoldRecheck, DefaultHoldRecheck)
	if cfg.ClientAddr == nil {
		cfg.ClientAddr = defaultClientAddr
	}
	// A negative idle timeout expires every session at once, so the cmp.Or
	// above, which replaces only zero, must not be the last word.
	if cfg.IdleTimeout < 0 {
		return Config{}, fmt.Errorf("access: idle timeout must be positive, got %s", cfg.IdleTimeout)
	}
	if cfg.TrustedIdleTimeout < 0 {
		return Config{}, fmt.Errorf("access: idle timeout of a trusted device must be positive, got %s", cfg.TrustedIdleTimeout)
	}
	if cfg.MaxHolds < 0 {
		return Config{}, fmt.Errorf("access: hold cap must not be negative, got %d", cfg.MaxHolds)
	}
	if cfg.HoldRecheck < time.Second || cfg.HoldRecheck > DefaultHoldRecheck {
		return Config{}, fmt.Errorf("access: hold recheck must be between %s and %s, got %s", time.Second, DefaultHoldRecheck, cfg.HoldRecheck)
	}
	if cfg.ActivityThrottle < 0 {
		return Config{}, fmt.Errorf("access: activity throttle must not be negative, got %s", cfg.ActivityThrottle)
	}
	// The stored last activity lags real use by up to one throttle window, so
	// a window at or above the idle timeout expires sessions in use.
	if idle := min(cfg.IdleTimeout, cfg.TrustedIdleTimeout); cfg.ActivityThrottle >= idle {
		return Config{}, fmt.Errorf("access: activity throttle (%s) must be less than the idle timeout (%s)", cfg.ActivityThrottle, idle)
	}
	return cfg, nil
}

// timeouts returns the effective session timeouts for one verification: the
// static ones, or the TimeoutSource value with each non-positive field
// replaced by the static one, so a misbehaving source can never produce the
// always-expired sessions a non-positive timeout would.
func (cfg *Config) timeouts() SessionTimeouts {
	ts := SessionTimeouts{Idle: cfg.IdleTimeout, TrustedIdle: cfg.TrustedIdleTimeout}
	if cfg.TimeoutSource == nil {
		return ts
	}
	src := cfg.TimeoutSource()
	if src.Idle > 0 {
		ts.Idle = src.Idle
	}
	if src.TrustedIdle > 0 {
		ts.TrustedIdle = src.TrustedIdle
	}
	return ts
}

// log returns the configured logger or slog.Default().
func (cfg *Config) log() *slog.Logger {
	if cfg.Logger != nil {
		return cfg.Logger
	}
	return slog.Default()
}

// quotable reports whether s goes inside an RFC 9110 §5.6.4 quoted-string
// with no quoted-pair: no '"', no '\' and no control character.
func quotable(s string) bool {
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
