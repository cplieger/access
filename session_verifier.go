package access

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/holds"
	"github.com/cplieger/access/internal/sessioncookie"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/go/core/slogx"
)

func init() {
	sessionrule.Install = func(authn any, verify func(context.Context) sessionrule.Policy, applied func() sessionrule.Policy) {
		authenticatorOf("sessionrule.Install", authn).sessions.source.Store(&policySource{verify: verify, applied: applied})
	}
	sessionrule.OldCookie = func(authn any, end func(context.Context, string) (bool, error)) {
		authenticatorOf("sessionrule.OldCookie", authn).sessions.oldCookie.Store(&end)
	}
	sessionrule.Still = func(authn any, still func(context.Context, int64, bool) (bool, error)) {
		authenticatorOf("sessionrule.Still", authn).still.Store(&still)
	}
	sessionrule.Configured = func(authn any) (idle, trusted time.Duration) {
		ts := authenticatorOf("sessionrule.Configured", authn).cfg.timeouts()
		return ts.Idle, ts.TrustedIdle
	}
	holds.Of = func(authn any) *holds.Registry { return &authenticatorOf("holds.Of", authn).holds }
}

// authenticatorOf is authn as the *Authenticator the internal hooks take,
// panicking on anything else, so a miswiring fails at once.
func authenticatorOf(hook string, authn any) *Authenticator {
	a, ok := authn.(*Authenticator)
	if !ok {
		panic(fmt.Sprintf("access: %s given a %T, want an *Authenticator", hook, authn))
	}
	return a
}

// The session verifier's "presented but unusable" answers.
var (
	errSessionGone    = fmt.Errorf("%w: %w", ErrUnauthenticated, ErrSessionNotFound)
	errSessionExpired = fmt.Errorf("%w: %w", ErrUnauthenticated, ErrSessionExpired)
)

// sessionVerifier authenticates a request by its one session cookie. [New]
// builds it over the Authenticator's own configuration.
type sessionVerifier struct {
	store AuthenticatorStore
	cfg   *Config
	// now is the verifier's only clock.
	now func() time.Time
	// source is account's applied policy, installed through
	// sessionrule.Install; nil until then.
	source atomic.Pointer[policySource]
	// oldCookie ends a session, installed through sessionrule.OldCookie.
	oldCookie atomic.Pointer[func(ctx context.Context, cookie string) (bool, error)]
	copied    copiedSessions
	warn      *slogx.Limited
}

// policySource is the pair sessionrule.Install installs.
type policySource struct {
	verify  func(context.Context) sessionrule.Policy
	applied func() sessionrule.Policy
}

// verify grants the session the request's one session cookie names. No
// cookie, or more than one, is not its credential.
func (v *sessionVerifier) verify(ctx context.Context, r *http.Request, ca ClientAddr) (Principal, bool, error) {
	cookie := v.cfg.Cookie.ReadCookie(r)
	if cookie == "" {
		return Principal{}, false, nil
	}
	hash := SessionHash(cookie)
	now := v.now()
	sess, user, ts, err := v.resolve(ctx, hash, now)
	if err != nil {
		if failreason.Of(err) == failreason.SessionUnknown && v.copied.has(hash) {
			err = failreason.Wrap(errSessionGone, failreason.OldCookie)
		}
		return Principal{}, false, err
	}
	if err := v.checkCookie(ctx, cookie, sess, now); err != nil {
		return Principal{}, false, err
	}
	if !IsPassive(ctx) && activityDue(sess, ts, now, v.cfg.ActivityThrottle) {
		act := SessionActivity{At: now, IP: activityIP(ca.IP())}
		if err := v.store.UpdateSessionActivity(ctx, hash, act); err != nil {
			v.warn.Log(r.Context(), v.cfg.log(), slog.LevelWarn, "touch", "access.session.touch_failed", "session_id", sess.ID, "error_type", errclass.Of(err))
		} else {
			sess.LastActivity = now
		}
	}
	p := sessionPrincipal(sess, user, hash, ts)
	_, addition := sessioncookie.Split(cookie)
	p.renewal = renewalHash(addition)
	return p, true, nil
}

// checkCookie refuses a cookie from before sess's last change and ends sess for
// it: two hold copies, and nobody knows which of them is the person. The first
// use of the newest one is written, from which the one before has
// sessioncookie.Overlap left.
func (v *sessionVerifier) checkCookie(ctx context.Context, cookie string, sess *Session, now time.Time) error {
	_, addition := sessioncookie.Split(cookie)
	held := sess.additions()
	switch renewal := renewalHash(addition); held.StateOf(renewal, now) {
	case sessioncookie.Current:
		if !held.Unused() {
			return nil
		}
		if err := v.store.SettleSession(ctx, sess.TokenHash, renewal, v.now().Add(sessioncookie.Overlap)); err != nil {
			return fmt.Errorf("%w: %w", ErrAuthBackend, err)
		}
		return nil
	case sessioncookie.Previous:
		return nil
	default:
	}
	end := v.oldCookie.Load()
	if end == nil { // only an account.Service changes a cookie, and it installs one
		return failreason.Wrap(errSessionGone, failreason.OldCookie)
	}
	ended, err := (*end)(ctx, cookie)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrAuthBackend, err)
	case ended:
		v.copied.add(sess.TokenHash)
		v.cfg.log().WarnContext(ctx, "access.session.old_cookie", "session_id", sess.ID, "user_id", sess.UserID, "detail", "a cookie from before its last change came back, so the session ended")
	case !v.copied.has(sess.TokenHash): // a confirmation took its place meanwhile
		return failreason.Wrap(errSessionGone, failreason.SessionUnknown)
	}
	return failreason.Wrap(errSessionGone, failreason.OldCookie)
}

// renewalHash is the hash of what a change added to a cookie, zero for "".
func renewalHash(addition string) Hash {
	if addition == "" {
		return Hash{}
	}
	return NewHash(HexSHA256(addition))
}

func (s *Session) additions() sessioncookie.Additions[Hash] {
	return sessioncookie.Additions[Hash]{Renewed: s.RenewedAt, PreviousUntil: s.PreviousUntil, Current: s.Renewal, Previous: s.PreviousRenewal}
}

// maxCopied bounds copiedSessions: each took somebody's cookie to make.
const maxCopied = 256

// copiedSessions is the newest sessions an old cookie ended since the process
// started, by their TokenHash, so whoever holds the other copy hears why too.
// The security log keeps it for good.
type copiedSessions struct {
	ended []Hash
	mu    sync.Mutex
}

func (c *copiedSessions) add(h Hash) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ended) == maxCopied {
		c.ended = slices.Delete(c.ended, 0, 1)
	}
	c.ended = append(c.ended, h)
}

func (c *copiedSessions) has(h Hash) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.ended, h.Equal)
}

// recheck re-reads p's session and user and returns its principal anew,
// writing no activity.
func (v *sessionVerifier) recheck(ctx context.Context, p *Principal) (Principal, error) {
	sess, user, ts, err := v.resolve(ctx, p.credential, v.now())
	if err != nil {
		return Principal{}, err
	}
	q := sessionPrincipal(sess, user, p.credential, ts)
	q.renewal = p.renewal
	q.cookieOver = sess.additions().StateOf(p.renewal, v.now()) == sessioncookie.Old
	return q, nil
}

// resolve reads the session stored under hash and its user, and refuses
// either at now. Every check runs before the caller writes any activity.
func (v *sessionVerifier) resolve(ctx context.Context, hash Hash, now time.Time) (*Session, *User, SessionTimeouts, error) {
	ts, secondFactor := v.policy(ctx)
	sess, found, err := v.store.SessionByHash(ctx, hash)
	if err != nil {
		return nil, nil, ts, fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	// A store doing a loose or prefix lookup cannot grant another session.
	if !found || sess == nil || !sess.TokenHash.Equal(hash) {
		return nil, nil, ts, failreason.Wrap(errSessionGone, failreason.SessionUnknown)
	}
	if ValidateSession(sess, ts, now) != nil {
		return nil, nil, ts, failreason.Wrap(errSessionExpired, failreason.SessionExpired)
	}
	if !sess.MultiFactor && secondFactor {
		return nil, nil, ts, failreason.Wrap(errSessionExpired, failreason.SecondFactorRule)
	}
	user, found, err := v.store.UserByID(ctx, sess.UserID)
	if err != nil {
		return nil, nil, ts, fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	if !found || user == nil || !user.Enabled {
		v.cfg.log().Debug("access.session.user_gone", "session_id", sess.ID, "user_id", sess.UserID)
		return nil, nil, ts, failreason.Wrap(errSessionGone, failreason.AccountDisabled)
	}
	return sess, user, ts, nil
}

// policy is the timeouts and second-factor rule one verification runs
// under: the installed source's, or with none the configured timeouts and no
// rule.
func (v *sessionVerifier) policy(ctx context.Context) (SessionTimeouts, bool) {
	src := v.source.Load()
	if src == nil {
		return v.cfg.timeouts(), false
	}
	return fromRule(src.verify(ctx))
}

// applied is policy's timeouts, writing nothing.
func (v *sessionVerifier) applied() SessionTimeouts {
	src := v.source.Load()
	if src == nil {
		return v.cfg.timeouts()
	}
	ts, _ := fromRule(src.applied())
	return ts
}

func fromRule(p sessionrule.Policy) (SessionTimeouts, bool) {
	return SessionTimeouts{Idle: p.Idle, TrustedIdle: p.TrustedIdle}, p.SecondFactor
}

// keepAlive writes p's session activity for reason, once the stored one is a
// minute old or, when that is longer, the app's throttle.
func (v *sessionVerifier) keepAlive(ctx context.Context, p *Principal, reason string) error {
	now := v.now()
	sess, _, ts, err := v.resolve(ctx, p.credential, now)
	if err != nil || !activityDue(sess, ts, now, max(time.Minute, v.cfg.ActivityThrottle)) {
		return err
	}
	if err := v.store.UpdateSessionActivity(ctx, p.credential, SessionActivity{At: now, IP: activityIP(p.IP)}); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	v.cfg.log().DebugContext(ctx, "access.session.kept_alive", "session_id", sess.ID, "user_id", sess.UserID, "reason", reason)
	return nil
}

// activityDue reports whether sess's activity is written at now: once the
// stored LastActivity is window old, the window clamped to half the
// session's own idle limit, its cap included. A
// window at or above that limit would let an active session expire between
// two writes. The stored time is the throttle's only state, so a failed
// write is retried by the next request.
func activityDue(sess *Session, ts SessionTimeouts, now time.Time, window time.Duration) bool {
	idle, _ := SessionDeadlines(sess, ts)
	return now.Sub(sess.LastActivity) >= min(window, idle.Sub(sess.LastActivity)/2)
}

func sessionPrincipal(sess *Session, user *User, hash Hash, ts SessionTimeouts) Principal {
	idle, absolute := SessionDeadlines(sess, ts)
	return Principal{
		User:             user,
		Method:           sess.AuthMethod,
		SessionID:        sess.ID,
		AuthTime:         sess.AuthTime,
		StepUpTime:       sess.StepUpTime,
		TrustedDevice:    sess.TrustedDevice,
		IdleDeadline:     idle,
		AbsoluteDeadline: absolute,
		credential:       hash,
		source:           sourceSession,
	}
}
