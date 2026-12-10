package access

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/access/internal/warnlimit"
)

func init() {
	sessionrule.Install = func(authn any, required func() bool, sweep func(context.Context) error) {
		a := authenticatorOf("Install", authn)
		a.sessions.multiFactor.Store(&required)
		var p *func(context.Context) error
		if sweep != nil {
			p = &sweep
		}
		a.limits.sweep.Store(p)
	}
	sessionrule.Apply = func(ctx context.Context, authn any) {
		a := authenticatorOf("Apply", authn)
		a.limits.apply(ctx, a.cfg.timeouts(), a.cfg.log(), true)
	}
}

// authenticatorOf is authn as the *Authenticator sessionrule's hooks take,
// panicking on anything else, so a miswiring fails at once.
func authenticatorOf(hook string, authn any) *Authenticator {
	a, ok := authn.(*Authenticator)
	if !ok {
		panic(fmt.Sprintf("access: sessionrule.%s given a %T, want an *Authenticator", hook, authn))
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
	store  AuthenticatorStore
	cfg    *Config
	limits *sessionLimits
	// now is the verifier's only clock.
	now func() time.Time
	// multiFactor reports whether every session must have proved two
	// factors: account's rule, installed through sessionrule.Install; nil
	// until then.
	multiFactor atomic.Pointer[func() bool]
	warn        warnlimit.Limiter
}

// verify grants the session the request's one session cookie names. No
// cookie, or more than one, is not its credential.
func (v *sessionVerifier) verify(ctx context.Context, r *http.Request, ca ClientAddr) (Principal, bool, error) {
	token := v.cfg.Cookie.ReadCookie(r)
	if token == "" {
		return Principal{}, false, nil
	}
	hash := SessionHash(token)
	now := v.now()
	sess, user, ts, err := v.resolve(ctx, hash, now)
	if err != nil {
		return Principal{}, false, err
	}
	if !IsPassive(ctx) && v.activityDue(sess, ts, now) {
		act := SessionActivity{At: now, IP: activityIP(ca.IP())}
		if err := v.store.UpdateSessionActivity(ctx, hash, act); err != nil {
			v.warn.Log(v.cfg.log(), "access: session activity update failed", "session_id", sess.ID, "err_class", errclass.Of(err))
		} else {
			sess.LastActivity = now
		}
	}
	return sessionPrincipal(sess, user, hash, ts), true, nil
}

// recheck re-reads p's session and user and returns its principal anew,
// writing nothing.
func (v *sessionVerifier) recheck(ctx context.Context, p *Principal) (Principal, error) {
	sess, user, ts, err := v.resolve(ctx, p.credential, v.now())
	if err != nil {
		return Principal{}, err
	}
	return sessionPrincipal(sess, user, p.credential, ts), nil
}

// resolve reads the session stored under hash and its user, and refuses
// either at now. Every check runs before the caller writes any activity.
func (v *sessionVerifier) resolve(ctx context.Context, hash Hash, now time.Time) (*Session, *User, SessionTimeouts, error) {
	ts := v.limits.apply(ctx, v.cfg.timeouts(), v.cfg.log(), false)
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
	if !sess.MultiFactor && v.multiFactorRequired() {
		return nil, nil, ts, failreason.Wrap(errSessionExpired, failreason.SecondFactorRule)
	}
	user, found, err := v.store.UserByID(ctx, sess.UserID)
	if err != nil {
		return nil, nil, ts, fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	if !found || user == nil || !user.Enabled {
		v.cfg.log().Debug("access: session user missing or disabled", "session_id", sess.ID, "user_id", sess.UserID)
		return nil, nil, ts, failreason.Wrap(errSessionGone, failreason.AccountDisabled)
	}
	return sess, user, ts, nil
}

// multiFactorRequired is the installed rule's answer now.
func (v *sessionVerifier) multiFactorRequired() bool {
	required := v.multiFactor.Load()
	return required != nil && (*required)()
}

// activityDue reports whether this request writes sess's activity: once the
// stored LastActivity is the throttle old, the window clamped to half the
// session's own idle limit, its cap included. A
// window at or above that limit would let an active session expire between
// two writes. The stored time is the throttle's only state, so a failed
// write is retried by the next request.
func (v *sessionVerifier) activityDue(sess *Session, ts SessionTimeouts, now time.Time) bool {
	idle, _ := SessionDeadlines(sess, ts)
	return now.Sub(sess.LastActivity) >= min(v.cfg.ActivityThrottle, idle.Sub(sess.LastActivity)/2)
}

func sessionPrincipal(sess *Session, user *User, hash Hash, ts SessionTimeouts) Principal {
	idle, absolute := SessionDeadlines(sess, ts)
	return Principal{
		User:             user,
		Method:           sess.AuthMethod,
		SessionID:        sess.ID,
		AuthTime:         sess.AuthTime,
		StepUpTime:       sess.StepUpTime,
		IdleDeadline:     idle,
		AbsoluteDeadline: absolute,
		credential:       hash,
		source:           sourceSession,
	}
}
