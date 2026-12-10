package access

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/warnlimit"
)

// sessionLimits are the session timeouts an Authenticator has applied. A
// configured value lowers a field at the read that finds it; it raises one
// only once the installed sweep has run under the applied limits and
// committed. The applied limits live in this process, and a session whose
// applied deadline passes while that sweep runs survives it.
type sessionLimits struct {
	// sweep is account's expired-session sweep, installed through
	// sessionrule.Install; nil until then, when every value applies whole.
	sweep atomic.Pointer[func(context.Context) error]
	warn  warnlimit.Limiter
	// transition is held by the one read applying a raise.
	transition sync.Mutex
	mu         sync.Mutex // guards applied and set
	applied    SessionTimeouts
	set        bool
}

// current folds configured into the applied limits, each field the lesser
// of the two, and returns them.
func (l *sessionLimits) current(configured SessionTimeouts) SessionTimeouts {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.set || l.sweep.Load() == nil {
		l.applied, l.set = configured, true
		return configured
	}
	l.applied = SessionTimeouts{Idle: min(l.applied.Idle, configured.Idle), Absolute: min(l.applied.Absolute, configured.Absolute)}
	return l.applied
}

// apply is current, then the raise configured holds, if any: the read that
// takes the transition runs the sweep under the applied limits and applies
// configured once it commits. A read meeting another's transition keeps the
// applied limits, or with wait set waits for it; a failed sweep, or a
// lowering read during the sweep, keeps them too, and the next read retries.
// A new process applies the limits it first reads whole, so a raise saved
// before a restart, or a release raising a static timeout, runs no sweep.
func (l *sessionLimits) apply(ctx context.Context, configured SessionTimeouts, log *slog.Logger, wait bool) SessionTimeouts {
	applied := l.current(configured)
	if !raises(configured, applied) {
		return applied
	}
	if wait {
		l.transition.Lock()
	} else if !l.transition.TryLock() {
		return applied
	}
	defer l.transition.Unlock()
	if applied = l.current(configured); !raises(configured, applied) {
		return applied
	}
	if err := (*l.sweep.Load())(ctx); err != nil {
		l.warn.Log(log, "access: a raised session timeout waits until the sessions the current ones expired are deleted", "err_class", errclass.Of(err))
		return applied
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.applied == applied {
		l.applied = configured
	}
	return l.applied
}

// raises reports whether configured is above applied in either field.
func raises(configured, applied SessionTimeouts) bool {
	return configured.Idle > applied.Idle || configured.Absolute > applied.Absolute
}
