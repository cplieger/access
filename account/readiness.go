package account

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// ReadyState is whether a sign-in method works now.
type ReadyState int

// The states MethodReadiness answers.
const (
	ReadyStateReady ReadyState = iota + 1
	ReadyStateUnavailable
)

// String is the state's wire name: ready or unavailable.
func (s ReadyState) String() string {
	switch s {
	case ReadyStateReady:
		return "ready"
	case ReadyStateUnavailable:
		return "unavailable"
	default:
		return fmt.Sprintf("ReadyState(%d)", int(s))
	}
}

// ReadyCause is why a method is unavailable; empty while it is ready.
type ReadyCause string

// The causes MethodReadiness answers.
const (
	// CauseUnwired: the method's Config field is unset (Config.TOTP,
	// Config.Passkeys, Config.OIDC).
	CauseUnwired ReadyCause = "unwired"
	// CauseOff: the Rules turn it off (Rules.DisablePasswordLogin,
	// Rules.DisableTOTP).
	CauseOff ReadyCause = "off"
	// CauseUnresolved: wired, but its engine resolves no relying party or
	// provider now.
	CauseUnresolved ReadyCause = "unresolved"
	// CauseMultiFactorUnset: single sign-on is held off because
	// Rules.RequireSecondFactor is on and Rules.OIDCMultiFactor names no
	// claim (ErrOIDCMultiFactorUnset).
	CauseMultiFactorUnset ReadyCause = "multi_factor_unset"
)

// MethodReady is one sign-in method's readiness.
type MethodReady struct {
	// Since is when this Service first observed the method in its current
	// State and Cause, counted from New: it is held in memory, so a restart
	// starts it again.
	Since  time.Time
	Method access.Method
	Cause  ReadyCause
	State  ReadyState
}

// readyMethods is MethodReadiness' fixed order.
var readyMethods = [...]access.Method{access.MethodPassword, access.MethodTOTP, access.MethodPasskey, access.MethodOIDC}

// readiness holds each method's last observed state and when it began.
type readiness struct {
	seen [len(readyMethods)]MethodReady
	mu   sync.Mutex
}

// observe runs read and records now's time as each answer's Since where
// its state or cause differs from the last observed one, and answers the
// recorded values. The read runs under the lock, so of two reads racing a
// reload the later read is the one recorded.
func (r *readiness) observe(now func() time.Time, read func() ([]MethodReady, error)) ([]MethodReady, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	got, err := read()
	if err != nil {
		return nil, err
	}
	at := now()
	for i := range got {
		if prev := r.seen[i]; prev.State == got[i].State && prev.Cause == got[i].Cause {
			got[i].Since = prev.Since
		} else {
			got[i].Since = at
		}
		r.seen[i] = got[i]
	}
	return got, nil
}

// MethodReadiness answers, for each sign-in method in the order password,
// TOTP, passkey, single sign-on, whether it works now under the Rules in
// force and the engines as they resolve now, read as every operation reads
// them, and since when. ErrServiceClosed after Shutdown; ErrRulesInvalid
// while Config.Rules answers invalid rules.
func (s *Service) MethodReadiness(_ context.Context) ([]MethodReady, error) {
	if s.closed.Load() {
		return nil, ErrServiceClosed
	}
	return s.ready.observe(s.now, func() ([]MethodReady, error) {
		r, err := s.loadRules()
		if err != nil {
			return nil, err
		}
		return s.methodStates(r), nil
	})
}

// methodStates derives each method's state from the one opRules every
// operation runs under, so the read and the operations cannot disagree.
func (s *Service) methodStates(r opRules) []MethodReady { //nolint:gocritic // hugeParam: the operation's one Rules value
	causes := [len(readyMethods)]ReadyCause{}
	if r.DisablePasswordLogin {
		causes[0] = CauseOff
	}
	switch {
	case s.totp.Sealer == nil:
		causes[1] = CauseUnwired
	case r.DisableTOTP:
		causes[1] = CauseOff
	}
	switch {
	case !wiring.PasskeysWired(s.passkeys):
		causes[2] = CauseUnwired
	case !r.passkeysOn:
		causes[2] = CauseUnresolved
	}
	switch {
	case !wiring.OIDCWired(s.oidc):
		causes[3] = CauseUnwired
	case errors.Is(r.oidcOff, ErrOIDCMultiFactorUnset):
		causes[3] = CauseMultiFactorUnset
	case r.oidcOff != nil:
		causes[3] = CauseUnresolved
	}
	out := make([]MethodReady, len(readyMethods))
	for i, m := range readyMethods {
		out[i] = MethodReady{Method: m, State: ReadyStateReady, Cause: causes[i]}
		if causes[i] != "" {
			out[i].State = ReadyStateUnavailable
		}
	}
	return out
}
