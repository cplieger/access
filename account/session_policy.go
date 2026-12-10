package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/sessionrule"
)

// configuredPolicy is the policy the Service applies next: the
// Authenticator's configured timeouts and Rules.RequireSecondFactor as
// Config.Rules answers now. An invalid Rules value still answers its flag.
func (s *Service) configuredPolicy() SessionPolicy {
	idle, absolute := sessionrule.Configured(s.authn)
	return SessionPolicy{
		Timeouts:            access.SessionTimeouts{Idle: idle, Absolute: absolute},
		RequireSecondFactor: s.rulesFn().RequireSecondFactor,
	}
}

// appliedPolicy is the policy the last committed apply wrote or read.
func (s *Service) appliedPolicy() SessionPolicy { return *s.applied.Load() }

// applyPolicy applies the configured policy when it differs from the
// applied one, in one Update (applyPolicyIn), and answers the policy in
// force. An apply already running makes it wait with wait set, else answer
// the applied policy at once. The applied policy changes only once the
// Update commits, so a failed one answers it unchanged with the error.
func (s *Service) applyPolicy(ctx context.Context, wait bool) (SessionPolicy, error) {
	next := s.configuredPolicy()
	if p := s.applied.Load(); p != nil && *p == next {
		return next, nil
	}
	if wait {
		s.applying.Lock()
	} else if !s.applying.TryLock() {
		return s.appliedPolicy(), nil
	}
	defer s.applying.Unlock()
	if p := s.applied.Load(); p != nil && *p == next {
		return next, nil
	}
	var expired []access.SessionRef
	err := s.change(ctx, origin{}, func(tx Tx, _ *journal) error {
		var err error
		expired, err = s.applyPolicyIn(ctx, tx, next)
		return err
	})
	if err != nil {
		if p := s.applied.Load(); p != nil {
			return *p, err
		}
		return SessionPolicy{}, err
	}
	s.applied.Store(&next)
	events := sessionsExpired(expired, s.now())
	for i := range events {
		s.deliver(events[i])
	}
	return next, nil
}

// applyPolicyLogged is applyPolicy for a caller that goes on under the
// applied policy when the apply fails, logging the failure.
func (s *Service) applyPolicyLogged(ctx context.Context, wait bool) SessionPolicy {
	p, err := s.applyPolicy(ctx, wait)
	if err != nil {
		s.policyWarn.Log(s.logger(), "account: a changed session policy waits until its write commits; the next verification retries", "err_class", errclass.Of(err))
	}
	return p
}

// applyPolicyIn records next as the stored policy inside tx. Against a
// stored policy with a higher timeout, or none (a store an earlier release
// wrote, whose sessions may hold no caps), it first deletes every session
// next's timeouts expire and lowers every other session's caps above them,
// so a cap only ever lowers and no later raise lengthens a live session. It
// returns the sessions it deleted.
func (s *Service) applyPolicyIn(ctx context.Context, tx Tx, next SessionPolicy) ([]access.SessionRef, error) {
	prev, set, err := tx.SessionPolicy(ctx)
	if err != nil || set && prev == next {
		return nil, err
	}
	var expired []access.SessionRef
	if !set || next.Timeouts.Idle < prev.Timeouts.Idle || next.Timeouts.Absolute < prev.Timeouts.Absolute {
		if expired, err = s.capSessions(ctx, tx, next.Timeouts); err != nil {
			return nil, err
		}
	}
	return expired, tx.SetSessionPolicy(ctx, next)
}

// capSessions deletes every stored session ts expires and lowers the caps
// of every other one to ts, returning the deleted ones.
func (s *Service) capSessions(ctx context.Context, tx Tx, ts access.SessionTimeouts) ([]access.SessionRef, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var expired []access.SessionRef
	for i := range users {
		sessions, err := tx.SessionsByUserID(ctx, users[i].ID)
		if err != nil {
			return nil, err
		}
		for j := range sessions {
			gone, err := capSession(ctx, tx, &sessions[j], ts, now)
			if err != nil {
				return nil, err
			}
			if gone {
				expired = append(expired, access.SessionRef{ID: sessions[j].ID, UserID: sessions[j].UserID})
			}
		}
	}
	return expired, nil
}

// capSession deletes sess when ts expires it at now, reporting so, and
// otherwise lowers its caps above ts to ts.
func capSession(ctx context.Context, tx Tx, sess *access.Session, ts access.SessionTimeouts, now time.Time) (bool, error) {
	if access.ValidateSession(sess, ts, now) != nil {
		return true, tx.DeleteSession(ctx, access.SessionRef{ID: sess.ID, UserID: sess.UserID})
	}
	capped := *sess
	capped.IdleCap, capped.AbsoluteCap = lowered(sess.IdleCap, ts.Idle), lowered(sess.AbsoluteCap, ts.Absolute)
	if capped.IdleCap == sess.IdleCap && capped.AbsoluteCap == sess.AbsoluteCap {
		return false, nil
	}
	// Rule 21 keeps a newer stored LastActivity written meanwhile.
	return false, tx.RotateSession(ctx, Rotation{ID: sess.ID, UserID: sess.UserID, ExpectHash: sess.TokenHash, Next: capped})
}

// lowered is a session cap at or below limit: limit for no cap (zero or
// negative) or a higher one.
func lowered(capped, limit time.Duration) time.Duration {
	if capped <= 0 || capped > limit {
		return limit
	}
	return capped
}

// verifyPolicy is the policy a verification runs under, installed into the
// Authenticator: it applies a changed one unless another apply runs or the
// Service shut down.
func (s *Service) verifyPolicy(ctx context.Context) sessionrule.Policy {
	if s.closed.Load() {
		return s.appliedRule()
	}
	return s.rulePolicy(s.applyPolicyLogged(ctx, false))
}

// appliedRule is the applied policy as the Authenticator reads it.
func (s *Service) appliedRule() sessionrule.Policy { return s.rulePolicy(s.appliedPolicy()) }

func (s *Service) rulePolicy(p SessionPolicy) sessionrule.Policy {
	return sessionrule.Policy{Idle: p.Timeouts.Idle, Absolute: p.Timeouts.Absolute, SecondFactor: s.secondFactorRequired()}
}
