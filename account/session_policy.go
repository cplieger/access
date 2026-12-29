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
// Config.Rules answers now, in tx or with none, and those rules. An invalid
// Rules value still answers its flag.
func (s *Service) configuredPolicy(ctx context.Context, tx Tx) (SessionPolicy, Rules, error) {
	r, err := s.readRulesIn(ctx, tx)
	idle, trusted := sessionrule.Configured(s.authn)
	return SessionPolicy{
		Timeouts:            access.SessionTimeouts{Idle: idle, TrustedIdle: trusted},
		RequireSecondFactor: r.RequireSecondFactor,
	}, r, err
}

// appliedPolicy is the policy the last committed apply wrote or read.
func (s *Service) appliedPolicy() SessionPolicy { return *s.applied.Load() }

// applyPolicy applies the configured policy when it differs from the
// applied one, in one Update (applyPolicyIn), and answers the policy in
// force. An apply already running makes it wait with wait set, else answer
// the applied policy at once. The applied policy changes only once the
// Update commits, so a failed one, and rules that cannot be read, answer it
// unchanged with the error.
func (s *Service) applyPolicy(ctx context.Context, wait bool) (SessionPolicy, error) {
	next, _, err := s.configuredPolicy(ctx, nil)
	if err != nil {
		return s.keptPolicy(), err
	}
	if p, ok := s.settled(next); ok {
		return p, nil
	}
	if wait {
		s.applying.Lock()
	} else if !s.applying.TryLock() {
		return s.appliedPolicy(), nil
	}
	defer s.applying.Unlock()
	if p, ok := s.settled(next); ok {
		return p, nil
	}
	var out policyApply
	err = s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		var applyErr error
		out, applyErr = s.applyPolicyIn(ctx, tx, j)
		return applyErr
	})
	if err != nil {
		return s.keptPolicy(), err
	}
	s.applied.Store(&out.policy)
	if out.lacking != 0 {
		s.held.Store(&out.asked)
		s.logRuleHeld(out.rules, out.lacking)
	} else {
		s.held.Store(nil)
	}
	return out.policy, nil
}

// keptPolicy is the applied policy, zero before New applied one.
func (s *Service) keptPolicy() SessionPolicy {
	if p := s.applied.Load(); p != nil {
		return *p
	}
	return SessionPolicy{}
}

// settled answers the applied policy when next needs no apply: next is
// applied, or is the policy whose second-factor rule an owner's missing
// break-glass path held back, which only the sweep retries (sweep clears
// held), so verifications never repeat a write that changes nothing.
func (s *Service) settled(next SessionPolicy) (SessionPolicy, bool) {
	p := s.applied.Load()
	switch {
	case p == nil:
		return SessionPolicy{}, false
	case *p == next:
		return next, true
	}
	h := s.held.Load()
	return *p, h != nil && *h == next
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

// logRuleHeld logs, at most once a warnlimit.Interval, the ERROR naming
// the owner whose missing break-glass path holds r's second-factor rule
// off, and its remediation: a temporary password, or the rules to change
// while they leave no owner the path.
func (s *Service) logRuleHeld(r opRules, userID int64) {
	ok, n := s.heldLog.Allow()
	if !ok {
		return
	}
	args := []any{"user_id", userID}
	if n > 0 {
		args = append(args, "suppressed", n)
	}
	if field := s.noPathField(r, r); field != "" {
		s.logger().Error("account: the second-factor rule waits until every owner holds the break-glass path, a password with an authenticator app or a recovery code, and the rules leave no owner that path; change the rules", append(args, "field", field)...)
		return
	}
	s.logger().Error("account: the second-factor rule waits until every owner holds the break-glass path, a password with an authenticator app or a recovery code; issue the owner a temporary password at the admin socket", args...)
}

// policyApply is what applyPolicyIn wrote.
type policyApply struct {
	rules   opRules       // what the policy was read from
	policy  SessionPolicy // the policy recorded
	asked   SessionPolicy // the one configured
	lacking int64         // the owner holding the rule off; 0 for none
}

// applyPolicyIn records the configured policy inside tx, read there: the owner
// check, the policy and what is logged of them are of one save. Against a stored policy with a
// higher timeout, or none (an earlier release's sessions may hold no caps),
// it deletes every session next's timeouts expire and lowers every other
// one's idle cap above them, so no later raise lengthens a live session.
// Turning RequireSecondFactor on also deletes every one-factor session,
// unless an enabled owner lacks the break-glass path: then the rule stays as
// stored. Against no stored policy no owner is checked, so an upgraded store
// with a bare owner still starts.
func (s *Service) applyPolicyIn(ctx context.Context, tx Tx, j *journal) (policyApply, error) {
	next, rules, err := s.configuredPolicy(ctx, tx)
	if err != nil {
		return policyApply{}, err
	}
	prev, set, err := tx.SessionPolicy(ctx)
	if err != nil {
		return policyApply{}, err
	}
	out := policyApply{rules: operationRules(rules.withDefaults()), policy: next, asked: next}
	turnsOn := next.RequireSecondFactor && (!set || !prev.RequireSecondFactor)
	if turnsOn && set {
		if out.lacking, err = s.ownerLacking(ctx, tx, out.rules); err != nil {
			return policyApply{}, err
		}
		if out.lacking != 0 {
			out.policy.RequireSecondFactor, turnsOn = prev.RequireSecondFactor, false
		}
	}
	if set && prev == out.policy {
		return out, nil
	}
	if turnsOn || !set || out.policy.Timeouts.Idle < prev.Timeouts.Idle || out.policy.Timeouts.TrustedIdle < prev.Timeouts.TrustedIdle {
		expired, err := s.capSessions(ctx, tx, j, out.policy.Timeouts, turnsOn)
		if err != nil {
			return policyApply{}, err
		}
		j.unlogged = sessionsExpired(expired, s.now())
	}
	return out, tx.SetSessionPolicy(ctx, out.policy)
}

// ownerLacking is the first enabled owner tx reads that lacks the
// break-glass path under r, which has RequireSecondFactor on, 0 when none
// does.
func (s *Service) ownerLacking(ctx context.Context, tx Tx, r opRules) (int64, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return 0, err
	}
	for i := range users {
		if !isOwner(&users[i]) {
			continue
		}
		held, err := s.breakGlassIn(ctx, tx, r, &users[i])
		if err != nil || !held {
			return users[i].ID, err
		}
	}
	return 0, nil
}

// capSessions runs capUserSessions for every user, returning the sessions
// ts expired.
func (s *Service) capSessions(ctx context.Context, tx Tx, j *journal, ts access.SessionTimeouts, endWeak bool) ([]access.SessionRef, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var expired []access.SessionRef
	for i := range users {
		refs, err := s.capUserSessions(ctx, tx, j, users[i].ID, ts, endWeak)
		if err != nil {
			return nil, err
		}
		expired = append(expired, refs...)
		if !endWeak {
			continue
		}
		// Without a session too: whoever knew a password alone may have signed out.
		if err := endGrantsIn(ctx, tx, &users[i]); err != nil {
			return nil, err
		}
	}
	return expired, nil
}

// capUserSessions deletes every session of userID that ts expires, and
// with endWeak every one whose sign-in proved no second factor, journalled
// as one EventUserSessionsRevoked with LogDetailSecondFactorRule; it lowers
// every other one's idle cap above ts to ts, adding each to j.lowered. It
// returns the expired ones.
func (s *Service) capUserSessions(ctx context.Context, tx Tx, j *journal, userID int64, ts access.SessionTimeouts, endWeak bool) ([]access.SessionRef, error) {
	sessions, err := tx.SessionsByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var (
		expired []access.SessionRef
		weak    []string
	)
	for i := range sessions {
		sess := &sessions[i]
		ref := access.SessionRef{ID: sess.ID, UserID: userID}
		switch {
		case access.ValidateSession(sess, ts, now) != nil:
			expired = append(expired, ref)
		case endWeak && !sess.MultiFactor:
			weak = append(weak, sess.ID)
		default:
			wrote, err := capSession(ctx, tx, sess, ts)
			if err != nil {
				return nil, err
			}
			if wrote {
				j.lowered = append(j.lowered, sess.ID)
			}
			continue
		}
		if err := tx.DeleteSession(ctx, ref); err != nil {
			return nil, err
		}
	}
	if len(weak) > 0 {
		j.addDetail(Event{Kind: EventUserSessionsRevoked, At: now, UserID: userID, SessionIDs: weak}, LogDetailSecondFactorRule)
	}
	return expired, nil
}

// capSession lowers sess's idle cap above its limit in ts to that limit,
// reporting whether it wrote.
func capSession(ctx context.Context, tx Tx, sess *access.Session, ts access.SessionTimeouts) (bool, error) {
	capped := *sess
	capped.IdleCap = lowered(sess.IdleCap, ts.Of(sess))
	if capped.IdleCap == sess.IdleCap {
		return false, nil
	}
	// Rule 21 keeps a newer stored LastActivity written meanwhile.
	return true, tx.RotateSession(ctx, Rotation{ID: sess.ID, UserID: sess.UserID, ExpectHash: sess.TokenHash, Next: capped})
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
	return rulePolicy(s.applyPolicyLogged(ctx, false))
}

// appliedRule is the applied policy as the Authenticator reads it.
func (s *Service) appliedRule() sessionrule.Policy { return rulePolicy(s.appliedPolicy()) }

func rulePolicy(p SessionPolicy) sessionrule.Policy {
	return sessionrule.Policy{Idle: p.Timeouts.Idle, TrustedIdle: p.Timeouts.TrustedIdle, SecondFactor: p.RequireSecondFactor}
}
