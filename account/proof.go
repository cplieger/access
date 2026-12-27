package account

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// SecondFactorProof is a current second factor sent with a change that
// needs one: a TOTP code, or an assertion from a ceremony
// StepUpPasskeyBegin began on the same session. The zero value is no proof.
type SecondFactorProof struct {
	code      access.Secret
	ceremony  string
	assertion []byte
}

// Removal is a factor removal's input: the proof RemovePasskey or
// RemoveTOTP takes, and whether the removal's write also ends every other
// session of the user.
type Removal struct {
	Proof            SecondFactorProof
	EndOtherSessions bool
}

// ProofCode is a proof by TOTP code.
func ProofCode(code access.Secret) SecondFactorProof { return SecondFactorProof{code: code} }

// ProofPasskey is a proof by the passkey assertion that answers ceremony.
func ProofPasskey(ceremony string, assertion []byte) SecondFactorProof {
	return SecondFactorProof{ceremony: ceremony, assertion: assertion}
}

// IsZero reports no proof.
func (p SecondFactorProof) IsZero() bool { return p.code.IsZero() && p.ceremony == "" }

// verifyProof is the one proof verifier of every change that needs a
// current second factor of u, p's own user. No proof is
// ErrSecondFactorProofRequired before any count. A code is counted and
// matched once, as StepUpCode's; under a TOTP that is not usable it is
// ErrTOTPDisabled. An assertion needs a secure c and p and a challenge
// freshCeremony accepts, and spends its ceremony. The caller's Update
// commits the result (proven.commit), and the caller settles it.
func (s *Service) verifyProof(ctx context.Context, r opRules, c Client, p access.Principal, u *access.User, proof SecondFactorProof) (proven, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and Principal
	switch {
	case proof.IsZero():
		return proven{}, ErrSecondFactorProofRequired
	case !proof.code.IsZero():
		if !s.totpOn(r) {
			return proven{}, ErrTOTPDisabled
		}
		return s.verifyCode(ctx, c, u, proof.code, fieldCode, ReasonCodeInvalid)
	}
	if !c.Secure || !p.Secure {
		return proven{}, access.ErrHTTPSRequired
	}
	set, on := r.passkeyOps()
	if !on || !passkeysAllowed(ctx, s.store, r.Rules, set.ID, u) {
		return proven{}, ErrPasskeysUnavailable
	}
	now := s.now()
	entry, err := s.takeOwn(proof.ceremony, purposeStepUp, p, now)
	if err != nil {
		return proven{}, err
	}
	if staleErr := freshCeremony(r, entry.ceremony, now); staleErr != nil {
		return proven{}, staleErr
	}
	a, err := s.assertFor(ctx, &set, u, entry.ceremony, bytes.NewReader(proof.assertion), now)
	if err != nil {
		return proven{}, err
	}
	return proven{asserted: &a, rules: r.Rules, rpID: set.ID}, nil
}

// heldProof is what a verified proof proved, for a later write that must
// find it still standing (proofStandsIn): the passkey assertion and the
// relying party's ID it was verified under, or, for a code, the CreatedAt
// of the TOTP record it matched, which a re-enrolment replaces and a rekey
// keeps.
type heldProof struct {
	totp     time.Time
	asserted *wiring.PasskeyAssertion
	rpID     string
}

func (pr *proven) held() *heldProof {
	if pr.asserted != nil {
		return &heldProof{asserted: pr.asserted, rpID: pr.rpID}
	}
	return &heldProof{totp: pr.match.record}
}

// verifyCode counts and matches raw, input field, against u's record for a
// session of u from c, limited on the account and device as a step-up is.
// invalid is the CodeError Reason of a code that matches no step.
func (s *Service) verifyCode(ctx context.Context, c Client, u *access.User, raw access.Secret, field, invalid string) (proven, error) { //nolint:gocritic // hugeParam: the request's Client
	ch := s.newCodeCheck(u, raw)
	ch.field, ch.invalid = field, invalid
	ch.missing = &CodeError{Reason: invalid}
	res, err := s.ownCheck(c, u)
	if err != nil {
		return proven{}, err
	}
	ch.recheck = func(ctx context.Context, tx Tx) error { return generationStands(ctx, tx, res, u.ID, ch.missing) }
	m, err := s.countCode(ctx, res, &ch)
	if err != nil {
		return proven{}, err
	}
	return proven{res: res, check: &ch, match: m}, nil
}

// settleWait bounds the change that settles a verified proof or password
// whose work failed first: the hash wait may have ended with ctx.
const settleWait = 5 * time.Second

// settling is ctx's values without its end, bounded by settleWait.
func settling(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleWait)
}

// commitProof commits pr alone, in its own change by o's session, its
// events joining box, and settles it by that change's result.
func (s *Service) commitProof(ctx context.Context, box *outbox, o origin, pr *proven) error { //nolint:gocritic // hugeParam: the change's one origin
	err := s.stage(ctx, box, o, func(tx Tx, j *journal, w writeActor) error {
		p, _ := w.Principal()
		return pr.commit(ctx, s, tx, j, p, p.User)
	})
	pr.settle(err)
	return err
}

// settleProof settles pr, verified for o's change, when the work it backs
// failed with workErr before that change ran, a busy hasher: pr's own
// effects commit alone (commitProof), a code's step and failure reset or an
// assertion's custody update, past ctx's end within settleWait, so a
// one-use proof is spent and a retry needs a fresh one. workErr is then the
// answer; a commit that fails is the answer instead and fails pr's
// reservation. Like change, it serves an operation that holds no lock and
// commits nothing after it.
func (s *Service) settleProof(ctx context.Context, o origin, pr *proven, workErr error) error { //nolint:gocritic // hugeParam: the change's one origin
	var box outbox
	defer s.send(&box)
	sctx, cancel := settling(ctx)
	defer cancel()
	if err := s.commitProof(sctx, &box, o, pr); err != nil {
		return err
	}
	return workErr
}

// heldWithout is secondFactorHeld once gone is gone: a TOTP that is no
// longer read, or one passkey fewer.
func (s *Service) heldWithout(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if gone.method != access.MethodTOTP {
		if held, err := s.usableTOTP(ctx, tx, r, u); err != nil || held {
			return held, err
		}
	}
	if !r.RequireSecondFactor || u.PasswordHash.IsZero() {
		return false, nil
	}
	n, err := usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, gone)
	return n > 0, err
}

// guardSecondFactor is ErrLastSecondFactor's guard, inside tx: under
// Rules.RequireSecondFactor, a removal of gone that leaves u, who holds a
// second factor now, none is refused.
func (s *Service) guardSecondFactor(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !r.RequireSecondFactor {
		return nil
	}
	held, err := s.secondFactorHeld(ctx, tx, r, u)
	if err != nil || !held {
		return err
	}
	if kept, err := s.heldWithout(ctx, tx, r, u, gone); err != nil || kept {
		return err
	}
	return refuse(ErrLastSecondFactor)
}

// removable reports whether a removal of gone would pass its guards, the
// last-method guard for a passkey, the second-factor guard and the
// break-glass guard; a store error is returned as it is.
func (s *Service) removable(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	err := s.guardSecondFactor(ctx, tx, r, u, gone)
	if err == nil {
		err = s.guardBreakGlass(ctx, tx, r, u, gone)
	}
	if err == nil && gone.method == access.MethodPasskey {
		err = s.guardLastMethod(ctx, tx, r, u, gone)
	}
	if _, refused := errors.AsType[*refusal](err); refused {
		return false, nil
	}
	return err == nil, err
}
