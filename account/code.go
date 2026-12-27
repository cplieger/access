package account

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// The code inputs a MalformedError names.
const (
	fieldCode        = "code"
	fieldCurrentCode = "current_code"
)

// codeCheck is one counted check of a TOTP code against userID's record,
// shared by the code step, step-up and every proof's code arm.
type codeCheck struct {
	// missing answers a user with no record: the code step's ticket ends,
	// every other site refuses the code.
	missing error
	// recheck, when set, runs first in the count's Update, under its ctx,
	// so a refusal writes nothing: the code step's ticket re-check or a
	// session's device generation (generationStands).
	recheck func(ctx context.Context, tx Tx) error
	raw     access.Secret
	field   string     // the input's name, for a MalformedError
	invalid string     // the CodeError Reason of a code that matches no step
	ref     FailureRef // the TOTP record, in the trust context countCode binds
	userID  int64
	// binding is the device trust countCode's reservation fixed, which
	// commitCode asks of the user the success write read.
	binding ratelimit.Binding
}

// newCodeCheck is a check of raw for u, for countCode, which owns it.
func (s *Service) newCodeCheck(u *access.User, raw access.Secret) codeCheck {
	return codeCheck{
		ref:     FailureRef{Name: failureName(s.failureMAC(), u.ID, u.Username), Method: access.MethodTOTP},
		userID:  u.ID,
		raw:     raw,
		field:   fieldCode,
		invalid: ReasonCodeInvalid,
		missing: &CodeError{Reason: ReasonCodeInvalid},
	}
}

// countCode is ch's count, in its own committed Update, and its match, so
// the count survives whatever the match then answers (Vikunja
// GHSA-fgfv-pv97-6cmj). A refused recheck, a record no key opens
// (ErrSecondFactorUnavailable) and a malformed code write nothing; a locked
// record is method_locked whatever the code.
// Otherwise it adds one, locking at FailureCap. It names ch's record in
// res's trust context and settles res on every refusal; a panic fails res
// only while the store may hold an unmatched count, else cancels it.
func (s *Service) countCode(ctx context.Context, res *ratelimit.Reservation, ch *codeCheck) (codeMatch, error) {
	var out outcome
	var matched, handed bool
	defer func() {
		switch {
		case handed:
		case out.held() && !matched:
			res.Fail()
		default:
			res.Cancel()
		}
	}()
	ch.ref.Trusted, ch.binding = res.Trusted(), res.Binding()
	var got counted
	err := s.tracked(ctx, &out, func(tx Tx) error {
		var countErr error
		got, countErr = s.countIn(ctx, tx, ch)
		return countErr
	})
	matched = err == nil && got.result == totp.Matched
	if s.hooks.codeCounted != nil {
		s.hooks.codeCounted(ctx)
	}
	if got.unopenable {
		s.logger().Error("account: a TOTP record opens under no sealer key; restore the key or reset the user's second factor", "user_id", ch.userID)
	}
	if err == nil {
		switch got.result {
		case totp.Matched:
			handed = true
			return got.codeMatch, nil
		case totp.Reused:
			err = &CodeError{Reason: ReasonCodeReused}
		default:
			err = &CodeError{Reason: ch.invalid}
		}
	}
	settleRefused(res, nil, err, out)
	return codeMatch{}, err
}

// codeMatch is a matched step, the CreatedAt of the record it matched,
// which identifies the enrolment whose secret produced the code, and the
// LockedAt its count stamped (zero for none), which resetFailures reads.
type codeMatch struct {
	record   time.Time
	lockedAt time.Time
	step     int64
}

// counted is what countCode's Update found.
type counted struct {
	codeMatch
	result     totp.Result
	unopenable bool
}

// countIn is countCode's Update, inside tx.
func (s *Service) countIn(ctx context.Context, tx Tx, ch *codeCheck) (counted, error) {
	if ch.recheck != nil {
		if err := ch.recheck(ctx, tx); err != nil {
			return counted{}, err
		}
	}
	rec, found, err := tx.TOTPByUserID(ctx, ch.userID)
	switch {
	case err != nil:
		return counted{}, err
	case !found:
		return counted{}, refuse(ch.missing)
	}
	secret, _, err := s.openTOTP(&rec)
	if err != nil {
		return counted{unopenable: true}, refuse(ErrSecondFactorUnavailable)
	}
	got := counted{record: rec.CreatedAt}
	if got.step, got.result = totp.Match(secret, ch.raw.Reveal(), s.now(), rec.LastStep); got.result == totp.Malformed {
		return counted{}, refuse(&MalformedError{Field: ch.field})
	}
	got.lockedAt, err = s.addFailure(ctx, tx, ch.ref)
	return got, err
}

// addFailure counts one attempt on ref's record inside tx, locking it at
// FailureCap, and returns the LockedAt it stamped (zero for none); a record
// already locked is method_locked, writing nothing.
func (s *Service) addFailure(ctx context.Context, tx Tx, ref FailureRef) (lockedAt time.Time, err error) {
	f, err := failureIn(ctx, tx, ref)
	switch {
	case err != nil:
		return time.Time{}, err
	case f.Locked:
		return time.Time{}, refuse(&CodeError{Reason: ReasonMethodLocked})
	}
	f.FailureRef = ref
	f.Count++
	f.Revision++
	if f.Count >= FailureCap {
		f.Locked, f.LockedAt, f.Unreported = true, s.stamp(), true
	}
	return f.LockedAt, tx.PutAuthFailure(ctx, f)
}

// settleRefused settles res for a code check that answered err after its
// count's Update ended as out. A count the store may hold that Update did
// not confirm fails res and keeps hold's allowance slot. Otherwise the slot
// goes back, a refused code, a locked one included, fails res, and any
// other answer cancels it.
func settleRefused(res *ratelimit.Reservation, hold *countHold, err error, out outcome) {
	if out == staged {
		res.Fail()
		return
	}
	hold.refund()
	if errors.Is(err, ErrCodeInvalid) {
		res.Fail()
		return
	}
	res.Cancel()
}

// commitCode commits m in tx, its success Update, for u, the user that
// Update read. A device trust ch's binding no longer holds for u, or a
// record replaced since the count, answers ch's missing; a step at or below
// the record's LastStep is reused (RFC 6238 §5.2's one acceptance), so of
// two parallel matches of one step only one commits (Gitea
// GHSA-gx3v-q759-g323). It then writes the step, the secret sealed under the
// first key, and resets the check's failures (resetFailures).
func (s *Service) commitCode(ctx context.Context, tx Tx, ch *codeCheck, m codeMatch, u *access.User) (reenabled bool, err error) {
	if !ch.binding.Holds(u.DeviceGeneration) {
		return false, refuse(ch.missing)
	}
	rec, found, err := tx.TOTPByUserID(ctx, ch.userID)
	switch {
	case err != nil:
		return false, err
	case !found, !rec.CreatedAt.Equal(m.record):
		return false, refuse(ch.missing)
	case rec.LastStep >= m.step:
		return false, refuse(&CodeError{Reason: ReasonCodeReused})
	}
	secret, _, err := s.openTOTP(&rec)
	if err != nil {
		return false, refuse(ErrSecondFactorUnavailable)
	}
	if rec.Sealed, err = s.sealTOTP(ch.userID, secret); err != nil {
		return false, err
	}
	rec.LastStep = m.step
	if setErr := tx.SetTOTP(ctx, rec); setErr != nil {
		return false, setErr
	}
	return resetFailures(ctx, tx, ch.ref, m.lockedAt)
}

// totpPurpose is the at-rest purpose of userID's TOTP secret, so a record
// copied onto another user's row does not open.
func totpPurpose(userID int64) string { return "totp:" + strconv.FormatInt(userID, 10) }

// sealTOTP seals secret at rest for userID under the sealer's first key.
func (s *Service) sealTOTP(userID int64, secret []byte) (string, error) {
	return s.totp.Sealer.SealAtRest(totpPurpose(userID), secret)
}

// openTOTP opens rec's secret; current reports the first key opened it.
func (s *Service) openTOTP(rec *access.TOTP) (secret []byte, current bool, err error) {
	return s.totp.Sealer.OpenAtRest(totpPurpose(rec.UserID), rec.Sealed)
}

// proven is a verified code or assertion: a code's match, which the site's
// own Update commits, and the reservation its commit settles. An assertion
// holds neither, since its ceremony was spent when it verified.
type proven struct {
	res      *ratelimit.Reservation
	check    *codeCheck
	asserted *wiring.PasskeyAssertion
	match    codeMatch
	rpID     string // the relying party's ID asserted was verified under
	rules    Rules  // the operation's Rules, whose passkey rule commit reads
}

// backs reports whether pr is a verified proof: a code's match or an
// assertion.
func (pr *proven) backs() bool { return pr != nil && (pr.check != nil || pr.asserted != nil) }

// commit commits pr in the change's tx for u, p's user as tx read it: a
// code through commitCode, journalling a cleared reported lock by p; an
// assertion's custody update over the credential it verified against, once
// the passkey rule allows u (ErrPasskeysUnavailable), so the update
// commits only with the change.
func (pr *proven) commit(ctx context.Context, s *Service, tx Tx, j *journal, p access.Principal, u *access.User) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if pr.asserted != nil {
		if !passkeysAllowed(ctx, tx, pr.rules, pr.rpID, u) {
			return refuse(ErrPasskeysUnavailable)
		}
		rec, err := assertedIn(ctx, tx, pr.asserted, pr.rpID)
		if err != nil {
			return err
		}
		_, err = custodyIn(ctx, tx, pr.asserted, &rec)
		return err
	}
	if pr.check == nil {
		return nil
	}
	reenabled, err := s.commitCode(ctx, tx, pr.check, pr.match, u)
	if err == nil {
		j.addReenabled(reenabled, pr.check.ref, s.now(), eventActor(As(p)))
	}
	return err
}

// cancel is the deferred settle of pr's owner, for a panic past the proof:
// every return settles a code's reservation first, so this acts only then.
func (pr *proven) cancel() {
	if pr.res != nil {
		pr.res.Cancel()
	}
}

// settle settles a code's reservation by its site's result.
func (pr *proven) settle(err error) {
	switch {
	case pr.res == nil:
	case err != nil:
		pr.res.Fail()
	default:
		pr.res.Succeed()
	}
}
