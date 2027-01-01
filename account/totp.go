package account

import (
	"context"
	"errors"
	"log/slog"
	"math"

	"github.com/cplieger/access"
	"github.com/cplieger/access/totp"
)

// TOTPEnrolment is a begun TOTP enrolment. URI and Text carry the
// secret, which only a begin answers; Ticket is what FinishTOTP takes, for
// ten minutes, from the session that began it.
type TOTPEnrolment struct {
	URI    access.Secret // the Key Uri Format's otpauth URI, for a QR code
	Text   access.Secret // the secret in base32, for typing in
	Ticket access.Secret
	// Setup is the set-up cookie's new value, zero when the browser keeps the
	// one it has or nothing is remembered.
	Setup access.Secret
}

// TOTPFinish is FinishTOTP's input: the enrolment's ticket, a code of the
// new secret, and, when a record already exists, a current code of it.
type TOTPFinish struct {
	Ticket      access.Secret
	Code        string
	CurrentCode string
}

// Enrolled is the answer of a change that bound a second factor.
type Enrolled struct {
	// RecoveryCode is the recovery code this binding issued, shown only
	// here; zero when it issued none.
	RecoveryCode access.Secret
}

// BeginTOTP starts enrolling an authenticator app for p's own user, for a
// full session within RecentAuth on a secure request. A TOTP that is not
// usable is ErrTOTPDisabled, a dormant user ErrSSOOnly and a user holding
// no password ErrPasswordRequired, each before a secret is drawn. The secret is
// the one c's browser was shown for this account within the last ten minutes, if
// c.TOTPSetup says so, or a new one. The ticket replaces the user's earlier one; while the enrolment list is full
// a newcomer is a *ratelimit.RefusedError.
func (s *Service) BeginTOTP(ctx context.Context, c Client, p access.Principal) (TOTPEnrolment, error) {
	r, _, err := s.beginRecentSession(p.Secure, p)
	if err != nil {
		return TOTPEnrolment{}, err
	}
	if !s.totpNew(r) {
		return TOTPEnrolment{}, ErrTOTPDisabled
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return TOTPEnrolment{}, err
	}
	if modeErr := s.localAllowed(ctx, u); modeErr != nil {
		return TOTPEnrolment{}, modeErr
	}
	if u.PasswordHash.IsZero() {
		return TOTPEnrolment{}, ErrPasswordRequired
	}
	secret, setup := s.shown.begin(enrollee{user: u.ID}, u.RecoveryGeneration, c.TOTPSetup, s.now())
	id, err := s.pending.put(purposeEnrolTOTP, pending{user: *u, sessionID: p.SessionID, enrol: enrolment{issued: s.stamp(), secret: access.NewSecret(string(secret))}}, s.now())
	if err != nil {
		return TOTPEnrolment{}, err
	}
	return TOTPEnrolment{
		URI:    access.NewSecret(totp.URI(s.totp.Issuer, u.Username, secret)),
		Text:   access.NewSecret(totp.Text(secret)),
		Ticket: access.NewSecret(id),
		Setup:  setup,
	}, nil
}

// FinishTOTP stores the secret in.Ticket's enrolment holds once in.Code
// matches it, with its step spent, and answers the recovery code the
// binding issued (issueRecoveryIn). The ticket must be p's session's own and
// no older than a stored record (else access.ErrTokenInvalid). Replacing a
// record takes in.CurrentCode of the old secret (none:
// ErrSecondFactorProofRequired), counted as a proof; its refusals carry
// current_code_invalid, the new code's code_invalid. BeginTOTP's refusals, a
// plain c and storeEnrolment's ErrSessionGone are re-checked in one Update.
func (s *Service) FinishTOTP(ctx context.Context, c Client, p access.Principal, in TOTPFinish) (Enrolled, error) {
	r, sess, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return Enrolled{}, err
	}
	if !s.totpNew(r) {
		return Enrolled{}, ErrTOTPDisabled
	}
	u, e, err := s.enrolmentOf(ctx, p, in)
	if err != nil {
		return Enrolled{}, err
	}
	_, codeHeld, err := lookup(ctx, s, func(tx Tx) (access.RecoveryCode, bool, error) { return tx.RecoveryCodeByUserID(ctx, u.ID) })
	if err != nil {
		return Enrolled{}, err
	}
	var (
		pr   proven
		back backing = sess
	)
	if e.replacing {
		if pr, err = s.verifyCode(ctx, c, u, in.CurrentCode, fieldCurrentCode, ReasonCurrentCodeInvalid); err != nil {
			return Enrolled{}, err
		}
		back = &pr
	}
	defer pr.cancel()
	var done Enrolled
	err = s.issuingChange(ctx, by(As(p)).within(s.recentAuth, r), back, !codeHeld, func(tx Tx, j *journal, code *issuable) error {
		var inErr error
		done, inErr = s.storeEnrolment(ctx, tx, j, r, p, &pr, e, code)
		return inErr
	})
	// A draw that failed after in.CurrentCode verified spends that code alone;
	// the ticket stays for a retry with a fresh one.
	if undrawn, ok := errors.AsType[*drawError](err); ok && e.replacing {
		return Enrolled{}, s.settleProof(ctx, by(As(p)), p, &pr, undrawn.err)
	}
	pr.settle(err)
	if err != nil {
		return Enrolled{}, err
	}
	s.pending.drop(in.Ticket.Reveal())
	s.shown.forget(enrollee{user: u.ID})
	return done, nil
}

// enrolmentOf is FinishTOTP's checks before any count, for p's user: the
// ticket p's own session began, the refusals BeginTOTP gives, the record
// it replaces and the current code that needs, and in.Code matching the new
// secret.
func (s *Service) enrolmentOf(ctx context.Context, p access.Principal, in TOTPFinish) (*access.User, enrolled, error) {
	entry, ok := s.pending.peek(in.Ticket.Reveal(), purposeEnrolTOTP, s.now())
	if !ok || !entry.ownedBy(&p) {
		return nil, enrolled{}, access.ErrTokenInvalid
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return nil, enrolled{}, err
	}
	if modeErr := s.localAllowed(ctx, u); modeErr != nil {
		return nil, enrolled{}, modeErr
	}
	if u.PasswordHash.IsZero() {
		return nil, enrolled{}, ErrPasswordRequired
	}
	e := enrolled{secret: []byte(entry.enrol.secret.Reveal())}
	if e.old, e.replacing, err = lookup(ctx, s, func(tx Tx) (access.TOTP, bool, error) { return tx.TOTPByUserID(ctx, u.ID) }); err != nil {
		return nil, enrolled{}, err
	}
	switch {
	case e.replacing && entry.enrol.issued.Before(e.old.CreatedAt):
		return nil, enrolled{}, access.ErrTokenInvalid
	case e.replacing && in.CurrentCode == "":
		return nil, enrolled{}, ErrSecondFactorProofRequired
	}
	var result totp.Result
	switch e.step, result = totp.Match(e.secret, in.Code, s.now(), math.MinInt64); result {
	case totp.Matched:
		return u, e, nil
	case totp.Malformed:
		return nil, enrolled{}, &MalformedError{Field: fieldCode}
	default:
		return nil, enrolled{}, &CodeError{Reason: ReasonCodeInvalid}
	}
}

// enrolled is what FinishTOTP's Update writes, and the record it read
// before.
type enrolled struct {
	secret    []byte
	old       access.TOTP
	step      int64
	replacing bool
}

// storeEnrolment is FinishTOTP's change for p's user on its live session:
// the password, the mode and the record it replaces re-read, the proof
// committed, then the new record, the method's locks ended (rebindIn) and its
// entry, then the issue rule with code.
func (s *Service) storeEnrolment(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, pr *proven, e enrolled, code *issuable) (Enrolled, error) {
	u, _, err := s.ownSessionIn(ctx, tx, p)
	switch {
	case err != nil:
		return Enrolled{}, err
	case u.PasswordHash.IsZero():
		return Enrolled{}, refuse(ErrPasswordRequired)
	}
	if modeErr := requireLocal(ctx, tx, u, ErrSSOOnly); modeErr != nil {
		return Enrolled{}, modeErr
	}
	cur, found, err := tx.TOTPByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return Enrolled{}, err
	case found != e.replacing || found && !cur.CreatedAt.Equal(e.old.CreatedAt):
		return Enrolled{}, refuse(access.ErrTokenInvalid)
	}
	if commitErr := pr.commit(ctx, s, tx, j, p, u); commitErr != nil {
		return Enrolled{}, commitErr
	}
	sealed, err := s.sealTOTP(u.ID, e.secret)
	if err != nil {
		return Enrolled{}, err
	}
	if setErr := tx.SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: sealed, CreatedAt: s.stamp(), LastStep: e.step}); setErr != nil {
		return Enrolled{}, setErr
	}
	if rebindErr := s.rebindIn(ctx, tx, j, u, access.MethodTOTP, eventActor(As(p))); rebindErr != nil {
		return Enrolled{}, rebindErr
	}
	kind := EventTOTPAdded
	if e.replacing {
		kind = EventTOTPReplaced
	}
	if endErr := endGrantsIn(ctx, tx, u); endErr != nil {
		return Enrolled{}, endErr
	}
	j.add(Event{Kind: kind, At: s.now(), UserID: u.ID, Actor: eventActor(As(p))})
	shown, err := s.issueRecoveryIn(ctx, tx, j, r, u, code, eventActor(As(p)))
	return Enrolled{RecoveryCode: shown}, err
}

// RemoveTOTP deletes p's own TOTP record and its failure records, for a
// full session (none held: ErrNotFound); an owner it would leave without the
// break-glass path is ErrOwnerNeedsBreakGlass. While TOTP is usable it takes
// rm.Proof (verifyProof's answers), and under Rules.RequireSecondFactor it is
// ErrLastSecondFactor for a user it would leave holding none. While the rule is off the
// recovery code goes with it, since no sign-in asks for that alone. A record TOTP
// no longer reads is removed with no proof, but only within RecentAuth. With
// rm.EndOtherSessions the same write ends the user's other sessions. It
// commits only on p's live session (ErrSessionGone otherwise).
func (s *Service) RemoveTOTP(ctx context.Context, c Client, p access.Principal, rm Removal) error {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return sessErr
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return err
	}
	gone := credential{method: access.MethodTOTP}
	if guardErr := s.view(ctx, func(tx Tx) error {
		if heldErr := requireHeld(ctx, tx, u, gone); heldErr != nil {
			return heldErr
		}
		return s.guardBreakGlass(ctx, tx, r, u, gone.method)
	}); guardErr != nil {
		return guardErr
	}
	usable := totpOn(r)
	pr, err := s.totpRemovalProof(ctx, r, c, p, u, rm.Proof, usable)
	if err != nil {
		return err
	}
	defer pr.cancel()
	o := by(As(p))
	if !usable {
		o = o.within(s.recentAuth, r)
	}
	err = s.change(ctx, o, func(tx Tx, j *journal) error {
		return s.removeTOTPIn(ctx, tx, j, p, usable, &pr, rm.EndOtherSessions)
	})
	pr.settle(err)
	return err
}

// removeTOTPIn is RemoveTOTP's change on p's live session: the record
// re-read and the break-glass guard re-run, and while TOTP is usable the
// second-factor guard re-run and the proof committed, then the deletion and
// with endOthers the user's other sessions.
func (s *Service) removeTOTPIn(ctx context.Context, tx Tx, j *journal, p access.Principal, usable bool, pr *proven, endOthers bool) error {
	gone := credential{method: access.MethodTOTP}
	r, err := s.rulesNowIn(ctx, tx)
	if err != nil {
		return err
	}
	cur, _, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return err
	}
	if heldErr := requireHeld(ctx, tx, cur, gone); heldErr != nil {
		return heldErr
	}
	if guardErr := s.guardBreakGlass(ctx, tx, r, cur, gone.method); guardErr != nil {
		return guardErr
	}
	if !usable && totpOn(r) {
		return refuse(ErrSecondFactorProofRequired) // usable since the pre-check, which took no proof
	}
	if usable {
		if guardErr := guardSecondFactor(ctx, tx, r, cur, gone); guardErr != nil {
			return guardErr
		}
		if commitErr := pr.commit(ctx, s, tx, j, p, cur); commitErr != nil {
			return commitErr
		}
	}
	if delErr := s.deleteTOTPIn(ctx, tx, j, cur, eventActor(As(p))); delErr != nil {
		return delErr
	}
	if delErr := dropIdleCodeIn(ctx, tx, r, cur); delErr != nil {
		return delErr
	}
	if endOthers {
		return s.endOthersIn(ctx, tx, j, p, cur)
	}
	return endGrantsIn(ctx, tx, cur)
}

// dropIdleCodeIn deletes the recovery code of u, who has no authenticator app any more,
// while no sign-in asks for it alone: a way back would.
func dropIdleCodeIn(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	rule, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil || rule.RequireSecondFactor {
		return err
	}
	return tx.DeleteRecoveryCode(ctx, u.ID)
}

// totpRemovalProof is RemoveTOTP's admission of u's removal: while TOTP is
// usable, the second-factor guard then the proof; for a record it no
// longer reads, recent auth alone.
func (s *Service) totpRemovalProof(ctx context.Context, r opRules, c Client, p access.Principal, u *access.User, proof SecondFactorProof, usable bool) (proven, error) {
	if !usable {
		return proven{}, s.recentAuth(r, p)
	}
	if err := s.view(ctx, func(tx Tx) error { return guardSecondFactor(ctx, tx, r, u, credential{method: access.MethodTOTP}) }); err != nil {
		return proven{}, err
	}
	return s.verifyProof(ctx, r, c, p, u, proof)
}

// deleteTOTPIn deletes u's TOTP record and its failure records inside tx
// and journals EventTOTPRemoved by actor.
func (s *Service) deleteTOTPIn(ctx context.Context, tx Tx, j *journal, u *access.User, actor EventActor) error {
	if err := tx.DeleteTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodTOTP}); err != nil {
		return err
	}
	j.add(Event{Kind: EventTOTPRemoved, At: s.now(), UserID: u.ID, Actor: actor})
	return nil
}

// StepUpCode re-proves p's user with a TOTP code and rotates p's session to
// StepUpTime now and AuthMethod MethodTOTP, leaving AuthTime, the last full
// sign-in, unchanged (access.RequireRecentFullAuth), with the browser's cookie
// in Issued. A plain c or p is access.ErrHTTPSRequired, any but a full
// session ErrSessionRequired, then totpStepUp's refusals. The code is counted
// and matched once, so a code used here is code_reused anywhere else.
func (s *Service) StepUpCode(ctx context.Context, c Client, p access.Principal, code string) (Issued, error) {
	u, err := s.stepUpCodeUser(ctx, c, p)
	if err != nil {
		return Issued{}, err
	}
	pr, err := s.verifyCode(ctx, c, u, code, fieldCode, ReasonCodeInvalid)
	if err != nil {
		return Issued{}, err
	}
	defer pr.cancel()
	var rot rotated
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		cur, userErr := ownUserIn(ctx, tx, p)
		if userErr != nil {
			return userErr
		}
		if modeErr := requireLocal(ctx, tx, cur, ErrSSOOnly); modeErr != nil {
			return modeErr
		}
		reenabled, commitErr := s.commitCode(ctx, tx, pr.check, pr.match)
		if commitErr != nil {
			return commitErr
		}
		var rotErr error
		if rot, rotErr = s.rotateOn(ctx, tx, c, p, cur, access.MethodTOTP); rotErr != nil {
			return rotErr
		}
		actor := eventActor(As(p))
		at := s.now()
		j.addReenabled(reenabled, pr.check.ref, at, actor)
		j.add(Event{
			Kind: EventSteppedUp, At: at, UserID: cur.ID, Method: access.MethodTOTP, SessionIDs: []string{rot.session.ID}, Actor: actor,
			BrowserID: rot.browser.id, NewBrowser: rot.browser.first,
		})
		return nil
	})
	pr.settle(err)
	if err != nil {
		return Issued{}, err
	}
	return rot.issued(), nil
}

// stepUpCodeUser is StepUpCode's refusals before the limiter, in its godoc's
// order, and p's user as stored.
func (s *Service) stepUpCodeUser(ctx context.Context, c Client, p access.Principal) (*access.User, error) {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return nil, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return nil, sessErr
	}
	return read(ctx, s, func(tx Tx) (*access.User, error) {
		u, err := ownUserIn(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		return u, s.totpStepUp(ctx, tx, r, c, u)
	})
}

// totpStepUp is the code's step-up admission of u from c under r, read
// through tx, which StepUpCode and Methods.StepUp both ask: TOTP usable
// (ErrTOTPDisabled), u local (ErrSSOOnly) and holding a record
// (code_invalid) not locked for c's browser (method_locked). It answers a
// refusal or a store error.
func (s *Service) totpStepUp(ctx context.Context, tx Tx, r opRules, c Client, u *access.User) error {
	if !totpOn(r) {
		return refuse(ErrTOTPDisabled)
	}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	_, found, err := tx.TOTPByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return err
	case !found && s.totpUnwired:
		return refuse(ErrTOTPDisabled)
	case !found:
		return refuse(&CodeError{Reason: ReasonCodeInvalid})
	}
	return s.refuseLocked(ctx, tx, c, u, access.MethodTOTP, &CodeError{Reason: ReasonMethodLocked})
}

// resealOutcome is what one record's re-seal did.
type resealOutcome int

const (
	resealGone resealOutcome = iota // deleted since the page was read
	resealCurrent
	resealDone
	resealUnopenable
)

// ResealTOTP re-seals every TOTP record under the sealer's first key, in
// MaxSweepBatch pages, each record in its own Update that re-reads it, so a
// LastStep a sign-in sets meanwhile is kept. A record the first key already
// opens is left as is, one no key opens is logged at ERROR and counted in
// unopenable, and one deleted meanwhile is skipped; none is counted twice.
// It returns at the first store error with the counts so far, so a nil
// error means the walk reached the last record. TOTP unwired, or its key Away, is
// ErrTOTPDisabled.
func (s *Service) ResealTOTP(ctx context.Context) (resealed, unopenable int, err error) {
	if _, err := s.begin(); err != nil {
		return 0, 0, err
	}
	if s.totp.Away {
		return 0, 0, ErrTOTPDisabled
	}
	var after int64
	for {
		page, err := read(ctx, s, func(tx Tx) ([]access.TOTP, error) { return tx.ListTOTP(ctx, after, MaxSweepBatch) })
		if err != nil {
			return resealed, unopenable, err
		}
		for i := range page {
			out, err := s.resealOne(ctx, page[i].UserID)
			if err != nil {
				return resealed, unopenable, err
			}
			switch out {
			case resealDone:
				resealed++
			case resealUnopenable:
				unopenable++
			default:
			}
		}
		if len(page) < MaxSweepBatch {
			return resealed, unopenable, nil
		}
		after = page[len(page)-1].UserID
	}
}

// resealOne is ResealTOTP's Update for userID's record.
func (s *Service) resealOne(ctx context.Context, userID int64) (resealOutcome, error) {
	var out resealOutcome
	err := s.update(ctx, func(tx Tx) error {
		out = resealGone
		rec, found, err := tx.TOTPByUserID(ctx, userID)
		if err != nil || !found {
			return err
		}
		secret, current, openErr := s.openTOTP(&rec)
		switch {
		case openErr != nil:
			out = resealUnopenable
			return nil
		case current:
			out = resealCurrent
			return nil
		}
		if rec.Sealed, err = s.sealTOTP(userID, secret); err != nil {
			return err
		}
		if err := tx.SetTOTP(ctx, rec); err != nil {
			return err
		}
		out = resealDone
		return nil
	})
	if err == nil && out == resealUnopenable {
		s.unopenable(ctx, userID)
	}
	return out, err
}

// unopenable logs a record of userID that no key opens. While the key is away every
// sign-in would say so, and the app tells of the missing key by itself.
func (s *Service) unopenable(ctx context.Context, userID int64) {
	level := slog.LevelError
	if s.totp.Away {
		level = slog.LevelWarn
	}
	s.logger().Log(ctx, level, "access.totp.unopenable", "user_id", userID, "detail", "no key of the sealer opens it; restore the key, or reset the user's second factor")
}
