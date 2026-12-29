package account

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// PendingTOTP is a TOTP enrolment begun inside a pending sign-in. URI and
// Text carry the secret, which only a begin answers; the ticket keeps it
// for PendingTOTPFinish.
type PendingTOTP struct {
	URI  access.Secret // the Key Uri Format's otpauth URI, for a QR code
	Text access.Secret // the secret in base32, for typing in
	// Setup is TOTPEnrolment.Setup's.
	Setup access.Secret
}

// recoveryMatch is what a matched recovery code replaces its ticket with:
// the NextEnrol methods the clear decided and the matched hash, and the
// LockedAt the count stamped (zero for none), which resetFailures reads.
type recoveryMatch struct {
	lockedAt time.Time
	hash     access.Hash
	next     Next
	methods  []access.Method
}

// SignInWithRecoveryCode verifies a saved recovery code and returns a
// recovered NextEnrol ticket, or NextSetCredential after a temporary
// password. The finish of that step spends the saved code.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SignInWithRecoveryCode(ctx context.Context, c Client, ticket access.Secret, code string) (LoginResult, error) {
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return LoginResult{}, err
	case !awaits(&entry, found, NextSecondFactor, access.MethodRecoveryCode):
		return LoginResult{}, access.ErrTokenInvalid
	}
	canonical := crockford.Normalize(code)
	if b, ok := crockford.Decode(canonical); !ok || len(b) != recoveryCodeBytes {
		return LoginResult{}, &MalformedError{Field: fieldCode}
	}
	m, err := s.matchRecoveryCode(ctx, r, c, &entry, canonical)
	if err != nil {
		return s.stepAnswered(ctx, c, ticket, &entry, access.MethodRecoveryCode, LoginResult{}, err)
	}
	next := entry
	next.ticket.next, next.ticket.methods, next.ticket.failed = m.next, m.methods, false
	next.ticket.recovered = m.hash.Key()
	minted, err := s.replaceTicket(ticket, &next)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Pending: minted}, nil
}

// matchRecoveryCode is the recovery-code step: the count in its own
// committed Update, the compare against the stored hash outside it under a
// hash permit taken before the count, then for a match one more change
// (clearRecoveryIn) before the reservation is cancelled, since the sign-in
// goes on. A wrong code fails the reservation, and so does a failed clear,
// which keeps the attempt's charges; a panic in the clear cancels it, as
// the match earned.
func (s *Service) matchRecoveryCode(ctx context.Context, r opRules, c Client, entry *pending, canonical string) (m recoveryMatch, err error) {
	res, err := s.stepAttempt(c, entry)()
	if err != nil {
		return recoveryMatch{}, err
	}
	defer res.Cancel() // a panic before the count or after the match; every return settles res first
	held, err := s.protectedFor(ctx, res, &entry.ticket)
	if err != nil {
		return recoveryMatch{}, err
	}
	permit, err := s.admitCount(ctx, res, !res.Trusted(), held)
	if err != nil {
		return recoveryMatch{}, err
	}
	defer permit.end()
	ref := FailureRef{Name: failureName(s.failureMAC(), entry.user.ID, entry.user.Username), Method: access.MethodRecoveryCode, Trusted: res.Trusted()}
	unconfirmed, err := s.countUpdate(ctx, &permit.counted, func(tx Tx) error {
		var countErr error
		m, countErr = s.countRecoveryIn(ctx, tx, entry, ref)
		return countErr
	})
	if s.hooks.codeCounted != nil {
		s.hooks.codeCounted(ctx)
	}
	if err != nil {
		settleRefused(res, permit, err, unconfirmed)
		return recoveryMatch{}, err
	}
	ok, _, err := permit.Verify(canonical, m.hash)
	switch {
	case errors.Is(err, access.ErrHashBusy):
		res.Fail()
		return recoveryMatch{}, err
	case err != nil:
		s.reportUnverifiable("account: a stored recovery code hash was made with parameters the hasher does not run and cannot verify; list them in HasherConfig.Previous until the user replaces the code", entry.user.ID, err)
		res.Fail()
		return recoveryMatch{}, &CodeError{Reason: ReasonCodeInvalid}
	case !ok:
		res.Fail()
		return recoveryMatch{}, &CodeError{Reason: ReasonCodeInvalid}
	}
	permit.handOff()
	var refused error
	clearErr := s.changeFrom(ctx, from(c), func(tx Tx, j *journal) error {
		var clearErr error
		refused, clearErr = s.clearRecoveryIn(ctx, tx, j, r, entry, &m, ref)
		return clearErr
	})
	if clearErr != nil {
		res.Fail()
		return recoveryMatch{}, clearErr
	}
	res.Cancel()
	if refused != nil {
		return recoveryMatch{}, refused
	}
	return m, nil
}

// clearRecoveryIn is a match's change: the ticket's re-check, then
// resetFailures on ref with m's LockedAt once the user's recovery code still
// has m's hash (one replaced or deleted since the count is
// access.ErrTokenInvalid, so a stale code clears no newer code's count),
// then the step m opens, NextEnrol or a temporary password's
// NextSetCredential, and its methods for the user this write read at step 1's page;
// refused is an empty set's answer, which still commits the reset.
func (s *Service) clearRecoveryIn(ctx context.Context, tx Tx, j *journal, r opRules, entry *pending, m *recoveryMatch, ref FailureRef) (refused, err error) {
	u, err := s.ticketUserIn(ctx, tx, entry)
	if err != nil {
		return nil, err
	}
	rec, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return nil, err
	case !found || rec.Hash.Key() != m.hash.Key():
		return nil, refuse(access.ErrTokenInvalid)
	}
	reenabled, err := resetFailures(ctx, tx, ref, m.lockedAt)
	if err != nil {
		return nil, err
	}
	at, actor := s.signInActor(u, nil)
	j.addReenabled(reenabled, ref, at, actor)
	m.next = NextEnrol
	if !entry.ticket.temporary.IsZero() {
		m.next = NextSetCredential
	}
	m.methods, refused, err = s.ticketMethods(ctx, tx, r, u, entry.ticket.page, m.next, false)
	return refused, err
}

// countRecoveryIn is matchRecoveryCode's Update: the ticket's re-check, the
// stored code (none ends the ticket) and one count on ref.
func (s *Service) countRecoveryIn(ctx context.Context, tx Tx, entry *pending, ref FailureRef) (m recoveryMatch, err error) {
	u, err := s.ticketUserIn(ctx, tx, entry)
	if err != nil {
		return recoveryMatch{}, err
	}
	rec, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return recoveryMatch{}, err
	case !found:
		return recoveryMatch{}, refuse(access.ErrTokenInvalid)
	}
	if m.lockedAt, err = s.addFailure(ctx, tx, ref); err != nil {
		return recoveryMatch{}, err
	}
	m.hash = rec.Hash
	return m, nil
}

// totpEnrolTicket is stepTicket for a TOTP enrolment: ErrTOTPDisabled for
// a TOTP that is not usable, keeping the ticket for its other methods, then
// access.ErrTokenInvalid for no live NextEnrol ticket listing totp, and,
// keeping it too, for one that stages a chosen password while
// Rules.DisablePasswordLogin is on: a TOTP beside it would sign nobody in,
// where a passkey still does.
func (s *Service) totpEnrolTicket(ctx context.Context, ticket access.Secret, c Client) (opRules, pending, func(), error) {
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	switch {
	case err != nil:
		return opRules{}, pending{}, release, err
	case !s.totpOn(r):
		return opRules{}, pending{}, release, ErrTOTPDisabled
	case !awaits(&entry, found, NextEnrol, access.MethodTOTP), r.DisablePasswordLogin && !entry.ticket.staged.IsZero():
		return opRules{}, pending{}, release, access.ErrTokenInvalid
	}
	return r, entry, release, nil
}

// beginUser is a pending step begin's user: a draft's would-be account, or
// the ticket's user re-checked, dropping a ticket that ends.
func (s *Service) beginUser(ctx context.Context, ticket access.Secret, entry *pending) (*access.User, error) {
	if entry.ticket.draft != nil { // held by the ticket, not by the store
		return entry.user.Clone(), nil
	}
	return s.beginUserWith(ctx, ticket, entry, func(Tx, *access.User) error { return nil })
}

// beginUserWith is beginUser, with more read of the user in the same View.
func (s *Service) beginUserWith(ctx context.Context, ticket access.Secret, entry *pending, more func(tx Tx, u *access.User) error) (*access.User, error) {
	u, err := read(ctx, s, func(tx Tx) (*access.User, error) {
		u := entry.user.Clone()
		if entry.ticket.draft == nil {
			var err error
			if u, err = s.ticketUserIn(ctx, tx, entry); err != nil {
				return nil, err
			}
		}
		return u, more(tx, u)
	})
	if errors.Is(err, access.ErrTokenInvalid) {
		s.pending.drop(ticket.Reveal())
	}
	return u, err
}

// PendingTOTPBegin keeps a TOTP secret on the NextEnrol ticket ticket names:
// the one c's browser was shown for this account, as BeginTOTP's, or a new one.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) PendingTOTPBegin(ctx context.Context, c Client, ticket access.Secret) (PendingTOTP, error) {
	_, entry, release, err := s.totpEnrolTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return PendingTOTP{}, err
	}
	if _, limitErr := s.requestLimit(c)(); limitErr != nil {
		return PendingTOTP{}, limitErr
	}
	u, err := s.beginUser(ctx, ticket, &entry)
	if err != nil {
		return PendingTOTP{}, err
	}
	secret, setup := s.shown.begin(enrolleeOf(&entry), u.RecoveryGeneration, c.TOTPSetup, s.now())
	if !s.pending.setEnrolment(ticket.Reveal(), enrolment{secret: access.NewSecret(string(secret))}, s.now()) {
		return PendingTOTP{}, access.ErrTokenInvalid
	}
	return PendingTOTP{URI: access.NewSecret(totp.URI(s.totp.Issuer, u.Username, secret)), Text: access.NewSecret(totp.Text(secret)), Setup: setup}, nil
}

// PendingTOTPFinish binds the secret PendingTOTPBegin drew once code matches
// it, its step spent, completing ticket's sign-in as a MethodPassword session,
// a registration draft under RegistrationApproval as Waiting, or a temporary
// password's replacement as CredentialSet. The result includes a recovery
// code when one is issued.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) PendingTOTPFinish(ctx context.Context, c Client, ticket access.Secret, code string) (EnrolmentResult, error) {
	r, entry, release, err := s.totpEnrolTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return EnrolmentResult{}, err
	}
	secret := []byte(entry.enrol.secret.Reveal())
	if len(secret) == 0 {
		return EnrolmentResult{}, access.ErrTokenInvalid
	}
	if _, limitErr := s.requestLimit(c)(); limitErr != nil {
		return EnrolmentResult{}, limitErr
	}
	step, result := totp.Match(secret, code, s.now(), math.MinInt64)
	switch result {
	case totp.Matched:
	case totp.Malformed:
		return EnrolmentResult{}, &MalformedError{Field: fieldCode}
	default:
		return EnrolmentResult{}, &CodeError{Reason: ReasonCodeInvalid}
	}
	var (
		drawn issuable
		shown access.Secret
		acc   accepted
	)
	out, err := s.complete(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		multiFactor:    true,
		credentialOnly: !entry.ticket.temporary.IsZero(),
		setup:          entry.setupDraft(),
		gate: admission{
			refusals: func() error { return draftSetupHolds(ctx, r, c, &entry) },
			limit:    s.stepAttempt(c, &entry),
		},
		prepare: func(*ratelimit.Reservation) error {
			var drawErr error
			drawn, drawErr = prepareRecoveryCode(func(code string) (access.Hash, error) { return entry.hash(ctx, s.hashes, code) })
			return drawErr
		},
		in: func(tx Tx) (*access.User, error) { return s.enrolAccountIn(ctx, tx, r, &entry, &acc) },
		bind: func(tx Tx, j *journal, u *access.User, sess *access.Session) error {
			actor := boundBy(u, sess)
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			if spendErr := s.spendRecoveryIn(ctx, tx, j, &entry, u, actor); spendErr != nil {
				return spendErr
			}
			if stagedErr := s.writeStagedIn(ctx, tx, j, &entry, u, actor); stagedErr != nil {
				return stagedErr
			}
			if bindErr := s.bindTOTPIn(ctx, tx, j, u, secret, step, actor); bindErr != nil {
				return bindErr
			}
			var issueErr error
			shown, issueErr = s.issueRecoveryIn(ctx, tx, j, r, u, &drawn, actor)
			return issueErr
		},
		announce: entry.announcer(&acc),
	})
	if err == nil {
		s.shown.forget(enrolleeOf(&entry))
	}
	return s.enrolAnswered(ticket, out, shown, acc.spent, err)
}

// bindTOTPIn stores secret as u's TOTP record inside tx with step spent,
// ending the method's locks (rebindIn), and journals EventTOTPAdded by
// actor. A record already stored means another enrolment finished first:
// access.ErrTokenInvalid.
func (s *Service) bindTOTPIn(ctx context.Context, tx Tx, j *journal, u *access.User, secret []byte, step int64, actor EventActor) error {
	_, found, err := tx.TOTPByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return err
	case found:
		return refuse(access.ErrTokenInvalid)
	}
	sealed, err := s.sealTOTP(u.ID, secret)
	if err != nil {
		return err
	}
	if err := tx.SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: sealed, CreatedAt: s.stamp(), LastStep: step}); err != nil {
		return err
	}
	if err := s.rebindIn(ctx, tx, j, u, access.MethodTOTP, actor); err != nil {
		return err
	}
	j.add(Event{Kind: EventTOTPAdded, At: s.now(), UserID: u.ID, Actor: actor})
	return endGrantsIn(ctx, tx, u)
}

// spendRecoveryIn is a Recovered ticket's recovery, inside its enrolment
// finish's Update: the code that matched, still u's (else
// access.ErrTokenInvalid), is deleted with the lost TOTP and the TOTP and
// recovery-code failure records, and every session of u ends, journalling
// EventRecoveryCodeUsed and EventUserSessionsRevoked. It runs in bind,
// before the Update writes the finish's own session. Nothing for a ticket
// no recovery code moved.
func (s *Service) spendRecoveryIn(ctx context.Context, tx Tx, j *journal, entry *pending, u *access.User, actor EventActor) error {
	if entry.ticket.recovered == (access.HashKey{}) {
		return nil
	}
	rec, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return err
	case !found || rec.Hash.Key() != entry.ticket.recovered:
		return refuse(access.ErrTokenInvalid)
	}
	if err := tx.DeleteRecoveryCode(ctx, u.ID); err != nil {
		return err
	}
	if _, held, err := tx.TOTPByUserID(ctx, u.ID); err != nil {
		return err
	} else if held {
		if err := s.deleteTOTPIn(ctx, tx, j, u, actor); err != nil {
			return err
		}
	}
	if err := tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodTOTP, access.MethodRecoveryCode}); err != nil {
		return err
	}
	ended, endErr := tx.DeleteUserSessions(ctx, u.ID, "")
	if endErr == nil {
		endErr = endGrantsIn(ctx, tx, u)
	}
	if endErr != nil {
		return endErr
	}
	slices.Sort(ended)
	j.add(Event{Kind: EventRecoveryCodeUsed, At: s.now(), UserID: u.ID, Actor: actor})
	s.addRevoked(j, u.ID, ended, actor)
	return nil
}

// announcer is entry's enrolment finish's sessionOp.announce: a draft's
// journals the account its creation made (acc), and nil otherwise.
func (entry *pending) announcer(acc *accepted) func(j *journal, u *access.User, sess *access.Session) {
	if entry.ticket.draft == nil {
		return nil
	}
	return acc.announce
}

// boundBy is the actor of what a binding journals for u: u in sess, or u
// alone when u waits for approval and holds no session.
func boundBy(u *access.User, sess *access.Session) EventActor {
	if sess == nil {
		return EventActor{UserID: u.ID}
	}
	return EventActor{UserID: u.ID, SessionID: sess.ID}
}

// enrolAnswered settles a pending enrolment finish's answer in the cache: a
// registration that waits drops its draft's ticket, a sign-in or a written
// replacement drops the ticket and the user's others, and each carries
// shown; a draft whose invite was spent is access.ErrTokenInvalid. An
// *OwnerError drops the ticket only once its commit created the owner,
// whatever it wraps. access.ErrTokenInvalid, ErrSetupComplete,
// ErrUsernameTaken and ErrRegistrationClosed drop it, and every other
// refusal keeps it for a retry, which checks again.
func (s *Service) enrolAnswered(ticket access.Secret, out completion, shown access.Secret, spent bool, err error) (EnrolmentResult, error) {
	if err == nil && spent {
		err = access.ErrTokenInvalid
	}
	oe, hooked := errors.AsType[*OwnerError](err)
	switch {
	case err == nil && out.waiting != nil:
		s.pending.drop(ticket.Reveal())
		return EnrolmentResult{Waiting: &Waiting{User: out.waiting, RecoveryCode: shown}}, nil
	case err == nil && out.CredentialSet != nil:
		s.pending.drop(ticket.Reveal())
		s.pending.dropUser(out.CredentialSet.User.ID)
		out.CredentialSet.RecoveryCode = shown
		return EnrolmentResult{CredentialSet: out.CredentialSet}, nil
	case err == nil:
		s.pending.drop(ticket.Reveal())
		s.pending.dropUser(out.SignedIn.User.ID)
		out.SignedIn.RecoveryCode = shown
		return EnrolmentResult{SignedIn: out.SignedIn}, nil
	case hooked:
		if oe.committed {
			s.pending.drop(ticket.Reveal())
		}
	case errors.Is(err, access.ErrTokenInvalid), errors.Is(err, ErrSetupComplete), errors.Is(err, ErrUsernameTaken), errors.Is(err, ErrRegistrationClosed):
		s.pending.drop(ticket.Reveal())
	}
	return EnrolmentResult{}, err
}

// PendingPasskeyBegin starts registering a passkey for the NextEnrol ticket
// names, at c's page origin.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) PendingPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) {
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return PendingCeremony{}, err
	case !awaits(&entry, found, NextEnrol, access.MethodPasskey):
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	set, u, creds, err := s.passkeyBegin(ctx, &r, c, ticket, &entry)
	if err != nil {
		return PendingCeremony{}, err
	}
	now := s.now()
	options, ceremony, err := set.BeginRegistration(u, creds, pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	id, live := s.pending.putOnTicket(ticket.Reveal(), purposeEnrolPasskey, pending{user: *u, ceremony: ceremony, ticketID: ticket}, now)
	if !live {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// PendingPasskeyFinish completes ceremonyID's pending sign-in by registering
// the passkey in body, answering as PendingTOTPFinish does, a session's
// AuthTime the challenge's issuance.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) PendingPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (EnrolmentResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return EnrolmentResult{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, entry, found, release, err := s.ceremonyTicket(ctx, &r, ceremonyID, purposeEnrolPasskey)
	defer release()
	switch {
	case err != nil:
		return EnrolmentResult{}, err
	case !awaits(&entry, found, NextEnrol, access.MethodPasskey) || entry.user.ID != cer.user.ID:
		return EnrolmentResult{}, access.ErrTokenInvalid
	}
	ticket := cer.ticketID
	set, on := r.passkeyOps()
	if !on {
		return EnrolmentResult{}, ErrPasskeysUnavailable
	}
	var (
		cred  access.PasskeyCredential
		drawn issuable
		shown access.Secret
		acc   accepted
	)
	out, err := s.complete(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		multiFactor:    true,
		credentialOnly: !entry.ticket.temporary.IsZero(),
		setup:          entry.setupDraft(),
		gate: admission{
			refusals: func() error { return draftSetupHolds(ctx, r, c, &entry) },
			limit:    s.stepAttempt(c, &entry),
		},
		prepare: func(*ratelimit.Reservation) error {
			var prepErr error
			if cred, prepErr = set.FinishRegistration(&cer.user, cer.ceremony, body, s.now()); prepErr != nil {
				return prepErr
			}
			drawn, prepErr = prepareRecoveryCode(func(code string) (access.Hash, error) { return entry.hash(ctx, s.hashes, code) })
			return prepErr
		},
		in: func(tx Tx) (*access.User, error) {
			u, inErr := s.enrolAccountIn(ctx, tx, r, &entry, &acc)
			return passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, inErr)
		},
		fill: func(sess *access.Session) { sess.AuthTime = proofTime(cer.ceremony.Issued(), sess.CreatedAt) },
		bind: func(tx Tx, j *journal, u *access.User, sess *access.Session) error {
			actor := boundBy(u, sess)
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			if spendErr := s.spendRecoveryIn(ctx, tx, j, &entry, u, actor); spendErr != nil {
				return spendErr
			}
			if stagedErr := s.writeStagedIn(ctx, tx, j, &entry, u, actor); stagedErr != nil {
				return stagedErr
			}
			pk, addErr := s.addPasskey(ctx, tx, &set, u, &cred, ErrDuplicateCredential)
			if addErr != nil {
				return addErr
			}
			j.add(Event{Kind: EventPasskeyAdded, At: pk.CreatedAt, UserID: u.ID, PasskeyID: pk.ID, Actor: actor})
			var issueErr error
			shown, issueErr = s.issueRecoveryIn(ctx, tx, j, r, u, &drawn, actor)
			return issueErr
		},
		announce: entry.announcer(&acc),
	})
	if err == nil {
		s.shown.forget(enrolleeOf(&entry))
	}
	return s.enrolAnswered(ticket, out, shown, acc.spent, err)
}
