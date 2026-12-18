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
// Text carry the new secret, shown only in this answer; the ticket keeps it
// for PendingTOTPFinish.
type PendingTOTP struct {
	URI  access.Secret // the Key Uri Format's otpauth URI, for a QR code
	Text access.Secret // the secret in base32, for typing in
}

// recoveryMatch is what a matched recovery code replaces its ticket with:
// the NextEnrol methods the count Update decided and the matched hash, and
// the LockedAt the count stamped (zero for none), which resetFailures reads.
type recoveryMatch struct {
	lockedAt time.Time
	hash     access.Hash
	methods  []access.Method
}

// SignInWithRecoveryCode spends nothing: a matching code clears its own
// failure count and puts a Recovered NextEnrol sign-in in ticket's place,
// whose enrolment finish spends the code. Refusals, in order: stepTicket's;
// no live ticket listing recovery_code, access.ErrTokenInvalid; a code not
// 16 Crockford symbols once normalised, a *MalformedError; the limiter's,
// the hasher's, the count's, the clear's and replaceTicket's, a code, user
// or ticket gone ending it. A wrong code keeps it, journalling
// EventSecondFactorFailed once; an empty enrolment set is ErrNoUsableMethod.
func (s *Service) SignInWithRecoveryCode(ctx context.Context, c Client, ticket access.Secret, code string) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return LoginResult{}, err
	case !lists(&entry, found, access.MethodRecoveryCode):
		return LoginResult{}, access.ErrTokenInvalid
	}
	canonical := crockford.Normalize(code)
	if b, ok := crockford.Decode(canonical); !ok || len(b) != recoveryCodeBytes {
		return LoginResult{}, &MalformedError{Field: fieldCode}
	}
	m, refused, err := s.matchRecoveryCode(ctx, r, c, &entry, canonical)
	if err != nil {
		return s.stepAnswered(ctx, c, ticket, &entry, access.MethodRecoveryCode, LoginResult{}, err)
	}
	if refused != nil {
		s.pending.drop(ticket.Reveal())
		return LoginResult{}, refused
	}
	next := entry
	next.ticket.next, next.ticket.methods, next.ticket.failed = NextEnrol, m.methods, false
	next.ticket.recovered = m.hash.Key()
	minted, err := s.replaceTicket(ticket, &next)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Pending: minted}, nil
}

// matchRecoveryCode is the recovery-code step's count, in its own committed
// Update, then its compare against the stored hash outside it, holding a
// hash permit taken before the count. A match runs clearRecoveryIn in one
// more change and only then cancels the reservation, since the sign-in goes
// on, answering the replacement's methods or the refusal of an empty set. A
// wrong code fails the reservation, and so does a failed clear, which
// keeps the attempt's rate-limit and allowance charges; a panic in the
// clear cancels it, as the match earned.
func (s *Service) matchRecoveryCode(ctx context.Context, r opRules, c Client, entry *pending, canonical string) (m recoveryMatch, refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	res, err := s.stepAttempt(c, entry)()
	if err != nil {
		return recoveryMatch{}, nil, err
	}
	defer res.Cancel() // a panic before the count or after the match; every return settles res first
	held, err := s.protectedFor(ctx, res, &entry.ticket)
	if err != nil {
		return recoveryMatch{}, nil, err
	}
	permit, err := s.admitCount(ctx, res, !res.Trusted(), held)
	if err != nil {
		return recoveryMatch{}, nil, err
	}
	defer permit.end()
	ref := FailureRef{Name: failureName(s.failureMAC(), entry.user.ID, entry.user.Username), Method: access.MethodRecoveryCode, Trusted: res.Trusted()}
	unconfirmed, err := s.countUpdate(ctx, &permit.counted, func(tx Tx) error {
		var countErr error
		m, refused, countErr = s.countRecoveryIn(ctx, tx, r, pageOrigin(c), entry, ref)
		return countErr
	})
	if s.hooks.codeCounted != nil {
		s.hooks.codeCounted(ctx)
	}
	if err != nil {
		settleRefused(res, permit, err, unconfirmed)
		return recoveryMatch{}, nil, err
	}
	ok, _, err := permit.Verify(canonical, m.hash)
	switch {
	case errors.Is(err, access.ErrHashBusy):
		res.Fail()
		return recoveryMatch{}, nil, err
	case err != nil:
		s.reportUnverifiable("account: a stored recovery code hash was made with parameters the hasher does not run and cannot verify; list them in HasherConfig.Previous until the user replaces the code", entry.user.ID, err)
		res.Fail()
		return recoveryMatch{}, nil, &CodeError{Reason: ReasonCodeInvalid}
	case !ok:
		res.Fail()
		return recoveryMatch{}, nil, &CodeError{Reason: ReasonCodeInvalid}
	}
	permit.handOff()
	clearErr := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		reenabled, err := clearRecoveryIn(ctx, tx, &entry.user, &m, ref)
		at, actor := s.signInActor(&entry.user, nil)
		j.addReenabled(reenabled, ref, at, actor)
		return err
	})
	if clearErr != nil {
		res.Fail()
		return recoveryMatch{}, nil, clearErr
	}
	res.Cancel()
	return m, refused, nil
}

// clearRecoveryIn runs resetFailures on ref with m's LockedAt once u's
// recovery code still has m's hash; one replaced or deleted since the count
// is access.ErrTokenInvalid, so a stale code clears no newer code's count.
func clearRecoveryIn(ctx context.Context, tx Tx, u *access.User, m *recoveryMatch, ref FailureRef) (reenabled bool, err error) {
	rec, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return false, err
	case !found || rec.Hash.Key() != m.hash.Key():
		return false, refuse(access.ErrTokenInvalid)
	}
	return resetFailures(ctx, tx, ref, m.lockedAt)
}

// countRecoveryIn is matchRecoveryCode's Update: the ticket's re-check, the
// stored code (none ends the ticket), one count on ref, and the NextEnrol
// set a match moves to, decided here so the match asks Rules.MethodUsable
// nothing more.
func (s *Service) countRecoveryIn(ctx context.Context, tx Tx, r opRules, page access.Origin, entry *pending, ref FailureRef) (m recoveryMatch, refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	u, err := s.ticketUserIn(ctx, tx, entry)
	if err != nil {
		return recoveryMatch{}, nil, err
	}
	rec, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return recoveryMatch{}, nil, err
	case !found:
		return recoveryMatch{}, nil, refuse(access.ErrTokenInvalid)
	}
	if m.lockedAt, err = s.addFailure(ctx, tx, ref); err != nil {
		return recoveryMatch{}, nil, err
	}
	m.hash = rec.Hash
	m.methods, refused, err = s.ticketMethods(ctx, tx, r, u, page, NextEnrol, false)
	return m, refused, err
}

// enrolTicket is the head of every pending passkey enrolment call:
// stepTicket, then a live NextEnrol ticket listing passkey (else
// access.ErrTokenInvalid), with ticketUnder's release.
func (s *Service) enrolTicket(ctx context.Context, ticket access.Secret, c Client) (opRules, pending, func(), error) { //nolint:gocritic // hugeParam: the request's Client
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return opRules{}, pending{}, func() {}, err
	}
	entry, release, err := s.enrolEntry(ctx, &r, ticket)
	return r, entry, release, err
}

// enrolEntry is enrolTicket's ticket read under r, the rules the call
// already read.
func (s *Service) enrolEntry(ctx context.Context, r *opRules, ticket access.Secret) (pending, func(), error) {
	entry, found, release, err := s.ticketUnder(ctx, r, ticket)
	switch {
	case err != nil:
		return pending{}, release, err
	case !enrolling(&entry, found, access.MethodPasskey):
		return pending{}, release, access.ErrTokenInvalid
	}
	return entry, release, nil
}

// totpEnrolTicket is enrolTicket for totp, with ErrTOTPDisabled for a
// TOTP that is not usable before the ticket is read, keeping it for its
// other methods.
func (s *Service) totpEnrolTicket(ctx context.Context, ticket access.Secret, c Client) (opRules, pending, func(), error) { //nolint:gocritic // hugeParam: the request's Client
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	switch {
	case err != nil:
		return opRules{}, pending{}, release, err
	case !s.totpOn(r):
		return opRules{}, pending{}, release, ErrTOTPDisabled
	case !enrolling(&entry, found, access.MethodTOTP):
		return opRules{}, pending{}, release, access.ErrTokenInvalid
	}
	return r, entry, release, nil
}

// enrolling reports whether entry is a live NextEnrol ticket listing m.
func enrolling(entry *pending, found bool, m access.Method) bool {
	return found && entry.ticket.next == NextEnrol && slices.Contains(entry.ticket.methods, m)
}

// beginUser is a pending step begin's user: a draft's would-be account, or
// the ticket's user re-checked, dropping a ticket that ends.
func (s *Service) beginUser(ctx context.Context, ticket access.Secret, entry *pending) (*access.User, error) {
	if entry.ticket.draft != nil {
		u := entry.user
		return &u, nil
	}
	u, err := s.ticketUserIn(ctx, s.store, entry)
	if err = answer(err); errors.Is(err, access.ErrTokenInvalid) {
		s.pending.drop(ticket.Reveal())
	}
	return u, err
}

// PendingTOTPBegin draws a TOTP secret for the NextEnrol ticket names and
// keeps it on the ticket, replacing one an earlier begin drew. Its
// refusals: totpEnrolTicket's, c's IP request limit, and a user the ticket no
// longer signs in, access.ErrTokenInvalid.
func (s *Service) PendingTOTPBegin(ctx context.Context, c Client, ticket access.Secret) (PendingTOTP, error) { //nolint:gocritic // hugeParam: the request's Client, read once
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
	secret := totp.NewSecret()
	if !s.pending.setEnrolment(ticket.Reveal(), enrolment{secret: access.NewSecret(string(secret))}, s.now()) {
		return PendingTOTP{}, access.ErrTokenInvalid
	}
	return PendingTOTP{URI: access.NewSecret(totp.URI(s.totp.Issuer, u.Username, secret)), Text: access.NewSecret(totp.Text(secret))}, nil
}

// PendingTOTPFinish binds the secret PendingTOTPBegin drew once code matches
// it, its step spent, completing ticket's sign-in as a MethodPassword session,
// a registration draft under RegistrationApproval as Waiting, or a temporary
// password's replacement as CredentialSet, with issueRecoveryIn's code; a
// Recovered ticket runs spendRecoveryIn. Refusals: totpEnrolTicket's; no
// secret drawn, access.ErrTokenInvalid; c's IP request limit; a malformed or
// wrong code, counted nowhere; then draftSetupHolds', the step limiter's, the
// hasher's and enrolAccountIn's, those enrolAnswered lists ending the ticket.
func (s *Service) PendingTOTPFinish(ctx context.Context, c Client, ticket access.Secret, code string) (EnrolmentResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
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
	return nil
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
// sign-in, a written replacement or a registration that waits drops the
// ticket and the user's others and carries shown; a draft whose invite was
// spent is access.ErrTokenInvalid; and a refusal no retry of the ticket can
// pass (access.ErrTokenInvalid, ErrSetupComplete, ErrSetupTokenRequired,
// ErrUsernameTaken, ErrRegistrationClosed, ErrRegistrationFull) drops it.
// An *OwnerError keeps it whatever it wraps: the hook refused, and the
// person may retry.
func (s *Service) enrolAnswered(ticket access.Secret, out completion, shown access.Secret, spent bool, err error) (EnrolmentResult, error) { //nolint:gocritic // hugeParam: the step's own result
	if err == nil && spent {
		err = access.ErrTokenInvalid
	}
	_, hooked := errors.AsType[*OwnerError](err)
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
	case hooked: // a hook refusal keeps the ticket, so the person can retry
	case errors.Is(err, access.ErrTokenInvalid), errors.Is(err, ErrSetupComplete), errors.Is(err, ErrSetupTokenRequired),
		errors.Is(err, ErrUsernameTaken), errors.Is(err, ErrRegistrationClosed), errors.Is(err, ErrRegistrationFull):
		s.pending.drop(ticket.Reveal())
	}
	return EnrolmentResult{}, err
}

// PendingPasskeyBegin starts registering a passkey for the NextEnrol ticket
// names, at c's page origin. Its refusals: enrolTicket's; passkeys off
// ErrPasskeysUnavailable; c's IP request limit; a user the ticket no longer
// signs in, access.ErrTokenInvalid; the relying party's
// *access.OriginError.
func (s *Service) PendingPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, release, err := s.enrolTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return PendingCeremony{}, err
	}
	set, on := r.passkeyOps()
	if !on {
		return PendingCeremony{}, ErrPasskeysUnavailable
	}
	if _, limitErr := s.requestLimit(c)(); limitErr != nil {
		return PendingCeremony{}, limitErr
	}
	u, err := s.beginUser(ctx, ticket, &entry)
	if err != nil {
		return PendingCeremony{}, err
	}
	creds, err := s.storedPasskeys(ctx, u)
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
// the passkey in body: a MethodPassword session from the challenge's
// issuance with issueRecoveryIn's code, or PendingTOTPFinish's Waiting
// account or CredentialSet; a Recovered ticket spends its recovery as TOTP's
// does. A plain c is access.ErrHTTPSRequired before the take, an unknown,
// spent or expired ceremony access.ErrCeremonyInvalid; then enrolTicket's,
// draftSetupHolds', the limiter's, the registration's, the hasher's,
// ErrDuplicateCredential and enrolAccountIn's (enrolAnswered's end the ticket).
func (s *Service) PendingPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (EnrolmentResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return EnrolmentResult{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, ok := s.pending.take(ceremonyID, purposeEnrolPasskey, s.now())
	if !ok {
		return EnrolmentResult{}, access.ErrCeremonyInvalid
	}
	ticket := cer.ticketID
	entry, release, err := s.enrolEntry(ctx, &r, ticket)
	defer release()
	switch {
	case err != nil:
		return EnrolmentResult{}, err
	case entry.user.ID != cer.user.ID:
		return EnrolmentResult{}, access.ErrTokenInvalid
	}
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
		in:   func(tx Tx) (*access.User, error) { return s.enrolAccountIn(ctx, tx, r, &entry, &acc) },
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
			pk, addErr := s.addPasskey(ctx, tx, &set, u.ID, &cred, ErrDuplicateCredential)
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
	return s.enrolAnswered(ticket, out, shown, acc.spent, err)
}
