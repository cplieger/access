package account

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/lockwait"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// stepTicket heads a step that names its ticket; found is false for no
// live ticket, which each step answers itself. ticketUnder takes the
// ticket's lock before its lookup, so a ctx that ends in that wait answers
// a *lockwait.Error: the step has judged no credential the request carries.
func (s *Service) stepTicket(ctx context.Context, ticket access.Secret, c Client) (r opRules, entry pending, found bool, release func(), err error) { //nolint:gocritic // hugeParam: the request's Client
	if r, err = s.beginOver(c.Secure); err != nil {
		return opRules{}, pending{}, false, func() {}, err
	}
	entry, found, release, err = s.ticketUnder(ctx, &r, ticket)
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		err = &lockwait.Error{Err: err}
	}
	return r, entry, found, release, err
}

// ticketUnder reads ticket's pending sign-in under r, the rules the step
// already read, without removing it, once it holds the ticket's step lock;
// a ctx that ends first answers ctx.Err(). The caller calls release once it
// has settled its answer, so a concurrent step of the ticket reads it only
// after that. A password's ticket under Rules.DisablePasswordLogin is
// dropped, as access.ErrTokenInvalid. A panic before the hand-over
// releases the lock.
func (s *Service) ticketUnder(ctx context.Context, r *opRules, ticket access.Secret) (entry pending, found bool, release func(), err error) {
	if s.hooks.stepLockWait != nil {
		s.hooks.stepLockWait(ctx)
	}
	unlock, err := s.steps.Lock(ctx, ticket.Reveal())
	if err != nil {
		return pending{}, false, func() {}, err
	}
	defer func() {
		if release == nil {
			unlock()
		}
	}()
	entry, found = s.pending.peekTicket(ticket.Reveal(), s.now())
	if found && r.DisablePasswordLogin && entry.byPassword() {
		s.pending.drop(ticket.Reveal())
		return pending{}, false, unlock, access.ErrTokenInvalid
	}
	return entry, found, unlock, nil
}

// ceremonyTicket is the head of a pending sign-in's ceremony finish, after
// its transport check: it reads, under ticketUnder's lock, the ticket whose
// live ceremony of purpose ceremonyID names, then takes the ceremony, so no
// other step of that ticket runs between the take and the finish's settle.
// A ceremony gone, expired or of another purpose at the peek, or gone at the
// take after the wait, is access.ErrCeremonyInvalid; a ctx that ends while
// it waits leaves the ceremony. A panic before the hand-over releases the
// lock.
func (s *Service) ceremonyTicket(ctx context.Context, r *opRules, ceremonyID string, purpose pendingPurpose) (cer, entry pending, found bool, release func(), err error) {
	if cer, found = s.pending.peek(ceremonyID, purpose, s.now()); !found {
		return pending{}, pending{}, false, func() {}, access.ErrCeremonyInvalid
	}
	var unlock func()
	if entry, found, unlock, err = s.ticketUnder(ctx, r, cer.ticketID); err != nil {
		return pending{}, pending{}, false, unlock, err
	}
	defer func() {
		if release == nil {
			unlock()
		}
	}()
	var taken bool
	if cer, taken = s.pending.take(ceremonyID, purpose, s.now()); !taken {
		return pending{}, pending{}, false, unlock, access.ErrCeremonyInvalid
	}
	return cer, entry, found, unlock, nil
}

// passkeyBegin is the shared head of the pending passkey begins, after their
// ticket check. A relying party unwired, or rules that no longer allow the
// ticket's user passkeys (read through the Store), is ErrPasskeysUnavailable.
func (s *Service) passkeyBegin(ctx context.Context, r *opRules, c Client, ticket access.Secret, entry *pending) (wiring.PasskeyOps, *access.User, []access.PasskeyCredential, error) { //nolint:gocritic // hugeParam: the request's Client
	set, on := r.passkeyOps()
	if !on {
		return set, nil, nil, ErrPasskeysUnavailable
	}
	if _, err := s.requestLimit(c)(); err != nil {
		return set, nil, nil, err
	}
	u, err := s.beginUser(ctx, ticket, entry)
	if err != nil {
		return set, nil, nil, err
	}
	if !passkeysAllowed(ctx, s.store, r.Rules, set.ID, u) {
		return set, nil, nil, ErrPasskeysUnavailable
	}
	creds, err := s.storedPasskeys(ctx, u)
	return set, u, creds, err
}

// passkeyHolderIn is u, the account a pending passkey finish's deciding
// Update read or created, once the rules allow it passkeys through tx;
// otherwise ErrPasskeysUnavailable, refused so the Update writes nothing.
// err, or the nil u of a spent invite, which creates no account, comes back
// as it is.
func passkeyHolderIn(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User, err error) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if err != nil || u == nil || passkeysAllowed(ctx, tx, r, rpID, u) {
		return u, err
	}
	return nil, refuse(ErrPasskeysUnavailable)
}

// byPassword reports whether v is an existing user's ticket a password
// minted: neither a draft's nor an admin code's, whose recovery
// Rules.DisablePasswordLogin leaves open.
func (v *pending) byPassword() bool {
	return v.ticket.draft == nil && !v.ticket.recovers()
}

// endRecoveries raises u's RecoveryGeneration, which ends u's live admin
// codes and every set-credential ticket minted before it, once the
// caller's UpdateUser of u commits.
func endRecoveries(u *access.User) { u.RecoveryGeneration++ }

// spendTicketIn is a recovery's ticket's finish, inside the Update that
// signs u in: it stores u with its RecoveryGeneration raised, so neither a
// copy of the ticket nor the ticket itself after an Update that published
// and then erred (storage rule 10) finishes again. Nothing for any other
// ticket.
func (s *Service) spendTicketIn(ctx context.Context, tx Tx, entry *pending, u *access.User) error {
	if !entry.ticket.recovers() {
		return nil
	}
	endRecoveries(u)
	u.UpdatedAt = s.now()
	return tx.UpdateUser(ctx, u)
}

// awaits reports whether entry is a live ticket whose next step is next,
// listing m.
func awaits(entry *pending, found bool, next Next, m access.Method) bool {
	return found && entry.ticket.next == next && slices.Contains(entry.ticket.methods, m)
}

// ticketUserIn is a later step's re-check, inside tx, of what step 1
// verified: the ticket's user still stored and enabled, its PasswordHash
// still the one step 1 left, its DeviceGeneration still the one step 1
// read, and the stored mode not keeping it dormant. A recovery's ticket
// also needs the RecoveryGeneration it was minted under. Any miss ends the
// ticket as a refused access.ErrTokenInvalid.
func ticketUserIn(ctx context.Context, tx Tx, entry *pending) (*access.User, error) {
	u, found, err := tx.UserByID(ctx, entry.user.ID)
	switch {
	case err != nil:
		return nil, err
	case !found || !u.Enabled || u.PasswordHash.Key() != entry.ticket.digest || u.DeviceGeneration != entry.user.DeviceGeneration,
		entry.ticket.recovers() && u.RecoveryGeneration != entry.ticket.generation:
		return nil, refuse(access.ErrTokenInvalid)
	}
	return u, requireLocal(ctx, tx, u, access.ErrTokenInvalid)
}

// stepAttempt is a second step's limiter admission: the request's IP, the
// ticket's user (accountKey) and the request's device cookie under the
// ticket's binding and step 1's device generation, so only a cookie of step
// 1's device is trusted. Right after the admission, before any work that
// depends on its trust, it reads the user of a ticket that is no draft
// again: a device generation raised since step 1 cancels the reservation
// and ends the ticket as access.ErrTokenInvalid, counting nothing; a failed
// or panicking read cancels it too.
func (s *Service) stepAttempt(ctx context.Context, c Client, entry *pending) func() (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	return func() (admitted *ratelimit.Reservation, err error) {
		res, err := s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP()), Account: accountKey(&entry.user), Device: c.Device, Generation: entry.user.DeviceGeneration, Binding: entry.ticket.binding})
		if err != nil || entry.ticket.draft != nil {
			return res, err
		}
		defer func() {
			if admitted == nil {
				res.Cancel()
			}
		}()
		u, found, err := s.store.UserByID(ctx, entry.user.ID)
		switch {
		case err != nil:
			return nil, storeErr(err)
		case found && u.DeviceGeneration != entry.user.DeviceGeneration:
			return nil, access.ErrTokenInvalid
		}
		return res, nil
	}
}

// SignInWithCode completes the pending sign-in ticket names with a TOTP
// code, as a session of MethodPassword.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SignInWithCode(ctx context.Context, c Client, ticket, code access.Secret) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return LoginResult{}, err
	case !s.totpOn(r):
		return LoginResult{}, ErrTOTPDisabled
	case !awaits(&entry, found, NextSecondFactor, access.MethodTOTP):
		return LoginResult{}, access.ErrTokenInvalid
	}
	var (
		ch        codeCheck
		m         codeMatch
		reenabled bool
	)
	out, err := s.signIn(ctx, &box, r, c, &sessionOp{
		method:      access.MethodPassword,
		multiFactor: true,
		finishes:    ticket,
		gate:        admission{limit: s.stepAttempt(ctx, c, &entry)},
		prepare: func(res *ratelimit.Reservation) error {
			ch = s.newCodeCheck(&entry.user, code)
			ch.missing = access.ErrTokenInvalid
			ch.recheck = func(ctx context.Context, tx Tx) error {
				_, userErr := ticketUserIn(ctx, tx, &entry)
				return userErr
			}
			var countErr error
			m, countErr = s.countCode(ctx, res, &ch)
			return countErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			u, userErr := ticketUserIn(ctx, tx, &entry)
			if userErr != nil {
				return nil, userErr
			}
			again, commitErr := s.commitCode(ctx, tx, &ch, m, u)
			reenabled = again
			return u, commitErr
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, ch.ref, at, actor)
		},
	})
	return s.stepAnswered(ctx, &box, c, ticket, &entry, access.MethodTOTP, out, err)
}

// stepAnswered settles a second step's refusal in the cache (a sign-in's
// write, or one that may have been published (storage rule 10), ended the
// user's tickets, sessionOp.finishes): access.ErrTokenInvalid drops the
// ticket, any other refusal keeps it, and
// the ticket's first refusal of the proof itself (refusedProof) journals
// EventSecondFactorFailed, with a refused code's Reason as its Detail, into
// box.
func (s *Service) stepAnswered(ctx context.Context, box *outbox, c Client, ticket access.Secret, entry *pending, m access.Method, out LoginResult, err error) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client and the step's own result
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, access.ErrTokenInvalid):
		s.pending.drop(ticket.Reveal())
		return LoginResult{}, err
	case !refusedProof(err, m):
		return LoginResult{}, err
	}
	id := ticket.Reveal()
	if !s.pending.markFailed(id) {
		return LoginResult{}, err
	}
	var detail string
	if ce, ok := errors.AsType[*CodeError](err); ok {
		detail = ce.Reason
	}
	logErr := s.stageFrom(ctx, box, addressOf(c), func(_ Tx, j *journal) error {
		j.addDetail(Event{Kind: EventSecondFactorFailed, At: s.now(), UserID: entry.user.ID, Method: m}, detail)
		return nil
	})
	if logErr != nil {
		s.pending.unmarkFailed(id)
		return LoginResult{}, logErr
	}
	return LoginResult{}, err
}

// refusedProof reports whether err refused the proof itself: a code that
// does not match, or a passkey step's ceremony or assertion, never an
// answer of the store, the limiter or the request's shape.
func refusedProof(err error, m access.Method) bool {
	if m != access.MethodPasskey {
		return errors.Is(err, ErrCodeInvalid)
	}
	if _, limited := errors.AsType[*ratelimit.RefusedError](err); limited {
		return false
	}
	return !errors.Is(err, access.ErrAuthBackend) && !errors.Is(err, ErrPasskeysUnavailable) && !errors.Is(err, access.ErrPasskeyResponseTooLarge)
}

// SecondFactorPasskeyBegin starts the passkey second step of the pending
// sign-in ticket names, at c's page origin, limited to the user's passkeys
// under the relying party's ID.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SecondFactorPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return PendingCeremony{}, err
	}
	if !awaits(&entry, found, NextSecondFactor, access.MethodPasskey) {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	set, u, creds, err := s.passkeyBegin(ctx, &r, c, ticket, &entry)
	if err != nil {
		return PendingCeremony{}, err
	}
	if creds = currentRP(creds, set.ID); len(creds) == 0 {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	now := s.now()
	options, ceremony, err := set.BeginReauthentication(u, creds, pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	id, live := s.pending.putOnTicket(ticket.Reveal(), purposeSecondFactor, pending{user: *u, ceremony: ceremony, ticketID: ticket}, now)
	if !live {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// SecondFactorPasskeyFinish completes the pending sign-in ceremonyID's
// ticket names with body's passkey assertion: a MethodPassword session whose
// AuthTime is the challenge's issuance, CloneWarning as custody stored it.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SecondFactorPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, entry, found, release, err := s.ceremonyTicket(ctx, &r, ceremonyID, purposeSecondFactor)
	defer release()
	switch {
	case err != nil:
		return LoginResult{}, err
	case !awaits(&entry, found, NextSecondFactor, access.MethodPasskey) || entry.user.ID != cer.user.ID:
		return LoginResult{}, access.ErrTokenInvalid
	}
	ticket := cer.ticketID
	set, on := r.passkeyOps()
	if !on {
		return LoginResult{}, ErrPasskeysUnavailable
	}
	var asserted wiring.PasskeyAssertion
	out, err := s.signIn(ctx, &box, r, c, &sessionOp{
		method:      access.MethodPassword,
		multiFactor: true,
		finishes:    ticket,
		gate:        admission{limit: s.stepAttempt(ctx, c, &entry)},
		prepare: func(res *ratelimit.Reservation) error {
			var verifyErr error
			if asserted, verifyErr = s.reauthenticate(ctx, &set, &cer.user, cer.ceremony, body, s.now()); verifyErr != nil {
				res.Fail()
				return verifyErr
			}
			return nil
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			u, userErr := ticketUserIn(ctx, tx, &entry)
			if u, userErr = passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, userErr); userErr != nil {
				return nil, userErr
			}
			if _, credErr := assertedIn(ctx, tx, &asserted, set.ID); credErr != nil {
				return nil, credErr
			}
			return u, nil
		},
		fill: func(sess *access.Session) { sess.AuthTime = proofTime(cer.ceremony.Issued(), sess.CreatedAt) },
	})
	out.SignedIn.CloneWarning = err == nil && asserted.Update.CloneWarning
	return s.stepAnswered(ctx, &box, c, ticket, &entry, access.MethodPasskey, out, err)
}
