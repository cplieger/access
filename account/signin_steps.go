package account

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// stepTicket heads a step that names its ticket: the Rules, then
// access.ErrHTTPSRequired for a plain c, then ticketUnder's read of ticket.
// found is false for no live ticket, which each step answers itself.
func (s *Service) stepTicket(ctx context.Context, ticket access.Secret, c Client) (r opRules, entry pending, found bool, release func(), err error) { //nolint:gocritic // hugeParam: the request's Client
	if r, err = s.beginOver(c.Secure); err != nil {
		return opRules{}, pending{}, false, func() {}, err
	}
	entry, found, release, err = s.ticketUnder(ctx, &r, ticket)
	return r, entry, found, release, err
}

// ticketUnder reads ticket's pending sign-in under r, the rules the step
// already read, without removing it, once it holds the ticket's step lock;
// a ctx that ends first answers ctx.Err(). The caller calls release once it
// has settled its answer, so a concurrent step of the ticket reads it only
// after that. A password's ticket under Rules.DisablePasswordLogin is
// dropped, as access.ErrTokenInvalid.
func (s *Service) ticketUnder(ctx context.Context, r *opRules, ticket access.Secret) (entry pending, found bool, release func(), err error) {
	if s.hooks.stepLockWait != nil {
		s.hooks.stepLockWait(ctx)
	}
	if release, err = s.steps.Lock(ctx, ticket.Reveal()); err != nil {
		return pending{}, false, func() {}, err
	}
	entry, found = s.pending.peekTicket(ticket.Reveal(), s.now())
	if found && r.DisablePasswordLogin && entry.byPassword() {
		s.pending.drop(ticket.Reveal())
		return pending{}, false, release, access.ErrTokenInvalid
	}
	return entry, found, release, nil
}

// ceremonyTicket is the head of a pending sign-in's ceremony finish, after
// its transport check: it reads, under ticketUnder's lock, the ticket whose
// live ceremony of purpose ceremonyID names, then takes the ceremony, so no
// other step of that ticket runs between the take and the finish's settle.
// A ceremony that is gone, expired or of another purpose is
// access.ErrCeremonyInvalid, and the take spends one of another purpose; a
// ctx that ends while it waits keeps the ceremony.
func (s *Service) ceremonyTicket(ctx context.Context, r *opRules, ceremonyID string, purpose pendingPurpose) (cer, entry pending, found bool, release func(), err error) {
	if cer, found = s.pending.peek(ceremonyID, purpose, s.now()); !found {
		s.pending.take(ceremonyID, purpose, s.now())
		return pending{}, pending{}, false, func() {}, access.ErrCeremonyInvalid
	}
	if entry, found, release, err = s.ticketUnder(ctx, r, cer.ticketID); err != nil {
		return pending{}, pending{}, false, release, err
	}
	var taken bool
	if cer, taken = s.pending.take(ceremonyID, purpose, s.now()); !taken {
		return pending{}, pending{}, false, release, access.ErrCeremonyInvalid
	}
	return cer, entry, found, release, nil
}

// byPassword reports whether v is an existing user's ticket a password
// minted: neither a draft's nor a temporary password's, whose recovery
// Rules.DisablePasswordLogin leaves open.
func (v *pending) byPassword() bool {
	return v.ticket.draft == nil && v.ticket.temporary.IsZero()
}

// endRecoveries raises u's RecoveryGeneration, which ends every
// temporary-password ticket minted before it once the caller's UpdateUser of
// u commits.
func endRecoveries(u *access.User) { u.RecoveryGeneration++ }

// spendTicketIn is a temporary-password ticket's finish, inside the Update
// that signs u in: it stores u with its RecoveryGeneration raised, so no
// copy of the ticket finishes again. Nothing for any other ticket.
func (s *Service) spendTicketIn(ctx context.Context, tx Tx, entry *pending, u *access.User) error {
	if entry.ticket.temporary.IsZero() {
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
// still the one step 1 left, and the stored mode not keeping it dormant.
// A ticket of temporary-password origin also needs PasswordHash zero, no
// live temporary password, since step 1 spent it, and the RecoveryGeneration
// it was minted under. Any miss ends the ticket as a refused
// access.ErrTokenInvalid.
func (s *Service) ticketUserIn(ctx context.Context, tx Tx, entry *pending) (*access.User, error) {
	u, found, err := tx.UserByID(ctx, entry.user.ID)
	switch {
	case err != nil:
		return nil, err
	case !found || !u.Enabled || u.PasswordHash.Key() != entry.ticket.digest:
		return nil, refuse(access.ErrTokenInvalid)
	}
	if !entry.ticket.temporary.IsZero() {
		rec, held, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
		switch {
		case err != nil:
			return nil, err
		case !u.PasswordHash.IsZero() || u.RecoveryGeneration != entry.ticket.generation || held && rec.ExpiresAt.After(s.now()):
			return nil, refuse(access.ErrTokenInvalid)
		}
	}
	return u, requireLocal(ctx, tx, u, access.ErrTokenInvalid)
}

// stepAttempt is a second step's limiter key: the request's IP, the
// ticket's user (accountKey) and the request's device cookie under the
// ticket's binding, so only a cookie of step 1's device is trusted.
func (s *Service) stepAttempt(c Client, entry *pending) func() (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	return func() (*ratelimit.Reservation, error) {
		return s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP()), Account: accountKey(&entry.user), Device: c.Device, Binding: entry.ticket.binding})
	}
}

// SignInWithCode completes the pending sign-in ticket names with a TOTP
// code, as a session of MethodPassword. Its refusals, in order: stepTicket's;
// a TOTP that is not usable, ErrTOTPDisabled with the ticket kept; no live
// ticket listing totp, access.ErrTokenInvalid; a *ratelimit.RefusedError;
// then countCode's, where a user ticketUserIn no longer passes, checked
// before anything is counted, or a record that is gone ends the ticket as
// access.ErrTokenInvalid. A wrong code keeps the ticket, and the first one
// journals EventSecondFactorFailed.
func (s *Service) SignInWithCode(ctx context.Context, c Client, ticket access.Secret, code string) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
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
	out, err := s.signIn(ctx, r, c, &sessionOp{
		method:      access.MethodPassword,
		multiFactor: true,
		gate:        admission{limit: s.stepAttempt(c, &entry)},
		prepare: func(res *ratelimit.Reservation) error {
			ch = s.newCodeCheck(&entry.user, code)
			ch.missing = access.ErrTokenInvalid
			ch.recheck = func(tx Tx) error {
				_, userErr := s.ticketUserIn(ctx, tx, &entry)
				return userErr
			}
			var countErr error
			m, countErr = s.countCode(ctx, res, &ch)
			return countErr
		},
		in: func(tx Tx) (*access.User, error) {
			u, userErr := s.ticketUserIn(ctx, tx, &entry)
			if userErr != nil {
				return nil, userErr
			}
			var commitErr error
			reenabled, commitErr = s.commitCode(ctx, tx, &ch, m)
			return u, commitErr
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, ch.ref, at, actor)
		},
	})
	return s.stepAnswered(ctx, c, ticket, &entry, access.MethodTOTP, out, err)
}

// stepAnswered settles a second step's answer in the cache: a sign-in
// drops the user's tickets, a refusal that ends the ticket drops it, and
// the ticket's first refused proof journals EventSecondFactorFailed, with
// a refused code's Reason as its Detail.
func (s *Service) stepAnswered(ctx context.Context, c Client, ticket access.Secret, entry *pending, m access.Method, out LoginResult, err error) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client and the step's own result
	switch {
	case err == nil:
		s.pending.dropUser(entry.user.ID)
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
	logErr := s.change(ctx, byClient(Actor{}, c), func(_ Tx, j *journal) error {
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
// under the relying party's ID. Its refusals: stepTicket's; no live ticket
// listing passkey, access.ErrTokenInvalid; passkeys off
// ErrPasskeysUnavailable; c's IP request limit; a user ticketUserIn no
// longer passes, access.ErrTokenInvalid ending the ticket; no passkey under
// the relying party's ID, access.ErrTokenInvalid; its *access.OriginError.
func (s *Service) SecondFactorPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return PendingCeremony{}, err
	}
	if !awaits(&entry, found, NextSecondFactor, access.MethodPasskey) {
		return PendingCeremony{}, access.ErrTokenInvalid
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
// AuthTime is the challenge's issuance, CloneWarning as custody stored it. A
// plain c is access.ErrHTTPSRequired before the take; then ceremonyTicket's
// refusals; no live ticket listing passkey for the ceremony's user,
// access.ErrTokenInvalid; passkeys off ErrPasskeysUnavailable; the
// limiter's; the assertion's, keeping the ticket, the first journalling
// EventSecondFactorFailed; a user the ticket no longer signs in, ending it.
func (s *Service) SecondFactorPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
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
	out, err := s.signIn(ctx, r, c, &sessionOp{
		method:      access.MethodPassword,
		multiFactor: true,
		gate:        admission{limit: s.stepAttempt(c, &entry)},
		prepare: func(res *ratelimit.Reservation) error {
			var verifyErr error
			if asserted, verifyErr = s.reauthenticate(ctx, &set, &cer.user, cer.ceremony, body, s.now()); verifyErr != nil {
				res.Fail()
				return verifyErr
			}
			return nil
		},
		in: func(tx Tx) (*access.User, error) {
			u, userErr := s.ticketUserIn(ctx, tx, &entry)
			if userErr != nil {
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
	return s.stepAnswered(ctx, c, ticket, &entry, access.MethodPasskey, out, err)
}
