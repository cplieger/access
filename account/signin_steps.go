package account

import (
	"cmp"
	"context"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// stepTicket heads a step that names its ticket: the Rules, then
// access.ErrHTTPSRequired for a plain c, then ticketUnder's read of ticket.
// found is false for no live ticket, which each step answers itself.
func (s *Service) stepTicket(ctx context.Context, ticket masked.Secret, c Client) (r opRules, entry pending, found bool, release func(), err error) {
	if r, err = s.beginOver(c.Secure); err != nil {
		return opRules{}, pending{}, false, func() {}, err
	}
	entry, found, release, err = s.ticketUnder(ctx, &r.Rules, ticket)
	return r, entry, found, release, err
}

// ticketUnder reads ticket's pending sign-in under r, the rules the step
// already read, without removing it, once it holds the ticket's step lock;
// a ctx that ends first answers ctx.Err(). The caller calls release once it
// has settled its answer, so a concurrent step of the ticket reads it only
// after that. The ticket of a password that rests by now is dropped, as
// access.ErrTokenInvalid.
func (s *Service) ticketUnder(ctx context.Context, r *Rules, ticket masked.Secret) (entry pending, found bool, release func(), err error) {
	if s.hooks.stepLockWait != nil {
		s.hooks.stepLockWait(ctx)
	}
	if release, err = s.steps.Lock(ctx, ticket.Reveal()); err != nil {
		return pending{}, false, func() {}, err
	}
	entry, found = s.pending.peekTicket(ticket.Reveal(), s.now())
	if found && entry.restsUnder(r, &entry.user) {
		s.pending.drop(ticket.Reveal())
		return pending{}, false, release, access.ErrTokenInvalid
	}
	return entry, found, release, nil
}

// ceremonyTicket is the head of a pending sign-in's ceremony finish, after
// its transport check: it reads, under ticketUnder's lock, the ticket whose
// live ceremony of purpose ceremonyID names, then takes the ceremony, so no
// other step of that ticket runs between the take and the finish's settle.
// A ceremony gone, expired or of another purpose at the peek, or gone at the
// take after the wait, is access.ErrCeremonyInvalid; a ctx that ends while
// it waits leaves the ceremony.
func (s *Service) ceremonyTicket(ctx context.Context, r *Rules, ceremonyID string, purpose pendingPurpose) (cer, entry pending, found bool, release func(), err error) {
	if cer, found = s.pending.peek(ceremonyID, purpose, s.now()); !found {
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

// passkeyBegin is the shared head of the pending passkey begins, after their
// ticket check. A relying party unwired, or rules that no longer allow the
// ticket's user passkeys (read in a View), is ErrPasskeysUnavailable.
func (s *Service) passkeyBegin(ctx context.Context, r *opRules, c Client, ticket masked.Secret, entry *pending) (wiring.PasskeyOps, *access.User, []access.PasskeyCredential, error) {
	set, on := r.passkeyOps()
	if !on {
		return set, nil, nil, ErrPasskeysUnavailable
	}
	if _, err := s.requestLimit(c)(); err != nil {
		return set, nil, nil, err
	}
	var creds []access.PasskeyCredential
	u, err := s.beginUserWith(ctx, &r.Rules, ticket, entry, func(tx Tx, u *access.User) (err error) {
		if !passkeysAllowed(ctx, tx, r.Rules, set.ID, u) {
			return refuse(ErrPasskeysUnavailable)
		}
		creds, err = tx.PasskeysByUserID(ctx, u.ID)
		return err
	})
	if err != nil {
		return set, nil, nil, err
	}
	return set, u, creds, nil
}

// passkeyHolderIn is u, the account a passkey is for, as a begin read it or a
// finish's deciding Update read or created it, once the rules allow it passkeys through tx;
// otherwise ErrPasskeysUnavailable, refused so the Update writes nothing.
// err, or the nil u of a spent invite, which creates no account, comes back
// as it is.
func passkeyHolderIn(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User, err error) (*access.User, error) {
	if err != nil || u == nil || passkeysAllowed(ctx, tx, r, rpID, u) {
		return u, err
	}
	return nil, refuse(ErrPasskeysUnavailable)
}

// restsUnder reports whether r lets the password v holds rest, u being v's user
// as it is now: the one that minted v, one chosen in place of a temporary
// password, or a draft's, except the first owner's.
func (v *pending) restsUnder(r *Rules, u *access.User) bool {
	switch d := v.ticket.draft; {
	case d != nil:
		return r.OwnerPasswordsOnly && d.via != ViaSetup && !v.user.PasswordHash.IsZero()
	case v.byPassword(), !v.ticket.staged.IsZero():
		return r.passwordRests(u)
	}
	return false
}

// byPassword reports whether v is an existing user's ticket a password
// minted: neither a draft's nor a recovery's.
func (v *pending) byPassword() bool {
	return v.ticket.draft == nil && !v.ticket.recovers()
}

// endRecoveries raises u's RecoveryGeneration, which ends every
// temporary-password ticket minted before it once the caller's UpdateUser of
// u commits.
func endRecoveries(u *access.User) {
	u.RecoveryGeneration++
	endGrants(u)
}

// endGrants raises u's GrantGeneration, which ends every temporary password u
// gave once the caller's UpdateUser of u commits.
func endGrants(u *access.User) { u.GrantGeneration++ }

// endGrantsIn is endGrants with its write, for a change that writes no user;
// nothing for somebody who gives none, as stored: a right the app offers no
// more at the moment may come back.
func endGrantsIn(ctx context.Context, tx Tx, u *access.User) error {
	if !manages(u) {
		return nil
	}
	endGrants(u)
	return tx.UpdateUser(ctx, u)
}

// spendTicketIn is a recovery's finish, inside the Update
// that writes u's new credential: it stores u with its RecoveryGeneration
// raised, so no copy of the ticket and no link finishes again, and ends every session u
// has. A temporary password's issue ended those before it; a passkey or single sign-on
// may have made one since. A link ends here what an issue ends (endByLinkIn). Nothing
// for any other ticket.
func (s *Service) spendTicketIn(ctx context.Context, tx Tx, j *journal, entry *pending, u *access.User, actor EventActor) error {
	if !entry.ticket.recovers() {
		return nil
	}
	if entry.ticket.sentTo != "" {
		if err := s.endByLinkIn(ctx, tx, j, u, actor); err != nil {
			return err
		}
	}
	endRecoveries(u)
	u.UpdatedAt = s.now()
	if u.OIDC.IsZero() {
		u.Away = "" // what rested since before a relink (unlink) works again
	}
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	ended, err := tx.DeleteUserSessions(ctx, u.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(ended)
	s.addRevoked(j, u.ID, ended, actor)
	return nil
}

// awaits reports whether entry is a live ticket whose next step is next,
// listing m.
func awaits(entry *pending, found bool, next Next, m access.Method) bool {
	return found && entry.ticket.next == next && slices.Contains(entry.ticket.methods, m)
}

// ticketUserIn is a later step's re-check, inside tx, of what step 1
// verified: the ticket's user still stored and enabled, its PasswordHash still the
// one step 1 left and not resting under r, as once they stopped being an owner,
// and the stored mode not keeping it dormant.
// A ticket of temporary-password origin also needs PasswordHash zero, no
// live temporary password, since step 1 spent it, and the RecoveryGeneration
// it was minted under. A NextEnrol ticket a password alone minted needs step 1's
// browser to be one that may still enrol (enrolsIn). Whoever
// gave the temporary password may still give it (temporaryGivenIn). Any
// miss ends the ticket as a refused
// access.ErrTokenInvalid.
func (s *Service) ticketUserIn(ctx context.Context, tx Tx, r *Rules, entry *pending) (*access.User, error) {
	u, found, err := tx.UserByID(ctx, entry.user.ID)
	switch {
	case err != nil:
		return nil, err
	case !found || !u.Enabled || u.PasswordHash.Key() != entry.ticket.digest || entry.restsUnder(r, u):
		return nil, refuse(access.ErrTokenInvalid)
	case entry.ticket.next == NextEnrol && !entry.ticket.recovers() && entry.ticket.recovered == (access.HashKey{}):
		if enrolling, err := s.enrolsIn(ctx, tx, entry.ticket.binding.Browser(), u); err != nil || !enrolling {
			return nil, cmp.Or(err, refuse(access.ErrTokenInvalid)) // forgotten, ended or before a reset since step 1
		}
	}
	if entry.ticket.recovers() {
		if err := s.recoveryGoesOnIn(ctx, tx, r, &entry.ticket, u); err != nil {
			return nil, err
		}
	}
	return u, requireLocal(ctx, tx, u, access.ErrTokenInvalid)
}

// recoveryGoesOnIn is ticketUserIn's check of t, a ticket that recovers. One of a link
// goes on while the link would be good (linkStands), whatever password is stored.
func (s *Service) recoveryGoesOnIn(ctx context.Context, tx Tx, r *Rules, t *ticket, u *access.User) error {
	if t.sentTo != "" {
		if !linkStands(r, u, t.sentTo, t.sentAt, t.generation) {
			return refuse(access.ErrTokenInvalid)
		}
		return nil
	}
	rec, held, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return err
	case !u.PasswordHash.IsZero() || u.RecoveryGeneration != t.generation || held && rec.ExpiresAt.After(s.now()):
		return refuse(access.ErrTokenInvalid)
	}
	stands, err := s.temporaryGivenIn(ctx, tx, t.given, u)
	if err == nil && !stands {
		err = refuse(access.ErrTokenInvalid)
	}
	return err
}

// stepAttempt is a second step's limiter key: the request's IP, the
// ticket's user (accountKey) and the browser it comes from under the ticket's
// binding, so only step 1's own counts as a known one.
func (s *Service) stepAttempt(ctx context.Context, c Client, entry *pending) func() (*ratelimit.Reservation, error) {
	return func() (*ratelimit.Reservation, error) {
		browser, err := s.knownTo(ctx, c, entry.user.ID)
		if err != nil {
			return nil, err
		}
		return s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP()), Account: accountKey(&entry.user), Browser: browser, Binding: entry.ticket.binding})
	}
}

// SignInWithCode completes the pending sign-in ticket names with a TOTP
// code, as a session of MethodPassword, or opens a temporary password's
// NextSetCredential in its place (afterFactorIn).
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SignInWithCode(ctx context.Context, c Client, ticket masked.Secret, code string) (LoginResult, error) {
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return LoginResult{}, err
	case !totpOn(r):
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
		gate:        admission{limit: s.stepAttempt(ctx, c, &entry)},
		replaces:    ticket,
		prepare: func(res *ratelimit.Reservation) error {
			ch = s.newCodeCheck(&entry.user, code)
			ch.missing = access.ErrTokenInvalid
			ch.recheck = func(tx Tx) error {
				_, userErr := s.ticketUserIn(ctx, tx, &r.Rules, &entry)
				return userErr
			}
			var countErr error
			m, countErr = s.countCode(ctx, res, &ch)
			return countErr
		},
		in: func(tx Tx) (*access.User, error) {
			u, userErr := s.ticketUserIn(ctx, tx, &r.Rules, &entry)
			if userErr != nil {
				return nil, userErr
			}
			var commitErr error
			reenabled, commitErr = s.commitCode(ctx, tx, &ch, m)
			return u, commitErr
		},
		pend: func(tx Tx, _ *journal, u *access.User, _ error) (*pending, error, error) {
			return s.afterFactorIn(ctx, tx, r, &entry, u)
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, ch.ref, at, actor)
		},
	})
	return s.stepAnswered(ctx, c, ticket, &entry, access.MethodTOTP, out, err)
}

// stepAnswered settles a second step's answer in the cache: a replacement
// has taken the ticket's place already (replaceTicket), a sign-in
// drops the user's tickets, access.ErrTokenInvalid drops the ticket, any
// other refusal keeps it, and the ticket's first refusal of the proof
// itself (refusedProof) journals EventSecondFactorFailed, with a refused
// code's Reason as its Detail.
func (s *Service) stepAnswered(ctx context.Context, c Client, ticket masked.Secret, entry *pending, m access.Method, out LoginResult, err error) (LoginResult, error) {
	switch {
	case err == nil && out.Pending != nil:
		return out, nil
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
	logErr := s.changeFrom(ctx, from(c), func(tx Tx, j *journal) error {
		j.addDetail(Event{Kind: EventSecondFactorFailed, At: s.now(), UserID: entry.user.ID, Method: m}, detail)
		return j.lastNamed(ctx, tx, &entry.user)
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
func (s *Service) SecondFactorPasskeyBegin(ctx context.Context, c Client, ticket masked.Secret) (PendingCeremony, error) {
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
func (s *Service) SecondFactorPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (LoginResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, entry, found, release, err := s.ceremonyTicket(ctx, &r.Rules, ceremonyID, purposeSecondFactor)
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
		gate:        admission{limit: s.stepAttempt(ctx, c, &entry)},
		replaces:    ticket,
		prepare: func(res *ratelimit.Reservation) error {
			var verifyErr error
			if asserted, verifyErr = s.reauthenticate(ctx, &set, &cer.user, cer.ceremony, body, s.now()); verifyErr != nil {
				res.Fail()
				return verifyErr
			}
			return nil
		},
		in: func(tx Tx) (*access.User, error) {
			u, userErr := s.ticketUserIn(ctx, tx, &r.Rules, &entry)
			if u, userErr = passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, userErr); userErr != nil {
				return nil, userErr
			}
			if _, credErr := assertedIn(ctx, tx, &asserted, set.ID); credErr != nil {
				return nil, credErr
			}
			return u, nil
		},
		pend: func(tx Tx, _ *journal, u *access.User, _ error) (*pending, error, error) {
			return s.afterFactorIn(ctx, tx, r, &entry, u)
		},
		fill: func(sess *access.Session) { sess.AuthTime = proofTime(cer.ceremony.Issued(), sess.CreatedAt) },
	})
	out.SignedIn.CloneWarning = err == nil && out.Pending == nil && asserted.Update.CloneWarning
	return s.stepAnswered(ctx, c, ticket, &entry, access.MethodPasskey, out, err)
}
