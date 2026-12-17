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

// stepTicket is the head of every second step: the Rules, then
// access.ErrHTTPSRequired for a plain c, then ticket's pending sign-in read
// without removing it. A password's ticket under Rules.DisablePasswordLogin
// is dropped, as access.ErrTokenInvalid. found is false for no live ticket,
// which each step answers itself.
func (s *Service) stepTicket(ticket access.Secret, c Client) (r opRules, entry pending, found bool, err error) { //nolint:gocritic // hugeParam: the request's Client
	if r, err = s.beginOver(c.Secure); err != nil {
		return opRules{}, pending{}, false, err
	}
	entry, found, err = s.ticketUnder(&r, ticket)
	return r, entry, found, err
}

// ticketUnder is stepTicket's ticket read under r, the rules the step
// already read, as a ceremony's finish reads them before its take.
func (s *Service) ticketUnder(r *opRules, ticket access.Secret) (entry pending, found bool, err error) {
	entry, found = s.pending.peekTicket(ticket.Reveal(), s.now())
	if found && r.DisablePasswordLogin && entry.byPassword() {
		s.pending.drop(ticket.Reveal())
		return pending{}, false, access.ErrTokenInvalid
	}
	return entry, found, nil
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

// lists reports whether entry is a live NextSecondFactor ticket listing m.
func lists(entry *pending, found bool, m access.Method) bool {
	return found && entry.ticket.next == NextSecondFactor && slices.Contains(entry.ticket.methods, m)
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
// ticket's user (accountKey) and the request's device cookie as admits
// passes it.
func (s *Service) stepAttempt(c Client, entry *pending) func() (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	return func() (*ratelimit.Reservation, error) {
		return s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP()), Account: accountKey(&entry.user), Device: s.admits(entry, c.Device)})
	}
}

// trustedDevice is the cookie res trusted, for res an Attempt on c.Device
// or on none: c.Device, else the zero Secret.
func trustedDevice(res *ratelimit.Reservation, c Client) access.Secret { //nolint:gocritic // hugeParam: the request's Client
	if !res.Trusted() {
		return access.Secret{}
	}
	return c.Device
}

// admits is presented when it seals the device whose cookie entry's step 1
// trusted, for entry's user (ratelimit.Limiter.SameDevice), else the zero
// Secret: a cookie sealed again for that device since keeps step 1's trust,
// and a cookie of another device, or one where step 1 trusted none, counts
// as none.
func (s *Service) admits(entry *pending, presented access.Secret) access.Secret {
	if !s.limiter.SameDevice(accountKey(&entry.user), entry.ticket.device, presented) {
		return access.Secret{}
	}
	return presented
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
	r, entry, found, err := s.stepTicket(ticket, c)
	switch {
	case err != nil:
		return LoginResult{}, err
	case !s.totpOn(r):
		return LoginResult{}, ErrTOTPDisabled
	case !lists(&entry, found, access.MethodTOTP):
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
			ch = s.newCodeCheck(res, &entry.user, code)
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
// sign-in ticket names, at c's page origin, limited to the user's passkeys under the
// relying party's ID. Its refusals: stepTicket's; no live ticket listing
// passkey, access.ErrTokenInvalid; passkeys off
// ErrPasskeysUnavailable; c's IP request limit; a user ticketUserIn no
// longer passes, access.ErrTokenInvalid ending the ticket; no passkey under
// the relying party's ID, access.ErrTokenInvalid; its *access.OriginError.
func (s *Service) SecondFactorPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, found, err := s.stepTicket(ticket, c)
	if err != nil {
		return PendingCeremony{}, err
	}
	if !lists(&entry, found, access.MethodPasskey) {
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
// ticket names with the passkey assertion in body: a MethodPassword session
// whose AuthTime is the challenge's issuance, CloneWarning the passkey's
// warning as its custody update stored it. A plain c is
// access.ErrHTTPSRequired before the take; an unknown, spent or expired
// ceremony is access.ErrCeremonyInvalid; then stepTicket's refusals, a
// ticket gone access.ErrTokenInvalid, the limiter's, and the assertion's,
// which keep the ticket, the first journalling EventSecondFactorFailed.
func (s *Service) SecondFactorPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, ok := s.pending.take(ceremonyID, purposeSecondFactor, s.now())
	if !ok {
		return LoginResult{}, access.ErrCeremonyInvalid
	}
	ticket := cer.ticketID
	entry, found, err := s.ticketUnder(&r, ticket)
	switch {
	case err != nil:
		return LoginResult{}, err
	case !lists(&entry, found, access.MethodPasskey) || entry.user.ID != cer.user.ID:
		return LoginResult{}, access.ErrTokenInvalid
	}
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
