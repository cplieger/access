package account

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/ratelimit"
	"golang.org/x/text/unicode/norm"
)

// setCredentialTicket is stepTicket for a NextSetCredential step: a live
// NextSetCredential ticket, else access.ErrTokenInvalid. Each step checks
// its own method is listed.
func (s *Service) setCredentialTicket(ctx context.Context, ticket access.Secret, c Client) (opRules, pending, func(), error) { //nolint:gocritic // hugeParam: the request's Client
	r, entry, found, release, err := s.stepTicket(ctx, ticket, c)
	switch {
	case err != nil:
		return opRules{}, pending{}, release, err
	case !found || entry.ticket.next != NextSetCredential:
		return opRules{}, pending{}, release, access.ErrTokenInvalid
	}
	return r, entry, release, nil
}

// SetCredentialPassword completes ticket's NextSetCredential step with a
// chosen password while the rules allow u a password sign-in
// (Rules.MethodUsable asked in its Update, else ErrPasswordLoginDisabled):
// written as a MethodPassword sign-in or, under Rules.RequireSecondFactor,
// held unwritten in a NextEnrol sign-in.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPassword(ctx context.Context, c Client, ticket, password access.Secret) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, entry, release, err := s.setCredentialTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return LoginResult{}, err
	}
	if r.DisablePasswordLogin || !slices.Contains(entry.ticket.methods, access.MethodPassword) {
		return LoginResult{}, ErrPasswordLoginDisabled
	}
	password = access.NewSecret(norm.NFC.String(password.Reveal()))
	var hash access.Hash
	out, err := s.signIn(ctx, &box, r, c, &sessionOp{
		method:   access.MethodPassword,
		finishes: ticket,
		gate: admission{
			refusals: func() error { return checkPassword(r, entry.user.Username, password) },
			limit:    s.stepAttempt(ctx, c, &entry),
		},
		replaces: ticket,
		prepare: func(*ratelimit.Reservation) error {
			var prepErr error
			hash, prepErr = s.chosenPassword(ctx, r, &entry, password)
			return prepErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) { return ticketUserIn(ctx, tx, &entry) },
		pend: func(ctx context.Context, tx Tx, _ *journal, u *access.User) (*pending, error, error) {
			switch {
			case !methodUsable(ctx, tx, r.Rules, u, access.MethodPassword):
				return nil, ErrPasswordLoginDisabled, nil
			case !r.RequireSecondFactor:
				return nil, nil, nil
			}
			return s.stagePassword(ctx, tx, r, &entry, u, hash)
		},
		bind: func(ctx context.Context, tx Tx, j *journal, u *access.User, sess *access.Session) error {
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			return s.writeChosenIn(ctx, tx, j, u, hash, boundBy(u, sess))
		},
	})
	return s.setAnswered(ticket, out, err)
}

// chosenPassword is SetCredentialPassword's work on password, NFC-normalised
// (the text the hasher derives from, so a spelling that normalises to the
// admin code is refused as it) and past the password rules: the admin-code
// check, the breach lookup and the hash, a refusal keeping the ticket. A
// value that reads as an admin code (admincode.Parse) whose digest equals
// the ticket's code, compared in constant time with no hash, is
// access.PasswordIsAdminCode, since whoever read the code on its out-of-band
// channel would hold the password.
func (s *Service) chosenPassword(ctx context.Context, r opRules, entry *pending, password access.Secret) (access.Hash, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if d, ok := admincode.Parse(password.Reveal()); ok && entry.ticket.code != (admincode.Digest{}) && subtle.ConstantTimeCompare(d[:], entry.ticket.code[:]) == 1 {
		return access.Hash{}, &access.PasswordError{Reason: access.PasswordIsAdminCode}
	}
	if err := s.checkBreach(ctx, r, password, s.accountLookup(ratelimit.UserKey(entry.user.ID))); err != nil {
		return access.Hash{}, err
	}
	return s.hashes.derive(ctx, &entry.ticket, password.Reveal())
}

// stagePassword is SetCredentialPassword's replacement under the rule,
// inside its Update: a NextEnrol ticket of entry's origin holding hash,
// with the methods ticketMethods gives u at step 1's page, or its refusal.
func (s *Service) stagePassword(ctx context.Context, tx Tx, r opRules, entry *pending, u *access.User, hash access.Hash) (*pending, error, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, entry.ticket.page, NextEnrol, false)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	next := *entry
	next.user = *u
	next.ticket.next, next.ticket.methods, next.ticket.staged, next.ticket.failed = NextEnrol, methods, hash, false
	return &next, nil, nil
}

// writeChosenIn writes hash as u's password inside tx, ending the password's
// locks (rebindIn), and journals EventPasswordSet by actor.
func (s *Service) writeChosenIn(ctx context.Context, tx Tx, j *journal, u *access.User, hash access.Hash, actor EventActor) error {
	u.PasswordHash, u.UpdatedAt = hash, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := s.rebindIn(ctx, tx, j, u, access.MethodPassword, actor); err != nil {
		return err
	}
	j.add(Event{Kind: EventPasswordSet, At: s.now(), UserID: u.ID, Method: access.MethodPassword, Actor: actor})
	return nil
}

// writeStagedIn is a staged ticket's password write inside its enrolment
// finish's Update, before the factor's, so the issue rule sees it; nothing
// for a ticket SetCredentialPassword did not stage.
func (s *Service) writeStagedIn(ctx context.Context, tx Tx, j *journal, entry *pending, u *access.User, actor EventActor) error {
	if entry.ticket.staged.IsZero() {
		return nil
	}
	return s.writeChosenIn(ctx, tx, j, u, entry.ticket.staged, actor)
}

// setAnswered settles a NextSetCredential step's refusal in the cache (a
// sign-in's write, or one that may have been published (storage rule 10),
// ended the user's tickets, sessionOp.finishes, and a replacement has
// taken the old ticket's place, replaceTicket):
// access.ErrTokenInvalid drops the ticket, and any other refusal keeps it,
// so a retry decides the replacement's methods again.
func (s *Service) setAnswered(ticket access.Secret, out LoginResult, err error) (LoginResult, error) { //nolint:gocritic // hugeParam: the step's own result
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, access.ErrTokenInvalid):
		s.pending.drop(ticket.Reveal())
	}
	return LoginResult{}, err
}

// SetCredentialPasskeyBegin starts registering a passkey for the
// NextSetCredential ticket names, at c's page origin.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, release, err := s.setCredentialTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return PendingCeremony{}, err
	case !slices.Contains(entry.ticket.methods, access.MethodPasskey):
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
	id, live := s.pending.putOnTicket(ticket.Reveal(), purposeSetPasskey, pending{user: *u, ceremony: ceremony, ticketID: ticket}, now)
	if !live {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// SetCredentialPasskeyFinish completes the NextSetCredential step
// ceremonyID's ticket names by registering the passkey in body, signing in
// with a MethodPasskey session that counts as both factors, under either
// setting of Rules.RequireSecondFactor.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (SignedIn, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return SignedIn{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, entry, found, release, err := s.ceremonyTicket(ctx, &r, ceremonyID, purposeSetPasskey)
	defer release()
	switch {
	case err != nil:
		return SignedIn{}, err
	case !awaits(&entry, found, NextSetCredential, access.MethodPasskey), entry.user.ID != cer.user.ID:
		return SignedIn{}, access.ErrTokenInvalid
	}
	ticket := cer.ticketID
	set, on := r.passkeyOps()
	if !on {
		return SignedIn{}, ErrPasskeysUnavailable
	}
	var cred access.PasskeyCredential
	out, signErr := s.signIn(ctx, &box, r, c, &sessionOp{
		method:      access.MethodPasskey,
		multiFactor: true,
		finishes:    ticket,
		gate:        admission{limit: s.stepAttempt(ctx, c, &entry)},
		prepare: func(*ratelimit.Reservation) error {
			var regErr error
			cred, regErr = set.FinishRegistration(&cer.user, cer.ceremony, body, s.now())
			return regErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			u, userErr := ticketUserIn(ctx, tx, &entry)
			return passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, userErr)
		},
		fill: func(sess *access.Session) { sess.AuthTime = proofTime(cer.ceremony.Issued(), sess.CreatedAt) },
		bind: func(ctx context.Context, tx Tx, j *journal, u *access.User, sess *access.Session) error {
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			pk, addErr := s.addPasskey(ctx, tx, &set, u.ID, &cred, ErrDuplicateCredential)
			if addErr != nil {
				return addErr
			}
			j.add(Event{Kind: EventPasskeyAdded, At: pk.CreatedAt, UserID: u.ID, PasskeyID: pk.ID, Actor: boundBy(u, sess)})
			return nil
		},
	})
	answered, err := s.setAnswered(ticket, out, signErr)
	return answered.SignedIn, err
}
