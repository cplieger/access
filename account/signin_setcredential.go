package account

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"golang.org/x/text/unicode/norm"
)

// setCredentialTicket is the head of every NextSetCredential step:
// stepTicket under rule, then a live NextSetCredential ticket (else
// access.ErrTokenInvalid), with ticketUnder's release. Each step checks its
// own method is listed.
func (s *Service) setCredentialTicket(ctx context.Context, ticket access.Secret, c Client) (opRules, pending, func(), error) { //nolint:gocritic // hugeParam: the request's Client
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return opRules{}, pending{}, func() {}, err
	}
	entry, release, err := s.setCredentialEntry(ctx, &r, ticket)
	return r, entry, release, err
}

// setCredentialEntry is setCredentialTicket's ticket read under r, the
// rules the step already read.
func (s *Service) setCredentialEntry(ctx context.Context, r *opRules, ticket access.Secret) (pending, func(), error) {
	entry, found, release, err := s.ticketUnder(ctx, r, ticket)
	switch {
	case err != nil:
		return pending{}, release, err
	case !found || entry.ticket.next != NextSetCredential:
		return pending{}, release, access.ErrTokenInvalid
	}
	return entry, release, nil
}

// SetCredentialPassword completes ticket's NextSetCredential step with a chosen
// password, written or, under Rules.RequireSecondFactor, held unwritten in a
// NextEnrol sign-in that replaces the ticket. Refusals, in order: stepTicket's;
// no live NextSetCredential ticket, access.ErrTokenInvalid; password not listed
// or sign-in off, ErrPasswordLoginDisabled; the password rules'
// *access.PasswordError; the limiter's; PasswordIsTemporary and the breach
// lookup's, these keeping the ticket; the hasher's; a user it no longer signs
// in, or replaceTicket's, ending it.
func (s *Service) SetCredentialPassword(ctx context.Context, c Client, ticket, password access.Secret) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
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
	out, err := s.signIn(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		credentialOnly: true,
		gate: admission{
			refusals: func() error { return checkPassword(r, entry.user.Username, password) },
			limit:    s.stepAttempt(c, &entry),
		},
		replaces: ticket,
		prepare: func(*ratelimit.Reservation) error {
			var prepErr error
			hash, prepErr = s.chosenPassword(ctx, r, &entry, password)
			return prepErr
		},
		in: func(tx Tx) (*access.User, error) { return s.ticketUserIn(ctx, tx, &entry) },
		pend: func(tx Tx, _ *journal, u *access.User, _ error) (*pending, error, error) {
			if !r.RequireSecondFactor {
				return nil, nil, nil
			}
			return s.stagePassword(ctx, tx, r, pageOrigin(c), &entry, u, hash)
		},
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			return s.writeChosenIn(ctx, tx, j, u, hash, EventActor{UserID: u.ID})
		},
	})
	return s.setAnswered(ticket, &entry, out, err)
}

// chosenPassword is SetCredentialPassword's work on password, NFC-normalised
// (the text the hasher derives from, so a spelling that normalises to the
// temporary password is refused as it) and past the password rules: the
// temporary-password check, the breach lookup and the hash, a refusal
// keeping the ticket. Only a value in the one form the ticket's temporary
// password hash can match is verified against it, so no other password
// costs a second derivation.
func (s *Service) chosenPassword(ctx context.Context, r opRules, entry *pending, password access.Secret) (access.Hash, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if canonical, ok := temporaryPasswordForm(password.Reveal()); ok && !entry.ticket.temporary.IsZero() {
		permit, err := s.hashes.backed(ctx, &entry.ticket)
		if err != nil {
			return access.Hash{}, err
		}
		same, _, err := permit.Verify(canonical, entry.ticket.temporary)
		switch {
		case err != nil:
			return access.Hash{}, err
		case same:
			return access.Hash{}, &access.PasswordError{Reason: access.PasswordIsTemporary}
		}
	}
	if err := s.checkBreach(ctx, r, password, s.accountLookup(ratelimit.UserKey(entry.user.ID))); err != nil {
		return access.Hash{}, err
	}
	return s.hashes.derive(ctx, &entry.ticket, password.Reveal())
}

// stagePassword is SetCredentialPassword's replacement under the rule,
// inside its Update: a NextEnrol ticket of entry's origin holding hash,
// with the methods ticketMethods gives u, or its refusal.
func (s *Service) stagePassword(ctx context.Context, tx Tx, r opRules, page access.Origin, entry *pending, u *access.User, hash access.Hash) (*pending, error, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, page, NextEnrol, false)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	next := *entry
	next.user = *u
	next.ticket.next, next.ticket.methods, next.ticket.staged, next.ticket.failed = NextEnrol, methods, hash, false
	return &next, nil, nil
}

// writeChosenIn writes hash as u's password inside tx, deleting any
// temporary password and ending the password's locks (rebindIn), and
// journals EventPasswordSet by actor.
func (s *Service) writeChosenIn(ctx context.Context, tx Tx, j *journal, u *access.User, hash access.Hash, actor EventActor) error {
	u.PasswordHash, u.UpdatedAt = hash, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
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

// setAnswered settles a NextSetCredential step's answer in the cache: a
// written credential drops the user's tickets; a replacement has already
// taken the old ticket's place (replaceTicket); a refusal no retry of the
// ticket can pass (access.ErrTokenInvalid, an empty enrolment set, a
// transport the replacement refuses) drops it.
func (s *Service) setAnswered(ticket access.Secret, entry *pending, out LoginResult, err error) (LoginResult, error) { //nolint:gocritic // hugeParam: the step's own result
	switch {
	case err == nil && out.Pending != nil:
		return out, nil
	case err == nil:
		s.pending.dropUser(entry.user.ID)
		s.pending.drop(ticket.Reveal())
		return out, nil
	case errors.Is(err, access.ErrTokenInvalid), errors.Is(err, ErrNoUsableMethod), errors.Is(err, access.ErrHTTPSRequired):
		s.pending.drop(ticket.Reveal())
	}
	return LoginResult{}, err
}

// SetCredentialPasskeyBegin starts registering a passkey for the
// NextSetCredential ticket names, at c's page origin. Its refusals: stepTicket's;
// no live ticket listing passkey,
// access.ErrTokenInvalid; passkeys off ErrPasskeysUnavailable; c's IP request
// limit; a user the ticket no longer signs in, access.ErrTokenInvalid; the
// relying party's *access.OriginError.
func (s *Service) SetCredentialPasskeyBegin(ctx context.Context, c Client, ticket access.Secret) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, entry, release, err := s.setCredentialTicket(ctx, ticket, c)
	defer release()
	switch {
	case err != nil:
		return PendingCeremony{}, err
	case !slices.Contains(entry.ticket.methods, access.MethodPasskey):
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
// ceremonyID's ticket names by registering the passkey in body, with no
// session, under either setting of Rules.RequireSecondFactor, since a
// passkey meets it. A plain c is access.ErrHTTPSRequired before the take;
// an unknown, spent or expired ceremony is access.ErrCeremonyInvalid; then
// SetCredentialPasskeyBegin's ticket refusals, the limiter's, the
// registration's, ErrDuplicateCredential, and a user the ticket no longer
// signs in, ending it.
func (s *Service) SetCredentialPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (CredentialSet, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return CredentialSet{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, ok := s.pending.take(ceremonyID, purposeSetPasskey, s.now())
	if !ok {
		return CredentialSet{}, access.ErrCeremonyInvalid
	}
	ticket := cer.ticketID
	entry, release, err := s.setCredentialEntry(ctx, &r, ticket)
	defer release()
	switch {
	case err != nil:
		return CredentialSet{}, err
	case !slices.Contains(entry.ticket.methods, access.MethodPasskey), entry.user.ID != cer.user.ID:
		return CredentialSet{}, access.ErrTokenInvalid
	}
	set, on := r.passkeyOps()
	if !on {
		return CredentialSet{}, ErrPasskeysUnavailable
	}
	var cred access.PasskeyCredential
	out, signErr := s.signIn(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		credentialOnly: true,
		gate:           admission{limit: s.stepAttempt(c, &entry)},
		prepare: func(*ratelimit.Reservation) error {
			var regErr error
			cred, regErr = set.FinishRegistration(&cer.user, cer.ceremony, body, s.now())
			return regErr
		},
		in: func(tx Tx) (*access.User, error) { return s.ticketUserIn(ctx, tx, &entry) },
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			if spendErr := s.spendTicketIn(ctx, tx, &entry, u); spendErr != nil {
				return spendErr
			}
			pk, addErr := s.addPasskey(ctx, tx, &set, u.ID, &cred, ErrDuplicateCredential)
			if addErr != nil {
				return addErr
			}
			j.add(Event{Kind: EventPasskeyAdded, At: pk.CreatedAt, UserID: u.ID, PasskeyID: pk.ID, Actor: EventActor{UserID: u.ID}})
			return nil
		},
	})
	answered, err := s.setAnswered(ticket, &entry, out, signErr)
	if err != nil {
		return CredentialSet{}, err
	}
	return *answered.CredentialSet, nil
}
