package account

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"golang.org/x/text/unicode/norm"
)

// setCredentialTicket is stepTicket for a NextSetCredential step: a live
// NextSetCredential ticket, else access.ErrTokenInvalid. Each step checks that
// its own method is listed.
func (s *Service) setCredentialTicket(ctx context.Context, ticket masked.Secret, c Client) (opRules, pending, func(), error) {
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
// chosen password, written or, after a recovery code and under
// Rules.RequireSecondFactor with no kept factor proved, held unwritten in a
// NextEnrol sign-in. keepKeys is the person's choice after a link (ByLink), and nothing
// after a temporary password, whose issue ended the keys.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPassword(ctx context.Context, c Client, ticket, password masked.Secret, keepKeys bool) (LoginResult, error) {
	r, entry, release, err := s.setCredentialTicket(ctx, ticket, c)
	defer release()
	if err != nil {
		return LoginResult{}, err
	}
	if r.passwordRests(&entry.user) || !slices.Contains(entry.ticket.methods, access.MethodPassword) {
		return LoginResult{}, ErrPasswordOwnerOnly
	}
	entry.ticket.keepKeys = keepKeys
	password = masked.NewSecret(norm.NFC.String(password.Reveal()))
	var (
		hash  access.Hash
		drawn issuable
		code  masked.Secret // the one issued
	)
	out, err := s.signIn(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		credentialOnly: true,
		gate: admission{
			refusals: func() error { return checkPassword(r, entry.user.Username, password) },
			limit:    s.stepAttempt(ctx, c, &entry),
		},
		replaces: ticket,
		prepare: func(*ratelimit.Reservation) error {
			var prepErr error
			if hash, prepErr = s.chosenPassword(ctx, r, &entry, password); prepErr != nil || !entry.ticket.proved {
				return prepErr
			}
			drawn, prepErr = prepareRecoveryCode(func(code string) (access.Hash, error) { return s.hashes.derive(ctx, &entry.ticket, code) })
			return prepErr
		},
		in: func(tx Tx) (*access.User, error) { return s.setterIn(ctx, tx, r, &entry) },
		pend: func(tx Tx, _ *journal, u *access.User, _ error) (*pending, error, error) {
			if entry.ticket.recovered == (access.HashKey{}) && (!r.RequireSecondFactor || entry.ticket.proved) {
				return nil, nil, nil
			}
			return s.stagePassword(ctx, tx, r, &entry, u, hash)
		},
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			var writeErr error
			code, writeErr = s.replaceIn(ctx, tx, j, r, &entry, u, hash, &drawn)
			return writeErr
		},
	})
	if err == nil && out.CredentialSet != nil {
		out.CredentialSet.RecoveryCode = code
	}
	return s.setAnswered(ticket, &entry, out, err)
}

// replaceIn spends entry's ticket and writes hash as u's password inside tx.
// A u who passed a kept second factor may hold no recovery code: then drawn is
// issued and returned.
func (s *Service) replaceIn(ctx context.Context, tx Tx, j *journal, r opRules, entry *pending, u *access.User, hash access.Hash, drawn *issuable) (masked.Secret, error) {
	actor := EventActor{UserID: u.ID}
	if err := s.spendTicketIn(ctx, tx, j, entry, u, actor); err != nil {
		return masked.Secret{}, err
	}
	if err := s.writeChosenIn(ctx, tx, j, u, hash, actor); err != nil || !entry.ticket.proved {
		return masked.Secret{}, err
	}
	return s.issueRecoveryIn(ctx, tx, j, r, u, drawn, actor)
}

// setterIn is ticketUserIn for a set-credential finish: a ticket that passed
// no second factor ends, as access.ErrTokenInvalid, once the rules or the
// user's credentials would ask for one, since the ticket is older than that.
func (s *Service) setterIn(ctx context.Context, tx Tx, r opRules, entry *pending) (*access.User, error) {
	u, err := s.ticketUserIn(ctx, tx, &r.Rules, entry)
	if err != nil || entry.ticket.proved || entry.ticket.recovered != (access.HashKey{}) {
		return u, err
	}
	next, err := s.temporaryNext(ctx, tx, r, u, entry.ticket.page)
	if err != nil {
		return nil, err
	}
	if next == NextSecondFactor {
		return nil, refuse(access.ErrTokenInvalid)
	}
	return u, nil
}

// chosenPassword is SetCredentialPassword's work on password, NFC-normalised
// (the text the hasher derives from, so a spelling that normalises to the
// temporary password is refused as it) and past the password rules: the
// temporary-password check, the breach lookup and the hash, a refusal
// keeping the ticket. Only a value in the one form the ticket's temporary
// password hash can match is verified against it, so no other password
// costs a second derivation.
func (s *Service) chosenPassword(ctx context.Context, r opRules, entry *pending, password masked.Secret) (access.Hash, error) {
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
// with the methods ticketMethods gives u at step 1's page, or its refusal.
func (s *Service) stagePassword(ctx context.Context, tx Tx, r opRules, entry *pending, u *access.User, hash access.Hash) (*pending, error, error) {
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, entry.ticket.page, NextEnrol, false)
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
// taken the old ticket's place (replaceTicket); access.ErrTokenInvalid drops
// the ticket, and any other refusal keeps it, so a retry decides the
// replacement's methods again.
func (s *Service) setAnswered(ticket masked.Secret, entry *pending, out LoginResult, err error) (LoginResult, error) {
	switch {
	case err == nil && out.Pending != nil:
		return out, nil
	case err == nil:
		s.pending.dropUser(entry.user.ID)
		s.pending.drop(ticket.Reveal())
		return out, nil
	case errors.Is(err, access.ErrTokenInvalid):
		s.pending.drop(ticket.Reveal())
	}
	return LoginResult{}, err
}

// SetCredentialPasskeyBegin starts registering a passkey for the
// NextSetCredential ticket names, at c's page origin; keepKeys is
// SetCredentialPassword's.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPasskeyBegin(ctx context.Context, c Client, ticket masked.Secret, keepKeys bool) (PendingCeremony, error) {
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
	id, live := s.pending.putOnTicket(ticket.Reveal(), purposeSetPasskey, pending{user: *u, ceremony: ceremony, ticketID: ticket, ticket: keeping(keepKeys)}, now)
	if !live {
		return PendingCeremony{}, access.ErrTokenInvalid
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// keeping is a ticket that holds keepKeys alone, for the ceremony to carry it.
func keeping(keepKeys bool) ticket { return ticket{keepKeys: keepKeys} }

// SetCredentialPasskeyFinish completes the NextSetCredential step
// ceremonyID's ticket names by registering the passkey in body, with no
// session, under either setting of Rules.RequireSecondFactor, since a
// passkey meets it.
// docs/configuration.md "Pending sign-ins" says what each answer leaves of
// the ticket.
func (s *Service) SetCredentialPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (CredentialSet, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return CredentialSet{}, err // before the take: a plain retry keeps the ceremony for its secure one
	}
	cer, entry, found, release, err := s.ceremonyTicket(ctx, &r.Rules, ceremonyID, purposeSetPasskey)
	defer release()
	switch {
	case err != nil:
		return CredentialSet{}, err
	case !awaits(&entry, found, NextSetCredential, access.MethodPasskey), entry.user.ID != cer.user.ID:
		return CredentialSet{}, access.ErrTokenInvalid
	}
	ticket := cer.ticketID
	entry.ticket.keepKeys = cer.ticket.keepKeys
	set, on := r.passkeyOps()
	if !on {
		return CredentialSet{}, ErrPasskeysUnavailable
	}
	var cred access.PasskeyCredential
	out, signErr := s.signIn(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		credentialOnly: true,
		gate:           admission{limit: s.stepAttempt(ctx, c, &entry)},
		prepare: func(*ratelimit.Reservation) error {
			var regErr error
			cred, regErr = set.FinishRegistration(&cer.user, cer.ceremony, body, s.now())
			return regErr
		},
		in: func(tx Tx) (*access.User, error) {
			u, userErr := s.setterIn(ctx, tx, r, &entry)
			return passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, userErr)
		},
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			actor, had := EventActor{UserID: u.ID}, !u.PasswordHash.IsZero()
			if spendErr := s.spendTicketIn(ctx, tx, j, &entry, u, actor); spendErr != nil {
				return spendErr
			}
			if had && u.PasswordHash.IsZero() { // a link's: a temporary password's issue took it
				j.add(Event{Kind: EventPasswordRemoved, At: s.now(), UserID: u.ID, Method: access.MethodPassword, Actor: actor})
			}
			if spendErr := s.spendRecoveryIn(ctx, tx, j, &entry, u, actor); spendErr != nil {
				return spendErr
			}
			pk, addErr := s.addPasskey(ctx, tx, &set, u, &cred, ErrDuplicateCredential)
			if addErr != nil {
				return addErr
			}
			j.add(Event{Kind: EventPasskeyAdded, At: pk.CreatedAt, UserID: u.ID, PasskeyID: pk.ID, Actor: actor})
			return nil
		},
	})
	answered, err := s.setAnswered(ticket, &entry, out, signErr)
	if err != nil {
		return CredentialSet{}, err
	}
	return *answered.CredentialSet, nil
}
