package account

import (
	"context"

	"github.com/cplieger/access"
)

// lockName waits for canonical's name lock (Service.names) until ctx ends,
// which answers ctx.Err(); unlock releases it.
func (s *Service) lockName(ctx context.Context, canonical string) (unlock func(), err error) {
	if s.hooks.nameLockWait != nil {
		s.hooks.nameLockWait(ctx, canonical)
	}
	return s.names.Lock(ctx, canonical)
}

// liveTemporaryIn is the head of every write after a temporary password
// verified, step 1's and the admin link's: it goes on only while userID is
// stored and enabled and its record is live and holds the verified hash,
// else it answers ErrInvalidCredentials and writes nothing. It returns the
// user and the record as stored.
func (s *Service) liveTemporaryIn(ctx context.Context, tx Tx, userID int64, verified access.Hash) (*access.User, access.TemporaryPassword, error) {
	u, found, err := tx.UserByID(ctx, userID)
	switch {
	case err != nil:
		return nil, access.TemporaryPassword{}, err
	case !found || !u.Enabled:
		return nil, access.TemporaryPassword{}, refuse(ErrInvalidCredentials)
	}
	rec, held, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return nil, access.TemporaryPassword{}, err
	case !held || !rec.ExpiresAt.After(s.now()) || !rec.Hash.Equal(verified):
		return nil, access.TemporaryPassword{}, refuse(ErrInvalidCredentials)
	}
	return u, rec, nil
}

// pendTemporary is step 1's decision, in its success Update, for u whose
// temporary password rec verified. full, the refusal of the ticket's place,
// is answered on a secure c before the spend; over plain HTTP plainBurns
// decides whether the secret is cancelled. A wrong-secret answer commits only
// the deletion it makes, none on a secure request the mode refuses. Every
// deletion on a plain c journals EventTemporaryPasswordUsed, and a refusal
// that makes one is recorded on a (passwordAttempt.burned). reenabled is
// resetFailures' answer.
func (s *Service) pendTemporary(ctx context.Context, tx Tx, j *journal, r opRules, c Client, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword, full error) (entry *pending, refused error, reenabled bool, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	modeRefused, err := refusedDormant(ctx, tx, u, rec)
	if err != nil {
		return nil, nil, false, err
	}
	current, err := s.temporaryIssuerCurrent(ctx, tx, rec, u)
	switch {
	case err != nil:
		return nil, nil, false, err
	case modeRefused && c.Secure:
		return nil, nil, false, refuse(ErrInvalidCredentials)
	case !current && c.Secure:
		return nil, ErrInvalidCredentials, false, tx.DeleteTemporaryPassword(ctx, u.ID)
	case !current, modeRefused:
		return nil, a.burned(ErrInvalidCredentials, false), false, s.useTemporaryIn(ctx, tx, j, a, u, rec)
	}
	if reenabled, err = resetFailures(ctx, tx, a.ref, a.lockedAt); err != nil {
		return nil, nil, false, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, NextSetCredential, ticketMint{secure: c.Secure})
	switch {
	case err != nil:
		return nil, nil, false, err
	case !c.Secure && plainBurns(&r.Rules, refused, full):
		return nil, a.burned(ErrTemporaryPasswordExposed, true), reenabled, s.useTemporaryIn(ctx, tx, j, a, u, rec)
	case refused != nil:
		return nil, refused, reenabled, nil
	case full != nil:
		return nil, full, reenabled, nil
	}
	if err := s.useTemporaryIn(ctx, tx, j, a, u, rec); err != nil {
		return nil, nil, false, err
	}
	t := ticket{next: NextSetCredential, methods: methods, digest: u.PasswordHash.Key(), temporary: rec.Hash, generation: u.RecoveryGeneration, secure: c.Secure}
	return &pending{user: *u, ticket: t}, nil, reenabled, nil
}

// refusedDormant reports whether step 1 refuses u's temporary password rec as
// a dormant user's: the stored mode keeps u dormant, or rec is Dormant, an
// issue whose one use is the admin link.
func refusedDormant(ctx context.Context, tx Tx, u *access.User, rec *access.TemporaryPassword) (bool, error) {
	mode, err := storedMode(ctx, tx)
	return err == nil && (mode.dormantFor(u) || rec.Dormant), err
}

// plainBurns reports whether a plain step 1 whose temporary password
// verified cancels it, since the secret crossed in clear and its next step
// cannot follow there: temporaryStepNeedsHTTPS, a ticket refused over plain
// HTTP (refused), or no pending place free for that ticket (full).
func plainBurns(r *Rules, refused, full error) bool {
	return refused != nil || full != nil || temporaryStepNeedsHTTPS(r)
}

// useTemporaryIn deletes u's temporary password rec, which a's step 1
// spent or burned, and journals EventTemporaryPasswordUsed, over plain HTTP
// as the entry of a's owed cancellation (journal.addOwed); its commit drops
// that cancellation.
func (s *Service) useTemporaryIn(ctx context.Context, tx Tx, j *journal, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword) error {
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	hash := rec.Hash
	j.afterCommit(func() { s.owed.dropIf(u.ID, hash) })
	if a.owing.hash.IsZero() {
		j.add(Event{Kind: EventTemporaryPasswordUsed, At: s.now(), UserID: u.ID})
		return nil
	}
	j.addOwed(Event{Kind: EventTemporaryPasswordUsed, At: a.owing.at, UserID: u.ID, Plain: true}, &a.owing)
	return nil
}

// temporaryIssuerCurrent re-runs, inside tx, every check the issue of rec
// for target ran: an out-of-band issue passes; a user's must still be an
// enabled user the Policy and the owner protections allow
// OpSetTemporaryPassword on target; a key's must still pass tokenIssuer.
// false is a refused issuer; err is the store's.
func (s *Service) temporaryIssuerCurrent(ctx context.Context, tx Tx, rec *access.TemporaryPassword, target *access.User) (bool, error) {
	if rec.IssuedByUser == 0 && rec.IssuedByKey == 0 {
		return true, nil
	}
	_, _, users, err := targetIn(ctx, tx, target.ID)
	if err != nil {
		return false, err
	}
	d := Decision{Op: OpSetTemporaryPassword, Target: target, Users: users}
	if rec.IssuedByKey != 0 {
		_, current, keyErr := s.tokenIssuer(ctx, tx, rec.IssuedByKey, d, target.Role)
		return current, keyErr
	}
	issuer, found, err := tx.UserByID(ctx, rec.IssuedByUser)
	if err != nil || !found || !issuer.Enabled {
		return false, err
	}
	d.Actor = As(access.Principal{User: issuer})
	return s.authorizeOwned(ctx, &d) == nil, nil
}
