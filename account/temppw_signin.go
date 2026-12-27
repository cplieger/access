package account

import (
	"context"
	"slices"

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
// temporary password rec verified: a dormant user's is refused as a wrong
// secret, committing nothing; else the spend into a ticket of
// temporaryNext's step, which only a held place allows: full is the refusal
// of that place's reservation, answered before the spend. reenabled is
// resetFailures' answer.
func (s *Service) pendTemporary(ctx context.Context, tx Tx, j *journal, r opRules, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword, full error) (entry *pending, refused error, reenabled bool, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	modeRefused, err := refusedDormant(ctx, tx, u, rec)
	switch {
	case err != nil:
		return nil, nil, false, err
	case modeRefused:
		return nil, nil, false, refuse(ErrInvalidCredentials)
	}
	if reenabled, err = resetFailures(ctx, tx, a.ref, a.lockedAt); err != nil {
		return nil, nil, false, err
	}
	next, err := s.temporaryNext(ctx, tx, r, u, rec)
	if err != nil {
		return nil, nil, false, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, next, false)
	switch {
	case err != nil:
		return nil, nil, false, err
	case refused != nil:
		return nil, refused, reenabled, nil
	case full != nil:
		return nil, full, reenabled, nil
	}
	if err := s.useTemporaryIn(ctx, tx, j, u); err != nil {
		return nil, nil, false, err
	}
	t := ticket{next: next, methods: methods, digest: u.PasswordHash.Key(), temporary: rec.Hash, generation: u.RecoveryGeneration}
	return &pending{user: *u, ticket: t}, nil, reenabled, nil
}

// temporaryNext is the step u's temporary password rec opens: after a
// KeepSecondFactor issue, the second factor a password sign-in asks while u
// holds one (TOTP, or under the rule any of appMethods' set), on any device;
// else NextSetCredential. An ordinary issue keeps passkeys for a lost
// device, so only the record's mark asks them.
func (s *Service) temporaryNext(ctx context.Context, tx Tx, r opRules, u *access.User, rec *access.TemporaryPassword) (Next, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !rec.KeepSecondFactor {
		return NextSetCredential, nil
	}
	held, err := s.appMethods(ctx, tx, r, u, NextSecondFactor)
	if err != nil {
		return "", err
	}
	if slices.Contains(held, access.MethodTOTP) || r.RequireSecondFactor && len(held) > 0 {
		return NextSecondFactor, nil
	}
	return NextSetCredential, nil
}

// afterFactorIn is a temporary password's ticket after its second factor
// passed, inside that step's Update: a proved NextSetCredential in its place,
// or its refusal; nothing for a password's ticket, whose step signs in.
func (s *Service) afterFactorIn(ctx context.Context, tx Tx, r opRules, entry *pending, u *access.User) (*pending, error, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if entry.ticket.temporary.IsZero() {
		return nil, nil, nil
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, NextSetCredential, false)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	next := *entry
	next.user = *u
	next.ticket.next, next.ticket.methods, next.ticket.proved, next.ticket.failed = NextSetCredential, methods, true, false
	return &next, nil, nil
}

// refusedDormant reports whether step 1 refuses u's temporary password rec as
// a dormant user's: the stored mode keeps u dormant, or rec is Dormant, an
// issue whose one use is the admin link.
func refusedDormant(ctx context.Context, tx Tx, u *access.User, rec *access.TemporaryPassword) (bool, error) {
	mode, err := storedMode(ctx, tx)
	return err == nil && (mode.dormantFor(u) || rec.Dormant), err
}

// useTemporaryIn deletes u's temporary password, which a step spent, and
// journals EventTemporaryPasswordUsed.
func (s *Service) useTemporaryIn(ctx context.Context, tx Tx, j *journal, u *access.User) error {
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	j.add(Event{Kind: EventTemporaryPasswordUsed, At: s.now(), UserID: u.ID})
	return nil
}
