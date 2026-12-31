package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/urlform"
)

// lockAccount waits for the lock of the account whose failure records are
// named name (failureName: a user's ID, or a name no user holds) until ctx
// ends, which answers ctx.Err(); unlock releases it.
func (s *Service) lockAccount(ctx context.Context, name string) (unlock func(), err error) {
	if s.hooks.nameLockWait != nil {
		s.hooks.nameLockWait(ctx, name)
	}
	return s.names.Lock(ctx, name)
}

// liveTemporaryIn is the head of every write after a temporary password
// verified, step 1's and the admin link's: it goes on only while userID is
// stored and enabled and its record may be used (temporaryIn) and holds the verified hash,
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
	rec, held, err := s.temporaryIn(ctx, tx, u)
	switch {
	case err != nil:
		return nil, access.TemporaryPassword{}, err
	case !held || !rec.Hash.Equal(verified):
		return nil, access.TemporaryPassword{}, refuse(ErrInvalidCredentials)
	}
	return u, rec, nil
}

// pendTemporary is step 1's decision, in its success Update, for u whose
// temporary password rec verified: a dormant user's is refused as a wrong
// secret, committing nothing; else the spend into a ticket of
// temporaryNext's step, which only a held place allows: full is the refusal of that
// place's reservation, answered before the spend. The ticket carries a's
// reservation's binding, as pendAt's does.
// reenabled is resetFailures' answer.
func (s *Service) pendTemporary(ctx context.Context, tx Tx, j *journal, r opRules, page urlform.Origin, a *passwordAttempt, u *access.User, rec *access.TemporaryPassword, full error) (entry *pending, refused error, reenabled bool, err error) {
	modeRefused, err := refusedDormant(ctx, tx, u, rec)
	switch {
	case err != nil:
		return nil, nil, false, err
	case modeRefused:
		return nil, nil, false, refuse(ErrInvalidCredentials)
	}
	if reenabled, err = resetFailures(ctx, tx, &a.tally, a.lockedAt); err != nil {
		return nil, nil, false, err
	}
	next, err := s.temporaryNext(ctx, tx, r, u, page)
	if err != nil {
		return nil, nil, false, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, page, next, false)
	switch {
	case err != nil:
		return nil, nil, false, err
	case refused != nil:
		return nil, refused, reenabled, nil
	case full != nil:
		return nil, full, reenabled, nil
	}
	if next == NextSecondFactor {
		ends, err := s.leadsNowhereIn(ctx, tx, r, u, page, methods, browserOf(a.res.Known()))
		if err != nil || ends {
			return nil, ErrNoUsableMethod, reenabled, err
		}
	}
	if err := s.useTemporaryIn(ctx, tx, j, u); err != nil {
		return nil, nil, false, err
	}
	t := ticket{next: next, methods: methods, digest: u.PasswordHash.Key(), temporary: rec.Hash, given: given{rec.GivenBy, rec.GivenUnder}, generation: u.RecoveryGeneration, binding: a.res.Binding(), page: page}
	return &pending{user: *u, ticket: t}, nil, reenabled, nil
}

// leadsNowhereIn reports whether a temporary password would be spent for
// nothing: methods, the second factors the ticket lists, hold none that u can
// pass in b, the browser of this sign-in, or page offers no credential to set
// after it, as where a password rests and no passkey works. A ticket keeps its
// methods, its page and its browser, so no other helps it later.
func (s *Service) leadsNowhereIn(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin, methods []access.Method, b browsers) (bool, error) {
	set, err := s.appMethods(ctx, tx, r, u, page, NextSetCredential)
	if err != nil || len(set) == 0 {
		return true, err
	}
	if slices.Contains(methods, access.MethodPasskey) {
		return false, nil
	}
	var gone []access.Method
	if !slices.Contains(methods, access.MethodRecoveryCode) {
		gone = append(gone, access.MethodRecoveryCode)
	}
	in, err := s.factorIn(ctx, tx, r, u, gone)
	return in&b == 0, err
}

// temporaryNext is the step u's temporary password, or a link by mail, opens at page:
// the second factor a password sign-in of u would ask, on any device, while u holds one,
// else NextSetCredential. A held passkey and a recovery code are asked whatever
// Rules.RequireSecondFactor says, since somebody else has the password, or the mailbox,
// too, and a passkey not offered at page is asked as well, which ticketMethods refuses, so no other address opens the
// account without it.
func (s *Service) temporaryNext(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin) (Next, error) {
	asks, err := s.asksSecondFactor(ctx, tx, r, u, page)
	if err == nil && !asks {
		var n int
		n, err = usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, credential{})
		asks = n > 0
	}
	if err == nil && !asks {
		var codes []access.Method
		codes, err = s.appMethods(ctx, tx, r, u, page, NextSecondFactor)
		asks = len(codes) > 0 // what is left is a recovery code
	}
	if err != nil {
		return "", err
	}
	if asks {
		return NextSecondFactor, nil
	}
	return NextSetCredential, nil
}

// keptFactorStuckIn reports whether u's sign-in with a temporary password
// asks for a second factor that u can never pass: an authenticator app and a
// recovery code each absent, locked in both trust contexts or unreadable, or a
// recovery code with no second factor to set up after it, and no usable passkey.
func (s *Service) keptFactorStuckIn(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	n, err := usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, credential{})
	if err != nil || n > 0 {
		return false, err
	}
	var gone []access.Method
	if !s.canEnrol(ctx, tx, r, u) {
		gone = append(gone, access.MethodRecoveryCode)
	}
	in, err := s.temporaryFactorIn(ctx, tx, r, u, gone)
	return in == 0, err
}

// temporaryWalks reports whether some browser, leaving out gone and with no
// passkey, gets u from a temporary password to the new credential: the password
// open and the second factor passed in the same one.
func (s *Service) temporaryWalks(ctx context.Context, tx Tx, r opRules, u *access.User, gone []access.Method) (bool, error) {
	password, err := s.unlockedIn(ctx, tx, u, access.MethodPassword)
	if err != nil {
		return false, err
	}
	factor, err := s.temporaryFactorIn(ctx, tx, r, u, gone)
	return password&factor != 0, err
}

// temporaryFactorIn is the browsers in which, leaving out gone and with no
// passkey, u passes the second step of a temporary password: both when no
// second factor is asked, else factorIn.
func (s *Service) temporaryFactorIn(ctx context.Context, tx Tx, r opRules, u *access.User, gone []access.Method) (browsers, error) {
	asked := false
	if !slices.Contains(gone, access.MethodTOTP) {
		held, err := usableTOTP(ctx, tx, r, u)
		if err != nil {
			return 0, err
		}
		asked = held
	}
	if !asked && !slices.Contains(gone, access.MethodRecoveryCode) {
		_, held, err := tx.RecoveryCodeByUserID(ctx, u.ID)
		if err != nil {
			return 0, err
		}
		asked = held
	}
	if !asked { // temporaryNext asks a held passkey too
		n, err := usablePasskeys(ctx, tx, r.Rules, r.rpID(), u, credential{})
		if err != nil {
			return 0, err
		}
		asked = n > 0
	}
	if !asked {
		return anyBrowser, nil
	}
	return s.factorIn(ctx, tx, r, u, gone)
}

// afterFactorIn is a recovery's ticket after its second factor
// passed, inside that step's change: a proved NextSetCredential in its place,
// or its refusal; nothing for a password's ticket, whose step signs in.
func (s *Service) afterFactorIn(ctx context.Context, tx Tx, r opRules, entry *pending, u *access.User) (*pending, error, error) {
	if !entry.ticket.recovers() {
		return nil, nil, nil
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, entry.ticket.page, NextSetCredential, false)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	next := *entry
	next.user = *u
	next.ticket.next, next.ticket.methods, next.ticket.proved, next.ticket.failed = NextSetCredential, methods, true, false
	next.ticket.stakes, err = s.stakesIn(ctx, tx, &entry.ticket, NextSetCredential, u)
	return &next, nil, err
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
