package account

import (
	"context"
	"crypto/subtle"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"golang.org/x/text/unicode/norm"
)

// SetPassword sets p's own password, for a full session within RecentAuth
// (plain c or p: access.ErrHTTPSRequired; a dormant user: ErrSSOOnly). A held
// password must be given as current, counted like StepUpPassword (zero:
// ErrCurrentPasswordRequired before any limiter call; equal in NFC: a
// PasswordUnchanged refusal, counting nothing); the breach lookup runs after
// the password rules, and for a held password only once current verified. One
// Update writes the hash, ends its locks, rotates p's session and ends the
// user's others; a first password also issues a recovery code.
func (s *Service) SetPassword(ctx context.Context, c Client, p access.Principal, current, password access.Secret) (PasswordSet, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, sess, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return PasswordSet{}, err
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return PasswordSet{}, err
	}
	if modeErr := s.localAllowed(ctx, u); modeErr != nil {
		return PasswordSet{}, modeErr
	}
	held := !u.PasswordHash.IsZero()
	switch {
	case held && current.IsZero():
		return PasswordSet{}, ErrCurrentPasswordRequired
	case held && sameNFC(current, password):
		return PasswordSet{}, &access.PasswordError{Reason: access.PasswordUnchanged}
	}
	if checkErr := checkPassword(r, u.Username, password); checkErr != nil {
		return PasswordSet{}, checkErr
	}
	if !held {
		return s.firstPassword(ctx, r, c, p, sess, password)
	}
	is, err := s.changePassword(ctx, r, c, p, sess, current, password)
	return PasswordSet{Issued: is}, err
}

// sameNFC reports whether a and b are one password to the hasher.
func sameNFC(a, b access.Secret) bool {
	return subtle.ConstantTimeCompare([]byte(norm.NFC.String(a.Reveal())), []byte(norm.NFC.String(b.Reveal()))) == 1
}

func (s *Service) firstPassword(ctx context.Context, r opRules, c Client, p access.Principal, sess liveSession, password access.Secret) (PasswordSet, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and Principal
	if breachErr := s.checkBreach(ctx, r, password, s.accountLookup(ratelimit.UserKey(p.User.ID))); breachErr != nil {
		return PasswordSet{}, breachErr
	}
	hash, err := s.hashes.derive(ctx, sess, password.Reveal())
	if err != nil {
		return PasswordSet{}, err
	}
	var (
		ch    credentialChange
		shown access.Secret
	)
	err = s.issuingChange(ctx, byClient(As(p), c), sess, false, func(tx Tx, j *journal, code *issuable) error {
		u, found, readErr := tx.UserByID(ctx, p.User.ID)
		switch {
		case readErr != nil:
			return readErr
		case !found:
			return refuse(ErrSessionGone)
		case !u.PasswordHash.IsZero():
			return refuse(ErrCurrentPasswordRequired)
		}
		u.PasswordHash = hash
		if chErr := s.changeCredential(ctx, tx, r, p, u, &ch); chErr != nil {
			return chErr
		}
		if rebindErr := s.rebindIn(ctx, tx, j, u, access.MethodPassword, eventActor(As(p))); rebindErr != nil {
			return rebindErr
		}
		s.addCredentialChange(j, EventPasswordSet, p, &ch)
		var issueErr error
		shown, issueErr = s.issueRecoveryIn(ctx, tx, j, r, u, code, eventActor(As(p)))
		return issueErr
	})
	if err != nil {
		return PasswordSet{}, err
	}
	s.pending.dropUser(p.User.ID)
	return PasswordSet{Issued: Issued{Token: ch.rot.token, Session: ch.rot.session}, RecoveryCode: shown}, nil
}

// changePassword looks password up and derives it only once current
// verifies, so a caller without current spends neither p's lookup window
// nor a derivation; a refused or failed lookup or a busy hasher then
// answers with that check settled (settleVerified).
func (s *Service) changePassword(ctx context.Context, r opRules, c Client, p access.Principal, sess liveSession, current, password access.Secret) (Issued, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and Principal
	a, err := s.ownAttempt(c, p, sess)
	if err != nil {
		return Issued{}, err
	}
	defer a.res.Cancel() // a panic past the proof; every return settles a.res first
	if verifyErr := s.verifyCounted(ctx, a, p.User.Username, current, false); verifyErr != nil {
		return Issued{}, verifyErr
	}
	var next access.Hash
	err = s.checkBreach(ctx, r, password, s.accountLookup(ratelimit.UserKey(p.User.ID)))
	if err == nil {
		next, err = s.hashes.derive(ctx, a, password.Reveal())
	}
	if err != nil {
		return Issued{}, s.settleVerified(ctx, byClient(As(p), c), p, a, err)
	}
	var ch credentialChange
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		u, cleared, commitErr := commitVerified(ctx, tx, a)
		if commitErr != nil {
			return commitErr
		}
		u.PasswordHash = next
		if chErr := s.changeCredential(ctx, tx, r, p, u, &ch); chErr != nil {
			return chErr
		}
		j.addReenabled(cleared, a.ref, s.now(), eventActor(As(p)))
		if rebindErr := s.rebindIn(ctx, tx, j, u, access.MethodPassword, eventActor(As(p))); rebindErr != nil {
			return rebindErr
		}
		s.addCredentialChange(j, EventPasswordChanged, p, &ch)
		return nil
	})
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	s.pending.dropUser(p.User.ID)
	return Issued{Token: ch.rot.token, DeviceCookie: s.deviceCookie(p.User.ID, c), Session: ch.rot.session}, nil
}

// settleVerified settles a, p's current password verified for a change,
// when the work it backs failed with workErr before that change ran (a
// breach refusal, a busy hasher): the success Update's head alone
// (commitVerified) commits by o on p's live session, past ctx's end within
// settleWait, so the password's failure record resets as a verified one's
// does; then a.res succeeds and workErr is the answer. A commit that fails
// is the answer instead and fails a.res.
func (s *Service) settleVerified(ctx context.Context, o origin, p access.Principal, a *passwordAttempt, workErr error) error { //nolint:gocritic // hugeParam: the change's one origin and the Principal Authenticate returned
	sctx, cancel := settling(ctx)
	defer cancel()
	err := s.change(sctx, o, func(tx Tx, j *journal) error {
		if _, _, liveErr := s.ownSessionIn(sctx, tx, p); liveErr != nil {
			return liveErr
		}
		_, cleared, commitErr := commitVerified(sctx, tx, a)
		if commitErr == nil {
			j.addReenabled(cleared, a.ref, s.now(), eventActor(As(p)))
		}
		return commitErr
	})
	if err != nil {
		a.res.Fail()
		return err
	}
	a.res.Succeed()
	return workErr
}

// RemovePassword removes p's own password, for a full session within RecentAuth
// (plain c or p: access.ErrHTTPSRequired). current is that password, zero being
// ErrCurrentPasswordRequired; then a user holding none is ErrNotFound, and the
// last-method and break-glass guards ErrLastMethod and ErrOwnerNeedsBreakGlass,
// all before any limiter charge or count; current is counted as SetPassword's.
// It commits only while both guards pass and the verified hash is stored, resets
// the failure record of c's trust context, deletes the TOTP record and recovery
// code it protected, and rotates p's session into Issued with the device cookie.
func (s *Service) RemovePassword(ctx context.Context, c Client, p access.Principal, current access.Secret) (Issued, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, sess, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return Issued{}, err
	}
	if current.IsZero() {
		return Issued{}, ErrCurrentPasswordRequired
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return Issued{}, err
	}
	gone := credential{method: access.MethodPassword}
	if heldErr := answer(requireHeld(ctx, s.store, u, gone)); heldErr != nil {
		return Issued{}, heldErr
	}
	if guardErr := answer(s.guardLastMethod(ctx, s.store, r, u, gone)); guardErr != nil {
		return Issued{}, guardErr
	}
	if guardErr := answer(s.guardBreakGlass(ctx, s.store, r, u, gone.method)); guardErr != nil {
		return Issued{}, guardErr
	}
	a, err := s.ownAttempt(c, p, sess)
	if err != nil {
		return Issued{}, err
	}
	defer a.res.Cancel() // a panic past the proof; every return settles a.res first
	if verifyErr := s.verifyCounted(ctx, a, p.User.Username, current, false); verifyErr != nil {
		return Issued{}, verifyErr
	}
	var rot rotated
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		var removeErr error
		rot, removeErr = s.removePasswordIn(ctx, tx, j, r, a, p)
		return removeErr
	})
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	s.pending.dropUser(p.User.ID)
	return Issued{Token: rot.token, DeviceCookie: s.deviceCookie(p.User.ID, c), Session: rot.session}, nil
}

// removePasswordIn is RemovePassword's change: the verified hash still
// stored and both guards re-run in tx, then the removal, the rotation and
// the entries.
func (s *Service) removePasswordIn(ctx context.Context, tx Tx, j *journal, r opRules, a *passwordAttempt, p access.Principal) (rotated, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Principal
	stored, cleared, err := commitVerified(ctx, tx, a)
	if err != nil {
		return rotated{}, err
	}
	if guardErr := s.guardLastMethod(ctx, tx, r, stored, credential{method: access.MethodPassword}); guardErr != nil {
		return rotated{}, guardErr
	}
	if guardErr := s.guardBreakGlass(ctx, tx, r, stored, access.MethodPassword); guardErr != nil {
		return rotated{}, guardErr
	}
	stored.PasswordHash, stored.UpdatedAt = access.Hash{}, s.now()
	if writeErr := tx.UpdateUser(ctx, stored); writeErr != nil {
		return rotated{}, writeErr
	}
	rot, err := s.rotate(ctx, tx, p, stored.ID, "")
	if err != nil {
		return rotated{}, err
	}
	j.addReenabled(cleared, a.ref, s.now(), eventActor(As(p)))
	j.add(Event{Kind: EventPasswordRemoved, At: s.now(), UserID: p.User.ID, Method: access.MethodPassword, Actor: eventActor(As(p))})
	return rot, s.dropSecondFactors(ctx, tx, j, stored, eventActor(As(p)))
}

// dropSecondFactors deletes, inside tx, the TOTP record and recovery code
// of u, whose password is gone: both protect only a password sign-in.
func (s *Service) dropSecondFactors(ctx context.Context, tx Tx, j *journal, u *access.User, actor EventActor) error {
	held, err := holds(ctx, tx, u, credential{method: access.MethodTOTP})
	if err != nil {
		return err
	}
	if held {
		if err := s.deleteTOTPIn(ctx, tx, j, u, actor); err != nil {
			return err
		}
	}
	return tx.DeleteRecoveryCode(ctx, u.ID)
}

// beginRecentSession is the head of a change to p's own credential:
// beginOver, then recentSession, whose liveSession it answers.
func (s *Service) beginRecentSession(secure bool, p access.Principal) (opRules, liveSession, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(secure)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	sess, err := s.recentSession(r, p)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	return r, sess, nil
}

// recentSession admits a full session within r.RecentAuth.
func (s *Service) recentSession(r opRules, p access.Principal) (liveSession, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Principal
	sess, err := requireSession(p)
	if err != nil {
		return liveSession{}, err
	}
	if authErr := s.recentAuth(r, p); authErr != nil {
		return liveSession{}, authErr
	}
	return sess, nil
}

// ownUser reads p's user as stored; one deleted since p was verified is
// ErrSessionGone.
func (s *Service) ownUser(ctx context.Context, p access.Principal) (*access.User, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	u, found, err := s.store.UserByID(ctx, p.User.ID)
	switch {
	case err != nil:
		return nil, storeErr(err)
	case !found:
		return nil, ErrSessionGone
	}
	return u, nil
}

// ownAttempt admits a check of p's own current password to the limiter, on
// the account and device dimensions only: the caller already holds sess, a
// full session for that account, which backs the compare. The attempt
// replaces or removes the hash, so it skips the rehash.
func (s *Service) ownAttempt(c Client, p access.Principal, sess liveSession) (*passwordAttempt, error) { //nolint:gocritic // hugeParam: the request's Client and Principal
	canonical := p.User.Username
	res, err := s.limiter.Attempt(ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(p.User.ID), Device: c.Device})
	if err != nil {
		return nil, err
	}
	a := s.newAttempt(res, p.User.ID, canonical)
	a.by, a.replaces = sess, true
	return a, nil
}

// credentialChange is what a password set or change wrote besides the hash.
type credentialChange struct {
	sessions []string // the other sessions revoked
	keys     []int64  // the keys deleted under RevokeKeysOnCredentialChange
	rot      rotated
}

// changeCredential writes u's new credential inside tx, deletes a live
// temporary password, then rotates p's
// session, revokes every other session of the user and, under
// Rules.RevokeKeysOnCredentialChange, deletes the user's keys and their
// tokens, all in the caller's Update. A u, as tx read it, that is a dormant
// user is ErrSSOOnly.
func (s *Service) changeCredential(ctx context.Context, tx Tx, r opRules, p access.Principal, u *access.User, ch *credentialChange) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Principal
	*ch = credentialChange{}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	u.UpdatedAt = s.now()
	endRecoveries(u)
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	var err error
	if ch.rot, err = s.rotate(ctx, tx, p, u.ID, ""); err != nil {
		return err
	}
	if ch.sessions, err = tx.DeleteUserSessions(ctx, u.ID, ch.rot.session.ID); err != nil {
		return err
	}
	if r.RevokeKeysOnCredentialChange {
		ch.keys, err = deleteUserKeys(ctx, tx, u.ID)
	}
	return err
}

// addCredentialChange adds a credential change's entries: kind, the
// revoked sessions, then one EventKeyRevoked per deleted key.
func (s *Service) addCredentialChange(j *journal, kind EventKind, p access.Principal, ch *credentialChange) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	actor, userID := eventActor(As(p)), p.User.ID
	j.add(Event{Kind: kind, At: s.now(), UserID: userID, Method: access.MethodPassword, Actor: actor})
	s.addRevoked(j, userID, ch.sessions, actor)
	s.addKeysRevoked(j, userID, ch.keys, actor)
}
