package account

import (
	"context"
	"crypto/subtle"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"golang.org/x/text/unicode/norm"
)

// PasswordChange is a person's new password.
type PasswordChange struct {
	// Current is the password they hold, zero for somebody who has none.
	Current  masked.Secret
	Password masked.Secret
	// KeepKeys keeps their API keys, and the invites they or a key of theirs gave.
	// All of them end otherwise: a password is often changed because somebody else
	// may know it, and whoever did could have made some.
	KeepKeys bool
}

// SetPassword sets p's own password, for a full session within RecentAuth
// (plain c or p: access.ErrHTTPSRequired; a dormant user: ErrSSOOnly). A held
// password must be given as ch.Current, counted like StepUpPassword (zero:
// ErrCurrentPasswordRequired before any limiter call; equal in NFC: a
// PasswordUnchanged refusal, counting nothing); the breach lookup runs after
// the password rules, and for a held password only once current verified. One
// Update writes the hash, ends its locks, rotates p's session and ends the
// user's others; a first password also issues a recovery code.
func (s *Service) SetPassword(ctx context.Context, c Client, p access.Principal, ch PasswordChange) (PasswordSet, error) {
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
	if r.passwordRests(u) {
		return PasswordSet{}, ErrPasswordOwnerOnly
	}
	if ownErr := s.view(ctx, func(tx Tx) error { return requireOwnMethods(ctx, tx, u) }); ownErr != nil {
		return PasswordSet{}, ownErr
	}
	held := !u.PasswordHash.IsZero()
	switch {
	case held && ch.Current.IsZero():
		return PasswordSet{}, ErrCurrentPasswordRequired
	case held && sameNFC(ch.Current, ch.Password):
		return PasswordSet{}, &access.PasswordError{Reason: access.PasswordUnchanged}
	}
	if checkErr := checkPassword(r, u.Username, ch.Password); checkErr != nil {
		return PasswordSet{}, checkErr
	}
	if !held {
		return s.firstPassword(ctx, r, c, p, sess, ch)
	}
	is, err := s.changePassword(ctx, r, c, p, sess, ch)
	return PasswordSet{Issued: is}, err
}

// sameNFC reports whether a and b are one password to the hasher.
func sameNFC(a, b masked.Secret) bool {
	return subtle.ConstantTimeCompare([]byte(norm.NFC.String(a.Reveal())), []byte(norm.NFC.String(b.Reveal()))) == 1
}

func (s *Service) firstPassword(ctx context.Context, r opRules, c Client, p access.Principal, sess liveSession, change PasswordChange) (PasswordSet, error) {
	if breachErr := s.checkBreach(ctx, r, change.Password, s.accountLookup(ratelimit.UserKey(p.User.ID))); breachErr != nil {
		return PasswordSet{}, breachErr
	}
	hash, err := s.hashes.derive(ctx, sess, change.Password.Reveal())
	if err != nil {
		return PasswordSet{}, err
	}
	ch := credentialChange{keepKeys: change.KeepKeys}
	var shown masked.Secret
	err = s.issuingChange(ctx, byClient(As(p), c).within(s.recentAuth, r), sess, false, func(tx Tx, j *journal, code *issuable) error {
		u, found, readErr := tx.UserByID(ctx, p.User.ID)
		switch {
		case readErr != nil:
			return readErr
		case !found:
			return refuse(ErrSessionGone)
		case !u.PasswordHash.IsZero():
			return refuse(ErrCurrentPasswordRequired)
		}
		if ownErr := requireOwnMethods(ctx, tx, u); ownErr != nil {
			return ownErr
		}
		u.PasswordHash = hash
		if chErr := s.changeCredential(ctx, tx, r, c, p, u, &ch, false); chErr != nil { // no password was verified to make a browser known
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
	return PasswordSet{Issued: ch.rot.issued(), RecoveryCode: shown}, nil
}

// changePassword looks password up and derives it only once current
// verifies, so a caller without current spends neither p's lookup window
// nor a derivation; a refused or failed lookup or a busy hasher then
// answers with that check settled (settleVerified).
func (s *Service) changePassword(ctx context.Context, r opRules, c Client, p access.Principal, sess liveSession, change PasswordChange) (Issued, error) {
	res, err := s.ownCheck(ctx, c, p.User.ID)
	if err != nil {
		return Issued{}, err
	}
	defer res.Cancel() // a panic past the proof; every return settles res first
	a := s.newAttempt(res, p.User.ID, p.User.Username)
	a.by, a.replaces = sess, true
	if verifyErr := s.verifyCounted(ctx, a, change.Current, false); verifyErr != nil {
		return Issued{}, verifyErr
	}
	var next access.Hash
	err = s.checkBreach(ctx, r, change.Password, s.accountLookup(ratelimit.UserKey(p.User.ID)))
	if err == nil {
		next, err = s.hashes.derive(ctx, a, change.Password.Reveal())
	}
	if err != nil {
		return Issued{}, s.settleVerified(ctx, byClient(As(p), c), p, a, err)
	}
	ch := credentialChange{keepKeys: change.KeepKeys}
	err = s.change(ctx, byClient(As(p), c).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		u, cleared, commitErr := commitVerified(ctx, tx, a)
		if commitErr != nil {
			return commitErr
		}
		u.PasswordHash = next
		if chErr := s.changeCredential(ctx, tx, r, c, p, u, &ch, true); chErr != nil {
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
	return ch.rot.issued(), nil
}

// settleVerified settles a, p's current password verified for a change,
// when the work it backs failed with workErr before that change ran (a
// breach refusal, a busy hasher): the success Update's head alone
// (commitVerified) commits by o on p's live session, past ctx's end within
// settleWait, so the password's failure record resets as a verified one's
// does; then a.res succeeds and workErr is the answer. A commit that fails
// is the answer instead and fails a.res.
func (s *Service) settleVerified(ctx context.Context, o origin, p access.Principal, a *passwordAttempt, workErr error) error {
	if err := s.resetVerified(ctx, o, p, a); err != nil {
		return err
	}
	a.res.Succeed()
	return workErr
}

// resetVerified commits a verified password's own effects alone: commitVerified by o on
// p's live session, past ctx's end within settleWait. A commit that fails fails a.res;
// after one that does not the caller settles it, and a later commitVerified of a only
// asks whether the password still stands.
func (s *Service) resetVerified(ctx context.Context, o origin, p access.Principal, a *passwordAttempt) error {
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
	a.stood = true
	if !a.rehash.IsZero() {
		a.verified, a.rehash = a.rehash, access.Hash{}
	}
	return nil
}

// RemovePassword removes p's own password, for a full session within RecentAuth
// (plain c or p: access.ErrHTTPSRequired). current is that password, zero being
// ErrCurrentPasswordRequired; then a user holding none is ErrNotFound, and the
// last-method and break-glass guards ErrLastMethod and ErrOwnerNeedsBreakGlass,
// all before any limiter charge or count; current is counted as SetPassword's.
// It commits only while both guards pass and the verified hash is stored, resets
// the failure record of c's trust context, deletes the TOTP record and recovery
// code it protected, and rotates p's session into Issued with the device cookie.
func (s *Service) RemovePassword(ctx context.Context, c Client, p access.Principal, current masked.Secret) (Issued, error) {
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
	if guardErr := s.view(ctx, func(tx Tx) error {
		if heldErr := requireHeld(ctx, tx, u, gone); heldErr != nil {
			return heldErr
		}
		if guardErr := s.guardLastMethod(ctx, tx, r, u, gone); guardErr != nil {
			return guardErr
		}
		return s.guardBreakGlass(ctx, tx, r, u, gone.method)
	}); guardErr != nil {
		return Issued{}, guardErr
	}
	res, err := s.ownCheck(ctx, c, p.User.ID)
	if err != nil {
		return Issued{}, err
	}
	defer res.Cancel() // a panic past the proof; every return settles res first
	a := s.newAttempt(res, p.User.ID, p.User.Username)
	a.by, a.replaces = sess, true
	if verifyErr := s.verifyCounted(ctx, a, current, false); verifyErr != nil {
		return Issued{}, verifyErr
	}
	var rot rotated
	err = s.change(ctx, byClient(As(p), c).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		var removeErr error
		rot, removeErr = s.removePasswordIn(ctx, tx, j, c, a, p)
		return removeErr
	})
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	s.pending.dropUser(p.User.ID)
	return rot.issued(), nil
}

// removePasswordIn is RemovePassword's change: the verified hash still
// stored and both guards re-run in tx, then the removal, the rotation and
// the entries.
func (s *Service) removePasswordIn(ctx context.Context, tx Tx, j *journal, c Client, a *passwordAttempt, p access.Principal) (rotated, error) {
	r, err := s.rulesNowIn(ctx, tx)
	if err != nil {
		return rotated{}, err
	}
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
	endGrants(stored)
	if writeErr := tx.UpdateUser(ctx, stored); writeErr != nil {
		return rotated{}, writeErr
	}
	rot, err := s.rotateOn(ctx, tx, c, p, stored, "")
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
func (s *Service) beginRecentSession(secure bool, p access.Principal) (opRules, liveSession, error) {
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
func (s *Service) recentSession(r opRules, p access.Principal) (liveSession, error) {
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
func (s *Service) ownUser(ctx context.Context, p access.Principal) (*access.User, error) {
	u, found, err := lookup(ctx, s, func(tx Tx) (*access.User, bool, error) { return tx.UserByID(ctx, p.User.ID) })
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, ErrSessionGone
	}
	return u, nil
}

// ownCheck reserves a check of userID's own secret from c without the
// limiter's IP dimension: the caller holds a full session for that account,
// which backs the compare.
func (s *Service) ownCheck(ctx context.Context, c Client, userID int64) (*ratelimit.Reservation, error) {
	browser, err := s.knownTo(ctx, c, userID)
	if err != nil {
		return nil, err
	}
	return s.limiter.Attempt(ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(userID), Browser: browser})
}

// credentialChange is what a password set or change wrote besides the hash, and
// keepKeys what it leaves alone.
type credentialChange struct {
	sessions []string // the other sessions revoked
	keys     []int64  // the keys deleted, unless they were to be kept
	invites  []Event  // withdrawInvites' entries, with the keys
	rot      rotated
	keepKeys bool
}

// changeCredential writes u's new credential inside tx, deletes a live
// temporary password, then rotates p's
// session, revokes every other session of the user and, unless ch.keepKeys,
// deletes the user's keys and their tokens and withdraws their invites, all in the caller's Update. A u, as tx read it, that is a dormant
// user is ErrSSOOnly, and one whose password rests ErrPasswordOwnerOnly.
func (s *Service) changeCredential(ctx context.Context, tx Tx, r opRules, c Client, p access.Principal, u *access.User, ch *credentialChange, proved bool) error {
	*ch = credentialChange{keepKeys: ch.keepKeys}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	if r.passwordRests(u) {
		return refuse(ErrPasswordOwnerOnly)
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
	_, known, err := s.knownIn(ctx, tx, c, u.ID)
	if err != nil {
		return err
	}
	if proved || known {
		ch.rot, err = s.rotateOn(ctx, tx, c, p, u, "")
	} else {
		ch.rot, err = s.rotate(ctx, tx, p, u.ID)
	}
	if err != nil {
		return err
	}
	if ch.sessions, err = tx.DeleteUserSessions(ctx, u.ID, ch.rot.session.ID); err != nil {
		return err
	}
	if ch.keepKeys {
		return nil
	}
	if ch.invites, err = s.withdrawInvites(ctx, tx, u.ID, eventActor(As(p))); err != nil { // first, while the keys' are there
		return err
	}
	ch.keys, err = deleteUserKeys(ctx, tx, u.ID)
	return err
}

// addCredentialChange adds a credential change's entries: kind, the
// revoked sessions, one EventKeyRevoked per deleted key, then the invites.
func (s *Service) addCredentialChange(j *journal, kind EventKind, p access.Principal, ch *credentialChange) {
	actor, userID := eventActor(As(p)), p.User.ID
	j.add(Event{Kind: kind, At: s.now(), UserID: userID, Method: access.MethodPassword, Actor: actor})
	s.addRevoked(j, userID, ch.sessions, actor)
	s.addKeysRevoked(j, userID, ch.keys, actor)
	j.add(ch.invites...)
}
