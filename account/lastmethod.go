package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// credential is one sign-in credential or second factor of a user: the
// password, the OIDC link, the TOTP record, or the passkey passkeyID names.
type credential struct {
	method    access.Method
	passkeyID int64
}

// holds reports whether u, as tx read it, holds c.
func holds(ctx context.Context, tx Tx, u *access.User, c credential) (bool, error) {
	switch c.method {
	case access.MethodPassword:
		return !u.PasswordHash.IsZero(), nil
	case access.MethodOIDC:
		return !u.OIDC.IsZero(), nil
	case access.MethodTOTP:
		_, found, err := tx.TOTPByUserID(ctx, u.ID)
		return found, err
	case access.MethodPasskey:
		passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(passkeys, func(pk access.PasskeyCredential) bool { return pk.ID == c.passkeyID }), nil
	default:
		return false, nil
	}
}

// requireHeld is the precondition of every removal of u's own credential c,
// run before any limiter, failure-cap or Policy call: a credential u does
// not hold is a refused ErrNotFound, so nothing is charged or counted for
// it.
func requireHeld(ctx context.Context, tx Tx, u *access.User, c credential) error {
	held, err := holds(ctx, tx, u, c)
	switch {
	case err != nil:
		return err
	case !held:
		return refuse(ErrNotFound)
	}
	return nil
}

// UsableMethods counts what userID can sign in with under r, read through
// tx (the Store, or the app's own Update) as the last-method guard counts:
// a password held, allowed, unlocked in a trust context and not behind a
// code that can never match, or a live temporary password;
// passkeys of r.Passkeys' relying party and a link to r.OIDC's provider, each
// while r.MethodUsable allows it. A dormant user's local methods and an
// owner's link never count. The app decides with access.CanDisableMethod.
// ErrServiceClosed, ErrRulesInvalid for an invalid r, ErrNotFound for
// an unknown user, or the store's error.
func (s *Service) UsableMethods(ctx context.Context, tx Tx, userID int64, r Rules) (access.MethodAvailability, error) {
	if s.closed.Load() {
		return access.MethodAvailability{}, ErrServiceClosed
	}
	if err := s.checkRules(r); err != nil {
		return access.MethodAvailability{}, err
	}
	u, found, err := tx.UserByID(ctx, userID)
	switch {
	case err != nil:
		return access.MethodAvailability{}, err
	case !found:
		return access.MethodAvailability{}, ErrNotFound
	}
	return s.signInAvailability(ctx, tx, stateOf(operationRules(r.withDefaults())), u, credential{})
}

// methodState is what signInAvailability counts under: the rules, the relying
// party a counted passkey is registered under and the issuer a counted link
// carries, each empty while its method is off.
type methodState struct {
	rpID, issuer string
	rules        Rules
}

func stateOf(r opRules) methodState {
	st := methodState{rules: r.Rules, rpID: r.rpID()}
	if set, err := r.oidcOps(); err == nil {
		st.issuer = set.Issuer
	}
	return st
}

// guardLastMethod is the last-method guard of every removal, run on u as
// tx read it, with tx the removal's own Update for the check that decides.
// It counts the methods left after gone under r and the published relying
// party and provider. No method left is a refused ErrLastMethod; a store
// error is returned as it is.
func (s *Service) guardLastMethod(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) error {
	avail, err := s.signInAvailability(ctx, tx, stateOf(r), u, gone)
	if err != nil {
		return err
	}
	if !access.CanDisableMethod(gone.method, avail) {
		return refuse(ErrLastMethod)
	}
	return nil
}

// signInAvailability is the one count of UsableMethods and
// guardLastMethod: availability under the stored mode as it applies once
// gone is gone. An owner keeps local access whatever its link, so its link
// counts for nothing; a user the mode keeps dormant keeps no local method;
// a password behind a code no browser can answer with it (passwordWalks)
// counts for nothing; a live temporary password whose sign-in can be finished is a
// password.
func (s *Service) signInAvailability(ctx context.Context, tx Tx, st methodState, u *access.User, gone credential) (access.MethodAvailability, error) {
	avail, err := s.availability(ctx, tx, st, u, gone)
	if err != nil {
		return access.MethodAvailability{}, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return access.MethodAvailability{}, err
	}
	owner := isOwner(u)
	if owner {
		avail.OIDCLinked, avail.OIDCEnabled = false, false
	}
	if mode.dormant(owner, !u.OIDC.IsZero() && gone.method != access.MethodOIDC) {
		avail.HasPassword, avail.PasskeyCount = false, 0
	}
	if avail.HasPassword {
		if avail.HasPassword, err = s.passwordWalks(ctx, tx, st, u, gone.method); err != nil {
			return access.MethodAvailability{}, err
		}
	}
	if !avail.HasPassword {
		if avail.HasPassword, err = s.liveTemporaryPassword(ctx, tx, st, u, gone); err != nil {
			return access.MethodAvailability{}, err
		}
	}
	return avail, nil
}

// passwordWalks reports whether some browser gets through u's ordinary
// password sign-in once gone is gone: the password, and in the same one the
// second factor it asks: the code of a held authenticator app, else under
// RequireSecondFactor a held recovery code, or with neither the enrolment,
// which only a browser the account knows opens. A recovery code beside a held
// app does not count: it works once, and a dead app is removed first.
func (s *Service) passwordWalks(ctx context.Context, tx Tx, st methodState, u *access.User, gone access.Method) (bool, error) {
	password, err := s.unlockedIn(ctx, tx, u, access.MethodPassword)
	if err != nil {
		return false, err
	}
	r := opRules{Rules: st.rules}
	app, code := false, false
	if totpOn(r) && gone != access.MethodTOTP {
		if _, app, err = tx.TOTPByUserID(ctx, u.ID); err != nil {
			return false, err
		}
	}
	if !app && !r.RequireSecondFactor {
		return password != 0, nil
	}
	if app {
		in, totpErr := s.totpAnswerable(ctx, tx, u)
		return password&in != 0, totpErr
	}
	if !s.totpNew(r) && !passkeysAllowed(ctx, tx, st.rules, st.rpID, u) {
		return false, nil // either way ends in setting up a second factor
	}
	if gone != access.MethodRecoveryCode {
		if _, code, err = tx.RecoveryCodeByUserID(ctx, u.ID); err != nil {
			return false, err
		}
	}
	if !code {
		_, enrolling, knownErr := s.anyKnownIn(ctx, tx, u)
		return enrolling, knownErr
	}
	in, err := s.unlockedIn(ctx, tx, u, access.MethodRecoveryCode)
	return password&in != 0, err
}

// liveTemporaryPassword reports whether u holds an unexpired temporary
// password that lets it back in under st, which counts as a password
// whatever the mode says: it is the way back in the guard exists to keep. One
// that is not Dormant signs in while one browser gets through both steps, the
// password and any second factor it asks (temporaryWalks), and its
// set-credential step must offer a method (settable); a
// Dormant one is the admin link's.
func (s *Service) liveTemporaryPassword(ctx context.Context, tx Tx, st methodState, u *access.User, gone credential) (bool, error) {
	rec, found, err := s.temporaryIn(ctx, tx, u)
	if err != nil || !found {
		return false, err
	}
	if rec.Dormant {
		return true, nil
	}
	passkeys := passkeysAllowed(ctx, tx, st.rules, st.rpID, u)
	canEnrol := passkeys || s.totpNew(opRules{Rules: st.rules})
	if len(settable(st.rules, u, canEnrol, passkeys)) == 0 {
		return false, nil
	}
	left := []access.Method{gone.method}
	if !canEnrol { // the sign-in does not list the recovery code then
		left = append(left, access.MethodRecoveryCode)
	}
	// A passkey that would pass it signs in by itself.
	return s.temporaryWalks(ctx, tx, opRules{Rules: st.rules}, u, left)
}

// availability is what u, as tx read it, holds and signs in with under st,
// leaving out gone, with the SSO mode ignored, as an owner counts its
// methods. A store error is returned as it is.
func (s *Service) availability(ctx context.Context, tx Tx, st methodState, u *access.User, gone credential) (access.MethodAvailability, error) {
	usable := func(m access.Method) bool { return methodUsable(ctx, tx, st.rules, u, m) }
	var (
		avail access.MethodAvailability
		err   error
	)
	if gone.method != access.MethodPassword && !u.PasswordHash.IsZero() && !st.rules.passwordRests(u) && usable(access.MethodPassword) {
		var in browsers
		if in, err = s.unlockedIn(ctx, tx, u, access.MethodPassword); err != nil {
			return access.MethodAvailability{}, err
		}
		avail.HasPassword = in != 0
	}
	if avail.PasskeyCount, err = usablePasskeys(ctx, tx, st.rules, st.rpID, u, gone); err != nil {
		return access.MethodAvailability{}, err
	}
	if gone.method != access.MethodOIDC && !u.OIDC.IsZero() && usable(access.MethodOIDC) {
		avail.OIDCLinked = true
		avail.OIDCEnabled = st.issuer != "" && u.OIDC.Issuer == st.issuer
	}
	return avail, nil
}

// browsers is where something works: in a browser the account
// knows, in one it does not, both or none. A sign-in runs in one of them from its
// first step to its last, so a way in is what works for each step in the same
// one.
type browsers uint8

const (
	newBrowser browsers = 1 << iota
	knownBrowser
	anyBrowser = newBrowser | knownBrowser
)

func browserOf(known bool) browsers {
	if known {
		return knownBrowser
	}
	return newBrowser
}

// unlockedIn is the browsers u can try m in: a new one unless m is locked for
// them, and a known one while u has any, since each has its own tries.
func (s *Service) unlockedIn(ctx context.Context, tx Tx, u *access.User, m access.Method) (browsers, error) {
	rec, found, err := tx.AuthFailure(ctx, FailureRef{Name: failureName(s.failureMAC(), u.ID, u.Username), Method: m})
	if err != nil {
		return 0, err
	}
	open := newBrowser
	if found && rec.Locked {
		open = 0
	}
	known, _, err := s.anyKnownIn(ctx, tx, u)
	if known {
		open |= knownBrowser
	}
	return open, err
}

// totpAnswerable is the browsers in which a code can match u's TOTP record:
// those it is not locked in, once a sealer key opens it, and none without one. It does not read whether the Rules turn TOTP on.
func (s *Service) totpAnswerable(ctx context.Context, tx Tx, u *access.User) (browsers, error) {
	rec, held, err := tx.TOTPByUserID(ctx, u.ID)
	if err != nil || !held {
		return 0, err
	}
	if _, _, openErr := s.openTOTP(&rec); openErr != nil {
		return 0, nil
	}
	return s.unlockedIn(ctx, tx, u, access.MethodTOTP)
}

// passkeysLeft counts userID's passkeys registered under rpID, leaving out
// the one gone names.
func passkeysLeft(ctx context.Context, tx Tx, userID int64, rpID string, gone credential) (int, error) {
	passkeys, err := tx.PasskeysByUserID(ctx, userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range passkeys {
		removed := gone.method == access.MethodPasskey && passkeys[i].ID == gone.passkeyID
		if !removed && passkeys[i].RPID == rpID {
			n++
		}
	}
	return n, nil
}
