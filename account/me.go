package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// Me returns p's own view: the user as stored, its sign-in methods with
// their failure-cap locks, whether the SSO mode keeps them dormant, and p's
// session with the deadlines p was verified under. Only a full session may
// call it (ErrSessionRequired); a user deleted since p was verified is
// ErrSessionGone. It writes nothing.
func (s *Service) Me(ctx context.Context, p access.Principal) (Me, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return Me{}, err
	}
	if sessErr := requireSession(p); sessErr != nil {
		return Me{}, sessErr
	}
	u, found, err := s.store.UserByID(ctx, p.User.ID)
	switch {
	case err != nil:
		return Me{}, storeErr(err)
	case !found:
		return Me{}, ErrSessionGone
	}
	me, err := s.meIn(ctx, s.store, r, u, p)
	if err != nil {
		return Me{}, storeErr(err)
	}
	return me, nil
}

// meIn is p's own view of u under r, its methods read from tx (the store
// itself for single calls). A read error is returned as it is.
func (s *Service) meIn(ctx context.Context, tx Tx, r opRules, u *access.User, p access.Principal) (Me, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and the Principal Authenticate returned
	m, err := s.methods(ctx, tx, r, u)
	if err != nil {
		return Me{}, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return Me{}, err
	}
	return Me{
		User:        u,
		Methods:     m,
		CanLinkOIDC: m.OIDCAvailable && !m.OIDCLinked,
		SingleUser:  s.singleUser,
		SSOOnly:     mode.dormantFor(u),
		Current: CurrentSession{
			ID: p.SessionID, Method: p.Method, AuthTime: p.AuthTime, StepUpTime: p.StepUpTime,
			IdleDeadline: p.IdleDeadline, AbsoluteDeadline: p.AbsoluteDeadline,
		},
	}, nil
}

// methods is what u can sign in with under r, read from tx (the store
// itself for single calls): its passkey count, its TOTP record and recovery
// code, whether it
// holds a second factor and may step up by password, and the locks of its
// failure records.
// A read error is returned as it is.
func (s *Service) methods(ctx context.Context, tx Tx, r opRules, u *access.User) (Methods, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	passkeys, err := s.passkeyRows(ctx, tx, u.ID)
	if err != nil {
		return Methods{}, err
	}
	held, err := s.secondFactorHeld(ctx, tx, r, u)
	if err != nil {
		return Methods{}, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return Methods{}, err
	}
	totpState, err := s.totpState(ctx, tx, r, u)
	if err != nil {
		return Methods{}, err
	}
	_, recoveryCode, err := tx.RecoveryCodeByUserID(ctx, u.ID)
	if err != nil {
		return Methods{}, err
	}
	m := Methods{
		TOTP:              totpState,
		PasskeyCount:      len(passkeys),
		HasPassword:       !u.PasswordHash.IsZero(),
		OIDCLinked:        !u.OIDC.IsZero(),
		OIDCAvailable:     r.oidcOff == nil,
		PasskeysAvailable: r.passkeysOn,
		PasswordLogin:     !r.DisablePasswordLogin,
		RecoveryCode:      recoveryCode,
		SecondFactorHeld:  held,
		StepUp:            stepUpMethods(&r, u, passkeys, totpState, held, mode.dormantFor(u)),
	}
	name := failureName(s.failureMAC(), u.ID, u.Username)
	for _, method := range countedMethods {
		lock, lockErr := lockOf(ctx, tx, name, method)
		if lockErr != nil {
			return Methods{}, lockErr
		}
		if lock.Untrusted || lock.Trusted {
			m.Locks = append(m.Locks, lock)
		}
	}
	return m, nil
}

// stepUpMethods is Methods.StepUp for u under r: StepUpPassword's,
// StepUpPasskeyBegin's, OIDCStartStepUp's and StepUpCode's checks on u's
// passkeys and TOTP record, held its second-factor state and dormant its
// SSO mode's.
func stepUpMethods(r *opRules, u *access.User, passkeys []access.PasskeyCredential, totp TOTPState, held, dormant bool) []access.Method {
	out := []access.Method{}
	if !held && !r.DisablePasswordLogin && !u.PasswordHash.IsZero() && !dormant {
		out = append(out, access.MethodPassword)
	}
	if set, on := r.passkeyOps(); on && !dormant && slices.ContainsFunc(passkeys, func(pk access.PasskeyCredential) bool { return pk.RPID == set.ID }) {
		out = append(out, access.MethodPasskey)
	}
	if !u.OIDC.IsZero() && r.oidcOff == nil {
		out = append(out, access.MethodOIDC)
	}
	if totp.Usable && !dormant {
		out = append(out, access.MethodTOTP)
	}
	return out
}

// totpState is u's TOTP record as its own view reads it through tx.
func (s *Service) totpState(ctx context.Context, tx Tx, r opRules, u *access.User) (TOTPState, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	rec, found, err := tx.TOTPByUserID(ctx, u.ID)
	if err != nil || !found {
		return TOTPState{}, err
	}
	st := TOTPState{Since: rec.CreatedAt, Enrolled: true, Usable: s.totpOn(r)}
	st.Removable, err = s.removable(ctx, tx, r, u, credential{method: access.MethodTOTP})
	return st, err
}

// lockOf reads from tx which trust contexts of name's method records are
// locked.
func lockOf(ctx context.Context, tx Tx, name string, method access.Method) (MethodLock, error) {
	locked := func(trusted bool) (bool, error) {
		rec, found, err := tx.AuthFailure(ctx, FailureRef{Name: name, Method: method, Trusted: trusted})
		if err != nil {
			return false, err
		}
		return found && rec.Locked, nil
	}
	untrusted, err := locked(false)
	if err != nil {
		return MethodLock{}, err
	}
	trusted, err := locked(true)
	if err != nil {
		return MethodLock{}, err
	}
	return MethodLock{Method: method, Untrusted: untrusted, Trusted: trusted}, nil
}
