package account

import (
	"context"
	"errors"

	"github.com/cplieger/access"
)

// Me returns p's own view from c: the user as stored, its sign-in methods
// with their failure-cap locks and the step-up methods c may use, whether the
// SSO mode keeps them dormant, and p's session with the deadlines p was
// verified under. A plain c or p is access.ErrHTTPSRequired, any but a full
// session ErrSessionRequired; a user deleted since p was verified is
// ErrSessionGone. It writes nothing.
func (s *Service) Me(ctx context.Context, c Client, p access.Principal) (Me, error) {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return Me{}, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return Me{}, sessErr
	}
	return read(ctx, s, func(tx Tx) (Me, error) {
		u, found, err := tx.UserByID(ctx, p.User.ID)
		switch {
		case err != nil:
			return Me{}, err
		case !found:
			return Me{}, refuse(ErrSessionGone)
		}
		return s.meIn(ctx, tx, r, c, u, p)
	})
}

// meIn is p's own view of u from c under r, its methods read from tx. A read
// error is returned as it is.
func (s *Service) meIn(ctx context.Context, tx Tx, r opRules, c Client, u *access.User, p access.Principal) (Me, error) {
	m, err := s.methods(ctx, tx, r, c, u)
	if err != nil {
		return Me{}, err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return Me{}, err
	}
	dormant := mode.dormantFor(u)
	m.PasskeysAvailable = m.PasskeysAvailable && !dormant
	return Me{
		User:        u,
		Methods:     m,
		CanLinkOIDC: m.OIDCAvailable && !m.OIDCLinked,
		SingleUser:  s.singleUser,
		SSOOnly:     dormant,
		Current: CurrentSession{
			ID: p.SessionID, Method: p.Method, AuthTime: p.AuthTime, StepUpTime: p.StepUpTime,
			IdleDeadline: p.IdleDeadline, AbsoluteDeadline: p.AbsoluteDeadline, TrustedDevice: p.TrustedDevice,
		},
	}, nil
}

// currentOf is sess, just written, as its own user sees it.
func (s *Service) currentOf(sess *access.Session) CurrentSession {
	idle, absolute := access.SessionDeadlines(sess, s.authn.Timeouts())
	return CurrentSession{
		ID: sess.ID, Method: sess.AuthMethod, AuthTime: sess.AuthTime, StepUpTime: sess.StepUpTime,
		IdleDeadline: idle, AbsoluteDeadline: absolute, TrustedDevice: sess.TrustedDevice,
	}
}

// methods is what u can sign in with under r, read from tx: its passkey count, its TOTP record and recovery
// code, whether it holds a second factor, the methods c may step up with,
// and the locks of its failure records. A read error is returned as it is.
func (s *Service) methods(ctx context.Context, tx Tx, r opRules, c Client, u *access.User) (Methods, error) {
	passkeys, err := s.passkeyRows(ctx, tx, u.ID)
	if err != nil {
		return Methods{}, err
	}
	held, err := s.secondFactorHeld(ctx, tx, r, u)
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
	stepUp, err := s.stepUpMethods(ctx, tx, r, c, u)
	if err != nil {
		return Methods{}, err
	}
	m := Methods{
		TOTP:              totpState,
		PasskeyCount:      len(passkeys),
		HasPassword:       !u.PasswordHash.IsZero(),
		OIDCLinked:        !u.OIDC.IsZero(),
		OIDCAvailable:     r.oidcOff == nil,
		PasskeysAvailable: r.passkeyOffered(pageOrigin(c)) && methodUsable(ctx, tx, r.Rules, u, access.MethodPasskey),
		PasswordLogin:     !r.DisablePasswordLogin,
		RecoveryCode:      recoveryCode,
		SecondFactorHeld:  held,
		StepUp:            stepUp,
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

// stepUpMethods is Methods.StepUp: each method whose own step-up admission
// (passwordStepUp, passkeyStepUp at c's page origin, oidcStepUp,
// totpStepUp) admits u from c under r, read through tx, so the offer never
// names a start that refuses. A store error is returned as it is.
func (s *Service) stepUpMethods(ctx context.Context, tx Tx, r opRules, c Client, u *access.User) ([]access.Method, error) {
	admissions := []struct {
		admit  func() error
		method access.Method
	}{
		{method: access.MethodPassword, admit: func() error { return s.passwordStepUp(ctx, tx, r, c, u) }},
		{method: access.MethodPasskey, admit: func() error { _, err := passkeyStepUp(ctx, tx, &r, u, pageOrigin(c)); return err }},
		{method: access.MethodOIDC, admit: func() error { return oidcStepUp(&r, u) }},
		{method: access.MethodTOTP, admit: func() error { return s.totpStepUp(ctx, tx, r, c, u) }},
	}
	out := []access.Method{}
	for _, a := range admissions {
		err := a.admit()
		if _, refused := errors.AsType[*refusal](err); refused {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, a.method)
	}
	return out, nil
}

// totpState is u's TOTP record as its own view reads it through tx.
func (s *Service) totpState(ctx context.Context, tx Tx, r opRules, u *access.User) (TOTPState, error) {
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
