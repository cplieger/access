package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// nameAttempt is a password sign-in's admission on canonical, in the order
// docs/configuration.md "Rate limiter" gives: a known browser is keyed on
// its user and never looks the typed name up; any other request goes on as
// a new device, cookie set aside: the IP check, the name's one user read,
// found or not, and a key on that user's ID or on the name. It answers the
// user's ID, 0 for none. A full account window is masked (the standard's
// rule 1.7): the reservation holds the IP's slot alone and the sign-in
// answers as a wrong password after the same work; a full IP answers its own.
func (s *Service) nameAttempt(ctx context.Context, ip ratelimit.IP, device access.Secret, canonical string) (res *ratelimit.Reservation, userID int64, err error) {
	u, err := s.knownBrowser(ctx, device, canonical)
	if err != nil {
		return nil, 0, err
	}
	if u == nil {
		device = access.Secret{}
		if ipErr := s.limiter.CheckIP(ip); ipErr != nil {
			return nil, 0, ipErr
		}
		if u, _, err = userByName(ctx, s.store, canonical); err != nil {
			return nil, 0, storeErr(err)
		}
	}
	key := ratelimit.NameKey(canonical)
	if u != nil {
		key, userID = ratelimit.UserKey(u.ID), u.ID
	}
	res, err = s.limiter.Attempt(ratelimit.Attempt{IP: ip, Account: key, Device: device, MaskAccountLimit: true})
	return res, userID, err
}

// knownBrowser is the user device was sealed for when that user holds
// canonical and is enabled, else nil: a cookie that does not open, or one
// of another account, which reads its own account and never the typed
// name. A full Trusted window refuses before the read.
func (s *Service) knownBrowser(ctx context.Context, device access.Secret, canonical string) (*access.User, error) {
	id, ok, err := s.limiter.KnownBrowser(device)
	if err != nil || !ok {
		return nil, err
	}
	u, found, err := s.store.UserByID(ctx, id)
	switch {
	case err != nil:
		return nil, storeErr(err)
	case !found || u == nil || u.ID != id || u.Username != canonical || !u.Enabled:
		return nil, nil
	}
	return u, nil
}

// Credentials is the input of PasswordLogin.
type Credentials struct {
	Password access.Secret
	Username string
}

// PasswordLogin is a password sign-in's step 1. It refuses a plain c and a
// bad name before any store call, then admits the attempt as nameAttempt
// says. It compares one counted hash, the live temporary password, else
// PasswordHash unless Rules.DisablePasswordLogin, locking at FailureCap;
// every other arm, a full account window included, is ErrInvalidCredentials
// after the same work. It answers a session, a ticket or a refusal:
// access.ErrHashBusy, or *ratelimit.RefusedError for the IP, the Trusted
// window, a device cookie's bucket or the allowance.
func (s *Service) PasswordLogin(ctx context.Context, c Client, in Credentials) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	var (
		canonical string
		userID    int64
		a         *passwordAttempt
		reenabled bool
		temporary access.TemporaryPassword
		unlock    func()
	)
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	return s.signIn(ctx, r, c, &sessionOp{
		method: access.MethodPassword,
		gate: admission{
			refusals: func() error {
				var nameErr error
				canonical, nameErr = canonicalUsername(in.Username)
				return nameErr
			},
			limit: func() (res *ratelimit.Reservation, err error) {
				res, userID, err = s.nameAttempt(ctx, ratelimit.IPKey(c.IP()), c.Device, canonical)
				return res, err
			},
		},
		prepare: func(res *ratelimit.Reservation) error {
			a = s.newAttempt(res, userID, canonical)
			var lockErr error
			if unlock, lockErr = s.lockAccount(ctx, a.ref.Name); lockErr != nil {
				return busy(lockErr)
			}
			a.signIn, a.passwordOff = true, r.DisablePasswordLogin
			return s.verifyCounted(ctx, a, canonical, in.Password, !a.res.Trusted())
		},
		reserve: func() (*pendingSlot, error) {
			if !a.viaTemporary {
				return nil, nil
			}
			return s.pending.reserve(purposeSignIn, a.user.ID, s.now())
		},
		in: func(tx Tx) (*access.User, error) {
			reenabled = false
			if a.viaTemporary {
				u, rec, err := s.liveTemporaryIn(ctx, tx, a.user.ID, a.verified)
				temporary = rec
				return u, err
			}
			u, cleared, err := commitVerified(ctx, tx, a)
			if err != nil {
				return nil, err
			}
			reenabled = cleared
			return u, requireLocal(ctx, tx, u, ErrInvalidCredentials)
		},
		pend: func(tx Tx, j *journal, u *access.User, full error) (*pending, error, error) {
			if !a.viaTemporary {
				return s.pendAt(ctx, tx, r, u, pageOrigin(c), a.res.Trusted())
			}
			entry, refused, cleared, err := s.pendTemporary(ctx, tx, j, r, pageOrigin(c), a, u, &temporary, full)
			reenabled = cleared
			return entry, refused, err
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, a.ref, at, actor)
		},
	})
}
