package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// nameAttempt is a password sign-in's admission on canonical: the IP check
// before any store read, the name's one user read, found or not, then the
// attempt keyed on that user's ID, or on the name when no user has it, and
// it answers the user's ID, 0 for none. A 429 for the account's window would
// tell an anonymous caller that others failed on the name, and when (the
// standard's rule 1.7), so the attempt masks it: a masked reservation holds
// the IP's slot alone and the sign-in answers as a wrong password after the
// same work. A full IP still answers its own refusal, whatever the name.
func (s *Service) nameAttempt(ctx context.Context, ip ratelimit.IP, device access.Secret, canonical string) (res *ratelimit.Reservation, userID int64, err error) {
	if ipErr := s.limiter.CheckIP(ip); ipErr != nil {
		return nil, 0, ipErr
	}
	u, found, err := userByName(ctx, s.store, canonical)
	if err != nil {
		return nil, 0, storeErr(err)
	}
	key := ratelimit.NameKey(canonical)
	if found {
		key = ratelimit.UserKey(u.ID)
	}
	res, err = s.limiter.Attempt(ratelimit.Attempt{IP: ip, Account: key, Device: device, MaskAccountLimit: true})
	return res, idOf(u, found), err
}

// Credentials is the input of PasswordLogin.
type Credentials struct {
	Password access.Secret
	Username string
}

// PasswordLogin is a password sign-in's step 1. Before any store call it
// refuses a plain c, a bad name and an IP the limiter refuses; it then reads
// the name's user once and keys the attempt on that user's ID, or on the
// name when no user has it. It compares one counted hash, locking at
// FailureCap (the live temporary password, else PasswordHash unless
// Rules.DisablePasswordLogin); every other arm is ErrInvalidCredentials after
// the same work, a full account window included, which counts nothing and
// verifies no password. It answers a session, a ticket replacing the last
// one, or a refusal, access.ErrHashBusy included, and *ratelimit.RefusedError
// for the IP, a valid device cookie's bucket or the allowance of attempts
// without one.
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
			a.limited = res.Masked()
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
